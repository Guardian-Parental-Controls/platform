"""Helpers for OpenID Connect discovery and login flows."""

import hashlib
import json
import logging
import os
import secrets
import threading
import time
from dataclasses import dataclass

import requests

logger = logging.getLogger(__name__)

_EXPECTED_AUTH_FAILURE_ERRORS = frozenset({
    'invalid_grant',
    'invalid_token',
    'access_denied',
})
_REFRESH_CACHE_TTL_SECONDS = 60.0
_refresh_cache: dict[str, tuple[dict, float]] = {}
_refresh_locks: dict[str, threading.Lock] = {}
_refresh_locks_guard = threading.Lock()


@dataclass(frozen=True)
class _OAuthError:
    error: str | None
    description: str | None


class OIDCRefreshError(RuntimeError):
    """Custom exception raised when OIDC token refresh fails."""
    def __init__(self, message, is_transient=False, status_code=None, oauth_error=None):
        super().__init__(message)
        self.is_transient = is_transient
        self.status_code = status_code
        self.oauth_error = oauth_error

    @property
    def is_expected_auth_failure(self) -> bool:
        """Return True when the provider rejected an expired or revoked refresh token."""
        if self.oauth_error in _EXPECTED_AUTH_FAILURE_ERRORS:
            return True
        return self.status_code in (401, 403)


class OIDCHelper:
    """Fetch and cache OIDC metadata, then drive browser-based login."""

    def __init__(self):
        """Load OIDC settings from the environment."""
        self.issuer_url = os.environ.get('OIDC_ISSUER_URL')
        self.client_id = os.environ.get('OIDC_CLIENT_ID')
        self.client_secret = os.environ.get('OIDC_CLIENT_SECRET')
        self.redirect_uri_override = os.environ.get('OIDC_REDIRECT_URI')

        self.scopes = os.environ.get('OIDC_SCOPES', 'openid profile email offline_access')

        # Load extra auth parameters from OIDC_EXTRA_AUTH_PARAMS (JSON string)
        extra_auth_params_raw = os.environ.get('OIDC_EXTRA_AUTH_PARAMS', '{}')
        try:
            self.extra_auth_params = json.loads(extra_auth_params_raw)
            if not isinstance(self.extra_auth_params, dict):
                logger.warning("OIDC_EXTRA_AUTH_PARAMS is not a valid JSON object. Defaulting to empty dict.")
                self.extra_auth_params = {}
        except json.JSONDecodeError as exc:
            logger.warning("Failed to parse OIDC_EXTRA_AUTH_PARAMS JSON: %s. Defaulting to empty dict.", exc)
            self.extra_auth_params = {}

        # Load verify SSL toggle (default to True)
        verify_ssl_str = os.environ.get('OIDC_VERIFY_SSL', 'true').lower()
        self.verify_ssl = verify_ssl_str not in ('false', '0', 'no', 'off')

        self._endpoints = None

    @staticmethod
    def _http_timeout():
        """Return (connect, read) timeouts for outbound OIDC HTTP calls."""
        raw = os.environ.get('OIDC_HTTP_TIMEOUT_SECONDS', '30').strip()
        try:
            read_timeout = max(5.0, float(raw))
        except ValueError:
            read_timeout = 30.0
        return (5.0, read_timeout)

    @staticmethod
    def _refresh_max_attempts():
        raw = os.environ.get('OIDC_REFRESH_MAX_ATTEMPTS', '3').strip()
        try:
            return max(1, int(raw))
        except ValueError:
            return 3

    @staticmethod
    def _refresh_token_cache_key(refresh_token: str) -> str:
        return hashlib.sha256(refresh_token.encode('utf-8')).hexdigest()

    @staticmethod
    def _get_refresh_lock(cache_key: str) -> threading.Lock:
        with _refresh_locks_guard:
            lock = _refresh_locks.get(cache_key)
            if lock is None:
                lock = threading.Lock()
                _refresh_locks[cache_key] = lock
            return lock

    @staticmethod
    def _read_cached_refresh(cache_key: str) -> dict | None:
        cached = _refresh_cache.get(cache_key)
        if cached is None:
            return None
        tokens, created_at = cached
        if time.time() - created_at > _REFRESH_CACHE_TTL_SECONDS:
            _refresh_cache.pop(cache_key, None)
            return None
        return dict(tokens)

    @staticmethod
    def _store_cached_refresh(refresh_token: str, tokens: dict) -> None:
        cache_key = OIDCHelper._refresh_token_cache_key(refresh_token)
        _refresh_cache[cache_key] = (dict(tokens), time.time())
        rotated_refresh = tokens.get('refresh_token')
        if rotated_refresh and rotated_refresh != refresh_token:
            rotated_key = OIDCHelper._refresh_token_cache_key(rotated_refresh)
            _refresh_cache[rotated_key] = (dict(tokens), time.time())

    @staticmethod
    def _parse_oauth_error(response) -> _OAuthError:
        if response is None:
            return _OAuthError(None, None)
        try:
            body = response.json()
        except ValueError:
            return _OAuthError(None, None)
        if not isinstance(body, dict):
            return _OAuthError(None, None)
        error = body.get('error')
        description = body.get('error_description')
        return _OAuthError(
            str(error).strip().lower() if error else None,
            str(description).strip() if description else None,
        )

    @staticmethod
    def _log_refresh_http_error(status_code, oauth_error, exc, is_transient: bool) -> None:
        if oauth_error in _EXPECTED_AUTH_FAILURE_ERRORS or status_code in (401, 403):
            logger.info(
                "OIDC token refresh rejected by provider (status %s)",
                status_code,
            )
            return
        log = logger.warning if is_transient else logger.error
        log("HTTP error during OIDC token refresh (status %s)", status_code)

    @property
    def is_enabled(self):
        """Returns True if OIDC is configured with all required parameters."""
        return bool(self.issuer_url and self.client_id and self.client_secret)

    def _fetch_discovery(self):
        """Fetches OIDC discovery document and caches it."""
        if self._endpoints is not None:
            return self._endpoints

        if not self.issuer_url:
            raise ValueError("OIDC Issuer URL is not configured.")

        discovery_url = f"{self.issuer_url.rstrip('/')}/.well-known/openid-configuration"
        try:
            logger.info("Fetching OIDC configuration from: %s", discovery_url)
            response = requests.get(
                discovery_url,
                verify=self.verify_ssl,
                timeout=self._http_timeout(),
            )
            response.raise_for_status()
            self._endpoints = response.json()
            return self._endpoints
        except (requests.RequestException, ValueError) as exc:
            logger.error(
                "Failed to fetch OIDC discovery document from %s: %s",
                discovery_url,
                exc,
            )
            raise RuntimeError(f"OIDC configuration error: {exc}") from exc

    def get_authorization_url(self, state, redirect_uri):
        """Constructs the authorization URL to redirect the user to."""
        endpoints = self._fetch_discovery()
        auth_endpoint = endpoints.get('authorization_endpoint')
        if not auth_endpoint:
            raise KeyError("OIDC discovery is missing 'authorization_endpoint'")

        # Use redirect URI override if configured, otherwise use dynamic redirect_uri
        actual_redirect = self.redirect_uri_override or redirect_uri

        params = {
            'response_type': 'code',
            'client_id': self.client_id,
            'redirect_uri': actual_redirect,
            'scope': self.scopes,
            'state': state
        }

        # Merge extra auth parameters if specified
        if self.extra_auth_params:
            params.update(self.extra_auth_params)

        # Construct full URL with query parameters
        req = requests.models.PreparedRequest()
        req.prepare_url(auth_endpoint, params)
        return req.url

    def exchange_code(self, code, redirect_uri):
        """Exchanges authorization code for access and ID tokens."""
        endpoints = self._fetch_discovery()
        token_endpoint = endpoints.get('token_endpoint')
        if not token_endpoint:
            raise KeyError("OIDC discovery is missing 'token_endpoint'")

        actual_redirect = self.redirect_uri_override or redirect_uri

        data = {
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': actual_redirect,
            'client_id': self.client_id,
            'client_secret': self.client_secret,
        }

        try:
            logger.info("Exchanging code at OIDC token endpoint: %s", token_endpoint)
            response = requests.post(
                token_endpoint,
                data=data,
                verify=self.verify_ssl,
                timeout=self._http_timeout(),
            )
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError) as exc:
            logger.error("Failed to exchange OIDC authorization code: %s", exc)
            raise RuntimeError(f"OIDC code exchange failed: {exc}") from exc

    def refresh_access_token(self, refresh_token):
        """Refreshes the access token using a refresh token."""
        cache_key = self._refresh_token_cache_key(refresh_token)
        lock = self._get_refresh_lock(cache_key)
        with lock:
            cached_tokens = self._read_cached_refresh(cache_key)
            if cached_tokens is not None:
                logger.info("Reusing recently refreshed OIDC tokens for concurrent request.")
                return cached_tokens
            tokens = self._request_refresh_tokens(refresh_token)
            self._store_cached_refresh(refresh_token, tokens)
            return tokens

    def _request_refresh_tokens(self, refresh_token):
        """Call the provider token endpoint for a refresh grant."""
        endpoints = self._fetch_discovery()
        token_endpoint = endpoints.get('token_endpoint')
        if not token_endpoint:
            raise KeyError("OIDC discovery is missing 'token_endpoint'")

        data = {
            'grant_type': 'refresh_token',
            'refresh_token': refresh_token,
            'client_id': self.client_id,
            'client_secret': self.client_secret,
        }

        max_attempts = self._refresh_max_attempts()
        logger.info("Refreshing OIDC tokens.")

        for attempt in range(1, max_attempts + 1):
            try:
                response = requests.post(
                    token_endpoint,
                    data=data,
                    verify=self.verify_ssl,
                    timeout=self._http_timeout(),
                )
                response.raise_for_status()
                return response.json()
            except requests.HTTPError as exc:
                status_code = exc.response.status_code if exc.response is not None else None
                oauth_error = self._parse_oauth_error(exc.response).error
                # Standard OAuth2 revocation/auth errors return 400 Bad Request (invalid_grant)
                # or 401/403. Treat 5xx and others as transient.
                is_transient = status_code is not None and status_code >= 500
                if is_transient and attempt < max_attempts:
                    logger.warning(
                        "OIDC token refresh attempt %s/%s failed with HTTP %s; retrying.",
                        attempt,
                        max_attempts,
                        status_code,
                    )
                    time.sleep(1)
                    continue
                self._log_refresh_http_error(status_code, oauth_error, exc, is_transient)
                raise OIDCRefreshError(
                    f"OIDC token refresh failed with HTTP status {status_code}",
                    is_transient=is_transient,
                    status_code=status_code,
                    oauth_error=oauth_error,
                ) from exc
            except requests.RequestException as exc:
                if attempt < max_attempts:
                    logger.warning(
                        "OIDC token refresh attempt %s/%s failed with network error; retrying.",
                        attempt,
                        max_attempts,
                    )
                    time.sleep(1)
                    continue
                logger.warning(
                    "Network error during OIDC token refresh after %s attempts.",
                    max_attempts,
                )
                raise OIDCRefreshError(
                    "OIDC token refresh failed due to network error",
                    is_transient=True,
                ) from exc
            except ValueError as exc:
                if attempt < max_attempts:
                    logger.warning(
                        "OIDC token refresh attempt %s/%s returned invalid JSON; retrying.",
                        attempt,
                        max_attempts,
                    )
                    time.sleep(1)
                    continue
                logger.warning("Failed to parse OIDC token response after %s attempts.", max_attempts)
                raise OIDCRefreshError(
                    "OIDC token refresh returned invalid response",
                    is_transient=True,
                ) from exc

    def get_user_info(self, access_token):
        """Retrieves user profile using access token."""
        endpoints = self._fetch_discovery()
        userinfo_endpoint = endpoints.get('userinfo_endpoint')
        if not userinfo_endpoint:
            raise KeyError("OIDC discovery is missing 'userinfo_endpoint'")

        headers = {
            'Authorization': f'Bearer {access_token}',
        }

        try:
            logger.info("Fetching userinfo from: %s", userinfo_endpoint)
            response = requests.get(
                userinfo_endpoint,
                headers=headers,
                verify=self.verify_ssl,
                timeout=self._http_timeout(),
            )
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError) as exc:
            logger.error("Failed to fetch OIDC user info: %s", exc)
            raise RuntimeError(f"OIDC user info retrieval failed: {exc}") from exc

    @staticmethod
    def generate_state():
        """Generates a secure cryptographically random state for CSRF protection."""
        return secrets.token_urlsafe(16)

    @staticmethod
    def _parse_csv_env(name):
        value = os.environ.get(name, '')
        return [item.strip().lower() for item in value.split(',') if item.strip()]

    @staticmethod
    def _normalize_claim_values(raw_value):
        if raw_value is None:
            return []
        if isinstance(raw_value, str):
            values = [raw_value]
        elif isinstance(raw_value, (list, tuple, set)):
            values = list(raw_value)
        else:
            values = [str(raw_value)]
        return [str(value).strip().lower() for value in values if str(value).strip()]

    def is_authorized_admin(self, user_info):
        """Return whether the OIDC identity is allowed to access the admin console."""
        if not user_info:
            return False, 'Missing user information from identity provider'

        allow_any = os.environ.get('OIDC_ALLOW_ANY_AUTHENTICATED', '').strip().lower()
        if allow_any in {'true', '1', 'yes', 'on'}:
            testing = os.environ.get('TESTING', '').strip().lower() in {'true', '1', 'yes', 'on'}
            if not testing:
                logger.error(
                    'OIDC_ALLOW_ANY_AUTHENTICATED is set but refused outside TESTING mode'
                )
                return False, (
                    'OIDC_ALLOW_ANY_AUTHENTICATED is disabled in production. '
                    'Configure ALLOWED_OIDC_ADMINS or related allowlists.'
                )
            logger.warning(
                'OIDC_ALLOW_ANY_AUTHENTICATED is enabled; any authenticated identity may access the admin console'
            )
            return True, ''

        allowed_emails = self._parse_csv_env('ALLOWED_OIDC_ADMINS')
        allowed_domains = self._parse_csv_env('ALLOWED_OIDC_ADMIN_DOMAINS')
        allowed_roles = self._parse_csv_env('ALLOWED_OIDC_ADMIN_ROLES')
        allowed_groups = self._parse_csv_env('ALLOWED_OIDC_ADMIN_GROUPS')

        if not any((allowed_emails, allowed_domains, allowed_roles, allowed_groups)):
            return False, (
                'OIDC admin access is not configured. Set ALLOWED_OIDC_ADMINS, '
                'ALLOWED_OIDC_ADMIN_DOMAINS, ALLOWED_OIDC_ADMIN_ROLES, or ALLOWED_OIDC_ADMIN_GROUPS.'
            )

        email = (user_info.get('email') or '').strip().lower()
        if allowed_emails and email in allowed_emails:
            return True, ''
        if allowed_domains and '@' in email:
            domain = email.rsplit('@', 1)[-1]
            if domain in allowed_domains:
                return True, ''

        role_values = self._normalize_claim_values(
            user_info.get('roles') or user_info.get('role')
        )
        if allowed_roles and any(role in allowed_roles for role in role_values):
            return True, ''

        group_values = self._normalize_claim_values(
            user_info.get('groups') or user_info.get('group')
        )
        if allowed_groups and any(group in allowed_groups for group in group_values):
            return True, ''

        return False, 'You are not authorized to access the admin console.'
