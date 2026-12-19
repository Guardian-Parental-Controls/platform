# Code scanning remediation

Reviewed all 70 open CodeQL alerts against
`c41caf75386b21ad32faf8f03e04c84aac46315e` on `master`.
Alert numbers below refer to
<https://github.com/Guardian-Parental-Controls/platform/security/code-scanning>.

These are implementation dispositions, not confirmation that GitHub has closed
the alerts. Closure requires a new CodeQL scan after the changes are pushed.
No alerts have been dismissed and no scanning rules have been disabled.

| Alerts | Disposition |
| --- | --- |
| #1 | Normalize URLs using the HTTP client's transport representation before DNS validation and IP pinning. Reject mismatched connection hosts, proxies, credentials, nonpublic addresses, and disabled certificate verification. Validate every redirect and close redirect responses. |
| #2 | Retain necessary session-key persistence, but create the directory/file with private permissions, reject symlinks and unsafe ownership, and serialize concurrent worker initialization. Existing keys are preserved. An injected `FLASK_SECRET_KEY` remains supported. Storage is intentionally not encrypted with another key stored beside it. |
| #3 | Never print the initial admin password. Support explicit first-start configuration and a private, interactive password-reset command. |
| #4–5 | Do not log provider error bodies, refresh exceptions, or token values. Retain static failure categories and HTTP status diagnostics. |
| #6–39 | Remove internal exception text from API responses and shared command/policy failure results. Expose only explicitly designated validation messages; replace persisted sync diagnostics with public status messages. |
| #40 | Redirect task restarts to the internal dashboard, not the request's referrer. |
| #41–43 | Test-only false positives; unchanged. #41–42 assert that fixture domains appear in rendered HTML. #43 checks exact membership in a list of domain strings. None is a production URL-security check. |
| #44–46 | Existing fixed vendor allowlist already limits the reported request input. Harden further with canonical vendor literals, archive-filename validation, and resolved-path containment checks, including symlink escapes. |
| #47, #63 | Allow approval navigation only to credential-free HTTPS URLs within the approved domain boundary. Reject script/data URLs and unrelated hosts. |
| #48 | Limit translation identifiers to a safe locale grammar and encode the filename component; identifiers cannot supply paths. |
| #49 | Assign APK package, URL, and checksum through input `.value` properties, never interpolated HTML attributes. |
| #50–51 | Require positive integer household IDs before constructing fixed-origin QR and configuration URLs. The original sinks were image URLs, not executable HTML. |
| #52–62 | Build option placeholders with DOM text properties instead of HTML interpolation. Translation catalogs are repository-controlled, but no longer need to be trusted as markup at these sinks. |
| #64–70 | Require exact or dot-delimited domain matches for monitoring and history classification. Lookalike domains no longer gain history exemptions or trigger social-input collection. |

## Deployment notes

- Set `INITIAL_ADMIN_PASSWORD` before the first startup. For an existing
  installation, run `python set_admin_password.py` from the server directory
  using the server's environment and database configuration. It prompts without
  echoing the password. Inside the container the script is `/app/set_admin_password.py`.
- The instance directory and persisted session key must be owned by the server
  account. Permissions are tightened to `0700` and `0600`. Unsafe files cause
  startup to fail instead of silently using an exposed or replaced key.
- Validated outbound downloads and webhooks deliberately ignore environment
  proxies and netrc credentials. Explicit CA bundle configuration is retained;
  TLS verification cannot be disabled through these helpers.
- Review any remaining findings after rescanning. In particular, private local
  key persistence and the three test-only assertions may still require manual
  triage; do not weaken code or tests merely to make a scanner silent.

## Regression coverage

Backend regressions cover actual client-to-socket IP pinning without opening
network connections (including IDNA and IPv6), unsafe DNS/redirects, proxy/TLS
settings, response cleanup, private and concurrent key creation, password-log
redaction, OAuth-log redaction, API error redaction, internal redirects, and
payload path containment.

`node scripts/test-security-boundaries.js` exercises approval navigation,
lookalike-host monitoring/history/input boundaries, translation paths, APK
metadata rendering, and option text rendering. Extension CI runs it alongside
the existing video URL parser tests.

## Validation results

- Full backend suite on Python 3.13: **618 passed**. Existing dependency
  deprecation and asynchronous-test warnings remain.
- Browser security boundary regressions: passed.
- Existing video URL parser regressions: **13 YouTube and 8 TikTok cases passed**.
- `git diff --check`: passed.

The backend run used the sibling translation checkout through
`GUARDIAN_I18N_ROOT`. Two catalog-path failures and a Flask proxy teardown error
were reproduced on the unchanged baseline; their fixtures now use the configured
catalog path and the actual application object. The webhook-settings test now
mocks DNS rather than the old validator implementation, keeping URL validation
active in the test.

CodeQL itself has not been rerun locally. Push and rescan before considering
GitHub alert closure verified.
