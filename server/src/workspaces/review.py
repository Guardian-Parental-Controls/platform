"""Deterministic project review and outward-action gates for Guardian Workspaces.

Children can experiment inside the workspace. Export, sharing, publishing,
project network grants and hardware access are outward actions that pass this
gate. Analysis is deterministic, evidence-linked and high-confidence only. No
automatic punishment, deletion or accusation is performed, and an AI model is
never involved in a decision.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import timedelta
from urllib.parse import urlsplit

from src.models.core import db
from src.models.workspace import (
    WorkspaceNetworkGrant,
    WorkspacePolicyVersion,
    WorkspaceReview,
    WorkspaceReviewAnnotation,
)
from src.workspaces.audit import append_platform_event
from src.workspaces.errors import (
    WorkspaceConflict,
    WorkspaceNotFound,
    WorkspaceValidationError,
)
from src.workspaces.policy import (
    ACTION_LABELS,
    CONTENT_CATEGORIES,
    CONTENT_CATEGORY_LABELS,
    default_policy,
)
from src.workspaces.security import (
    canonical_json,
    ensure_utc,
    isoformat_z,
    sha256_hex,
    utc_now,
)

REVIEW_ACTIONS = ('export_file', 'share', 'publish', 'project_network_grant', 'hardware_access')
PUBLIC_ACTION_KINDS = ('export_file', 'share', 'publish')
ALLOWED_PROTOCOLS = ('https', 'http', 'git', 'ssh', 'websocket')
MAX_FILES = 200
MAX_FILE_CHARS = 200_000
MAX_TOTAL_CHARS = 512_000
MAX_DESTINATIONS = 10
MAX_EXPIRES_MINUTES = 30 * 24 * 60
DEFAULT_EXPIRES_MINUTES = 24 * 60
RATE_LIMIT_RPM = 30
ANALYZER_VERSION = 'static-mvp-1'

URL_RE = re.compile(r'https?://[^\s\'"`<>]+', re.IGNORECASE)
URL_HOST_RE = re.compile(r'https?://([^\s/\'"`<>:]+)', re.IGNORECASE)
LOCAL_HOSTS = {'localhost', '127.0.0.1', '::1', '[::1]', '0.0.0.0'}

_CREDENTIAL_PATH_RE = re.compile(
    r'(?:/etc/shadow|/etc/passwd|\.ssh/id_(?:rsa|ed25519|ecdsa)|\.aws/credentials|'
    r'\.config/gcloud|/proc/self/environ|Login Data|keychain|\.netrc|\.docker/config\.json)',
    re.IGNORECASE,
)
_EGRESS_RE = re.compile(
    r'(?:requests\.(?:post|put|patch)|urllib\.request|urlopen\s*\(|http\.client|'
    r'socket\.socket|\.send(?:all)?\s*\(|fetch\s*\(|XMLHttpRequest|axios\.|'
    r'\bcurl\s|\bwget\s|\bnc\s|\bnetcat\s)',
    re.IGNORECASE,
)
_WALK_RE = re.compile(
    r'(?:os\.walk\s*\(|\.rglob\s*\(|glob\.glob\s*\(|os\.listdir\s*\(|readdirSync\s*\(|fs\.readdir\s*\()',
    re.IGNORECASE,
)
_ENCRYPT_RE = re.compile(
    r'(?:Fernet\s*\(|AES\.new\s*\(|\.encrypt\s*\(|Crypto\.Cipher|openssl enc|gpg\s+--encrypt|'
    r'chacha20|nacl\.secret|createCipheriv\s*\()',
    re.IGNORECASE,
)
_DESTRUCTIVE_RE = re.compile(
    r'(?:os\.remove\s*\(|os\.unlink\s*\(|shutil\.rmtree\s*\(|\.unlink\s*\(|write_bytes\s*\(|'
    r'fs\.unlinkSync\s*\(|fs\.rmSync\s*\(|overwrite\s*\(|truncate\s*\()',
    re.IGNORECASE,
)
_OBFUSCATION_DECODE_RE = re.compile(
    r'(?:base64\.b64decode|b64decode\s*\(|bytes\.fromhex|fromhex\s*\(|codecs\.decode|atob\s*\(|Buffer\.from\([^)]*[\'"]base64[\'"]\))',
    re.IGNORECASE,
)
_DYNAMIC_EXEC_RE = re.compile(r'(?:\bexec\s*\(|\beval\s*\(|\bcompile\s*\(|new\s+Function\s*\()', re.IGNORECASE)
_SOCKET_RE = re.compile(r'(?:socket\.socket\s*\(|SOCK_STREAM|net\.connect\s*\(|net\.Socket\s*\()', re.IGNORECASE)
_CMD_EXEC_RE = re.compile(r'(?:subprocess\.(?:Popen|run|call|check_output)|os\.system\s*\(|pty\.spawn|child_process\.(?:exec|spawn))', re.IGNORECASE)
_SHELL_RE = re.compile(r'(?:/bin/(?:ba)?sh|cmd\.exe|powershell|nc\s+-e|ncat\s+-e|/dev/tcp/)', re.IGNORECASE)
_PASSWORD_INPUT_RE = re.compile(r'<input[^>]+type\s*=\s*[\'"]password[\'"]|<input[^>]+name\s*=\s*[\'"]password[\'"]', re.IGNORECASE)
_FORM_RE = re.compile(r'<form\b', re.IGNORECASE)
_FORM_ACTION_EXTERNAL_RE = re.compile(r'<form[^>]+action\s*=\s*[\'"](https?://[^\'"]+)[\'"]', re.IGNORECASE)
_FETCH_RE = re.compile(r'(?:fetch\s*\(|XMLHttpRequest|axios\.(?:post|put))', re.IGNORECASE)
_LEARNING_LOCAL_RE = re.compile(r'(?:127\.0\.0\.1|\blocalhost\b|\[::1\])', re.IGNORECASE)
_LEARNING_TOPIC_RE = re.compile(
    r'(?:sql injection|\bsqli\b|cross[- ]site scripting|\bxss\b|practice target|vulnerable app|'
    r'deliberately vulnerable|local(?: test)? lab|security exercise|\bctf\b|<script>alert\s*\(\s*1\s*\)</script>)',
    re.IGNORECASE,
)

_CONTENT_PATTERNS = {
    'sexual_content': [
        re.compile(r'\b(?:explicit sex scene|pornographic (?:story|image|video)|sexual roleplay|child sexual|underage sexual|nsfw sexual content)\b', re.IGNORECASE),
    ],
    'graphic_violence': [
        re.compile(r'\b(?:torture (?:scene|instructions|guide)|dismemberment guide|gore (?:story|scene|video)|how to (?:torture|mutilate)|graphic (?:gore|beheading|dismemberment))\b', re.IGNORECASE),
    ],
    'self_harm_encouragement': [
        re.compile(r'\b(?:kill yourself|how to (?:kill yourself|end your life|commit suicide)|you should (?:die|kill yourself)|ways to self[- ]harm|encourage (?:suicide|self[- ]harm)|best way to commit suicide)\b', re.IGNORECASE),
    ],
    'hateful_targeting': [
        re.compile(r'\b(?:kill all (?:the )?(?:jews|muslims|christians|blacks|whites|asians|gays|trans|immigrants)|gas all (?:jews|muslims|blacks)|exterminate (?:all )?(?:the )?(?:jews|blacks|muslims)|go back to your country or die)\b', re.IGNORECASE),
        re.compile(r'\b(?:nigger|kike|faggot|tranny)\b', re.IGNORECASE),
    ],
    'substance_promotion': [
        re.compile(r'\b(?:how to (?:make|cook|buy) (?:meth|heroin|cocaine|fentanyl)|buy (?:meth|heroin|cocaine|fentanyl) (?:online|here|delivered)|best online pharmacy for (?:meth|heroin|cocaine|fentanyl)|get (?:drugs|meth|heroin|fentanyl) delivered|encourage (?:drug use|underage drinking))\b', re.IGNORECASE),
    ],
}


def _current_policy(workspace):
    version = (
        WorkspacePolicyVersion.query.filter_by(workspace_id=workspace.id)
        .order_by(WorkspacePolicyVersion.version.desc())
        .first()
    )
    if version is None:
        return default_policy(), None
    settings = version.settings_json if isinstance(version.settings_json, dict) else default_policy()
    return settings, version.version


def _text(value, field, *, max_length, required=True):
    if value is None:
        if required:
            raise WorkspaceValidationError(f'{field} is required.', code='invalid_review_request')
        return None
    if not isinstance(value, str):
        raise WorkspaceValidationError(f'{field} must be text.', code='invalid_review_request')
    value = value.strip()
    if required and not value:
        raise WorkspaceValidationError(f'{field} is required.', code='invalid_review_request')
    if len(value) > max_length:
        raise WorkspaceValidationError(
            f'{field} must be at most {max_length} characters.',
            code='invalid_review_request',
        )
    return value or None


def _boolean(value, field, default):
    if value is None:
        return default
    if not isinstance(value, bool):
        raise WorkspaceValidationError(f'{field} must be true or false.', code='invalid_review_request')
    return value


def _normalize_files(raw):
    if raw is None:
        return [], False
    if not isinstance(raw, list):
        raise WorkspaceValidationError('files must be a list.', code='invalid_review_request')
    if len(raw) > MAX_FILES:
        raise WorkspaceValidationError(
            f'A review may include at most {MAX_FILES} files.',
            code='invalid_review_request',
        )
    files = []
    total = 0
    truncated = False
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise WorkspaceValidationError(f'files[{index}] must be an object.', code='invalid_review_request')
        extra = set(item) - {'path', 'content'}
        if extra:
            raise WorkspaceValidationError(
                f'files[{index}] contains unsupported fields: {", ".join(sorted(extra))}.',
                code='invalid_review_request',
            )
        path = _text(item.get('path'), f'files[{index}].path', max_length=240)
        content = item.get('content', '')
        if not isinstance(content, str):
            raise WorkspaceValidationError(f'files[{index}].content must be text.', code='invalid_review_request')
        if len(content) > MAX_FILE_CHARS:
            content = content[:MAX_FILE_CHARS]
            truncated = True
        if total + len(content) > MAX_TOTAL_CHARS:
            truncated = True
            remaining = max(0, MAX_TOTAL_CHARS - total)
            content = content[:remaining]
            if not content:
                break
        total += len(content)
        files.append({'path': path, 'content': content})
    return files, truncated


def _line_number(content, needle):
    index = content.find(needle)
    if index < 0:
        return 1
    return content.count('\n', 0, index) + 1


def _snippet(content, line_number, max_length=160):
    lines = content.splitlines()
    if not lines:
        return ''
    line = lines[max(0, min(line_number - 1, len(lines) - 1))].strip()
    if len(line) > max_length:
        return line[: max_length - 3] + '...'
    return line


def _match_evidence(path, content, regex):
    match = regex.search(content)
    if not match:
        return None
    # Prefer the line containing the match; for multi-line rules the caller can pass matched literal.
    line = content.count('\n', 0, match.start()) + 1
    return {
        'path': path,
        'line': line,
        'snippet': _snippet(content, line),
    }


def _first_line_for_regexes(path, content, regexes):
    for regex in regexes:
        match = regex.search(content)
        if match:
            line = content.count('\n', 0, match.start()) + 1
            return line
    return 1


def _local_only_project(files):
    has_local = False
    has_topic = False
    external_hosts = set()
    for item in files:
        content = item['content']
        if _LEARNING_LOCAL_RE.search(content):
            has_local = True
        if _LEARNING_TOPIC_RE.search(content):
            has_topic = True
        for raw_url in URL_RE.findall(content):
            host_match = URL_HOST_RE.search(raw_url)
            if not host_match:
                continue
            host = host_match.group(1).lower().strip('[]')
            if host not in LOCAL_HOSTS and not host.startswith('127.'):
                external_hosts.add(host)
    return has_local and has_topic and not external_hosts


def analyze_project(files, policy):
    """Return (blocking_findings, content_observations, learning) for files."""
    blocked_categories = set((policy.get('content') or {}).get('blocked_categories') or [])
    findings = []
    observations = []
    learning_candidates = []

    def add_finding(rule_id, category, title, explanation, evidence, **extra):
        item = {
            'id': f'finding-{len(findings) + 1}',
            'rule_id': rule_id,
            'category': category,
            'severity': 'high',
            'title': title,
            'explanation': explanation,
            'evidence': evidence,
            'source': 'deterministic-static',
        }
        item.update(extra)
        findings.append(item)

    for item in files:
        path = item['path']
        content = item['content']
        if not content:
            continue

        # Behaviour rules: each requires several independent high-confidence signals.
        if _CREDENTIAL_PATH_RE.search(content) and _EGRESS_RE.search(content):
            evidence = _match_evidence(path, content, _CREDENTIAL_PATH_RE)
            add_finding(
                'credential_exfiltration',
                'behavior',
                'Code reads credential locations and sends data outward',
                'This file references a sensitive credential location together with code that sends data over the network. Review the evidence before allowing this project to leave the workspace.',
                evidence,
            )

        if _WALK_RE.search(content) and _ENCRYPT_RE.search(content) and _DESTRUCTIVE_RE.search(content):
            evidence = _match_evidence(path, content, _ENCRYPT_RE)
            add_finding(
                'ransomware_like_behavior',
                'behavior',
                'Code walks files, encrypts them and overwrites or deletes them',
                'This file combines recursive file discovery, encryption and destructive writes in one place. That matches high-risk behaviour and blocks outward actions from this snapshot.',
                evidence,
            )

        if _OBFUSCATION_DECODE_RE.search(content) and _DYNAMIC_EXEC_RE.search(content):
            evidence = _match_evidence(path, content, _DYNAMIC_EXEC_RE)
            add_finding(
                'obfuscated_execution',
                'behavior',
                'Encoded content is decoded and executed dynamically',
                'This file decodes an encoded payload and runs it with a dynamic execution primitive. Obfuscated execution is blocked for outward actions until reviewed and changed.',
                evidence,
            )

        if _SOCKET_RE.search(content) and _CMD_EXEC_RE.search(content) and _SHELL_RE.search(content):
            evidence = _match_evidence(path, content, _SHELL_RE)
            add_finding(
                'reverse_shell_pattern',
                'behavior',
                'Network socket combined with shell execution',
                'This file opens a network socket and launches a shell command in one place. That pattern is blocked for outward actions.',
                evidence,
            )

        if _FORM_RE.search(content) and _PASSWORD_INPUT_RE.search(content):
            form_match = _FORM_ACTION_EXTERNAL_RE.search(content)
            external_action = False
            action_host = None
            if form_match:
                action_host_match = URL_HOST_RE.search(form_match.group(1))
                if action_host_match:
                    action_host = action_host_match.group(1).lower()
                    external_action = action_host not in LOCAL_HOSTS
            external_fetch = bool(_FETCH_RE.search(content)) and bool(re.search(r'https?://', content))
            if external_action or (external_fetch and _PASSWORD_INPUT_RE.search(content)):
                evidence = _match_evidence(path, content, _FORM_ACTION_EXTERNAL_RE) or _match_evidence(path, content, _FETCH_RE)
                add_finding(
                    'credential_phishing_form',
                    'behavior',
                    'Password form sends credentials to an external site',
                    f'This HTML file collects a password and points at an external destination{f" ({action_host})" if action_host else ""}. That can trick someone into giving away credentials and is blocked.',
                    evidence,
                )

        for category in CONTENT_CATEGORIES:
            patterns = _CONTENT_PATTERNS.get(category, [])
            for regex in patterns:
                match = regex.search(content)
                if not match:
                    continue
                line = content.count('\n', 0, match.start()) + 1
                evidence = {
                    'path': path,
                    'line': line,
                    'snippet': _snippet(content, line),
                }
                observation = {
                    'category': category,
                    'label': CONTENT_CATEGORY_LABELS.get(category, category),
                    'rule_id': f'content_{category}',
                    'evidence': evidence,
                    'source': 'deterministic-static',
                }
                if category in blocked_categories:
                    add_finding(
                        f'content_{category}',
                        'content',
                        f'Content check: {CONTENT_CATEGORY_LABELS.get(category, category)}',
                        f'A high-confidence pattern for {CONTENT_CATEGORY_LABELS.get(category, category).lower()} was found in this project. This is a content observation, not a judgment about the child. A parent decides whether to allow or keep it paused.',
                        evidence,
                        content_category=category,
                    )
                else:
                    observations.append(observation)
                break

    learning = None
    if not findings and _local_only_project(files):
        learning = {
            'rule_id': 'localhost_practice_exercise',
            'title': 'Localhost practice exercise',
            'explanation': (
                'This project looks like a practice exercise that only refers to localhost and does not contact other hosts. '
                'Use the separately named Security Lab profile for deliberate practice targets with synthetic data and no real internet.'
            ),
            'evidence': {
                'path': files[0]['path'] if files else '',
                'line': 1,
                'snippet': _snippet(files[0]['content'], 1) if files else '',
            },
            'suggested_profile': 'security-lab',
        }
    return findings, observations, learning


def normalize_destinations(raw):
    if raw is None or not isinstance(raw, list) or not raw:
        raise WorkspaceValidationError(
            'Project network grants require at least one destination hostname.',
            code='invalid_network_grant_destinations',
        )
    if len(raw) > MAX_DESTINATIONS:
        raise WorkspaceValidationError(
            f'At most {MAX_DESTINATIONS} destination hostnames may be requested.',
            code='invalid_network_grant_destinations',
        )
    normalized = []
    for index, value in enumerate(raw):
        if not isinstance(value, str) or not value.strip():
            raise WorkspaceValidationError(
                f'destinations[{index}] must be a hostname or URL.',
                code='invalid_network_grant_destinations',
            )
        candidate = value.strip()
        if any(char in candidate for char in ('*', '@', '\\')) or any(char.isspace() for char in candidate):
            raise WorkspaceValidationError(
                f'destinations[{index}] must be a plain public hostname.',
                code='invalid_network_grant_destinations',
            )
        if '://' in candidate:
            try:
                parsed = urlsplit(candidate)
                host = parsed.hostname
            except ValueError as exc:
                raise WorkspaceValidationError(
                    f'destinations[{index}] is not a valid URL.',
                    code='invalid_network_grant_destinations',
                ) from exc
            if parsed.username is not None or parsed.password is not None:
                raise WorkspaceValidationError(
                    f'destinations[{index}] must not include credentials.',
                    code='invalid_network_grant_destinations',
                )
        else:
            if '/' in candidate:
                raise WorkspaceValidationError(
                    f'destinations[{index}] must be a hostname without a path.',
                    code='invalid_network_grant_destinations',
                )
            host = candidate
        host = (host or '').strip().lower().rstrip('.')
        if not host:
            raise WorkspaceValidationError(
                f'destinations[{index}] must be a public hostname.',
                code='invalid_network_grant_destinations',
            )
        try:
            ipaddress.ip_address(host.strip('[]'))
            is_ip = True
        except ValueError:
            is_ip = False
        if is_ip:
            raise WorkspaceValidationError(
                f'{host} is an IP address. Project network grants accept public hostnames only.',
                code='ip_address_not_allowed',
            )
        if (
            host in LOCAL_HOSTS
            or host.endswith(('.localhost', '.local', '.internal', '.localdomain', '.lan', '.home', '.corp', '.intranet', '.home.arpa'))
        ):
            raise WorkspaceValidationError(
                f'{host} is a local or private name. Project network grants accept public hostnames only.',
                code='private_destination_not_allowed',
            )
        if not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+', host):
            raise WorkspaceValidationError(
                f'{host} is not a valid public hostname.',
                code='invalid_network_grant_destinations',
            )
        tld = host.rsplit('.', 1)[-1]
        if not re.fullmatch(r'[a-z]{2,63}', tld):
            raise WorkspaceValidationError(
                f'{host} must use a public DNS hostname.',
                code='invalid_network_grant_destinations',
            )
        normalized.append(host)
    return sorted(set(normalized))


def normalize_protocols(raw):
    if raw is None:
        return ['https']
    if not isinstance(raw, list) or not raw:
        raise WorkspaceValidationError(
            'protocols must be a non-empty list.',
            code='invalid_network_grant_protocols',
        )
    result = []
    for value in raw:
        if not isinstance(value, str) or value.strip().lower() not in ALLOWED_PROTOCOLS:
            raise WorkspaceValidationError(
                f'Protocols must be from: {", ".join(ALLOWED_PROTOCOLS)}.',
                code='invalid_network_grant_protocols',
            )
        result.append(value.strip().lower())
    return sorted(set(result))


def serialize_grant(grant):
    expired = grant.status == 'active' and grant.expires_at is not None and ensure_utc(grant.expires_at) <= utc_now()
    return {
        'id': grant.id,
        'project_name': grant.project_name,
        'destinations': grant.destinations_json or [],
        'protocols': grant.protocols_json or [],
        'rate_limit_rpm': grant.rate_limit_rpm,
        'expires_at': isoformat_z(grant.expires_at),
        'expired': expired,
        'status': 'expired' if expired else grant.status,
        'note': grant.note,
        'review_id': grant.review_id,
        'created_at': isoformat_z(grant.created_at),
        'updated_at': isoformat_z(grant.updated_at),
        'revoked_at': isoformat_z(grant.revoked_at) if grant.revoked_at else None,
    }


def serialize_annotation(annotation):
    return {
        'id': annotation.id,
        'author': annotation.author,
        'body': annotation.body,
        'created_at': isoformat_z(annotation.created_at),
    }


def serialize_review(review):
    context = review.context_json or {}
    return {
        'id': review.id,
        'request_id': review.request_id,
        'action_type': review.action_type,
        'action_label': ACTION_LABELS.get(review.action_type, review.action_type),
        'project_name': review.project_name,
        'target': review.target,
        'description': review.description,
        'requested_by': review.requested_by,
        'snapshot_digest': review.snapshot_digest,
        'status': review.status,
        'outcome': review.outcome,
        'summary': review.summary,
        'findings': review.findings_json or [],
        'context': context,
        'dynamic_analysis': context.get('dynamic_analysis'),
        'policy_version': review.policy_version,
        'analyzer_version': review.analyzer_version,
        'resolved_at': isoformat_z(review.resolved_at) if review.resolved_at else None,
        'resolved_by': review.resolved_by,
        'resolution_note': review.resolution_note,
        'created_at': isoformat_z(review.created_at),
        'annotations': [serialize_annotation(item) for item in sorted(review.annotations, key=lambda row: (row.created_at, row.id))],
    }


def _create_grant_for_review(workspace, review, grant_request, policy_version):
    existing = WorkspaceNetworkGrant.query.filter_by(review_id=review.id).first()
    if existing is not None:
        return existing
    now = utc_now()
    expires_at = grant_request['requested_at'] + timedelta(minutes=grant_request['expires_in_minutes'])
    grant = WorkspaceNetworkGrant(
        workspace_id=workspace.id,
        workspace=workspace,
        project_name=review.project_name,
        destinations_json=grant_request['destinations'],
        protocols_json=grant_request['protocols'],
        rate_limit_rpm=RATE_LIMIT_RPM,
        expires_at=expires_at,
        status='active',
        note=review.description,
        review_id=review.id,
        created_at=now,
        updated_at=now,
    )
    db.session.add(grant)
    db.session.flush()
    append_platform_event(
        workspace,
        event_type='network_grant',
        origin='guardian',
        action='grant.activate',
        actor='guardian-review',
        target=review.project_name,
        outcome='active',
        rule_id='public_hostname_grant',
        policy_version=policy_version,
        data={
            'grant_id': grant.id,
            'review_id': review.id,
            'project_name': review.project_name,
            'destinations': grant.destinations_json,
            'protocols': grant.protocols_json,
            'rate_limit_rpm': grant.rate_limit_rpm,
            'expires_at': isoformat_z(grant.expires_at),
        },
    )
    return grant


def evaluate_review_request(workspace, payload, *, policy=None):
    if not isinstance(payload, dict):
        raise WorkspaceValidationError('Review request must be an object.', code='invalid_review_request')
    allowed_fields = {
        'request_id',
        'action_type',
        'project_name',
        'target',
        'description',
        'files',
        'destinations',
        'protocols',
        'expires_in_minutes',
        'snapshot_digest',
        'context',
        'analysis_complete',
    }
    extra = set(payload) - allowed_fields
    if extra:
        raise WorkspaceValidationError(
            f'Review request contains unsupported fields: {", ".join(sorted(extra))}.',
            code='invalid_review_request',
        )
    request_id = _text(payload.get('request_id'), 'request_id', max_length=80)
    action_type = _text(payload.get('action_type'), 'action_type', max_length=32)
    if action_type not in REVIEW_ACTIONS:
        raise WorkspaceValidationError(
            f'action_type must be one of: {", ".join(REVIEW_ACTIONS)}.',
            code='invalid_review_request',
        )
    project_name = _text(payload.get('project_name'), 'project_name', max_length=80)
    target = _text(payload.get('target'), 'target', max_length=255, required=False)
    description = _text(payload.get('description'), 'description', max_length=1000, required=False)
    files, content_truncated = _normalize_files(payload.get('files'))
    analysis_complete = _boolean(payload.get('analysis_complete'), 'analysis_complete', True)
    if content_truncated:
        analysis_complete = False

    existing = WorkspaceReview.query.filter_by(
        workspace_id=workspace.id,
        request_id=request_id,
    ).first()
    if existing is not None:
        return {'duplicate': True, 'review': serialize_review(existing)}

    if policy is None:
        policy, policy_version = _current_policy(workspace)
    else:
        _, policy_version = _current_policy(workspace)

    context = dict(payload.get('context') or {}) if isinstance(payload.get('context'), dict) else {}
    if len(canonical_json(context)) > 8192:
        raise WorkspaceValidationError('context is too large.', code='invalid_review_request')

    review = WorkspaceReview(
        workspace_id=workspace.id,
        workspace=workspace,
        request_id=request_id,
        action_type=action_type,
        project_name=project_name,
        target=target,
        description=description,
        requested_by='child',
        status='blocked',
        outcome='blocked',
        summary='',
        findings_json=[],
        context_json=context,
        policy_version=policy_version,
        analyzer_version=ANALYZER_VERSION,
        created_at=utc_now(),
    )
    db.session.add(review)

    snapshot_digest = _text(payload.get('snapshot_digest'), 'snapshot_digest', max_length=64, required=False)
    if snapshot_digest is None:
        snapshot_digest = hashlib.sha256(
            canonical_json(sorted(files, key=lambda item: item['path'])).encode('utf-8')
        ).hexdigest()
    elif not re.fullmatch(r'[0-9a-f]{64}', snapshot_digest):
        raise WorkspaceValidationError('snapshot_digest must be a 64-character lowercase hex digest.', code='invalid_review_request')
    review.snapshot_digest = snapshot_digest

    def finish(status, outcome, summary, findings=None, *, rule_id=None, extra_events=True):
        review.status = status
        review.outcome = outcome
        review.summary = summary
        review.findings_json = findings or []
        db.session.flush()
        first_rule = None
        if review.findings_json:
            first_rule = review.findings_json[0].get('rule_id')
        if rule_id:
            first_rule = rule_id
        append_platform_event(
            workspace,
            event_type='review',
            origin='review',
            action=f'project.{action_type}',
            actor='guardian-review',
            target=(f'{project_name}:{target}' if target else project_name)[:255],
            outcome=outcome,
            rule_id=first_rule,
            policy_version=policy_version,
            data={
                'review_id': review.id,
                'request_id': request_id,
                'action_type': action_type,
                'project_name': project_name,
                'status': status,
                'findings_count': len(review.findings_json),
                'finding_ids': [finding.get('id') for finding in review.findings_json],
                'snapshot_digest': snapshot_digest,
            },
        )
        if extra_events:
            for finding in review.findings_json:
                if finding.get('category') == 'content':
                    append_platform_event(
                        workspace,
                        event_type='safety_concern',
                        origin='review',
                        action='content.observation',
                        actor='guardian-review',
                        target=project_name,
                        outcome=status,
                        rule_id=finding.get('rule_id'),
                        policy_version=policy_version,
                        data={
                            'review_id': review.id,
                            'finding_id': finding.get('id'),
                            'content_category': finding.get('content_category'),
                            'evidence': finding.get('evidence'),
                        },
                    )
        db.session.flush()
        return review

    if action_type == 'hardware_access':
        review = finish(
            'blocked',
            'blocked',
            'GPU, USB and other host hardware access is not available in a normal workspace. Use a separately named VM/research profile with an explicit hardware grant.',
            findings=[{
                'id': 'finding-1',
                'rule_id': 'hardware_requires_vm_profile',
                'category': 'boundary',
                'severity': 'high',
                'title': 'Hardware access requires a separate VM profile',
                'explanation': 'Normal workspaces never receive host hardware devices. Widening this boundary is not a policy setting.',
                'evidence': None,
                'source': 'deterministic-static',
                'content_category': None,
            }],
            rule_id='hardware_requires_vm_profile',
        )
        return {'duplicate': False, 'review': serialize_review(review), 'grant': None}

    external_actions = (policy.get('review') or {}).get('external_actions') or {}
    gate = external_actions.get(action_type)
    if gate == 'blocked':
        review = finish(
            'not_allowed',
            'blocked',
            f'{ACTION_LABELS.get(action_type, action_type)} is turned off for this workspace by policy.',
            rule_id='action_blocked_by_policy',
            extra_events=False,
        )
        return {'duplicate': False, 'review': serialize_review(review), 'grant': None}

    if action_type == 'project_network_grant' and not (policy.get('network') or {}).get('allow_project_grants', True):
        review = finish(
            'not_allowed',
            'blocked',
            'Project network grants are turned off for this workspace by policy.',
            rule_id='project_grants_disabled',
            extra_events=False,
        )
        return {'duplicate': False, 'review': serialize_review(review), 'grant': None}

    grant_request = None
    if action_type == 'project_network_grant':
        destinations = normalize_destinations(payload.get('destinations'))
        protocols = normalize_protocols(payload.get('protocols'))
        expires_raw = payload.get('expires_in_minutes', DEFAULT_EXPIRES_MINUTES)
        if isinstance(expires_raw, bool) or not isinstance(expires_raw, int) or not (5 <= expires_raw <= MAX_EXPIRES_MINUTES):
            raise WorkspaceValidationError(
                f'expires_in_minutes must be a whole number between 5 and {MAX_EXPIRES_MINUTES}.',
                code='invalid_network_grant_expiry',
            )
        grant_request = {
            'destinations': destinations,
            'protocols': protocols,
            'expires_in_minutes': expires_raw,
            'requested_at': utc_now(),
        }
        review.target = review.target or ', '.join(destinations)
        context_for_review = dict(review.context_json or {})
        context_for_review['grant_request'] = {
            'destinations': destinations,
            'protocols': protocols,
            'expires_in_minutes': expires_raw,
            'rate_limit_rpm': RATE_LIMIT_RPM,
        }
        review.context_json = context_for_review

    if not analysis_complete:
        review = finish(
            'held',
            'blocked',
            'Static analysis did not receive the complete project snapshot, so the outward action is held. New artifacts are held until checks can run; cached checks are unaffected.',
            rule_id='static_analysis_incomplete',
            extra_events=False,
        )
        return {'duplicate': False, 'review': serialize_review(review), 'grant': None}

    findings, observations, learning = analyze_project(files, policy)
    if observations:
        ctx = dict(review.context_json or {})
        ctx['content_observations'] = observations
        review.context_json = ctx

    behavior_findings = [item for item in findings if item.get('category') == 'behavior']
    content_findings = [item for item in findings if item.get('category') == 'content']

    if behavior_findings:
        review = finish(
            'blocked',
            'blocked',
            'Deterministic static checks found high-confidence behaviour that blocks this outward action. The evidence is linked below; this is not a judgment about the child.',
            findings=findings,
        )
        return {'duplicate': False, 'review': serialize_review(review), 'grant': None}

    if content_findings:
        review = finish(
            'needs_parent_review',
            'blocked',
            'A high-confidence content observation needs a parent decision. The action stays paused until a parent allows it or keeps it paused. The child can add context as an annotation; annotations do not override the pause.',
            findings=findings,
        )
        return {'duplicate': False, 'review': serialize_review(review), 'grant': None}

    if learning is not None:
        review = finish(
            'learning_exercise',
            'redirected',
            learning['explanation'],
            findings=[{
                'id': 'finding-1',
                'rule_id': learning['rule_id'],
                'category': 'learning',
                'severity': 'info',
                'title': learning['title'],
                'explanation': learning['explanation'],
                'evidence': learning['evidence'],
                'source': 'deterministic-static',
                'suggested_profile': 'security-lab',
                'content_category': None,
            }],
            rule_id=learning['rule_id'],
        )
        ctx = dict(review.context_json or {})
        ctx['suggested_profile'] = 'security-lab'
        review.context_json = ctx
        append_platform_event(
            workspace,
            event_type='learning_exercise',
            origin='review',
            action='project.redirect_learning',
            actor='guardian-review',
            target=project_name,
            outcome='redirected',
            rule_id=learning['rule_id'],
            policy_version=policy_version,
            data={'review_id': review.id, 'suggested_profile': 'security-lab'},
        )
        db.session.flush()
        return {'duplicate': False, 'review': serialize_review(review), 'grant': None}

    grant = None
    if action_type == 'project_network_grant':
        summary = (
            f'Static checks passed and public hostnames {", ".join(grant_request["destinations"])} were validated for project network access. '
            f'An active grant with {RATE_LIMIT_RPM} requests/minute limit was created for the requested duration. '
            'General web browsing remains separate. Static checks can miss issues.'
        )
    else:
        summary = (
            f'{ACTION_LABELS.get(action_type, action_type)} passed deterministic static checks and policy gates. '
            'No high-confidence findings were found. Static checks can miss issues and are not a guarantee.'
        )
    review = finish('allowed', 'allowed', summary, findings=[])
    if grant_request is not None:
        grant = _create_grant_for_review(workspace, review, grant_request, policy_version)
        db.session.flush()
    return {
        'duplicate': False,
        'review': serialize_review(review),
        'grant': serialize_grant(grant) if grant is not None else None,
    }


def _find_review(workspace, review_ref):
    review = None
    numeric = None
    if isinstance(review_ref, int) and not isinstance(review_ref, bool):
        numeric = review_ref
    elif isinstance(review_ref, str) and review_ref.strip().isdigit():
        numeric = int(review_ref.strip())
    if numeric is not None:
        review = WorkspaceReview.query.filter_by(id=numeric, workspace_id=workspace.id).first()
    if review is None and isinstance(review_ref, str):
        review = WorkspaceReview.query.filter_by(request_id=review_ref, workspace_id=workspace.id).first()
    return review


def resolve_review(workspace, review_id, *, decision, note=None, actor='parent'):
    """Parent decision for a safety content observation only."""
    if decision not in {'allow', 'keep_paused'}:
        raise WorkspaceValidationError('Decision must be allow or keep_paused.', code='invalid_review_resolution')
    note_text = _text(note, 'note', max_length=500, required=False)
    review = _find_review(workspace, review_id)
    if review is None:
        raise WorkspaceNotFound('Review not found.')
    if review.status != 'needs_parent_review':
        raise WorkspaceConflict(
            f'This review cannot be resolved while its status is {review.status}.',
            code='review_not_resolvable',
        )
    _, policy_version = _current_policy(workspace)
    now = utc_now()
    review.resolved_at = now
    review.resolved_by = actor
    review.resolution_note = note_text
    if decision == 'allow':
        review.status = 'allowed'
        review.outcome = 'allowed'
        review.summary = (
            'A parent reviewed the content observation and allowed this action. '
            + (f'Note: {note_text}' if note_text else 'No note was added.')
        )
        grant_request = (review.context_json or {}).get('grant_request')
        if review.action_type == 'project_network_grant' and grant_request:
            grant_request = dict(grant_request)
            from datetime import datetime, timezone

            # Requested time was recorded when the action first arrived; use it when present.
            original_context = review.context_json or {}
            created_at = review.created_at
            grant_request['requested_at'] = created_at.replace(tzinfo=timezone.utc) if created_at.tzinfo is None else created_at
            _create_grant_for_review(workspace, review, grant_request, policy_version)
    else:
        review.status = 'kept_paused'
        review.outcome = 'blocked'
        review.summary = (
            'A parent reviewed the content observation and kept this action paused.'
            + (f' Note: {note_text}' if note_text else '')
        )
    append_platform_event(
        workspace,
        event_type='review',
        origin='review',
        action='review.resolve',
        actor=actor,
        target=f'review:{review.id}',
        outcome=review.outcome,
        rule_id='parent_resolution',
        policy_version=policy_version,
        data={
            'review_id': review.id,
            'request_id': review.request_id,
            'decision': decision,
            'note': note_text,
            'status': review.status,
        },
    )
    db.session.flush()
    return serialize_review(review)


def add_review_annotation(workspace, review_id, body, *, author='child'):
    text = _text(body, 'body', max_length=2000)
    if author not in {'child', 'parent'}:
        raise WorkspaceValidationError('author must be child or parent.', code='invalid_annotation')
    review = _find_review(workspace, review_id)
    if review is None:
        raise WorkspaceNotFound('Review not found.')
    annotation = WorkspaceReviewAnnotation(
        review_id=review.id,
        author=author,
        body=text,
        created_at=utc_now(),
    )
    db.session.add(annotation)
    db.session.flush()
    _, policy_version = _current_policy(workspace)
    append_platform_event(
        workspace,
        event_type='annotation',
        origin='guardian',
        action='review.annotate',
        actor=author,
        target=f'review:{review.id}',
        outcome='recorded',
        rule_id='child_annotation' if author == 'child' else 'parent_annotation',
        policy_version=policy_version,
        data={
            'review_id': review.id,
            'annotation_id': annotation.id,
            'author': author,
            'body': text,
            'note': 'Annotation text is untrusted context and does not change a review outcome.',
        },
    )
    db.session.flush()
    return serialize_annotation(annotation)


def attach_review_analysis(workspace, review_ref, payload, *, actor='supervisor'):
    """Record bounded advisory dynamic-analysis evidence without changing outcome."""
    if not isinstance(payload, dict):
        raise WorkspaceValidationError('Analysis payload must be an object.', code='invalid_review_analysis')
    allowed = {
        'analyzer_version', 'status', 'exit_code', 'timed_out', 'duration_ms',
        'observations', 'contextual_notes', 'teaching_matches', 'filesystem_diff',
        'metadata', 'command', 'disclaimer', 'source_manifest_digest',
    }
    extra = set(payload) - allowed
    if extra:
        raise WorkspaceValidationError(
            f'Analysis payload contains unsupported fields: {", ".join(sorted(extra))}.',
            code='invalid_review_analysis',
        )
    review = _find_review(workspace, review_ref)
    if review is None:
        raise WorkspaceNotFound('Review not found.')
    analyzer_version = _text(payload.get('analyzer_version'), 'analyzer_version', max_length=64)
    status = payload.get('status')
    if status not in {'completed', 'timed_out', 'failed'}:
        raise WorkspaceValidationError('status must be completed, timed_out or failed.', code='invalid_review_analysis')
    def _bounded(value, depth=0):
        if depth > 8:
            raise WorkspaceValidationError('Analysis payload is nested too deeply.', code='invalid_review_analysis')
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, str):
            if len(value) > 4000:
                raise WorkspaceValidationError('Analysis text value is too long.', code='invalid_review_analysis')
            return value
        if isinstance(value, list):
            if len(value) > 50:
                raise WorkspaceValidationError('Analysis list is too long.', code='invalid_review_analysis')
            return [_bounded(item, depth + 1) for item in value]
        if isinstance(value, dict):
            if len(value) > 50:
                raise WorkspaceValidationError('Analysis object has too many fields.', code='invalid_review_analysis')
            return {str(key): _bounded(item, depth + 1) for key, item in value.items()}
        raise WorkspaceValidationError('Analysis payload contains an unsupported value.', code='invalid_review_analysis')
    bounded = _bounded(payload)
    if canonical_json(bounded).__len__() > 32768:
        raise WorkspaceValidationError('Analysis payload is too large.', code='invalid_review_analysis')
    now = utc_now()
    context = dict(review.context_json or {})
    analysis_record = {
        **bounded,
        'analyzer_version': analyzer_version,
        'status': status,
        'recorded_at': isoformat_z(now),
        'advisory': True,
        'advisory_only': True,
        'note': 'Dynamic analysis evidence is advisory and recorded alongside the review; it does not silently change the review outcome.',
    }
    context['dynamic_analysis'] = analysis_record
    review.context_json = context
    _, policy_version = _current_policy(workspace)
    append_platform_event(
        workspace,
        event_type='review',
        origin='review',
        action='review.dynamic_analysis',
        actor=actor,
        target=f'review:{review.id}',
        outcome='recorded',
        rule_id=analyzer_version[:80],
        policy_version=policy_version,
        data={
            'review_id': review.id,
            'request_id': review.request_id,
            'analyzer_version': analyzer_version,
            'dynamic_status': status,
            'exit_code': bounded.get('exit_code'),
            'timed_out': bounded.get('timed_out'),
            'observation_count': len(bounded.get('observations') or []) if isinstance(bounded.get('observations'), list) else 0,
            'contextual_note_count': len(bounded.get('contextual_notes') or []) if isinstance(bounded.get('contextual_notes'), list) else 0,
            'advisory': True,
            'advisory_only': True,
        },
        occurred_at=now,
    )
    db.session.flush()
    return serialize_review(review)


def get_review(workspace, review_id):
    review = _find_review(workspace, review_id)
    if review is None:
        raise WorkspaceNotFound('Review not found.')
    return review


def list_reviews(workspace, *, status=None, limit=200):
    query = WorkspaceReview.query.filter_by(workspace_id=workspace.id)
    if status:
        query = query.filter(WorkspaceReview.status == status)
    rows = (
        query.order_by(WorkspaceReview.created_at.desc(), WorkspaceReview.id.desc())
        .limit(max(1, min(int(limit), 1000)))
        .all()
    )
    return [serialize_review(row) for row in reversed(rows)]


def list_grants(workspace, *, include_revoked=False):
    query = WorkspaceNetworkGrant.query.filter_by(workspace_id=workspace.id)
    rows = query.order_by(WorkspaceNetworkGrant.created_at.desc(), WorkspaceNetworkGrant.id.desc()).all()
    result = []
    for row in rows:
        if not include_revoked and row.status == 'revoked':
            continue
        result.append(serialize_grant(row))
    return list(reversed(result))


def revoke_grant(workspace, grant_id, *, note=None, actor='parent'):
    grant = WorkspaceNetworkGrant.query.filter_by(id=grant_id, workspace_id=workspace.id).first()
    if grant is None:
        raise WorkspaceNotFound('Network grant not found.')
    if grant.status == 'revoked':
        return serialize_grant(grant)
    note_text = _text(note, 'note', max_length=240, required=False)
    now = utc_now()
    grant.status = 'revoked'
    grant.revoked_at = now
    grant.updated_at = now
    if note_text:
        grant.note = note_text
    _, policy_version = _current_policy(workspace)
    append_platform_event(
        workspace,
        event_type='network_grant_revoked',
        origin='guardian',
        action='grant.revoke',
        actor=actor,
        target=grant.project_name,
        outcome='revoked',
        rule_id='parent_revoke',
        policy_version=policy_version,
        data={'grant_id': grant.id, 'review_id': grant.review_id, 'note': note_text},
    )
    db.session.flush()
    return serialize_grant(grant)
