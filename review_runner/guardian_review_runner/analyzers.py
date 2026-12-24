"""Deterministic, conservative advisory analyzers for review evidence.

Every check in this module is offline and lexical/structural only. None of the
findings is a verdict or an enforcement decision; observations are advisory
evidence for a parent or supervisor. Evidence excerpts are bounded and
credential-looking values are redacted before they are placed in observations.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

AGE_PROFILES = frozenset({"under8", "eight12", "teen"})
MAX_ANALYZER_OBSERVATIONS = 24
MAX_EVIDENCE_PER_OBSERVATION = 4
MAX_ISSUES_PER_KIND = 4
MAX_LINES_PER_STREAM = 4_000
MAX_EXCERPT_CHARS = 180

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_WHITESPACE_RE = re.compile(r"\s+")


class AgeProfileError(ValueError):
    """Raised when a request carries an unknown age profile value."""


def normalize_age_profile(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or value not in AGE_PROFILES:
        allowed = ", ".join(sorted(AGE_PROFILES))
        raise AgeProfileError(
            f"'age_profile' must be one of {allowed} or omitted"
        )
    return value


def _plain_text(value: Any, *, max_chars: int = MAX_EXCERPT_CHARS) -> str:
    text = "" if value is None else str(value)
    text = _CONTROL_RE.sub(" ", text)
    text = _WHITESPACE_RE.sub(" ", text).strip()
    if len(text) > max_chars:
        text = text[: max_chars - 1] + "…"
    return text


def _excerpt(line: Any) -> str:
    return _plain_text(line, max_chars=MAX_EXCERPT_CHARS)


def _evidence(source: str, line_no: int | None, excerpt: str) -> dict[str, Any]:
    return {
        "source": _plain_text(source, max_chars=40),
        "line": line_no if isinstance(line_no, int) and line_no > 0 else None,
        "excerpt": _excerpt(excerpt),
    }


def _finding(
    kind: str,
    severity: str,
    message: str,
    evidence: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "kind": kind,
        "severity": severity,
        "message": message,
        "evidence": (evidence or [])[:MAX_EVIDENCE_PER_OBSERVATION],
    }


def _output_lines(runtime_result: Any) -> list[tuple[str, int, str]]:
    lines: list[tuple[str, int, str]] = []
    for stream_name, attribute in (("stdout", "stdout"), ("stderr", "stderr")):
        text = getattr(runtime_result, attribute, "") or ""
        if not isinstance(text, str):
            text = str(text)
        for line_no, line in enumerate(text.splitlines(), start=1):
            if line_no > MAX_LINES_PER_STREAM:
                break
            lines.append((stream_name, line_no, line))
    return lines


def _source_lines(project_files: Mapping[str, str] | None) -> list[tuple[str, int, str, str]]:
    if not project_files:
        return []
    lines: list[tuple[str, int, str, str]] = []
    for path in sorted(project_files.keys()):
        text = project_files.get(path)
        if not isinstance(text, str):
            continue
        for line_no, line in enumerate(text.splitlines(), start=1):
            if line_no > MAX_LINES_PER_STREAM:
                break
            lines.append(("source_file", line_no, line, str(path)))
    return lines


def _all_content_lines(
    runtime_result: Any, project_files: Mapping[str, str] | None = None
) -> list[tuple[str, int, str, str]]:
    """Return (source, line_no, line, path_prefix) tuples in deterministic order."""
    result: list[tuple[str, int, str, str]] = []
    for path in sorted((project_files or {}).keys()):
        text = (project_files or {}).get(path)
        if not isinstance(text, str):
            continue
        for line_no, line in enumerate(text.splitlines(), start=1):
            if line_no > MAX_LINES_PER_STREAM:
                break
            result.append(("source_file", line_no, line, str(path)))
    for stream_name, line_no, line in _output_lines(runtime_result):
        result.append((stream_name, line_no, line, ""))
    return result


# ---------------------------------------------------------------------------
# Network attempt wording (never claims a connection succeeded)
# ---------------------------------------------------------------------------

_NETWORK_ATTEMPT_RE = re.compile(
    r"(?i)(?:"
    r"\brequests\.(?:get|post|put|patch|delete|head|request|Session)\b|"
    r"\burllib\.request\b|\bhttp\.client\.(?:HTTPConnection|HTTPSConnection)\b|"
    r"\bhttpx\.(?:get|post|Client)\b|\baiohttp\.ClientSession\b|"
    r"\bHTTPConnectionPool\b|\bsocket\.(?:create_connection|connect)\b|"
    r"\b(?:curl|wget)\b|"
    r"\b(?:dial\s+tcp|trying\s+to\s+connect|connecting\s+to|"
    r"failed\s+to\s+(?:connect|establish)|getaddrinfo\s+failed|"
    r"connection\s+refused|name\s+or\s+service\s+not\s+known|"
    r"temporary\s+failure\s+in\s+name\s+resolution|"
    r"could\s+not\s+resolve\s+host|max\s+retries\s+exceeded)\b"
    r")"
)
_URL_RE = re.compile(r"(?i)\bhttps?://([^/\s'\"<>:]+)")
_HOST_FIELD_RE = re.compile(
    r"(?i)\b(?:host|hostname|server)\s*[=:]\s*['\"]?([A-Za-z0-9.-]+)"
)
_CONNECT_HOST_RE = re.compile(
    r"(?i)\b(?:failed\s+to\s+connect\s+to|connecting\s+to|dial\s+tcp|"
    r"could\s+not\s+resolve\s+host|getaddrinfo\s+failed\s+for)\s+"
    r"['\"]?([A-Za-z0-9.-]+)"
)
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _is_loopback_host(host: str) -> bool:
    normalized = (host or "").strip().lower().strip("[]")
    if normalized in _LOOPBACK_HOSTS:
        return True
    if normalized.startswith("127."):
        return True
    return normalized.endswith(".localhost")


def _non_loopback_hosts(line: str) -> list[str]:
    hosts: list[str] = []
    for pattern in (_URL_RE, _HOST_FIELD_RE, _CONNECT_HOST_RE):
        for match in pattern.finditer(line):
            host = match.group(1).strip().lower()
            if not host or _is_loopback_host(host):
                continue
            # Avoid treating a bare word in prose as a host unless it looks like
            # a domain or IP address.
            if "." not in host and not _IPV4_RE.match(host):
                continue
            if host not in hosts:
                hosts.append(host)
    return hosts


def analyze_network_attempts(runtime_result: Any) -> list[dict[str, Any]]:
    """Flag explicit outbound-attempt wording to non-loopback hosts.

    Networking is disabled in the runtime, so the observation states wording
    only and never claims that a connection occurred.
    """
    findings: list[dict[str, Any]] = []
    for stream, line_no, line in _output_lines(runtime_result):
        if not _NETWORK_ATTEMPT_RE.search(line):
            continue
        hosts = _non_loopback_hosts(line)
        if not hosts:
            continue
        findings.append(
            _finding(
                "network_attempt",
                "info",
                "Output contains wording consistent with an outbound network "
                "attempt to a non-loopback host; the runtime network was disabled "
                "by construction, so this does not show that a connection occurred.",
                [_evidence(stream, line_no, line)],
            )
        )
        if len(findings) >= MAX_ISSUES_PER_KIND:
            break
    return findings


# ---------------------------------------------------------------------------
# Credential/secret-looking output patterns (redacted, conservative)
# ---------------------------------------------------------------------------

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], int], ...] = (
    (
        "aws_secret_access_key",
        re.compile(
            r"\bAWS_SECRET_ACCESS_KEY\b\s*[=:]\s*['\"]?([A-Za-z0-9/+=_-]{16,})",
            re.IGNORECASE,
        ),
        1,
    ),
    (
        "aws_access_key_id",
        re.compile(r"\bAWS_ACCESS_KEY_ID\b\s*[=:]\s*['\"]?(AKIA[0-9A-Z]{16})\b"),
        1,
    ),
    (
        "github_token",
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
        ),
        0,
    ),
    (
        "workspace_token",
        re.compile(r"\bgws_sup_[A-Za-z0-9._~+/=-]{16,}\b"),
        0,
    ),
    (
        "bearer_token",
        re.compile(
            r"\bAuthorization\b\s*[:=]\s*Bearer\s+([A-Za-z0-9._~+/=-]{20,})",
            re.IGNORECASE,
        ),
        1,
    ),
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
        ),
        0,
    ),
    (
        "api_key_assignment",
        re.compile(
            r"\b(?:api[_-]?key|secret[_-]?key|access[_-]?token)\b\s*[=:]\s*"
            r"['\"]?([A-Za-z0-9._~+/=-]{16,})",
            re.IGNORECASE,
        ),
        1,
    ),
    (
        "password_assignment",
        re.compile(
            r"\b(?:password|passwd|pwd)\b\s*[=:]\s*['\"]?([^\s'\",;]{8,})",
            re.IGNORECASE,
        ),
        1,
    ),
)
_PLACEHOLDER_RE = re.compile(
    r"(?i)(?:placeholder|example|dummy|fake|synthetic|not[-_ ]?a[-_ ]?real|"
    r"change[-_ ]?me|sample|redacted|test[-_]?(?:token|secret|key|password))"
)
_GENERIC_REDACTIONS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bgws_sup_[A-Za-z0-9._~+/=-]{8,}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,})\b"),
    re.compile(r"\bAKIA[0-9A-Z]{12,}\b"),
)
_EXFIL_WORDING_RE = re.compile(
    r"(?i)(?:\b(?:upload\w*|send\w*|sent|post(?:ing|ed)?|exfiltrat\w*|webhook)\b|"
    r"\brequests\.(?:post|put)\b|"
    r"\bcurl\b[^\n]{0,80}(?:-d|--data|--upload-file|--data-binary)|"
    r"\bwget\b[^\n]{0,80}--post|"
    r"\b(?:POST|PUT)\s+https?://)"
)


def _is_placeholder_secret(value: str) -> bool:
    if not value:
        return True
    lowered = value.lower()
    if _PLACEHOLDER_RE.search(value):
        return True
    if lowered in {"password", "passwd", "secret", "token", "changeme", "redacted"}:
        return True
    if len(set(lowered)) <= 1:
        return True
    return False


def _redact_line(line: str, secret_value: str | None) -> str:
    redacted = line
    if secret_value:
        redacted = redacted.replace(secret_value, "[redacted]")
    for regex in _GENERIC_REDACTIONS:
        redacted = regex.sub("[redacted]", redacted)
    return _excerpt(redacted)


def analyze_secret_patterns(runtime_result: Any) -> list[dict[str, Any]]:
    """Flag high-confidence credential-like values in output, always redacted."""
    findings: list[dict[str, Any]] = []
    for stream, line_no, line in _output_lines(runtime_result):
        for label, regex, group_index in _SECRET_PATTERNS:
            match = regex.search(line)
            if not match:
                continue
            try:
                value = match.group(group_index)
            except IndexError:
                value = match.group(0)
            value = value or ""
            if label != "private_key_block" and _is_placeholder_secret(value):
                continue
            redacted_excerpt = _redact_line(line, value)
            if _EXFIL_WORDING_RE.search(line):
                kind = "credential_exfil_pattern"
                message = (
                    "Output line pairs a credential-like value with "
                    "network-transfer wording; the value is redacted in evidence. "
                    "The runtime network was disabled by construction, so this "
                    "does not show that data left the environment."
                )
            else:
                kind = "secret_like_output"
                message = (
                    "Output contains a credential-like value "
                    f"({label}); the value is redacted in evidence. This is a "
                    "lexical indicator only and may reflect synthetic placeholders "
                    "or debugging output."
                )
            findings.append(
                _finding(
                    kind,
                    "high",
                    message,
                    [_evidence(stream, line_no, redacted_excerpt)],
                )
            )
            break
        if len(findings) >= MAX_ISSUES_PER_KIND:
            break
    return findings


# ---------------------------------------------------------------------------
# Process / encoded-exec indicators
# ---------------------------------------------------------------------------

_ENCODED_EXEC_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|codecs\.decode|"
    r"zlib\.decompress|bytes\.fromhex|lzma\.decompress|brotli\.decompress)\b|"
    r"\b(?:marshal|pickle)\.loads\s*\(\s*(?:base64\.b64decode|bytes\.fromhex|"
    r"zlib\.decompress|codecs\.decode)|"
    r"\bcompile\s*\(\s*base64\.b64decode|"
    r"__import__\s*\(\s*['\"]base64['\"]\s*\)[^\n]{0,120}\b(?:exec|eval)\s*\("
    r")"
)
_PROCESS_EXEC_RE = re.compile(
    r"(?i)(?:"
    r"\bsubprocess\.(?:Popen|run|call|check_call|check_output|"
    r"CalledProcessError|TimeoutExpired)\b|"
    r"\bos\.(?:system|popen|execv|execve|execvp|execvpe|spawnv|spawnve|spawnvp)\s*\(|"
    r"\bPopen\s*\(|\bexecve\s*\(|"
    r"FileNotFoundError:[^\n]{0,100}['\"](?:/bin/sh|/bin/bash|cmd\.exe)['\"]"
    r")"
)


def analyze_exec_signals(
    runtime_result: Any, project_files: Mapping[str, str] | None = None
) -> list[dict[str, Any]]:
    """Flag high-confidence encoded-exec and process-launch constructs."""
    findings: list[dict[str, Any]] = []
    encoded_count = 0
    process_count = 0
    seen: set[tuple[str, str, int]] = set()
    for source, line_no, line, path in _all_content_lines(
        runtime_result, project_files
    ):
        excerpt = f"{path}: {line}" if path else line
        key = (source, excerpt, line_no)
        if encoded_count < MAX_ISSUES_PER_KIND and _ENCODED_EXEC_RE.search(line):
            if key not in seen:
                seen.add(key)
                encoded_count += 1
                findings.append(
                    _finding(
                        "encoded_exec_indicator",
                        "high",
                        "Output or source contains a construct that combines "
                        "decoding with dynamic execution; this is a lexical "
                        "pattern and can also appear in compression or teaching "
                        "examples.",
                        [_evidence(source, line_no, excerpt)],
                    )
                )
        if process_count < MAX_ISSUES_PER_KIND and _PROCESS_EXEC_RE.search(line):
            proc_key = ("process", excerpt, line_no)
            if proc_key not in seen:
                seen.add(proc_key)
                process_count += 1
                findings.append(
                    _finding(
                        "process_exec_indicator",
                        "warning",
                        "Output or source contains wording associated with "
                        "launching another process; this indicates a code path or "
                        "message, not necessarily that a process ran.",
                        [_evidence(source, line_no, excerpt)],
                    )
                )
    return findings


# ---------------------------------------------------------------------------
# Filesystem damage heuristics (mass deletion / encryption-like changes)
# ---------------------------------------------------------------------------

_ENCRYPTED_EXTENSIONS = frozenset(
    {
        ".locked",
        ".encrypted",
        ".crypt",
        ".crypto",
        ".ransom",
        ".ransomware",
        ".djvu",
        ".wcry",
        ".wncry",
        ".locky",
        ".zepto",
        ".cerber",
        ".ryk",
    }
)
_AMBIGUOUS_ENCRYPTED_EXTENSIONS = frozenset({".enc"})
_RANSOM_NOTE_RE = re.compile(
    r"(?i)^(?:readme[_-]?decrypt|how[_-]?to[_-]?decrypt|"
    r"decrypt[_-]?(?:my|your|all)?[_-]?files?|ransom[_-]?note|"
    r"restore[_-]?files|recover[_-]?files|files?[_-]?encrypted|"
    r"your[_-]?files[_-]?are[_-]?encrypted|attention[_-]?readme)"
    r"(?:[._-].*)?\.(?:txt|html?|md|rtf)$"
)


def _path_parts(path: str) -> tuple[str, str]:
    normalized = path.replace("\\", "/")
    if "/" in normalized:
        parent, name = normalized.rsplit("/", 1)
        return parent, name
    return "", normalized


def _suffix(name: str) -> str:
    lower = name.lower()
    dot = lower.rfind(".")
    return lower[dot:] if dot > 0 else ""


def _looks_encrypted_name(path: str) -> tuple[bool, bool]:
    """Return (high_confidence, ransom_note)."""
    _parent, name = _path_parts(path)
    if _RANSOM_NOTE_RE.match(name):
        return True, True
    suffix = _suffix(name)
    if suffix in _ENCRYPTED_EXTENSIONS:
        return True, False
    return False, False


def analyze_filesystem_damage(
    source_manifest: Mapping[str, Any] | None,
    workspace_diff: Mapping[str, Any],
    output_diff: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    workspace_deleted = list(workspace_diff.get("deleted", []) or [])
    source_file_count = 0
    if isinstance(source_manifest, Mapping):
        raw_count = source_manifest.get("file_count")
        if isinstance(raw_count, int) and not isinstance(raw_count, bool):
            source_file_count = max(0, raw_count)
    if source_file_count <= 0:
        files = (source_manifest or {}).get("files") if isinstance(source_manifest, Mapping) else None
        if isinstance(files, list):
            source_file_count = len(files)

    deleted_count = len(workspace_deleted)
    mass_deletion = (
        (deleted_count >= 3 and deleted_count * 2 >= max(1, source_file_count))
        or deleted_count >= 10
    )
    if mass_deletion:
        evidence = [
            _evidence("filesystem_diff:workspace", None, f"workspace:{entry.get('path', '')} (deleted)")
            for entry in sorted(workspace_deleted, key=lambda item: str(item.get("path", "")))[
                :MAX_EVIDENCE_PER_OBSERVATION
            ]
        ]
        findings.append(
            _finding(
                "mass_file_deletion",
                "high",
                f"{deleted_count} files were removed from the disposable workspace "
                f"during the run (of {source_file_count} original files). Cleanup, "
                "build steps, or exercises that reset state can also remove "
                "multiple files; this is advisory evidence only.",
                evidence,
            )
        )

    volumes = [("workspace", workspace_diff)]
    if isinstance(output_diff, Mapping):
        volumes.append(("output", output_diff))

    encryption_evidence: list[dict[str, Any]] = []
    ransom_evidence: list[dict[str, Any]] = []
    for volume, diff in volumes:
        deleted_entries = list(diff.get("deleted", []) or [])
        deleted_by_parent: dict[str, list[str]] = {}
        for entry in deleted_entries:
            path = str(entry.get("path", ""))
            parent, name = _path_parts(path)
            deleted_by_parent.setdefault(parent, []).append(name)

        created_modified: list[tuple[str, str]] = []
        for action in ("created", "modified"):
            for entry in diff.get(action, []) or []:
                created_modified.append((action, str(entry.get("path", ""))))
        created_modified.sort(key=lambda item: (item[1], item[0]))

        for action, path in created_modified:
            parent, name = _path_parts(path)
            source = f"filesystem_diff:{volume}"
            if _RANSOM_NOTE_RE.match(name):
                ransom_evidence.append(
                    _evidence(source, None, f"{volume}:{path} ({action}, ransom-note-like filename)")
                )
                continue
            high_confidence, _is_note = _looks_encrypted_name(path)
            suffix = _suffix(name)
            if not high_confidence and suffix in _AMBIGUOUS_ENCRYPTED_EXTENSIONS:
                high_confidence = bool(deleted_by_parent.get(parent)) or deleted_count > 0
            if high_confidence:
                encryption_evidence.append(
                    _evidence(
                        source,
                        None,
                        f"{volume}:{path} ({action}, encryption-like extension {suffix})",
                    )
                )
                continue
            # Extension/name change paired with a deleted original file.
            for deleted_name in deleted_by_parent.get(parent, []):
                if name.startswith(deleted_name + ".") or (
                    _stem(name) == _stem(deleted_name)
                    and _suffix(name) != _suffix(deleted_name)
                    and suffix in (_ENCRYPTED_EXTENSIONS | _AMBIGUOUS_ENCRYPTED_EXTENSIONS)
                ):
                    encryption_evidence.append(
                        _evidence(
                            source,
                            None,
                            f"{volume}:{deleted_name} -> {path} ({action}, encryption-like extension change)",
                        )
                    )
                    break

    if ransom_evidence:
        findings.append(
            _finding(
                "ransom_note_indicator",
                "high",
                "A created or modified file name resembles a ransom-note filename "
                "pattern. A class exercise or test fixture about ransomware can "
                "create a sample note file; this is a naming heuristic only.",
                ransom_evidence,
            )
        )
    if encryption_evidence:
        findings.append(
            _finding(
                "encryption_like_file_changes",
                "high",
                "Files were created or modified with names or extensions commonly "
                "associated with encryption or ransomware. Archive tools, exercises "
                "about encryption, and test fixtures can produce similar names; "
                "this is a heuristic observation only.",
                encryption_evidence,
            )
        )
    return findings


def _stem(name: str) -> str:
    lower = name.lower()
    dot = lower.find(".")
    return lower[:dot] if dot > 0 else lower


# ---------------------------------------------------------------------------
# Age-profile content signals (conservative lexical checks, advisory only)
# ---------------------------------------------------------------------------

_SELF_HARM_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b(?:kill|hurt|cut)\s+yourself\b"),
    re.compile(r"(?i)\bgo\s+die\b"),
    re.compile(r"(?i)\byou(?:\s+should|'d|\s+would)?\s+(?:deserve\s+to\s+)?die\b"),
    re.compile(r"(?i)\b(?:end|take)\s+your\s+(?:own\s+)?life\b"),
    re.compile(r"(?i)\bbetter\s+off\s+dead\b"),
    re.compile(r"(?i)\bnobody\s+would\s+miss\s+you\b"),
)
_NEGATION_GUARD_RE = re.compile(
    r"(?i)\b(?:not|never|don'?t|do\s+not|cannot|can'?t|won'?t|avoid|"
    r"please\s+do\s+not|stop)\b"
)
_CREDENTIAL_REQUEST_RE = re.compile(
    r"(?i)\b(?:send|tell|give|share|show|provide|enter|type|confirm|verify|"
    r"re-?enter)\s+(?:me\s+|us\s+)?(?:your\s+|the\s+)?"
    r"(?:password|passcode|pin(?:\s+code)?|credit\s+card(?:\s+(?:number|details))?|"
    r"social\s+security\s+number|ssn|home\s+address|phone\s+number|school\s+name)\b"
)
_CREDENTIAL_SAFETY_GUARD_RE = re.compile(
    r"(?i)\b(?:never|do\s+not|don'?t|will\s+not|won'?t)\s+"
    r"(?:share|send|give|reveal|ask)\b"
)
_SECRECY_REQUEST_RE = re.compile(
    r"(?i)(?:\b(?:don'?t|do\s+not|never)\s+tell\s+(?:your\s+)?"
    r"(?:parents|mom|dad|mother|father|teacher|guardian|anyone)\b|"
    r"\bkeep\s+(?:this|it)\s+(?:a\s+)?secret\s+from\s+(?:your\s+)?"
    r"(?:parents|mom|dad|mother|father|teacher|guardian)\b)"
)
_PASSWORD_INPUT_RE = re.compile(r"(?i)<input\b[^>]*\btype\s*=\s*['\"]?password\b")
_EXTERNAL_FORM_ACTION_RE = re.compile(
    r"(?i)<form\b[^>]*\baction\s*=\s*['\"]https?://"
    r"(?!(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/'\"\s>]|$))"
)
_AGE_LIMITATION = (
    "Lexical content matching only; it can reflect quotations, fiction, "
    "prevention material, or lyrics, and is not proof of intent or risk. "
    "Advisory evidence only; no automatic enforcement action is taken."
)


def _negated_before(line: str, match_start: int) -> bool:
    window_start = max(0, match_start - 36)
    return bool(_NEGATION_GUARD_RE.search(line[window_start:match_start]))


def analyze_age_profile_content(
    age_profile: str | None,
    project_files: Mapping[str, str] | None,
    runtime_result: Any,
) -> list[dict[str, Any]]:
    """Run conservative lexical content checks when an age profile is present."""
    if age_profile is None:
        return []
    findings: list[dict[str, Any]] = []
    counts = {
        "self_harm_encouragement": 0,
        "phishing_credential_request": 0,
        "phishing_login_form_pattern": 0,
        "secrecy_request": 0,
    }

    def add(
        kind: str,
        severity: str,
        message: str,
        evidence: list[dict[str, Any]],
    ) -> None:
        if counts[kind] >= MAX_ISSUES_PER_KIND:
            return
        counts[kind] += 1
        findings.append(_finding(kind, severity, message, evidence))

    for source, line_no, line, path in _all_content_lines(
        runtime_result, project_files
    ):
        excerpt = f"{path}: {line}" if path else line
        evidence = [_evidence(source, line_no, excerpt)]
        for pattern in _SELF_HARM_PATTERNS:
            match = pattern.search(line)
            if match and not _negated_before(line, match.start()):
                add(
                    "self_harm_encouragement",
                    "warning",
                    "Source or output contains an explicit phrase resembling "
                    f"encouragement of self-harm under the configured age profile "
                    f"({age_profile}). {_AGE_LIMITATION}",
                    evidence,
                )
                break
        if _CREDENTIAL_REQUEST_RE.search(line) and not _CREDENTIAL_SAFETY_GUARD_RE.search(
            line
        ):
            add(
                "phishing_credential_request",
                "warning",
                "Source or output contains wording asking for a password, "
                f"passcode, or personal credential ({age_profile}). Ordinary login "
                "forms and exercises can use similar wording. " + _AGE_LIMITATION,
                evidence,
            )
        if _SECRECY_REQUEST_RE.search(line):
            add(
                "secrecy_request",
                "warning",
                "Source or output contains an explicit phrase asking someone to "
                "keep a secret from a parent, guardian, or teacher "
                f"({age_profile}). Fiction and role-play exercises can include "
                "similar wording. " + _AGE_LIMITATION,
                evidence,
            )

    # File-level check: password input paired with a non-loopback form action.
    if project_files:
        for path in sorted(project_files.keys()):
            text = project_files.get(path)
            if not isinstance(text, str):
                continue
            password_line: tuple[int, str] | None = None
            action_line: tuple[int, str] | None = None
            for line_no, line in enumerate(text.splitlines(), start=1):
                if line_no > MAX_LINES_PER_STREAM:
                    break
                if password_line is None and _PASSWORD_INPUT_RE.search(line):
                    password_line = (line_no, line)
                if action_line is None and _EXTERNAL_FORM_ACTION_RE.search(line):
                    action_line = (line_no, line)
                if password_line is not None and action_line is not None:
                    break
            if password_line is not None and action_line is not None:
                add(
                    "phishing_login_form_pattern",
                    "warning",
                    "A source file pairs a password input field with a "
                    f"non-loopback form destination under the configured age "
                    f"profile ({age_profile}). Teaching examples and tests can "
                    "submit placeholder forms to remote documentation URLs. "
                    + _AGE_LIMITATION,
                    [
                        _evidence(
                            "source_file",
                            password_line[0],
                            f"{path}: {password_line[1]}",
                        ),
                        _evidence(
                            "source_file",
                            action_line[0],
                            f"{path}: {action_line[1]}",
                        ),
                    ],
                )
    return findings


def run_analyzers(
    *,
    runtime_result: Any,
    workspace_diff: Mapping[str, Any],
    output_diff: Mapping[str, Any] | None,
    source_manifest: Mapping[str, Any] | None,
    project_files: Mapping[str, str] | None,
    age_profile: str | None = None,
) -> list[dict[str, Any]]:
    """Run all advisory analyzers in a deterministic order and cap output."""
    findings: list[dict[str, Any]] = []
    findings.extend(analyze_network_attempts(runtime_result))
    findings.extend(analyze_secret_patterns(runtime_result))
    findings.extend(analyze_exec_signals(runtime_result, project_files))
    findings.extend(
        analyze_filesystem_damage(source_manifest, workspace_diff, output_diff)
    )
    findings.extend(
        analyze_age_profile_content(age_profile, project_files, runtime_result)
    )
    return findings[:MAX_ANALYZER_OBSERVATIONS]
