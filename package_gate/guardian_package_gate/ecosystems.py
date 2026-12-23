"""Ecosystem protocol translation for PyPI (PEP 503) and npm."""

from __future__ import annotations

import html
import json
import re
from html.parser import HTMLParser
from urllib.parse import quote, unquote, urljoin, urlsplit, urlunsplit

from .errors import GateError
from .signing import SignedToken
from .util import ExpectedHash, parse_hash_fragment, parse_hex_hash, parse_sri, safe_filename

PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
NPM_NAME_RE = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+!~-]{0,79}$")
FRAGMENT_RE = re.compile(r"^[A-Za-z0-9._~=&%+-]*$")
PRESERVED_ANCHOR_ATTRS = (
    "data-requires-python",
    "data-yanked",
    "data-core-metadata",
    "data-dist-info-metadata",
    "data-gpg-sig",
    "data-provenance",
)


class ProtocolError(GateError):
    def __init__(self, message: str):
        super().__init__(message, code="protocol_error")


def normalize_pypi_name(name: str) -> str:
    """PEP 503 normalization."""

    return re.sub(r"[-_.]+", "-", name).lower()


def validate_pypi_project(name: str) -> str:
    if not isinstance(name, str):
        raise ProtocolError("invalid PyPI project name")
    name = unquote(name) if "%" in name else name
    if not name or len(name) > 200 or not PYPI_NAME_RE.match(name):
        raise ProtocolError("invalid PyPI project name")
    return normalize_pypi_name(name)


def validate_npm_package(name: str) -> str:
    if not isinstance(name, str):
        raise ProtocolError("invalid npm package name")
    name = name.strip()
    if not name or len(name) > 214:
        raise ProtocolError("invalid npm package name")
    if ".." in name or "\\" in name or "\x00" in name or "//" in name:
        raise ProtocolError("invalid npm package name")
    if not NPM_NAME_RE.match(name):
        raise ProtocolError("invalid npm package name")
    return name


def validate_version(version: str) -> str:
    if not isinstance(version, str) or not VERSION_RE.match(version):
        raise ProtocolError("invalid package version")
    return version


def parse_pypi_filename(filename: str) -> tuple[str, str]:
    filename = safe_filename(filename)
    lowered = filename.lower()
    if lowered.endswith(".whl"):
        base = filename[:-4]
        parts = base.split("-")
        if len(parts) < 5:
            raise ProtocolError("invalid wheel filename")
        name = normalize_pypi_name(parts[0])
        version = validate_version(parts[1])
        if not PYPI_NAME_RE.match(name):
            raise ProtocolError("invalid wheel filename")
        return name, version
    for suffix in (".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip"):
        if lowered.endswith(suffix):
            base = filename[: -len(suffix)]
            match = re.match(r"^(.+)-(\d[^-]*)$", base)
            if not match:
                raise ProtocolError("invalid sdist filename")
            name = normalize_pypi_name(match.group(1))
            version = validate_version(match.group(2))
            if not PYPI_NAME_RE.match(name):
                raise ProtocolError("invalid sdist filename")
            return name, version
    raise ProtocolError("unsupported PyPI artifact filename")


def _strip_fragment(url: str) -> str:
    parsed = urlsplit(url)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, ""))


def _expected_to_payload(expected: list[ExpectedHash]) -> list[list[str]]:
    return [[item.algorithm, item.value_hex, item.source] for item in expected]


def expected_from_payload(raw) -> list[ExpectedHash]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > 10:
        raise ProtocolError("invalid token hash list")
    result = []
    for item in raw:
        if (
            not isinstance(item, (list, tuple))
            or len(item) != 3
            or not all(isinstance(part, str) for part in item)
        ):
            raise ProtocolError("invalid token hash entry")
        try:
            result.append(ExpectedHash(item[0], item[1], item[2][:80]))
        except ValueError as exc:
            raise ProtocolError("invalid token hash entry") from exc
    return result


class _AnchorCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.anchors: list[tuple[dict[str, str], str]] = []
        self._href: str | None = None
        self._attrs: dict[str, str] = {}
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self._href = None
            self._attrs = {}
            self._text = []
            for key, value in attrs:
                key_lower = key.lower()
                if key_lower == "href":
                    self._href = value or ""
                elif key_lower in PRESERVED_ANCHOR_ATTRS:
                    self._attrs[key_lower] = value or ""

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            self.anchors.append(({"href": self._href, **self._attrs}, "".join(self._text)))
            self._href = None
            self._attrs = {}
            self._text = []


def _collect_anchors(html_bytes: bytes) -> list[tuple[dict[str, str], str]]:
    try:
        text = html_bytes.decode("utf-8")
    except UnicodeDecodeError:
        text = html_bytes.decode("utf-8", errors="replace")
    parser = _AnchorCollector()
    parser.feed(text)
    parser.close()
    return parser.anchors


def _anchor_html(href: str, attrs: dict[str, str], text: str, extra_attrs: dict[str, str] | None = None) -> str:
    rendered = [f'href="{html.escape(href, quote=True)}"']
    for key in PRESERVED_ANCHOR_ATTRS:
        if key in attrs:
            rendered.append(f'{key}="{html.escape(attrs[key], quote=True)}"')
    if extra_attrs:
        for key, value in extra_attrs.items():
            rendered.append(f'{key}="{html.escape(value, quote=True)}"')
    label = html.escape(text.strip() or href)
    return f"<a {' '.join(rendered)}>{label}</a>"


def rewrite_pypi_root(
    html_bytes: bytes,
    *,
    final_url: str,
    public_base_url: str,
) -> bytes:
    """Rewrite a PEP 503 root index to only link back through this gate."""

    del final_url
    links = []
    for attrs, text in _collect_anchors(html_bytes):
        href = attrs.get("href", "")
        if not href:
            continue
        parsed = urlsplit(urljoin("https://simple.invalid/", href))
        candidate = unquote(parsed.path.rstrip("/").split("/")[-1])
        try:
            normalized = validate_pypi_project(candidate)
        except ProtocolError:
            continue
        gate_href = f"{public_base_url}/pypi/simple/{quote(normalized, safe='')}/"
        links.append(_anchor_html(gate_href, attrs, text or normalized))
    body = "\n".join(links)
    document = (
        "<!DOCTYPE html><html><head>"
        '<meta name="pypi:repository-version" content="1.0">'
        "<title>Guardian package gate - Python package index</title></head><body>"
        f"<h1>Python package index</h1>\n{body}\n</body></html>"
    )
    return document.encode("utf-8")


def rewrite_pypi_project(
    html_bytes: bytes,
    *,
    project: str,
    final_url: str,
    public_base_url: str,
    signer: SignedToken,
    source_verified: bool,
) -> bytes:
    """Rewrite a PEP 503 project page to gate file URLs with signed tokens."""

    links = []
    for attrs, text in _collect_anchors(html_bytes):
        href = attrs.get("href", "")
        if not href:
            continue
        try:
            absolute = urljoin(final_url, href)
            parsed = urlsplit(absolute)
        except ValueError:
            continue
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            continue
        if parsed.username is not None or parsed.password is not None:
            continue
        filename_raw = unquote(parsed.path.rsplit("/", 1)[-1])
        try:
            filename = safe_filename(filename_raw)
            parse_pypi_filename(filename)
        except (ValueError, ProtocolError):
            continue
        expected = parse_hash_fragment(parsed.fragment, source="pypi-link")
        payload = {
            "v": 1,
            "kind": "pypi_file",
            "url": _strip_fragment(absolute),
            "filename": filename,
            "name": project,
            "expected": _expected_to_payload(expected),
            "source_verified": bool(source_verified),
        }
        token = signer.sign(payload)
        gate_href = (
            f"{public_base_url}/pypi/files/{quote(filename, safe='')}?token={quote(token, safe='')}"
        )
        if parsed.fragment and FRAGMENT_RE.match(parsed.fragment):
            gate_href += f"#{parsed.fragment}"
        links.append(_anchor_html(gate_href, attrs, text or filename))
    body = "\n".join(links)
    document = (
        "<!DOCTYPE html><html><head>"
        '<meta name="pypi:repository-version" content="1.0">'
        f"<title>Links for {html.escape(project)}</title></head><body>"
        f"<h1>Links for {html.escape(project)}</h1>\n{body}\n</body></html>"
    )
    return document.encode("utf-8")


def rewrite_npm_metadata(
    body: bytes,
    *,
    project: str,
    upstream_registry_url: str,
    public_base_url: str,
    signer: SignedToken,
    source_verified: bool,
) -> bytes:
    """Rewrite npm packument tarball URLs to gate URLs with signed tokens."""

    try:
        metadata = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ProtocolError("upstream npm metadata is not valid JSON") from exc
    if not isinstance(metadata, dict):
        raise ProtocolError("upstream npm metadata must be a JSON object")
    versions = metadata.get("versions")
    if not isinstance(versions, dict):
        raise ProtocolError("upstream npm metadata has no versions object")
    if len(versions) > 10_000:
        raise ProtocolError("upstream npm metadata has too many versions")

    base = upstream_registry_url.rstrip("/") + "/"
    for version, info in versions.items():
        if not isinstance(info, dict):
            continue
        dist = info.get("dist")
        if not isinstance(dist, dict):
            continue
        tarball = dist.get("tarball")
        if not isinstance(tarball, str) or not tarball:
            continue
        try:
            absolute = urljoin(base, tarball)
            parsed = urlsplit(absolute)
        except ValueError:
            continue
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            continue
        if parsed.username is not None or parsed.password is not None:
            continue
        filename_raw = unquote(parsed.path.rsplit("/", 1)[-1])
        try:
            filename = safe_filename(filename_raw)
            validated_version = validate_version(version)
        except (ValueError, ProtocolError):
            continue
        expected: list[ExpectedHash] = []
        integrity = dist.get("integrity")
        if isinstance(integrity, str):
            try:
                expected.extend(parse_sri(integrity, source="npm-integrity"))
            except ValueError:
                pass
        shasum = dist.get("shasum")
        if isinstance(shasum, str) and re.fullmatch(r"[0-9a-fA-F]{40}", shasum.strip()):
            try:
                expected.append(parse_hex_hash(shasum, "sha1", source="npm-shasum"))
            except ValueError:
                pass
        payload = {
            "v": 1,
            "kind": "npm_tarball",
            "url": _strip_fragment(absolute),
            "filename": filename,
            "package": project,
            "version": validated_version,
            "expected": _expected_to_payload(expected),
            "source_verified": bool(source_verified),
        }
        token = signer.sign(payload)
        dist["tarball"] = (
            f"{public_base_url}/npm/{quote(project, safe='@')}/-/"
            f"{quote(filename, safe='')}?token={quote(token, safe='')}"
        )
    return json.dumps(metadata, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
