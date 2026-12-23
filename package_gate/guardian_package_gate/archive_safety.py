"""Safe archive inspection that never extracts to the filesystem.

Only archive metadata (central-directory entries for zip, tar headers for tar)
is parsed, and parsing stops at explicit entry-count and uncompressed-size
limits. Suspicious member names (absolute paths, parent traversal, links or
device nodes) are reported for adapters; nothing is written to disk.
"""

from __future__ import annotations

import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .errors import ArchiveLimitError

ARCHIVE_SUFFIXES = (".whl", ".zip", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")


@dataclass(frozen=True)
class ArchiveSummary:
    kind: str
    entries: int
    total_uncompressed: int
    suspicious_paths: tuple[str, ...] = field(default_factory=tuple)
    has_links: bool = False


def _suspicious_name(name: str) -> bool:
    if not name or "\x00" in name or "\\" in name:
        return True
    if name.startswith("/"):
        return True
    # Windows drive-like names.
    if len(name) >= 2 and name[1] == ":":
        return True
    parts = PurePosixPath(name).parts
    return any(part == ".." for part in parts)


def is_archive_filename(filename: str) -> bool:
    lowered = filename.lower()
    return any(lowered.endswith(suffix) for suffix in ARCHIVE_SUFFIXES)


def inspect_archive(
    path: Path,
    filename: str,
    *,
    max_entries: int,
    max_uncompressed_bytes: int,
) -> ArchiveSummary:
    """Inspect a zip/tar archive with hard limits; never extract."""

    lowered = filename.lower()
    suspicious: list[str] = []
    has_links = False

    if lowered.endswith(".zip") or lowered.endswith(".whl"):
        try:
            with zipfile.ZipFile(path) as archive:
                infos = archive.infolist()
                if len(infos) > max_entries:
                    raise ArchiveLimitError("archive contains too many entries")
                total = 0
                for info in infos:
                    total += max(0, int(info.file_size))
                    if total > max_uncompressed_bytes:
                        raise ArchiveLimitError("archive expands beyond the configured size limit")
                    if info.filename and _suspicious_name(info.filename):
                        suspicious.append(info.filename)
                    # Zip symlinks are encoded in external attributes.
                    mode = (info.external_attr >> 16) & 0o170000
                    if mode == 0o120000:
                        has_links = True
                return ArchiveSummary(
                    kind="zip",
                    entries=len(infos),
                    total_uncompressed=total,
                    suspicious_paths=tuple(suspicious[:100]),
                    has_links=has_links,
                )
        except (zipfile.BadZipFile, OSError, ValueError) as exc:
            raise ArchiveLimitError("archive could not be parsed safely as zip") from exc

    if is_archive_filename(lowered):
        try:
            with tarfile.open(path, mode="r:*") as archive:
                entries = 0
                total = 0
                for member in archive:
                    entries += 1
                    if entries > max_entries:
                        raise ArchiveLimitError("archive contains too many entries")
                    if member.isfile():
                        total += max(0, int(member.size))
                        if total > max_uncompressed_bytes:
                            raise ArchiveLimitError(
                                "archive expands beyond the configured size limit"
                            )
                    if member.issym() or member.islnk():
                        has_links = True
                    if member.ischr() or member.isblk() or member.isfifo():
                        has_links = True
                    if _suspicious_name(member.name):
                        suspicious.append(member.name)
                return ArchiveSummary(
                    kind="tar",
                    entries=entries,
                    total_uncompressed=total,
                    suspicious_paths=tuple(suspicious[:100]),
                    has_links=has_links,
                )
        except ArchiveLimitError:
            raise
        except (tarfile.TarError, OSError, ValueError, EOFError) as exc:
            raise ArchiveLimitError("archive could not be parsed safely as tar") from exc

    raise ArchiveLimitError("not an archive format")
