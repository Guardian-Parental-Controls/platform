"""Content-addressed artifact cache with bounded LRU eviction."""

from __future__ import annotations

import os
import shutil
import threading
from pathlib import Path

from .errors import CacheCapacityError
from .storage import Storage
from .util import validate_digest


class ContentCache:
    def __init__(self, root: Path, storage: Storage, max_bytes: int):
        self.root = Path(root)
        self.storage = storage
        self.max_bytes = int(max_bytes)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.RLock()

    def object_path(self, digest: str) -> Path:
        digest = validate_digest(digest)
        path = self.root / "objects" / "sha256" / digest[:2] / digest
        resolved_root = self.root.resolve()
        resolved_parent = path.parent.resolve()
        if not str(resolved_parent).startswith(str(resolved_root) + os.sep) and resolved_parent != resolved_root:
            raise ValueError("cache path escaped cache root")
        return path

    def has_object(self, digest: str) -> bool:
        try:
            path = self.object_path(digest)
        except (ValueError, OSError):
            return False
        if path.is_symlink() or not path.is_file():
            return False
        obj = self.storage.get_cache_object(digest)
        if obj is None:
            return False
        try:
            return path.stat().st_size == int(obj["size"])
        except OSError:
            return False

    def put(self, digest: str, quarantine_path: Path, size: int, hashes: dict[str, str]) -> Path:
        """Move a verified quarantine file into content-addressed storage."""

        digest = validate_digest(digest)
        if int(size) > self.max_bytes:
            raise CacheCapacityError("artifact is larger than the cache capacity limit")
        path = self.object_path(digest)
        with self._lock:
            if self.has_object(digest):
                try:
                    Path(quarantine_path).unlink(missing_ok=True)
                except OSError:
                    pass
                self.storage.touch_cache_object(digest)
                self.storage.upsert_cache_object(digest, int(size))
                for algorithm, value in hashes.items():
                    self.storage.add_cache_hash(algorithm, value, digest)
                return path
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if path.is_symlink():
                raise CacheCapacityError("refusing to use a symlink in the cache")
            if path.exists():
                path.unlink()
            try:
                os.replace(quarantine_path, path)
            except OSError:
                # Fall back to a bounded copy; never leave a partial cache object.
                tmp = path.with_name(path.name + ".tmp")
                try:
                    shutil.copyfile(quarantine_path, tmp)
                    os.chmod(tmp, 0o600)
                    os.replace(tmp, path)
                    Path(quarantine_path).unlink(missing_ok=True)
                except Exception:
                    tmp.unlink(missing_ok=True)
                    raise
            os.chmod(path, 0o600)
            self.storage.upsert_cache_object(digest, int(size))
            for algorithm, value in hashes.items():
                self.storage.add_cache_hash(algorithm, value, digest)
            self._evict_locked(protect=digest)
            return path

    def _evict_locked(self, *, protect: str | None = None) -> None:
        total = self.storage.total_cache_bytes()
        if total <= self.max_bytes:
            return
        for obj in self.storage.list_cache_objects():
            if total <= self.max_bytes:
                break
            digest = obj["digest"]
            if digest == protect:
                continue
            try:
                path = self.object_path(digest)
            except (ValueError, OSError):
                path = None
            if path is not None:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
            self.storage.delete_cache_object_rows(digest)
            total -= int(obj["size"])

    def purge(self, digest: str) -> None:
        """Remove an object from the served cache (used for malware verdicts)."""

        with self._lock:
            try:
                path = self.object_path(digest)
            except (ValueError, OSError):
                path = None
            if path is not None:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
            self.storage.delete_cache_object_rows(digest)

    def find_digest_for_hashes(self, expected_hashes) -> str | None:
        for item in expected_hashes:
            for digest in self.storage.find_digests_by_hash(item.algorithm, item.value_hex):
                if self.has_object(digest):
                    return digest
        return None

    def copy_to_quarantine(self, digest: str, quarantine_dir: Path) -> tuple[Path, int, dict[str, str]]:
        """Copy a cached object into quarantine after verifying its digest."""

        from .util import hash_file

        path = self.object_path(digest)
        if not self.has_object(digest):
            raise FileNotFoundError("cache object is missing")
        quarantine_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        dest = quarantine_dir / f"rescan-{digest[:16]}.part"
        counter = 0
        while dest.exists():
            counter += 1
            dest = quarantine_dir / f"rescan-{digest[:16]}-{counter}.part"
        shutil.copyfile(path, dest)
        os.chmod(dest, 0o600)
        hashes = hash_file(dest, ("sha256", "sha512", "sha1", "md5"))
        if hashes["sha256"] != digest:
            dest.unlink(missing_ok=True)
            raise ValueError("cached object digest mismatch")
        return dest, dest.stat().st_size, hashes

    def stats(self) -> dict:
        in_use = self.storage.total_cache_bytes()
        return {
            "objects": len(self.storage.list_cache_objects()),
            "bytes": in_use,
            "max_bytes": self.max_bytes,
        }
