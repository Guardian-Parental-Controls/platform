"""Safe local project snapshots outside the workspace directory.

Snapshots are gzip tar archives in the supervisor state directory. The source
walk never follows symlinks and files are opened with O_NOFOLLOW. Restore only
accepts regular files and directories, rejects path traversal, and limits size
and file counts before atomically replacing the project directory.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import stat
import tarfile
import tempfile
from pathlib import Path

from .errors import SupervisorError
from .security import PUBLIC_ID_PATTERN, isoformat_z, utc_now

MAX_FILES = 5000
MAX_RESTORE_BYTES = 51200 * 1024 * 1024
MAX_RESTORE_FILES = 5000


class SnapshotError(SupervisorError):
    """Snapshot creation or restore failed."""


class _HashingWriter:
    def __init__(self, raw):
        self.raw = raw
        self.hash = hashlib.sha256()
        self.written = 0

    def write(self, data):
        chunk = bytes(data)
        self.hash.update(chunk)
        self.written += len(chunk)
        return self.raw.write(chunk)

    def flush(self):
        self.raw.flush()

    def tell(self):
        return self.raw.tell()

    def close(self):
        pass

    @property
    def hexdigest(self):
        return self.hash.hexdigest()


class SnapshotStore:
    def __init__(self, state_dir):
        self.root = Path(state_dir) / 'snapshots'

    def _ensure_root(self):
        if self.root.is_symlink():
            raise SnapshotError('Snapshot directory must not be a symlink.')
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not self.root.is_dir():
            raise SnapshotError('Snapshot path must be a directory.')

    def _snapshot_path(self, public_id, filename):
        if not isinstance(public_id, str) or not PUBLIC_ID_PATTERN.match(public_id):
            raise SnapshotError('Invalid workspace id for snapshot.')
        if '/' in filename or '\\' in filename or filename in {'.', '..'}:
            raise SnapshotError('Invalid snapshot filename.')
        path = self.root / public_id / filename
        return path

    def create(self, public_id, project_dir, *, max_bytes, keep=3):
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            raise SnapshotError('Snapshot byte limit is invalid.')
        self._ensure_root()
        project = Path(project_dir)
        if project.is_symlink() or not project.is_dir():
            raise SnapshotError('Project directory is missing or is a symlink.')
        workspace_snaps = self.root / public_id
        if workspace_snaps.is_symlink():
            raise SnapshotError('Workspace snapshot directory must not be a symlink.')
        workspace_snaps.mkdir(parents=True, exist_ok=True, mode=0o700)
        timestamp = utc_now().strftime('%Y%m%dT%H%M%S%fZ')
        filename = f'{timestamp}-{secrets.token_hex(3)}.tar.gz'
        final_path = self._snapshot_path(public_id, filename)
        fd, tmp_name = tempfile.mkstemp(prefix='.snapshot-', suffix='.tmp', dir=str(workspace_snaps))
        tmp_path = Path(tmp_name)
        files = 0
        total = 0
        try:
            os.chmod(tmp_path, 0o600)
            with os.fdopen(fd, 'wb') as raw:
                writer = _HashingWriter(raw)
                import gzip
                with gzip.GzipFile(filename='', mode='wb', fileobj=writer, mtime=0) as gz:
                    with tarfile.open(fileobj=gz, mode='w|', format=tarfile.PAX_FORMAT) as archive:
                        for current, dirs, names in os.walk(project, followlinks=False):
                            dirs[:] = sorted(
                                name for name in dirs
                                if not os.path.islink(os.path.join(current, name))
                            )
                            for name in sorted(names):
                                path = os.path.join(current, name)
                                try:
                                    info = os.lstat(path)
                                except OSError as exc:
                                    raise SnapshotError('Could not read a project file for snapshot.') from exc
                                if not stat.S_ISREG(info.st_mode):
                                    continue
                                files += 1
                                total += info.st_size
                                if files > MAX_FILES:
                                    raise SnapshotError('Project has too many files to snapshot safely.')
                                if total > max_bytes:
                                    raise SnapshotError('Project exceeds its snapshot size limit.')
                                relative = os.path.relpath(path, project).replace(os.sep, '/')
                                header = tarfile.TarInfo(relative)
                                header.size = info.st_size
                                header.mode = info.st_mode & 0o777
                                header.mtime = int(info.st_mtime)
                                header.uid = 0
                                header.gid = 0
                                header.uname = ''
                                header.gname = ''
                                try:
                                    file_fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
                                except OSError as exc:
                                    raise SnapshotError('A project file changed or is a symlink during snapshot.') from exc
                                with os.fdopen(file_fd, 'rb') as handle:
                                    archive.addfile(header, handle)
                        archive.close()
                    gz.flush()
                raw.flush()
                os.fsync(raw.fileno())
                digest = writer.hexdigest
                archive_size = writer.written
            os.replace(tmp_path, final_path)
        except Exception:
            try:
                tmp_path.unlink()
            except OSError:
                pass
            raise
        # Remove old snapshots while keeping the newest requested count.
        snapshots = sorted(
            workspace_snaps.glob('*.tar.gz'),
            key=lambda item: item.name,
        )
        for old in snapshots[:-max(1, int(keep))]:
            try:
                old.unlink()
            except OSError:
                pass
        return {
            'file': filename,
            'sha256': digest,
            'bytes': archive_size,
            'source_bytes': total,
            'files': files,
            'created_at': isoformat_z(utc_now()),
        }

    def latest(self, public_id):
        if not isinstance(public_id, str) or not PUBLIC_ID_PATTERN.match(public_id):
            raise SnapshotError('Invalid workspace id for snapshot.')
        directory = self.root / public_id
        if not directory.is_dir() or directory.is_symlink():
            return None
        snapshots = sorted(directory.glob('*.tar.gz'), key=lambda item: item.name)
        return snapshots[-1] if snapshots else None

    def list(self, public_id):
        if not isinstance(public_id, str) or not PUBLIC_ID_PATTERN.match(public_id):
            raise SnapshotError('Invalid workspace id for snapshot.')
        if self.root.is_symlink():
            raise SnapshotError('Snapshot directory must not be a symlink.')
        directory = self.root / public_id
        if directory.is_symlink():
            raise SnapshotError('Workspace snapshot directory must not be a symlink.')
        if not directory.is_dir():
            return []
        snapshots = []
        for item in sorted(directory.glob('*.tar.gz'), key=lambda entry: entry.name):
            if item.is_symlink():
                continue
            try:
                info = item.lstat()
            except OSError:
                continue
            if stat.S_ISREG(info.st_mode):
                snapshots.append(item)
        return snapshots

    def find(self, public_id, file_name):
        if not isinstance(file_name, str) or not file_name:
            raise SnapshotError('Invalid snapshot filename.')
        if (
            '/' in file_name
            or '\\' in file_name
            or file_name in {'.', '..'}
            or '\x00' in file_name
            or Path(file_name).name != file_name
        ):
            raise SnapshotError('Invalid snapshot filename.')
        if self.root.is_symlink():
            raise SnapshotError('Snapshot directory must not be a symlink.')
        path = self._snapshot_path(public_id, file_name)
        directory = self.root / public_id
        if directory.is_symlink():
            raise SnapshotError('Workspace snapshot directory must not be a symlink.')
        if not directory.is_dir():
            raise SnapshotError('Snapshot file is missing.')
        try:
            info = path.lstat()
        except OSError as exc:
            raise SnapshotError('Snapshot file is missing.') from exc
        if not stat.S_ISREG(info.st_mode):
            raise SnapshotError('Snapshot file must be a regular file.')
        if path.is_symlink():
            raise SnapshotError('Snapshot file must not be a symlink.')
        if path.resolve().parent != directory.resolve():
            raise SnapshotError('Snapshot path is outside the workspace snapshot store.')
        return path

    def restore(self, public_id, workspace_dir, snapshot_path=None):
        """Replace project directory atomically from a validated snapshot."""
        workspace_dir = Path(workspace_dir)
        if workspace_dir.is_symlink() or not workspace_dir.is_dir():
            raise SnapshotError('Workspace directory is missing or is a symlink.')
        if snapshot_path is None:
            snapshot_path = self.latest(public_id)
        if snapshot_path is None:
            raise SnapshotError('No project snapshot is available to restore.')
        snapshot_path = Path(snapshot_path)
        if snapshot_path.is_symlink() or not snapshot_path.is_file():
            raise SnapshotError('Snapshot file is missing or is a symlink.')
        # Snapshot must live under this workspace's snapshot directory.
        if snapshot_path.resolve().parent != (self.root / public_id).resolve():
            raise SnapshotError('Snapshot path is outside the workspace snapshot store.')
        project = workspace_dir / 'project'
        if project.is_symlink():
            raise SnapshotError('Project directory must not be a symlink.')
        temp_dir = Path(tempfile.mkdtemp(prefix='.restore-', dir=str(workspace_dir)))
        backup = workspace_dir / f'.project-old-{secrets.token_hex(4)}'
        try:
            count = 0
            total = 0
            with tarfile.open(snapshot_path, 'r:gz') as archive:
                for member in archive:
                    name = member.name
                    if not name or name.startswith('/') or '\\' in name:
                        raise SnapshotError('Snapshot contains an unsafe path.')
                    parts = [part for part in name.split('/') if part not in {'', '.'}]
                    if not parts or any(part == '..' for part in parts):
                        raise SnapshotError('Snapshot contains a path traversal entry.')
                    if not (member.isfile() or member.isdir()):
                        raise SnapshotError('Snapshot contains unsupported special files.')
                    destination = temp_dir.joinpath(*parts)
                    resolved_parent = destination.parent.resolve()
                    if temp_dir.resolve() not in (resolved_parent, *resolved_parent.parents):
                        raise SnapshotError('Snapshot entry escaped the restore directory.')
                    if member.isdir():
                        destination.mkdir(parents=True, exist_ok=True, mode=0o700)
                        continue
                    count += 1
                    total += member.size
                    if count > MAX_RESTORE_FILES or total > MAX_RESTORE_BYTES:
                        raise SnapshotError('Snapshot exceeds safe restore limits.')
                    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    source = archive.extractfile(member)
                    if source is None:
                        raise SnapshotError('Could not read a snapshot entry.')
                    mode = (member.mode & 0o777) | 0o600
                    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0), mode)
                    with os.fdopen(fd, 'wb') as handle, source:
                        remaining = member.size
                        while remaining > 0:
                            chunk = source.read(min(1024 * 1024, remaining))
                            if not chunk:
                                raise SnapshotError('Snapshot entry ended early.')
                            handle.write(chunk)
                            remaining -= len(chunk)
                        handle.flush()
                        os.fsync(handle.fileno())
            if project.exists():
                os.replace(project, backup)
            os.replace(temp_dir, project)
            if backup.exists():
                shutil.rmtree(backup)
            return {'files': count, 'bytes': total, 'snapshot': snapshot_path.name}
        except Exception:
            try:
                if temp_dir.exists():
                    shutil.rmtree(temp_dir)
            except OSError:
                pass
            if not project.exists() and backup.exists():
                try:
                    os.replace(backup, project)
                except OSError:
                    pass
            raise
