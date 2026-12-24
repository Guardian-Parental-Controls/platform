"""Filesystem layout, link checks and quota accounting for workspaces."""

from __future__ import annotations

import os
import shutil
import stat
from pathlib import Path

from .errors import BoundaryError, ConfigError, SupervisorError
from .security import PUBLIC_ID_PATTERN


def _is_linklike(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, 'is_junction', None)
    if callable(is_junction):
        try:
            return bool(is_junction())
        except OSError:
            return False
    return False


def _local_root(root) -> Path:
    if isinstance(root, Path):
        return root
    raise ConfigError('Workspace storage paths are only available on a local host path.')


class WorkspacePaths:
    def __init__(self, root):
        self.root = _local_root(root)

    def _ensure_root(self):
        root = self.root
        if _is_linklike(root):
            raise BoundaryError('The workspaces root must not be a symlink or junction.')
        root.mkdir(parents=True, exist_ok=True, mode=0o750)
        info = root.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise BoundaryError('The workspaces root must be a directory.')

    def _workspace_path(self, public_id):
        if not isinstance(public_id, str) or not PUBLIC_ID_PATTERN.match(public_id):
            raise BoundaryError('Invalid workspace id for filesystem access.')
        self._ensure_root()
        workspace_dir = self.root / public_id
        if _is_linklike(workspace_dir):
            raise BoundaryError('Workspace directory must not be a symlink or junction.')
        if not os.path.lexists(workspace_dir):
            workspace_dir.mkdir(mode=0o700)
        info = workspace_dir.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise BoundaryError('Workspace path must be a directory.')
        if workspace_dir.resolve().parent != self.root.resolve():
            raise BoundaryError('Workspace path escaped the workspaces root.')
        return workspace_dir

    def workspace_dir(self, public_id):
        return self._workspace_path(public_id)

    def workspace_exists(self, public_id):
        if not isinstance(public_id, str) or not PUBLIC_ID_PATTERN.match(public_id):
            raise BoundaryError('Invalid workspace id for filesystem access.')
        if _is_linklike(self.root):
            raise BoundaryError('The workspaces root must not be a symlink or junction.')
        if not self.root.exists():
            return False
        target = self.root / public_id
        if _is_linklike(target):
            raise BoundaryError('Workspace directory must not be a symlink or junction.')
        if not os.path.lexists(target):
            return False
        if not target.is_dir():
            raise BoundaryError('Workspace path must be a directory.')
        return True

    def _child_dir(self, public_id, name):
        workspace_dir = self._workspace_path(public_id)
        child = workspace_dir / name
        if _is_linklike(child):
            raise BoundaryError(f'Workspace {name} directory must not be a symlink or junction.')
        if not os.path.lexists(child):
            child.mkdir(mode=0o700)
        info = child.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise BoundaryError(f'Workspace {name} path must be a directory.')
        if child.resolve().parent != workspace_dir.resolve():
            raise BoundaryError(f'Workspace {name} directory escaped its workspace.')
        return child

    def layout(self, public_id):
        return {
            'workspace': self.workspace_dir(public_id),
            'project': self._child_dir(public_id, 'project'),
            'env': self._child_dir(public_id, 'env'),
        }

    def usage_bytes(self, public_id):
        workspace_dir = self._workspace_path(public_id)
        total = 0
        for current, dirs, files in os.walk(workspace_dir, followlinks=False):
            for name in list(dirs):
                path = Path(current) / name
                if _is_linklike(path):
                    dirs.remove(name)
                    try:
                        total += path.lstat().st_size
                    except OSError:
                        pass
            for name in files:
                path = Path(current) / name
                if _is_linklike(path):
                    # Do not follow links; count only the link entry itself.
                    try:
                        total += path.lstat().st_size
                    except OSError:
                        pass
                    continue
                try:
                    total += path.lstat().st_size
                except OSError:
                    pass
        return total

    def _remove_directory(self, public_id, name):
        workspace_dir = self._workspace_path(public_id)
        target = workspace_dir / name
        if _is_linklike(target):
            raise BoundaryError(f'Refusing to remove symlinked {name} directory.')
        if not os.path.lexists(target):
            return False
        info = target.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise BoundaryError(f'Refusing to remove non-directory {name} path.')
        if target.resolve().parent != workspace_dir.resolve():
            raise BoundaryError('Refusing to remove a path outside the workspace.')
        shutil.rmtree(target)
        return True

    def reset_tools(self, public_id):
        removed = self._remove_directory(public_id, 'env')
        self._child_dir(public_id, 'env')
        return removed

    def reset_clean(self, public_id):
        removed_project = self._remove_directory(public_id, 'project')
        removed_env = self._remove_directory(public_id, 'env')
        self._child_dir(public_id, 'project')
        self._child_dir(public_id, 'env')
        return removed_project or removed_env

    def delete_workspace(self, public_id):
        if not self.workspace_exists(public_id):
            return False
        workspace_dir = self._workspace_path(public_id)
        if _is_linklike(workspace_dir):
            raise BoundaryError('Refusing to remove a symlinked workspace directory.')
        if workspace_dir.resolve().parent != self.root.resolve():
            raise BoundaryError('Refusing to remove a path outside the workspaces root.')
        shutil.rmtree(workspace_dir)
        return True


def quota_bytes(policy):
    try:
        disk_mb = policy['quotas']['disk_mb']
    except (KeyError, TypeError) as exc:
        raise SupervisorError('Policy is missing the disk quota.') from exc
    if isinstance(disk_mb, bool) or not isinstance(disk_mb, int) or disk_mb < 512:
        raise SupervisorError('Policy disk quota is invalid.')
    return disk_mb * 1024 * 1024
