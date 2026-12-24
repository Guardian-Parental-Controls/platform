"""POSIX ACL synchronization for identity-mapped workspace bind mounts.

Rootless idmapped mounts are not available on the supported Linux hosts
(unprivileged ``mount_setattr`` with an ID map fails and Podman documents the
``idmap`` volume option as rootful-only).  When a workspace container process
runs with a subordinate host UID/GID, the supervisor therefore grants that
subordinate UID and the supervisor UID explicit named-user ACL access on the
workspace ``project`` and ``env`` directories (plus default ACLs for new
entries).  Both owners can keep using the bind mounts without sharing the same
host UID.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

DEFAULT_SETFACL_PATH = '/usr/bin/setfacl'
MAX_IDS = 2 ** 32
MAX_PATHS_PER_CALL = 100


class MountAclError(RuntimeError):
    """Raised when workspace mount ACLs cannot be applied or verified."""


def _validated_id(value, field):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < MAX_IDS:
        raise MountAclError(f'{field} must be a non-negative 32-bit ID.')
    return value


def mount_acl_specs(*, workspace_uid, supervisor_uid):
    """Return ``(directory_spec, file_spec)`` setfacl ``-m`` fragments."""

    workspace_uid = _validated_id(workspace_uid, 'workspace_uid')
    supervisor_uid = _validated_id(supervisor_uid, 'supervisor_uid')
    if workspace_uid == supervisor_uid:
        raise MountAclError('Workspace and supervisor UIDs must differ for ACL isolation.')
    entries = [f'u:{workspace_uid}:rwX', f'u:{supervisor_uid}:rwX']
    # Ensure the ACL mask permits the named-user entries.  The mask is the
    # upper bound for ACL group-class entries, not for the file owner.
    directory_entries = [
        *entries,
        'm::rwX',
        *(f'd:{item}' for item in entries),
        'd:m::rwX',
    ]
    file_entries = [*entries, 'm::rwX']
    return ','.join(directory_entries), ','.join(file_entries)


def _run_setfacl(setfacl_path, spec, paths):
    try:
        result = subprocess.run(
            [setfacl_path, '-n', '-m', spec, *paths],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise MountAclError(f'Could not run setfacl: {exc}') from exc
    if result.returncode != 0:
        lines = (result.stderr or result.stdout or '').strip().splitlines()
        detail = lines[-1][:300] if lines else 'no error detail'
        raise MountAclError(f'setfacl failed: {detail}')


def _flush_batches(setfacl_path, spec, paths):
    for index in range(0, len(paths), MAX_PATHS_PER_CALL):
        _run_setfacl(setfacl_path, spec, paths[index:index + MAX_PATHS_PER_CALL])


def sync_mount_acls(
    roots,
    *,
    workspace_uid,
    supervisor_uid,
    setfacl_path=DEFAULT_SETFACL_PATH,
):
    """Apply and verify ACLs on workspace bind-mount roots recursively.

    Only real directories and regular files owned by the supervisor UID are
    modified.  Symlinks are never followed.  Entries already owned by the
    mapped workspace UID range are checked for supervisor readability/writability
    rather than modified (the supervisor is not their owner).
    """

    workspace_uid = _validated_id(workspace_uid, 'workspace_uid')
    supervisor_uid = _validated_id(supervisor_uid, 'supervisor_uid')
    if workspace_uid == supervisor_uid:
        raise MountAclError('Workspace and supervisor UIDs must differ for ACL isolation.')
    if not isinstance(setfacl_path, str) or not os.path.isabs(setfacl_path):
        raise MountAclError('setfacl path must be absolute.')
    if not os.path.isfile(setfacl_path) or not os.access(setfacl_path, os.X_OK):
        raise MountAclError(f'setfacl executable is unavailable: {setfacl_path}')
    directory_spec, file_spec = mount_acl_specs(
        workspace_uid=workspace_uid, supervisor_uid=supervisor_uid,
    )

    root_list = [Path(item) for item in roots]
    if not root_list:
        raise MountAclError('At least one workspace mount root is required.')

    directories = []
    files = []
    for root in root_list:
        try:
            root_info = root.lstat()
        except OSError as exc:
            raise MountAclError(f'Could not inspect workspace mount root {root}: {exc}') from exc
        if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
            raise MountAclError(f'Workspace mount root must be a real directory: {root}')
        if root_info.st_uid != supervisor_uid:
            raise MountAclError(
                f'Workspace mount root must be owned by the supervisor UID: {root}'
            )
        directories.append(root)
        for current, subdirs, names in os.walk(root, followlinks=False):
            current_path = Path(current)
            kept_dirs = []
            for name in sorted(subdirs):
                path = current_path / name
                try:
                    info = path.lstat()
                except OSError as exc:
                    raise MountAclError(f'Could not inspect workspace path {path}: {exc}') from exc
                if stat.S_ISLNK(info.st_mode):
                    continue
                if not stat.S_ISDIR(info.st_mode):
                    continue
                if info.st_uid == supervisor_uid:
                    directories.append(path)
                elif info.st_uid == workspace_uid:
                    # Created inside the workspace container; inherited default
                    # ACLs should already grant the supervisor access.
                    if not os.access(path, os.R_OK | os.W_OK | os.X_OK):
                        raise MountAclError(
                            f'Workspace directory is not accessible to the supervisor: {path}'
                        )
                else:
                    raise MountAclError(
                        f'Workspace directory has an unexpected owner UID {info.st_uid}: {path}'
                    )
                kept_dirs.append(name)
            subdirs[:] = kept_dirs
            for name in sorted(names):
                path = current_path / name
                try:
                    info = path.lstat()
                except OSError as exc:
                    raise MountAclError(f'Could not inspect workspace path {path}: {exc}') from exc
                if stat.S_ISLNK(info.st_mode):
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
                if info.st_uid == supervisor_uid:
                    files.append(path)
                elif info.st_uid == workspace_uid:
                    if not os.access(path, os.R_OK):
                        raise MountAclError(
                            f'Workspace file is not readable by the supervisor: {path}'
                        )
                else:
                    raise MountAclError(
                        f'Workspace file has an unexpected owner UID {info.st_uid}: {path}'
                    )

    _flush_batches(setfacl_path, directory_spec, [os.fspath(item) for item in directories])
    _flush_batches(setfacl_path, file_spec, [os.fspath(item) for item in files])
    return {
        'directories': len(directories),
        'files': len(files),
        'workspace_uid': workspace_uid,
        'supervisor_uid': supervisor_uid,
    }
