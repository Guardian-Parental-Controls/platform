"""Private, stable session-key storage shared safely by server workers."""

import fcntl
import os
import stat


def load_or_create_session_key(instance_path: str) -> bytes:
    os.makedirs(instance_path, mode=0o700, exist_ok=True)
    directory_fd = os.open(instance_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if os.fstat(directory_fd).st_uid != os.geteuid():
            raise RuntimeError('The instance directory must be owned by the server user')
        os.fchmod(directory_fd, 0o700)
        key_fd = os.open(
            'secret.key',
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
            dir_fd=directory_fd,
        )
        with os.fdopen(key_fd, 'r+b') as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
                raise RuntimeError('The session key must be a private regular file')
            os.fchmod(handle.fileno(), 0o600)
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            key = handle.read()
            if not key:
                key = os.urandom(32)
                handle.write(key)
                handle.flush()
                os.fsync(handle.fileno())
            if len(key) != 32:
                raise RuntimeError('The session key file must contain exactly 32 bytes')
            return key
    finally:
        os.close(directory_fd)
