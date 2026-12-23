"""Viewer configuration and token loading."""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .errors import ViewerConfigError

WORKSPACE_PATTERN = re.compile(r'^ws_[A-Za-z0-9_-]{4,48}$')
TOKEN_PREFIX = 'gws_sup_'
ALLOWED_BINDS = {'127.0.0.1', '::1'}


def _server_url(value):
    if not isinstance(value, str) or not value.strip():
        raise ViewerConfigError('Supervisor server URL is required.')
    parsed = urlsplit(value.strip())
    if parsed.scheme not in {'http', 'https'} or not parsed.hostname:
        raise ViewerConfigError('Supervisor server URL must be an http:// or https:// URL.')
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ViewerConfigError('Supervisor server URL must not include credentials, query or fragment.')
    if parsed.scheme == 'http' and parsed.hostname not in {'127.0.0.1', 'localhost', '::1'}:
        raise ViewerConfigError('Plain http is only allowed for a loopback supervisor URL.')
    return value.strip().rstrip('/')


def load_supervisor_token(token_file):
    path = Path(token_file)
    try:
        info = path.lstat()
    except OSError as exc:
        raise ViewerConfigError(f'Cannot read supervisor token file: {exc.strerror or exc}.') from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ViewerConfigError('Supervisor token file must be a regular file.')
    if info.st_mode & 0o077:
        raise ViewerConfigError('Supervisor token file must not be readable by group or others (use chmod 600).')
    try:
        token = path.read_text(encoding='utf-8').strip()
    except OSError as exc:
        raise ViewerConfigError(f'Cannot read supervisor token file: {exc.strerror or exc}.') from exc
    if not token.startswith(TOKEN_PREFIX) or len(token) <= len(TOKEN_PREFIX):
        raise ViewerConfigError('Supervisor token file does not contain a workspace supervisor token.')
    if any(ch.isspace() for ch in token):
        raise ViewerConfigError('Supervisor token file contains invalid whitespace.')
    return token


@dataclass(frozen=True)
class ViewerConfig:
    supervisor_url: str
    workspace_public_id: str
    supervisor_token: str
    bind: str = '127.0.0.1'
    port: int = 5180
    timeout: float = 15.0

    def __post_init__(self):
        object.__setattr__(self, 'supervisor_url', _server_url(self.supervisor_url))
        if not isinstance(self.workspace_public_id, str) or not WORKSPACE_PATTERN.match(self.workspace_public_id):
            raise ViewerConfigError('Workspace id must look like ws_... .')
        if not isinstance(self.supervisor_token, str) or not self.supervisor_token.startswith(TOKEN_PREFIX):
            raise ViewerConfigError('A workspace supervisor token is required.')
        if any(ch.isspace() for ch in self.supervisor_token):
            raise ViewerConfigError('Supervisor token contains invalid whitespace.')
        if self.bind not in ALLOWED_BINDS:
            raise ViewerConfigError('Viewer must bind to a loopback address (127.0.0.1 or ::1).')
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not (0 <= self.port <= 65535):
            raise ViewerConfigError('Viewer port must be between 0 and 65535.')
        if not isinstance(self.timeout, (int, float)) or isinstance(self.timeout, bool) or not (1 <= self.timeout <= 120):
            raise ViewerConfigError('Viewer upstream timeout must be between 1 and 120 seconds.')

    @classmethod
    def from_values(cls, *, supervisor_url, workspace, token_file, bind='127.0.0.1', port=5180, timeout=15.0):
        return cls(
            supervisor_url=supervisor_url,
            workspace_public_id=workspace,
            supervisor_token=load_supervisor_token(token_file),
            bind=bind,
            port=port,
            timeout=timeout,
        )
