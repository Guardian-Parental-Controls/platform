"""Errors for the Guardian child viewer."""

from __future__ import annotations


class ViewerError(Exception):
    def __init__(self, message, *, code='viewer_error', status_code=400):
        super().__init__(message)
        self.message = str(message)
        self.code = code
        self.status_code = status_code


class ViewerConfigError(ViewerError):
    def __init__(self, message):
        super().__init__(message, code='viewer_config_error', status_code=400)


class ViewerApiError(ViewerError):
    def __init__(self, message, *, status=0, code=None):
        self.status = status
        self.upstream_code = code
        status_code = status if 400 <= status < 500 else 502
        super().__init__(message, code=code or 'viewer_upstream_error', status_code=status_code)
