"""Structured errors for the transfer mediary."""

from __future__ import annotations


class TransferError(Exception):
    def __init__(self, message, *, code='transfer_error', status_code=400):
        super().__init__(message)
        self.message = str(message)
        self.code = code
        self.status_code = status_code

    def as_dict(self):
        return {'success': False, 'code': self.code, 'message': self.message}


class TransferConfigError(TransferError):
    def __init__(self, message):
        super().__init__(message, code='transfer_config_error', status_code=400)


class TransferValidationError(TransferError):
    def __init__(self, message, *, code='invalid_request'):
        super().__init__(message, code=code, status_code=400)


class TransferConflict(TransferError):
    def __init__(self, message, *, code='transfer_conflict'):
        super().__init__(message, code=code, status_code=409)


class TransferGateError(TransferError):
    def __init__(self, message, *, code='review_gate_unavailable', status_code=502):
        super().__init__(message, code=code, status_code=status_code)


class TransferNotFound(TransferError):
    def __init__(self, message):
        super().__init__(message, code='not_found', status_code=404)
