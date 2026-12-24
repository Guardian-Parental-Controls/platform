"""Public error types for the Guardian Workspaces control plane."""


class WorkspaceError(Exception):
    """A user-presentable workspace error with a stable code and status."""

    code = 'workspace_error'
    status_code = 400

    def __init__(self, message, *, code=None, status_code=None, details=None):
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code
        if status_code is not None:
            self.status_code = status_code
        self.details = details

    def as_dict(self):
        payload = {'success': False, 'code': self.code, 'message': self.message}
        if self.details is not None:
            payload['details'] = self.details
        return payload


class WorkspaceNotFound(WorkspaceError):
    code = 'not_found'
    status_code = 404


class WorkspaceForbidden(WorkspaceError):
    code = 'forbidden'
    status_code = 403


class WorkspaceConflict(WorkspaceError):
    code = 'conflict'
    status_code = 409


class WorkspaceValidationError(WorkspaceError):
    code = 'validation_error'
    status_code = 400


class PolicyBoundaryError(WorkspaceValidationError):
    code = 'isolation_boundary_fixed'


class WorkspaceAuthError(WorkspaceError):
    code = 'not_authenticated'
    status_code = 401
