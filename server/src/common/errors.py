"""Keep deliberate validation messages separate from internal exception details."""


class ValidationError(ValueError):
    """A validation failure whose message is safe to return to the caller."""

    def __init__(self, message: str):
        super().__init__(message)
        self.public_message = message


def public_error_message(error: Exception, fallback: str) -> str:
    if isinstance(error, ValidationError):
        return error.public_message
    return fallback
