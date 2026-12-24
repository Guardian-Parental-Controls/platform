"""Error types and exit codes for the Guardian guest image pipeline."""

from __future__ import annotations


class GuardianImagesError(Exception):
    """Base class for pipeline failures with a stable CLI exit code."""

    exit_code = 1

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code or self.__class__.__name__


class ConfigError(GuardianImagesError):
    """Invalid configuration, recipe, catalogue or key material."""

    exit_code = 2


class RecipeError(ConfigError):
    """A declarative image recipe failed strict validation."""


class SignatureError(ConfigError):
    """Signing key or signature verification failure."""


class CatalogueError(ConfigError):
    """Signed catalogue format or merge failure."""


class BuildError(GuardianImagesError):
    """Local rootless Podman build failure or invalid build request."""

    exit_code = 3


class BundleError(ConfigError):
    """Signed guest bundle format, provenance or archive validation failure."""


class StagingError(ConfigError):
    """Local verified package artifact store validation or staging failure."""
