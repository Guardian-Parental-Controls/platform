"""Local rootless Podman image builder seam with injectable runner.

The builder only invokes ``podman build`` with fixed hard-coded safety flags.
It never runs containers, never pushes, never exports to a registry, and never
uses a shell. Tests inject a fake runner or a fake podman executable.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, Sequence

from .errors import BuildError, ConfigError
from .fsutils import atomic_write_bytes
from .recipe import (
    Recipe,
    StagedPackages,
    context_digest,
    generate_build_context,
    parse_recipe,
)
from .sbom import generate_sbom_bytes

IMAGE_ID_PARSE_PATTERN = re.compile(r'^(?:sha256:)?([0-9a-f]{64})$')

FIXED_BUILD_FLAGS = (
    # Rootless `podman build` already runs inside a rootless user namespace.
    # `--userns=keep-id` is a container-run setting and is rejected by the
    # builder on current Podman releases (observed with Podman 6.2.1), so it
    # is intentionally not part of the fixed build flags.
    '--pull=never',
    '--network=none',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
)
CONTEXT_MOUNT_TARGET = '/run/guardian/context'


@dataclass(frozen=True)
class CommandResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str


class PodmanRunnerProtocol(Protocol):
    podman: str

    def ensure_rootless(self) -> None: ...

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        max_output_bytes: int | None = None,
    ) -> CommandResult: ...


class PodmanRunner:
    """Real subprocess runner: argv only, no shell, bounded time and output."""

    def __init__(
        self,
        podman: str = 'podman',
        *,
        timeout: float = 600.0,
        max_output_bytes: int = 1_000_000,
        geteuid=None,
    ) -> None:
        if not isinstance(podman, str) or not podman or '\x00' in podman:
            raise BuildError('Podman executable path must be a non-empty string.')
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            raise BuildError('Build timeout must be a positive number of seconds.')
        if not isinstance(max_output_bytes, int) or max_output_bytes <= 0:
            raise BuildError('Build output cap must be a positive integer.')
        self.podman = podman
        self.timeout = float(timeout)
        self.max_output_bytes = max_output_bytes
        self._geteuid = geteuid if geteuid is not None else os.geteuid

    def ensure_rootless(self) -> None:
        if self._geteuid() == 0:
            raise BuildError(
                'Refusing to run the image builder as root. Use rootless Podman as an unprivileged user (never sudo).',
            )
        if not self.podman:
            raise BuildError('Rootless Podman executable path is not configured.')

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        max_output_bytes: int | None = None,
    ) -> CommandResult:
        if not isinstance(argv, (list, tuple)) or not argv or not all(isinstance(arg, str) for arg in argv):
            raise BuildError('Podman command must be an explicit argv list of strings (no shell).')
        effective_timeout = self.timeout if timeout is None else float(timeout)
        cap = self.max_output_bytes if max_output_bytes is None else int(max_output_bytes)
        try:
            with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
                try:
                    completed = subprocess.run(
                        list(argv),
                        shell=False,
                        stdin=subprocess.DEVNULL,
                        stdout=stdout_file,
                        stderr=stderr_file,
                        timeout=effective_timeout,
                        check=False,
                    )
                except FileNotFoundError as exc:
                    raise BuildError(
                        f'Rootless Podman executable is not available: {argv[0]!r}. Install rootless Podman and check --podman.',
                    ) from exc
                except PermissionError as exc:
                    raise BuildError(f'Rootless Podman executable is not executable: {argv[0]!r}.') from exc
                except subprocess.TimeoutExpired as exc:
                    raise BuildError(
                        f'Podman command exceeded the {effective_timeout:.1f}s build time budget.',
                    ) from exc
                except OSError as exc:
                    raise BuildError(f'Could not execute Podman: {exc}') from exc
                stdout_size = stdout_file.tell()
                stderr_size = stderr_file.tell()
                if stdout_size + stderr_size > cap:
                    raise BuildError(
                        f'Podman output exceeded the {cap}-byte cap ({stdout_size + stderr_size} bytes).',
                    )
                stdout_file.seek(0)
                stderr_file.seek(0)
                stdout = stdout_file.read().decode('utf-8', errors='replace')
                stderr = stderr_file.read().decode('utf-8', errors='replace')
                return CommandResult(tuple(argv), completed.returncode, stdout, stderr)
        except BuildError:
            raise
        except OSError as exc:
            raise BuildError(f'Could not run Podman: {exc}') from exc


@dataclass(frozen=True)
class BuildResult:
    profile: str
    version: str
    image_ref: str
    image_id: str
    context_digest: str
    containerfile_sha256: str
    sbom_digest: str
    requires_vm: bool
    vm_only: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            'profile': self.profile,
            'version': self.version,
            'image_ref': self.image_ref,
            'image_id': self.image_id,
            'context_digest': self.context_digest,
            'containerfile_sha256': self.containerfile_sha256,
            'sbom_digest': self.sbom_digest,
            'requires_vm': self.requires_vm,
            'vm_only': self.vm_only,
        }


def build_command(
    podman: str,
    context_dir: str | os.PathLike[str],
    iid_file: str | os.PathLike[str],
    image_ref: str,
) -> list[str]:
    """Build the fixed argv for a local rootless image build."""
    context_path = os.fspath(context_dir)
    return [
        podman,
        'build',
        *FIXED_BUILD_FLAGS,
        '--volume',
        f'{context_path}:{CONTEXT_MOUNT_TARGET}:ro',
        '--tag',
        image_ref,
        '--iidfile',
        os.fspath(iid_file),
        '--file',
        os.path.join(context_path, 'Containerfile'),
        context_path,
    ]


def inspect_command(podman: str, image_ref: str) -> list[str]:
    return [podman, 'image', 'inspect', '--format', '{{.Id}}', image_ref]


def base_image_inspect_command(podman: str, base_image: str) -> list[str]:
    return [podman, 'image', 'inspect', '--format', '{{.Id}}', base_image]


def verify_preloaded_base_image(
    runner: PodmanRunnerProtocol,
    base_image: str,
    *,
    timeout: float,
    max_output_bytes: int,
) -> None:
    """Verify the digest-pinned base image is already present locally.

    The builder always runs ``podman build --pull=never``; operators preload
    the pinned base image outside the build (for example with a verified
    upstream mirror) before invoking the pipeline.
    """
    podman = getattr(runner, 'podman', None)
    if not isinstance(podman, str) or not podman:
        raise BuildError('Injected Podman runner must expose a podman executable name.')
    try:
        result = runner.run(
            base_image_inspect_command(podman, base_image),
            timeout=timeout,
            max_output_bytes=max_output_bytes,
        )
    except BuildError:
        raise
    except Exception as exc:  # pragma: no cover - defensive guard for injected runners
        raise BuildError(f'Podman runner failed unexpectedly during base-image preflight: {exc}') from exc
    if not all(hasattr(result, attr) for attr in ('returncode', 'stdout', 'stderr')):
        raise BuildError('Podman runner returned an invalid result object during base-image preflight.')
    if result.returncode != 0:
        detail = (str(result.stderr) or str(result.stdout) or '').strip()[:500]
        suffix = f': {detail}' if detail else ''
        raise BuildError(
            f'Pinned base image {base_image} is not preloaded in local Podman storage.'
            f' Preload it outside the build pipeline (--pull=never stays fixed){suffix}.',
        )
    inspected_id = parse_image_id(result.stdout)
    if inspected_id != base_image:
        raise BuildError(
            f'Pinned base image {base_image} preflight returned a different image id {inspected_id}; refusing to build.',
        )


def parse_image_id(raw: str) -> str:
    if not isinstance(raw, str):
        raise BuildError('Podman returned a non-string image id.')
    for line in raw.splitlines():
        candidate = line.strip()
        if not candidate:
            continue
        match = IMAGE_ID_PARSE_PATTERN.match(candidate)
        if not match:
            raise BuildError('Podman returned an invalid image id; expected sha256:<64 lowercase hex>.')
        return 'sha256:' + match.group(1)
    raise BuildError('Podman did not report an image id.')


def write_context_tree(context: dict[str, bytes], directory: str | os.PathLike[str], *, mode: int = 0o644) -> Path:
    target = Path(directory)
    if target.is_symlink():
        raise ConfigError('Build context directory must not be a symlink.')
    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    for relative, data in sorted(context.items()):
        destination = target / relative
        # Relative paths were already validated by recipe.generate_build_context.
        if Path(relative).is_absolute() or '..' in Path(relative).parts:
            raise ConfigError('Build context contains an unsafe relative path.')
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if destination.is_symlink() or destination.parent.is_symlink():
            raise ConfigError('Build context destination must not contain symlinks.')
        atomic_write_bytes(destination, data, mode=mode, label='Build context file')
    return target


class ImageBuilder:
    """Build a validated recipe with rootless Podman from a generated context."""

    def __init__(
        self,
        runner: PodmanRunnerProtocol | None = None,
        *,
        timeout: float = 600.0,
        max_output_bytes: int = 1_000_000,
        temp_root: str | os.PathLike[str] | None = None,
    ) -> None:
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            raise BuildError('Build timeout must be a positive number of seconds.')
        if not isinstance(max_output_bytes, int) or max_output_bytes <= 0:
            raise BuildError('Build output cap must be a positive integer.')
        self.timeout = float(timeout)
        self.max_output_bytes = max_output_bytes
        self.temp_root = Path(temp_root) if temp_root is not None else None
        self.runner = runner if runner is not None else PodmanRunner(
            timeout=self.timeout,
            max_output_bytes=self.max_output_bytes,
        )

    def _podman(self) -> str:
        podman = getattr(self.runner, 'podman', None)
        if not isinstance(podman, str) or not podman:
            raise BuildError('Injected Podman runner must expose a podman executable name.')
        return podman

    def _invoke(self, argv: Sequence[str], deadline: float) -> CommandResult:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BuildError(f'Image build exceeded the {self.timeout:.1f}s time budget.')
        try:
            result = self.runner.run(
                argv,
                timeout=remaining,
                max_output_bytes=self.max_output_bytes,
            )
        except BuildError:
            raise
        except Exception as exc:  # pragma: no cover - defensive guard for injected runners
            raise BuildError(f'Podman runner failed unexpectedly: {exc}') from exc
        if not isinstance(result, CommandResult) and not all(
            hasattr(result, attr) for attr in ('returncode', 'stdout', 'stderr')
        ):
            raise BuildError('Podman runner returned an invalid result object.')
        stdout = result.stdout if isinstance(result.stdout, str) else ''
        stderr = result.stderr if isinstance(result.stderr, str) else ''
        if len(stdout.encode('utf-8', errors='replace')) + len(stderr.encode('utf-8', errors='replace')) > self.max_output_bytes:
            raise BuildError(f'Podman output exceeded the {self.max_output_bytes}-byte cap.')
        return result

    def build(
        self,
        recipe: Recipe | dict[str, Any],
        *,
        output_dir: str | os.PathLike[str] | None = None,
        staged_packages: StagedPackages | None = None,
    ) -> BuildResult:
        validated = recipe if isinstance(recipe, Recipe) else parse_recipe(recipe)
        if validated.requires_vm or validated.vm_only:
            raise BuildError(
                'VM-only workspace profiles require a separate VM runtime; the rootless Podman image builder refuses them.',
            )
        if validated.desktop is not None and staged_packages is None:
            raise BuildError(
                'Desktop recipes require verified offline staged package inputs; use the build-desktop pipeline or pass staged_packages.',
            )
        self.runner.ensure_rootless()
        podman = self._podman()

        sbom, sbom_bytes, sbom_digest = generate_sbom_bytes(validated)
        context = generate_build_context(validated, staged_packages=staged_packages)
        ctx_digest = context_digest(context)
        containerfile = context['Containerfile']
        containerfile_sha256 = hashlib.sha256(containerfile).hexdigest()
        image_ref = f'localhost/guardian-workspace-{validated.profile}:{validated.version}'

        if self.temp_root is not None:
            self.temp_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        temp_root = Path(tempfile.mkdtemp(
            prefix='guardian-images-build-',
            dir=os.fspath(self.temp_root) if self.temp_root is not None else None,
        ))
        try:
            os.chmod(temp_root, 0o700)
            context_dir = temp_root / 'context'
            write_context_tree(context, context_dir)
            iid_path = temp_root / 'image.iid'
            deadline = time.monotonic() + self.timeout
            argv = build_command(podman, context_dir, iid_path, image_ref)
            result = self._invoke(argv, deadline)
            if result.returncode != 0:
                detail = (result.stderr or result.stdout or '').strip()
                if len(detail) > 1000:
                    detail = detail[:1000] + '...'
                suffix = f': {detail}' if detail else ''
                raise BuildError(f'Rootless Podman build failed with exit code {result.returncode}{suffix}.')

            raw_id: str | None = None
            if iid_path.is_symlink():
                raise BuildError('Podman iidfile must not be a symlink.')
            if iid_path.is_file():
                if iid_path.stat().st_size > 256:
                    raise BuildError('Podman iidfile is unexpectedly large.')
                raw_id = iid_path.read_text(encoding='utf-8')
            if raw_id is None:
                inspect_argv = inspect_command(podman, image_ref)
                inspect_result = self._invoke(inspect_argv, deadline)
                if inspect_result.returncode != 0:
                    detail = (inspect_result.stderr or inspect_result.stdout or '').strip()[:500]
                    raise BuildError(f'Could not inspect built image id: {detail or "no output"}.')
                raw_id = inspect_result.stdout
            image_id = parse_image_id(raw_id)

            build_result = BuildResult(
                profile=validated.profile,
                version=validated.version,
                image_ref=image_ref,
                image_id=image_id,
                context_digest=ctx_digest,
                containerfile_sha256=containerfile_sha256,
                sbom_digest=sbom_digest,
                requires_vm=validated.requires_vm,
                vm_only=validated.vm_only,
            )

            if output_dir is not None:
                self._write_artifacts(output_dir, build_result, context, sbom_bytes)
            return build_result
        finally:
            # Only the temporary context/iid working directory is removed.
            shutil.rmtree(temp_root, ignore_errors=True)

    def _write_artifacts(
        self,
        output_dir: str | os.PathLike[str],
        result: BuildResult,
        context: dict[str, bytes],
        sbom_bytes: bytes,
    ) -> None:
        out = Path(output_dir)
        if out.is_symlink():
            raise ConfigError('Output directory must not be a symlink.')
        if out.exists() and not out.is_dir():
            raise ConfigError('Output directory path is not a directory.')
        out.mkdir(parents=True, exist_ok=True, mode=0o700)
        write_context_tree(context, out / 'context')
        atomic_write_bytes(out / 'sbom.json', sbom_bytes, mode=0o600, label='SBOM file')
        result_bytes = (json.dumps(result.to_dict(), sort_keys=True, indent=2) + '\n').encode('utf-8')
        atomic_write_bytes(out / 'build-result.json', result_bytes, mode=0o600, label='Build result file')
