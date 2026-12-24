"""Strict declarative guest image recipes and deterministic build contexts.

Recipes describe a curated rootless-container guest image. They are data only:
the generator never interpolates shell strings, never accepts host mounts,
devices, GPUs, USB passthrough, privileged mode, host networking or container
runtime sockets, and only emits a small allow-list of normalized instructions.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import ConfigError, RecipeError
from .fsutils import reject_path_traversal

PROFILE_DEFINITIONS: dict[str, dict[str, Any]] = {
    'starter': {
        'requires_vm': False,
        'vm_only': False,
        'runtime': 'rootless-podman',
        'description': 'Isolated Linux desktop with browser, editor and starter toolchains.',
    },
    'security-lab': {
        'requires_vm': True,
        'vm_only': True,
        'runtime': 'kvm-vm',
        'description': 'Separate VM profile for deliberately vulnerable practice targets.',
    },
}

CONTAINER_PROFILES = frozenset(name for name, meta in PROFILE_DEFINITIONS.items() if not meta['requires_vm'])
KNOWN_PROFILES = frozenset(PROFILE_DEFINITIONS)
KNOWN_RUNTIMES = frozenset({'rootless-podman', 'kvm-vm'})

SHA256_IMAGE_ID_PATTERN = re.compile(r'^sha256:[0-9a-f]{64}$')
SHA256_HEX_PATTERN = re.compile(r'^[0-9a-f]{64}$')
VERSION_PATTERN = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
PROFILE_PATTERN = re.compile(r'^[a-z][a-z0-9-]{0,31}$')
PACKAGE_NAME_PATTERN = re.compile(r'^[A-Za-z0-9@][A-Za-z0-9@._+/-]{0,127}$')
PACKAGE_VERSION_PATTERN = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,127}$')
TOOL_NAME_PATTERN = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+/-]{0,127}$')
LABEL_KEY_PATTERN = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$')
FILE_SEGMENT_PATTERN = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
ENTRYPOINT_ARG_PATTERN = re.compile(r'^[^\x00-\x1f\x7f]+$')

PACKAGE_MANAGERS = frozenset({'apt', 'dnf', 'apk', 'pip', 'npm'})
DISPLAY_SERVERS = frozenset({'x11', 'wayland'})
DESKTOP_SESSIONS: dict[str, dict[str, Any]] = {
    'xfce': {
        'display_servers': frozenset({'x11'}),
        'session_command': ('/usr/bin/startxfce4',),
    },
    'lxqt': {
        'display_servers': frozenset({'x11'}),
        'session_command': ('/usr/bin/startlxqt',),
    },
    'openbox': {
        'display_servers': frozenset({'x11'}),
        'session_command': ('/usr/bin/openbox-session',),
    },
    'sway': {
        'display_servers': frozenset({'wayland'}),
        'session_command': ('/usr/bin/sway',),
    },
}
DESKTOP_FIELDS = frozenset({'session', 'display_server', 'rfb', 'rfb_package', 'session_command'})
DESKTOP_RESERVED_LABEL_PREFIX = 'org.guardian.desktop.'
PACKAGE_PAYLOAD_ROOT = '/run/guardian/packages'
MAX_RECIPE_BYTES = 1_000_000
MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_FILE_BYTES = 4_000_000
MAX_PACKAGES = 256
MAX_TOOLS = 128
MAX_BUILD_STEPS = 64
MAX_FILES = 128
MAX_LABELS = 64
MAX_ENTRYPOINT_ARGS = 32

TOP_LEVEL_FIELDS = frozenset({
    'profile',
    'version',
    'base_image',
    'packages',
    'tools',
    'entrypoint',
    'labels',
    'build',
    'files',
    'desktop',
    'requires_vm',
    'vm_only',
    'runtime',
})

FORBIDDEN_TOP_LEVEL_FIELDS = frozenset({
    'host_mounts',
    'mounts',
    'bind_mounts',
    'devices',
    'device',
    'gpu',
    'gpus',
    'usb',
    'privileged',
    'cap_add',
    'capabilities',
    'host_network',
    'hostNetwork',
    'network_mode',
    'network',
    'runtime_socket',
    'podman_socket',
    'docker_socket',
    'sockets',
    'socket',
    'volumes',
    'host_home',
    'host_devices',
    'nested_virtualization',
    'security_opt',
    'userns',
    'pid',
    'ipc',
})

PACKAGE_FIELDS = frozenset({'name', 'version', 'sha256', 'manager'})
TOOL_FIELDS = frozenset({'name', 'version'})
STEP_FIELDS = {
    'copy': frozenset({'op', 'src', 'dest'}),
    'run': frozenset({'op', 'kind', 'manager', 'packages'}),
}

UNPINNED_VERSION_WORDS = frozenset({'latest', 'any', 'current', 'stable', 'edge', 'nightly'})


def _is_hex_sha256(value: str) -> bool:
    return bool(SHA256_HEX_PATTERN.match(value))


def _require_string(value: Any, *, field_name: str, max_length: int = 256) -> str:
    if not isinstance(value, str) or not value:
        raise RecipeError(f'Recipe field {field_name} must be a non-empty string.')
    if len(value) > max_length:
        raise RecipeError(f'Recipe field {field_name} exceeds {max_length} characters.')
    if '\x00' in value:
        raise RecipeError(f'Recipe field {field_name} contains a NUL byte.')
    return value


def _require_bool(value: Any, *, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise RecipeError(f'Recipe field {field_name} must be a boolean.')
    return value


def _validate_profile_fields(raw: dict[str, Any]) -> tuple[str, bool, bool, str]:
    profile = raw.get('profile')
    if not isinstance(profile, str) or not PROFILE_PATTERN.match(profile):
        raise RecipeError('Recipe profile must be a lowercase profile key such as starter.')
    if profile not in PROFILE_DEFINITIONS:
        raise RecipeError(f'Unknown workspace profile {profile!r}; supported profiles are starter and security-lab.')
    definition = PROFILE_DEFINITIONS[profile]
    requires_vm = _require_bool(raw.get('requires_vm', False), field_name='requires_vm')
    vm_only = _require_bool(raw.get('vm_only', False), field_name='vm_only')

    if definition['requires_vm']:
        if not (requires_vm and vm_only):
            raise RecipeError(
                'VM-requiring profile security-lab is refused unless the recipe explicitly sets vm_only=true and requires_vm=true.',
            )
        runtime = raw.get('runtime', 'kvm-vm')
        if not isinstance(runtime, str) or runtime not in KNOWN_RUNTIMES:
            raise RecipeError('Recipe runtime must be kvm-vm for an explicit VM-only recipe.')
        if runtime != 'kvm-vm':
            raise RecipeError('An explicit VM-only recipe must use runtime kvm-vm and is not built by rootless Podman.')
    else:
        if requires_vm or vm_only:
            raise RecipeError('Container profiles cannot set requires_vm or vm_only.')
        runtime = raw.get('runtime', 'rootless-podman')
        if not isinstance(runtime, str) or runtime not in KNOWN_RUNTIMES:
            raise RecipeError('Recipe runtime must be rootless-podman.')
        if runtime != 'rootless-podman':
            raise RecipeError('Container recipes must use rootless-podman only.')
    return profile, requires_vm, vm_only, runtime


def _validate_base_image(value: Any) -> str:
    if not isinstance(value, str) or not SHA256_IMAGE_ID_PATTERN.match(value):
        raise RecipeError('Recipe base_image must be pinned by digest as sha256:<64 lowercase hex>; tags and unpinned references are refused.')
    return value


def _validate_package(raw: Any, index: int) -> dict[str, str]:
    if not isinstance(raw, dict):
        raise RecipeError(f'packages[{index}] must be an object with name, version and sha256.')
    unknown = set(raw) - PACKAGE_FIELDS
    if unknown:
        raise RecipeError(f'packages[{index}] contains unknown fields: {", ".join(sorted(unknown))}.')
    name = _require_string(raw.get('name'), field_name=f'packages[{index}].name', max_length=128)
    if not PACKAGE_NAME_PATTERN.match(name) or '..' in name:
        raise RecipeError(f'packages[{index}].name {name!r} is not a safe package name.')
    version = _require_string(raw.get('version'), field_name=f'packages[{index}].version', max_length=128)
    if not PACKAGE_VERSION_PATTERN.match(version) or version.lower() in UNPINNED_VERSION_WORDS:
        raise RecipeError(f'packages[{index}].version {version!r} is not a pinned version.')
    sha256_value = _require_string(raw.get('sha256'), field_name=f'packages[{index}].sha256', max_length=80)
    if sha256_value.startswith('sha256:'):
        sha256_value = sha256_value[len('sha256:'):]
    if not _is_hex_sha256(sha256_value):
        raise RecipeError(f'packages[{index}].sha256 must be a 64-character lowercase hex digest.')
    manager = raw.get('manager', 'apt')
    if not isinstance(manager, str) or manager not in PACKAGE_MANAGERS:
        raise RecipeError(f'packages[{index}].manager must be one of: {", ".join(sorted(PACKAGE_MANAGERS))}.')
    return {'name': name, 'version': version, 'sha256': sha256_value, 'manager': manager}


def _validate_packages(raw: Any) -> list[dict[str, str]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise RecipeError('Recipe packages must be a list.')
    if len(raw) > MAX_PACKAGES:
        raise RecipeError(f'Recipe packages exceeds the {MAX_PACKAGES} package limit.')
    packages = []
    seen: set[tuple[str, str]] = set()
    for index, item in enumerate(raw):
        package = _validate_package(item, index)
        identity = (package['manager'], package['name'])
        if identity in seen:
            raise RecipeError(f'Duplicate package entry for {package["manager"]}:{package["name"]}.')
        seen.add(identity)
        packages.append(package)
    return packages


def _validate_tools(raw: Any) -> list[dict[str, str]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise RecipeError('Recipe tools metadata must be a list of names or {name, version} objects.')
    if len(raw) > MAX_TOOLS:
        raise RecipeError(f'Recipe tools metadata exceeds the {MAX_TOOLS} tool limit.')
    tools: list[dict[str, str]] = []
    seen: set[str] = set()
    for index, item in enumerate(raw):
        if isinstance(item, str):
            entry = {'name': item}
        elif isinstance(item, dict):
            unknown = set(item) - TOOL_FIELDS
            if unknown:
                raise RecipeError(f'tools[{index}] contains unknown fields: {", ".join(sorted(unknown))}.')
            if 'name' not in item:
                raise RecipeError(f'tools[{index}] requires a name.')
            entry = {'name': item['name']}
            if 'version' in item:
                entry['version'] = item['version']
        else:
            raise RecipeError(f'tools[{index}] must be a string or object.')
        name = _require_string(entry['name'], field_name=f'tools[{index}].name', max_length=128)
        if not TOOL_NAME_PATTERN.match(name):
            raise RecipeError(f'tools[{index}].name {name!r} is not a safe tool name.')
        if name in seen:
            raise RecipeError(f'Duplicate tool metadata entry for {name}.')
        seen.add(name)
        normalized = {'name': name}
        if 'version' in entry:
            version = _require_string(entry['version'], field_name=f'tools[{index}].version', max_length=128)
            if not PACKAGE_VERSION_PATTERN.match(version) or version.lower() in UNPINNED_VERSION_WORDS:
                raise RecipeError(f'tools[{index}].version {version!r} is not a pinned version.')
            normalized['version'] = version
        tools.append(normalized)
    tools.sort(key=lambda tool: tool['name'])
    return tools


def _validate_labels(raw: Any) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise RecipeError('Recipe labels must be a string-to-string object.')
    if len(raw) > MAX_LABELS:
        raise RecipeError(f'Recipe labels exceeds the {MAX_LABELS} label limit.')
    labels: dict[str, str] = {}
    for key in sorted(raw):
        value = raw[key]
        if not isinstance(key, str) or not LABEL_KEY_PATTERN.match(key):
            raise RecipeError(f'Label key {key!r} is not safe.')
        if key.startswith(DESKTOP_RESERVED_LABEL_PREFIX):
            raise RecipeError(
                f'Label key {key!r} is reserved for generated desktop metadata labels.',
            )
        if not isinstance(value, str) or len(value) > 256 or any(ch in value for ch in ('\x00', '\n', '\r')):
            raise RecipeError(f'Label {key!r} must be a short single-line string.')
        labels[key] = value
    return labels


def _validate_argv(raw: Any, *, field_name: str) -> list[str]:
    if not isinstance(raw, list) or not raw:
        raise RecipeError(f'{field_name} must be a non-empty JSON argv list of strings.')
    if len(raw) > MAX_ENTRYPOINT_ARGS:
        raise RecipeError(f'{field_name} exceeds the {MAX_ENTRYPOINT_ARGS} argument limit.')
    argv: list[str] = []
    for index, arg in enumerate(raw):
        if not isinstance(arg, str) or not arg or len(arg) > 256 or not ENTRYPOINT_ARG_PATTERN.match(arg):
            raise RecipeError(f'{field_name}[{index}] must be a short single-line string.')
        argv.append(arg)
    if not argv[0].startswith('/'):
        raise RecipeError(f'{field_name} must start with an absolute executable path.')
    return argv


def _validate_entrypoint(raw: Any) -> list[str]:
    if raw is None:
        return []
    return _validate_argv(raw, field_name='entrypoint')


def _validate_desktop(raw: Any, packages: list[dict[str, str]]) -> dict[str, Any] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise RecipeError('Recipe desktop metadata must be a JSON object.')
    unknown = set(raw) - DESKTOP_FIELDS
    if unknown:
        raise RecipeError(
            'Recipe desktop metadata contains unknown or disallowed fields: '
            + ', '.join(sorted(unknown))
            + '.',
        )
    session = raw.get('session')
    if not isinstance(session, str) or session not in DESKTOP_SESSIONS:
        raise RecipeError(
            'desktop.session must be one of: ' + ', '.join(sorted(DESKTOP_SESSIONS)) + '.',
        )
    display_server = raw.get('display_server')
    if not isinstance(display_server, str) or display_server not in DISPLAY_SERVERS:
        raise RecipeError('desktop.display_server must be x11 or wayland.')
    session_meta = DESKTOP_SESSIONS[session]
    if display_server not in session_meta['display_servers']:
        allowed = ', '.join(sorted(session_meta['display_servers']))
        raise RecipeError(
            f'desktop.session {session!r} does not support display_server {display_server!r}; allowed: {allowed}.',
        )
    rfb = _require_bool(raw.get('rfb', False), field_name='desktop.rfb')
    rfb_package = raw.get('rfb_package')
    if rfb_package is not None:
        if not isinstance(rfb_package, str) or not rfb_package:
            raise RecipeError('desktop.rfb_package must be a non-empty package name.')
        if not PACKAGE_NAME_PATTERN.match(rfb_package) or '..' in rfb_package:
            raise RecipeError('desktop.rfb_package must be a safe package name.')
        if not any(package['name'] == rfb_package for package in packages):
            raise RecipeError('desktop.rfb_package must reference a package declared in packages.')
        if not rfb:
            raise RecipeError('desktop.rfb_package is only allowed when desktop.rfb=true.')

    allowlisted_command = list(session_meta['session_command'])
    if 'session_command' in raw:
        session_command = _validate_argv(raw.get('session_command'), field_name='desktop.session_command')
        if session_command != allowlisted_command:
            raise RecipeError(
                f'desktop.session_command must match the allowlisted {session} session command '
                f'{allowlisted_command!r}; arbitrary commands are refused.',
            )
    else:
        session_command = allowlisted_command
    desktop: dict[str, Any] = {
        'session': session,
        'display_server': display_server,
        'rfb': rfb,
        'session_command': session_command,
    }
    if rfb and rfb_package is not None:
        desktop['rfb_package'] = rfb_package
    return desktop


def desktop_metadata_labels(recipe: 'Recipe') -> list[tuple[str, str]]:
    """Return deterministic generated labels for validated desktop metadata."""
    desktop = recipe.desktop
    if not desktop:
        return []
    labels: dict[str, str] = {
        'org.guardian.desktop.session': desktop['session'],
        'org.guardian.desktop.display-server': desktop['display_server'],
        'org.guardian.desktop.rfb': 'true' if desktop['rfb'] else 'false',
        'org.guardian.desktop.session-command': ' '.join(desktop['session_command']),
    }
    if desktop.get('rfb_package'):
        labels['org.guardian.desktop.rfb-package'] = desktop['rfb_package']
    return sorted(labels.items())


def _validate_relative_file_path(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 200:
        raise RecipeError(f'{field_name} must be a relative path string.')
    if '\\' in value or '\x00' in value:
        raise RecipeError(f'{field_name} contains an unsafe character.')
    if value.startswith('/'):
        raise RecipeError(f'{field_name} must be relative, not absolute.')
    parts = value.split('/')
    if any(part in ('', '.', '..') for part in parts):
        raise RecipeError(f'{field_name} must not contain empty, dot or traversal segments.')
    if any(not FILE_SEGMENT_PATTERN.match(part) for part in parts):
        raise RecipeError(f'{field_name} contains an unsafe path segment.')
    return value


def _validate_dest_path(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.startswith('/') or len(value) > 256:
        raise RecipeError(f'{field_name} must be an absolute container path.')
    if '\\' in value or '\x00' in value:
        raise RecipeError(f'{field_name} contains an unsafe character.')
    parts = value.split('/')[1:]
    if any(part in ('', '.', '..') for part in parts):
        raise RecipeError(f'{field_name} must not contain empty, dot or traversal segments.')
    if any(not re.match(r'^[A-Za-z0-9][A-Za-z0-9._-]*$', part) for part in parts):
        raise RecipeError(f'{field_name} contains an unsafe path segment.')
    return value


def _validate_files(raw: Any) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise RecipeError('Recipe files must be an object mapping relative paths to UTF-8 text.')
    if len(raw) > MAX_FILES:
        raise RecipeError(f'Recipe files exceeds the {MAX_FILES} file limit.')
    files: dict[str, str] = {}
    total = 0
    for path_key, content in raw.items():
        relative = _validate_relative_file_path(path_key, field_name='files key')
        if not isinstance(content, str):
            raise RecipeError(f'files[{relative!r}] must be a string.')
        encoded = content.encode('utf-8')
        if len(encoded) > MAX_FILE_BYTES:
            raise RecipeError(f'files[{relative!r}] exceeds the {MAX_FILE_BYTES}-byte file limit.')
        total += len(encoded)
        files[relative] = content
    files = {key: files[key] for key in sorted(files)}
    if total > MAX_TOTAL_FILE_BYTES:
        raise RecipeError(f'Recipe files exceed the {MAX_TOTAL_FILE_BYTES}-byte total limit.')
    return files


def _validate_build(
    raw: Any,
    packages: list[dict[str, str]],
    files: dict[str, str],
) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise RecipeError('Recipe build steps must be a list.')
    if len(raw) > MAX_BUILD_STEPS:
        raise RecipeError(f'Recipe build steps exceeds the {MAX_BUILD_STEPS} step limit.')

    by_manager_name: dict[tuple[str, str], dict[str, str]] = {
        (package['manager'], package['name']): package for package in packages
    }
    steps: list[dict[str, Any]] = []
    for index, step in enumerate(raw):
        if not isinstance(step, dict):
            raise RecipeError(f'build[{index}] must be an object.')
        op = step.get('op')
        if op not in STEP_FIELDS:
            raise RecipeError(
                f'build[{index}].op must be an allow-listed operation: copy or run (package-install only).',
            )
        unknown = set(step) - STEP_FIELDS[op]
        if unknown:
            raise RecipeError(f'build[{index}] contains disallowed fields: {", ".join(sorted(unknown))}.')
        if op == 'copy':
            src = _validate_relative_file_path(step.get('src'), field_name=f'build[{index}].src')
            if src not in files:
                raise RecipeError(f'build[{index}].src {src!r} is not present in recipe files.')
            dest = _validate_dest_path(step.get('dest'), field_name=f'build[{index}].dest')
            if dest == PACKAGE_PAYLOAD_ROOT or dest.startswith(PACKAGE_PAYLOAD_ROOT + '/'):
                raise RecipeError(
                    f'build[{index}].dest must not write into the reserved staged package directory {PACKAGE_PAYLOAD_ROOT}.',
                )
            steps.append({'op': 'copy', 'src': src, 'dest': dest})
            continue

        if step.get('kind') != 'package-install':
            raise RecipeError(
                f'build[{index}] run steps are limited to kind="package-install"; arbitrary commands and shell strings are refused.',
            )
        manager = step.get('manager')
        if not isinstance(manager, str) or manager not in PACKAGE_MANAGERS:
            raise RecipeError(f'build[{index}].manager must be one of: {", ".join(sorted(PACKAGE_MANAGERS))}.')
        names = step.get('packages')
        if not isinstance(names, list) or not names:
            raise RecipeError(f'build[{index}].packages must be a non-empty list of package names.')
        resolved: list[dict[str, str]] = []
        seen_names: set[str] = set()
        for package_name in names:
            entry = _require_string(package_name, field_name=f'build[{index}].packages', max_length=128)
            if entry in seen_names:
                raise RecipeError(f'build[{index}].packages repeats {entry!r}.')
            seen_names.add(entry)
            package = by_manager_name.get((manager, entry))
            if package is None:
                raise RecipeError(
                    f'build[{index}] references {manager}:{entry} which is not declared with pinned metadata in packages.',
                )
            resolved.append(dict(package))
        steps.append({
            'op': 'run',
            'kind': 'package-install',
            'manager': manager,
            'packages': resolved,
        })
    return steps


@dataclass(frozen=True)
class Recipe:
    """Validated immutable recipe view."""

    profile: str
    version: str
    base_image: str
    packages: tuple[dict[str, str], ...] = field(default_factory=tuple)
    tools: tuple[dict[str, str], ...] = field(default_factory=tuple)
    entrypoint: tuple[str, ...] = field(default_factory=tuple)
    labels: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    build: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    files: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    requires_vm: bool = False
    vm_only: bool = False
    runtime: str = 'rootless-podman'
    desktop: dict[str, Any] | None = None

    def labels_dict(self) -> dict[str, str]:
        return dict(self.labels)

    def files_dict(self) -> dict[str, str]:
        return dict(self.files)

    def desktop_dict(self) -> dict[str, Any] | None:
        if self.desktop is None:
            return None
        desktop = dict(self.desktop)
        desktop['session_command'] = list(desktop['session_command'])
        return desktop

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            'profile': self.profile,
            'version': self.version,
            'base_image': self.base_image,
            'packages': [dict(item) for item in self.packages],
            'tools': [dict(item) for item in self.tools],
            'entrypoint': list(self.entrypoint),
            'labels': self.labels_dict(),
            'build': [dict(item) for item in self.build],
            'files': self.files_dict(),
            'requires_vm': self.requires_vm,
            'vm_only': self.vm_only,
            'runtime': self.runtime,
        }
        if self.desktop is not None:
            payload['desktop'] = self.desktop_dict()
        return payload


def _reject_forbidden_fields(raw: dict[str, Any]) -> None:
    forbidden = sorted(set(raw) & FORBIDDEN_TOP_LEVEL_FIELDS)
    if forbidden:
        raise RecipeError(
            'Recipe requests forbidden host capability fields: '
            + ', '.join(forbidden)
            + '. Host mounts, devices, GPU, USB, privileged mode, host networking and runtime sockets are refused.',
        )


def parse_recipe(raw: Any) -> Recipe:
    """Validate a recipe dict and return a normalized Recipe."""
    if not isinstance(raw, dict):
        raise RecipeError('Recipe must be a JSON object.')
    _reject_forbidden_fields(raw)
    unknown = set(raw) - TOP_LEVEL_FIELDS
    if unknown:
        raise RecipeError(f'Recipe contains unknown fields: {", ".join(sorted(unknown))}.')

    profile, requires_vm, vm_only, runtime = _validate_profile_fields(raw)

    version = _require_string(raw.get('version'), field_name='version', max_length=64)
    if not VERSION_PATTERN.match(version):
        raise RecipeError('Recipe version must match letters, numbers, dots, underscores and hyphens.')
    base_image = _validate_base_image(raw.get('base_image'))
    packages = _validate_packages(raw.get('packages'))
    packages_sorted = sorted(packages, key=lambda item: (item['manager'], item['name']))
    tools = _validate_tools(raw.get('tools'))
    labels = _validate_labels(raw.get('labels'))
    entrypoint = _validate_entrypoint(raw.get('entrypoint'))
    files = _validate_files(raw.get('files'))
    build = _validate_build(raw.get('build'), packages, files)
    desktop = _validate_desktop(raw.get('desktop'), packages)

    return Recipe(
        profile=profile,
        version=version,
        base_image=base_image,
        packages=tuple(packages_sorted),
        tools=tuple(tools),
        entrypoint=tuple(entrypoint),
        labels=tuple(sorted(labels.items())),
        build=tuple(build),
        files=tuple(sorted(files.items())),
        requires_vm=requires_vm,
        vm_only=vm_only,
        runtime=runtime,
        desktop=desktop,
    )


def validate_recipe(raw: Any) -> Recipe:
    """Alias for parse_recipe for callers that prefer an explicit verb."""
    return parse_recipe(raw)


def load_recipe_file(path: str | os.PathLike[str], *, allowed_root: str | os.PathLike[str] | None = None) -> Recipe:
    """Load a recipe JSON file, rejecting symlinks and path traversal."""
    path_text = os.fspath(path)
    reject_path_traversal(path_text, label='Recipe')
    recipe_path = Path(path_text)
    if recipe_path.is_symlink():
        raise ConfigError('Recipe path must be a regular file, not a symlink.')
    if allowed_root is not None:
        root = Path(allowed_root)
        if root.is_symlink() or not root.is_dir():
            raise ConfigError('Recipe allowed root must be a real directory.')
        try:
            resolved = recipe_path.resolve(strict=True)
            resolved.relative_to(root.resolve(strict=True))
        except (OSError, ValueError) as exc:
            raise ConfigError('Recipe path escapes the allowed root.') from exc
    if not recipe_path.exists():
        raise ConfigError('Recipe file does not exist.')
    if not recipe_path.is_file():
        raise ConfigError('Recipe path must be a regular file.')
    try:
        size = recipe_path.stat().st_size
        if size > MAX_RECIPE_BYTES:
            raise ConfigError(f'Recipe file exceeds the {MAX_RECIPE_BYTES}-byte limit.')
        raw = json.loads(recipe_path.read_text(encoding='utf-8'))
    except ConfigError:
        raise
    except (OSError, UnicodeError, ValueError) as exc:
        raise ConfigError('Recipe file is not valid UTF-8 JSON.') from exc
    return parse_recipe(raw)


@dataclass(frozen=True)
class StagedPackage:
    """A verified offline package payload staged into the build context."""

    manager: str
    name: str
    version: str
    sha256: str
    context_path: str
    container_path: str
    size: int
    data: bytes

    def manifest_entry(self) -> dict[str, Any]:
        return {
            'manager': self.manager,
            'name': self.name,
            'version': self.version,
            'sha256': self.sha256,
            'size': self.size,
            'context_path': self.context_path,
            'container_path': self.container_path,
        }


@dataclass(frozen=True)
class StagedPackages:
    """Validated set of offline package payloads for a build context."""

    entries: tuple[StagedPackage, ...] = ()

    def by_identity(self) -> dict[tuple[str, str], StagedPackage]:
        return {(entry.manager, entry.name): entry for entry in self.entries}

    def manifest_entries(self) -> list[dict[str, Any]]:
        return [entry.manifest_entry() for entry in self.entries]


def _package_install_argv(manager: str, packages: list[dict[str, str]]) -> list[str]:
    if manager == 'apt':
        specs = [f"{pkg['name']}={pkg['version']}" for pkg in packages]
        return ['apt-get', 'install', '--yes', '--no-install-recommends', *specs]
    if manager == 'dnf':
        specs = [f"{pkg['name']}-{pkg['version']}" for pkg in packages]
        return ['dnf', 'install', '--assumeyes', *specs]
    if manager == 'apk':
        specs = [f"{pkg['name']}={pkg['version']}" for pkg in packages]
        return ['apk', 'add', '--no-cache', *specs]
    if manager == 'pip':
        specs = [f"{pkg['name']}=={pkg['version']}" for pkg in packages]
        return ['python3', '-m', 'pip', 'install', '--no-cache-dir', '--no-deps', *specs]
    if manager == 'npm':
        specs = [f"{pkg['name']}@{pkg['version']}" for pkg in packages]
        return ['npm', 'install', '--global', '--ignore-scripts', '--no-audit', '--no-fund', *specs]
    raise RecipeError(f'Unsupported package manager {manager!r}.')


def _offline_package_install_argv(
    manager: str,
    packages: list[dict[str, str]],
    staged_by_identity: dict[tuple[str, str], StagedPackage],
) -> list[str]:
    paths: list[str] = []
    for package in packages:
        staged = staged_by_identity.get((manager, package['name']))
        if staged is None:
            raise RecipeError(
                f'Staged package input for {manager}:{package["name"]} is missing from the build context.',
            )
        if staged.version != package['version'] or staged.sha256 != package['sha256']:
            raise RecipeError(
                f'Staged package input for {manager}:{package["name"]} does not match the pinned recipe metadata.',
            )
        paths.append(staged.container_path)
    if manager == 'apt':
        return ['apt-get', 'install', '--yes', '--no-install-recommends', '--no-download', *paths]
    if manager == 'dnf':
        return ['dnf', 'install', '--assumeyes', '--disablerepo=*', *paths]
    if manager == 'apk':
        return ['apk', 'add', '--no-network', '--no-cache', *paths]
    if manager == 'pip':
        return ['python3', '-m', 'pip', 'install', '--no-index', '--no-cache-dir', '--no-deps', *paths]
    if manager == 'npm':
        return ['npm', 'install', '--global', '--ignore-scripts', '--no-audit', '--no-fund', '--offline', *paths]
    raise RecipeError(f'Unsupported package manager {manager!r}.')


def _effective_entrypoint(recipe: Recipe) -> list[str]:
    if recipe.entrypoint:
        return list(recipe.entrypoint)
    if recipe.desktop is not None:
        return list(recipe.desktop['session_command'])
    return []


def render_containerfile(recipe: Recipe, *, staged_packages: StagedPackages | None = None) -> str:
    """Generate a deterministic, shell-free Containerfile from a validated recipe.

    Without ``staged_packages`` the legacy declarative package-install lines are
    rendered for compatibility. Supplying verified staged packages renders
    offline ``COPY`` instructions plus allow-listed, shell-free offline install
    argv that cannot reach a network under the builder's ``--network=none``.
    """
    lines = [
        '# Generated by guardian_images from a validated recipe. Do not edit by hand.',
        f'FROM {recipe.base_image}',
    ]
    all_labels = sorted([*recipe.labels, *desktop_metadata_labels(recipe)])
    for key, value in all_labels:
        lines.append(f'LABEL {json.dumps(key)}={json.dumps(value)}')

    staged_map: dict[tuple[str, str], StagedPackage] = {}
    if staged_packages is not None:
        for entry in staged_packages.entries:
            if (
                Path(entry.context_path).is_absolute()
                or '..' in Path(entry.context_path).parts
                or not entry.context_path.startswith('files/packages/')
            ):
                raise RecipeError('Staged package context path is not a safe relative path.')
            if not entry.container_path.startswith(PACKAGE_PAYLOAD_ROOT + '/'):
                raise RecipeError('Staged package container path escapes the reserved package directory.')
            if '..' in Path(entry.container_path).parts:
                raise RecipeError('Staged package container path contains traversal segments.')
            staged_map[(entry.manager, entry.name)] = entry
            lines.append(f'COPY {entry.context_path} {entry.container_path}')

    for step in recipe.build:
        if step['op'] == 'copy':
            lines.append(f"COPY files/payload/{step['src']} {step['dest']}")
        elif step['op'] == 'run':
            if staged_packages is None:
                argv = _package_install_argv(step['manager'], list(step['packages']))
            else:
                argv = _offline_package_install_argv(step['manager'], list(step['packages']), staged_map)
            lines.append('RUN ' + json.dumps(argv, ensure_ascii=False, separators=(',', ':')))
        else:  # pragma: no cover - validation prevents this
            raise RecipeError(f"Unsupported build step {step.get('op')!r}.")
    entrypoint = _effective_entrypoint(recipe)
    if entrypoint:
        lines.append('ENTRYPOINT ' + json.dumps(entrypoint, ensure_ascii=False, separators=(',', ':')))
    return '\n'.join(lines) + '\n'


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def recipe_snapshot_bytes(recipe: Recipe) -> bytes:
    return canonical_json_bytes(recipe.to_dict()) + b'\n'


def generate_build_context(
    recipe: Recipe,
    *,
    staged_packages: StagedPackages | None = None,
) -> dict[str, bytes]:
    """Return a deterministic relative-path -> bytes build context mapping."""
    containerfile = render_containerfile(recipe, staged_packages=staged_packages).encode('utf-8')
    snapshot = recipe_snapshot_bytes(recipe)
    file_entries = []
    payload: dict[str, bytes] = {}
    for relative, content in recipe.files:
        data = content.encode('utf-8')
        payload[f'files/payload/{relative}'] = data
        file_entries.append({
            'path': relative,
            'sha256': hashlib.sha256(data).hexdigest(),
            'size': len(data),
        })
    package_entries: list[dict[str, Any]] = []
    if staged_packages is not None:
        for entry in staged_packages.entries:
            if entry.context_path in payload:
                raise RecipeError('Staged package context path collides with another context file.')
            payload[entry.context_path] = entry.data
            package_entries.append(entry.manifest_entry())
        package_entries.sort(key=lambda item: (item['manager'], item['name'], item['version']))
    manifest: dict[str, Any] = {
        'format': 'guardian-workspace-build-context-v1',
        'profile': recipe.profile,
        'version': recipe.version,
        'base_image': recipe.base_image,
        'requires_vm': recipe.requires_vm,
        'vm_only': recipe.vm_only,
        'containerfile_sha256': hashlib.sha256(containerfile).hexdigest(),
        'recipe_sha256': hashlib.sha256(recipe_snapshot_bytes(recipe)).hexdigest(),
        'files': file_entries,
    }
    if staged_packages is not None:
        manifest['packages'] = package_entries
    context: dict[str, bytes] = {
        'Containerfile': containerfile,
        'files/manifest.json': canonical_json_bytes(manifest) + b'\n',
        'files/recipe.json': snapshot,
        **payload,
    }
    return dict(sorted(context.items()))


def context_digest(context: dict[str, bytes]) -> str:
    """Digest over sorted relative paths and their content hashes."""
    hasher = hashlib.sha256()
    for relative in sorted(context):
        hasher.update(relative.encode('utf-8'))
        hasher.update(b'\x00')
        hasher.update(hashlib.sha256(context[relative]).digest())
        hasher.update(b'\n')
    return 'sha256:' + hasher.hexdigest()
