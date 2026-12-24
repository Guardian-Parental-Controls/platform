from __future__ import annotations

import hashlib
import json
import stat
import sys
from pathlib import Path

import pytest

from guardian_images.builder import CommandResult
from guardian_images.errors import BuildError

BASE_IMAGE = 'sha256:' + 'a' * 64
PACKAGE_SHA = 'b' * 64
OTHER_SHA = 'c' * 64
IMAGE_ID = 'sha256:' + 'd' * 64
IMAGE_ID_2 = 'sha256:' + 'e' * 64


def make_recipe(**overrides):
    recipe = {
        'profile': 'starter',
        'version': 'mvp-1',
        'base_image': BASE_IMAGE,
        'packages': [
            {'name': 'curl', 'version': '8.5.0-1', 'sha256': PACKAGE_SHA, 'manager': 'apt'},
            {'name': 'python3', 'version': '3.12.4-1', 'sha256': OTHER_SHA, 'manager': 'apt'},
        ],
        'tools': ['browser', 'editor', 'terminal', {'name': 'python', 'version': '3.12.4'}],
        'entrypoint': ['/usr/bin/guardian-workspace-session'],
        'labels': {
            'org.guardian.profile': 'starter',
            'org.guardian.version': 'mvp-1',
        },
        'files': {
            'etc/guardian/session.conf': 'mode=starter\n',
        },
        'build': [
            {'op': 'copy', 'src': 'etc/guardian/session.conf', 'dest': '/etc/guardian/session.conf'},
            {'op': 'run', 'kind': 'package-install', 'manager': 'apt', 'packages': ['curl', 'python3']},
        ],
    }
    recipe.update(overrides)
    return recipe


@pytest.fixture
def recipe_dict():
    return make_recipe()


class FakePodmanRunner:
    """In-memory runner recording argv and writing an optional iidfile."""

    def __init__(
        self,
        *,
        podman='podman',
        image_id=IMAGE_ID,
        backend_image_id=IMAGE_ID_2,
        write_iid=True,
        returncode=0,
        inspect_returncode=0,
        stdout='',
        stderr='',
        root=False,
        behavior=None,
    ):
        self.podman = podman
        self.image_id = image_id
        self.backend_image_id = backend_image_id
        self.write_iid = write_iid
        self.returncode = returncode
        self.inspect_returncode = inspect_returncode
        self.stdout = stdout
        self.stderr = stderr
        self.root = root
        self.behavior = behavior
        self.calls = []
        self.root_checked = False

    def ensure_rootless(self):
        self.root_checked = True
        if self.root:
            raise BuildError('refusing root')

    def run(self, argv, *, timeout=None, max_output_bytes=None):
        argv = list(argv)
        self.calls.append({'argv': argv, 'timeout': timeout, 'max_output_bytes': max_output_bytes})
        if self.behavior is not None:
            outcome = self.behavior(argv, timeout, max_output_bytes)
            if outcome is not None:
                return outcome
        if len(argv) > 1 and argv[1] == 'build':
            if self.write_iid and '--iidfile' in argv:
                iid_path = Path(argv[argv.index('--iidfile') + 1])
                iid_path.write_text(self.image_id + '\n' if self.image_id else '')
            return CommandResult(tuple(argv), self.returncode, self.stdout, self.stderr)
        if len(argv) > 1 and argv[1] == 'image':
            return CommandResult(tuple(argv), self.inspect_returncode, self.backend_image_id + '\n', self.stderr)
        return CommandResult(tuple(argv), 0, '', '')


def make_desktop_recipe_fixture(
    tmp_path: Path,
    *,
    version='desktop-test-1',
    profile='starter',
    requires_vm=False,
    vm_only=False,
    runtime='rootless-podman',
):
    """Create a valid desktop recipe plus a matching local verified artifact store."""
    packages_data = [
        ('xfce4', '4.18.1-1', b'fake-xfce4-package-payload'),
        ('tigervnc-standalone-server', '1.13.1+dfsg-1', b'fake-tigervnc-package-payload'),
    ]
    store_dir = tmp_path / 'store'
    (store_dir / 'apt').mkdir(parents=True)
    listing_packages = []
    recipe_packages = []
    for name, package_version, payload in packages_data:
        filename = f'apt/{name}_{package_version}.deb'
        (store_dir / filename).write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()
        listing_packages.append({
            'manager': 'apt',
            'name': name,
            'version': package_version,
            'sha256': digest,
            'file': filename,
            'size': len(payload),
        })
        recipe_packages.append({
            'name': name,
            'version': package_version,
            'sha256': digest,
            'manager': 'apt',
        })
    store_manifest = store_dir / 'store.json'
    store_manifest.write_text(json.dumps({
        'format': 'guardian-workspace-package-store-v1',
        'packages': listing_packages,
    }, indent=2), encoding='utf-8')
    recipe = {
        'profile': profile,
        'version': version,
        'base_image': BASE_IMAGE,
        'packages': recipe_packages,
        'tools': ['tigervnc', 'xfce4'],
        'entrypoint': ['/usr/bin/startxfce4'],
        'labels': {'org.guardian.profile': profile},
        'desktop': {
            'session': 'xfce',
            'display_server': 'x11',
            'rfb': True,
            'rfb_package': 'tigervnc-standalone-server',
            'session_command': ['/usr/bin/startxfce4'],
        },
        'files': {'etc/guardian/desktop.conf': 'desktop=test\n'},
        'build': [
            {'op': 'copy', 'src': 'etc/guardian/desktop.conf', 'dest': '/etc/guardian/desktop.conf'},
            {
                'op': 'run',
                'kind': 'package-install',
                'manager': 'apt',
                'packages': [name for name, _version, _payload in packages_data],
            },
        ],
    }
    if requires_vm or vm_only:
        recipe['requires_vm'] = requires_vm
        recipe['vm_only'] = vm_only
        recipe['runtime'] = runtime
    return {
        'recipe': recipe,
        'store_dir': store_dir,
        'store_manifest': store_manifest,
        'listing_packages': listing_packages,
        'payloads': {name: payload for name, _version, payload in packages_data},
    }


def write_oci_archive(
    path: Path,
    *,
    config_bytes: bytes | None = None,
    extra_regular: dict[str, bytes] | None = None,
    symlink_members: dict[str, str] | None = None,
    traversal_members: dict[str, bytes] | None = None,
) -> str:
    """Write a tiny valid OCI archive (or a deliberately unsafe tar) and return its config digest."""
    import hashlib
    import io
    import tarfile

    config = config_bytes if config_bytes is not None else json.dumps({
        'architecture': 'amd64',
        'os': 'linux',
    }, sort_keys=True).encode('utf-8')
    config_digest = 'sha256:' + hashlib.sha256(config).hexdigest()
    manifest = json.dumps({
        'schemaVersion': 2,
        'config': {
            'mediaType': 'application/vnd.oci.image.config.v1+json',
            'digest': config_digest,
            'size': len(config),
        },
        'layers': [],
    }, sort_keys=True).encode('utf-8')
    manifest_digest = hashlib.sha256(manifest).hexdigest()
    index = json.dumps({
        'schemaVersion': 2,
        'manifests': [{
            'mediaType': 'application/vnd.oci.image.manifest.v1+json',
            'digest': 'sha256:' + manifest_digest,
            'size': len(manifest),
        }],
    }, sort_keys=True).encode('utf-8')
    layout = json.dumps({'imageLayoutVersion': '1.0.0'}, sort_keys=True).encode('utf-8')
    entries: list[tuple[str, bytes]] = [
        ('oci-layout', layout),
        ('index.json', index),
        (f'blobs/sha256/{manifest_digest}', manifest),
        (f'blobs/sha256/{config_digest[len("sha256:"):]}', config),
    ]
    for name, data in (extra_regular or {}).items():
        entries.append((name, data))
    with tarfile.open(path, 'w') as archive:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(data))
        for name, target in (symlink_members or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            info.mtime = 0
            archive.addfile(info)
        for name, data in (traversal_members or {}).items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    return config_digest


def write_fake_pipeline_podman(
    path: Path,
    *,
    base_image: str,
    image_id: str,
    archive_template: Path,
    image_ref: str,
    log_path: Path | None = None,
    build_exit: int = 0,
    save_exit: int = 0,
    load_ref: str | None = None,
    inspect_returncode: int = 0,
) -> Path:
    """Write an executable fake Podman covering inspect/build/save/load without a shell."""
    log = log_path if log_path is not None else path.with_suffix('.argv.jsonl')
    script = f'''#!{sys.executable}
import json, pathlib, shutil, sys
argv = sys.argv[1:]
log = pathlib.Path({str(log)!r})
with log.open('a', encoding='utf-8') as handle:
    handle.write(json.dumps(argv) + '\\n')
base_image = {base_image!r}
image_id = {image_id!r}
image_ref = {image_ref!r}
archive_template = pathlib.Path({str(archive_template)!r})
if argv and argv[0] == 'build':
    if {build_exit!r}:
        sys.stderr.write('simulated build failure\\n')
        raise SystemExit({build_exit!r})
    if '--iidfile' in argv:
        pathlib.Path(argv[argv.index('--iidfile') + 1]).write_text(image_id + '\\n')
    raise SystemExit(0)
if argv[:2] == ['image', 'inspect']:
    if {inspect_returncode!r}:
        sys.stderr.write('not found\\n')
        raise SystemExit({inspect_returncode!r})
    target = argv[-1]
    if target == base_image:
        sys.stdout.write(base_image + '\\n')
    else:
        sys.stdout.write(image_id + '\\n')
    raise SystemExit(0)
if argv and argv[0] == 'save':
    if {save_exit!r}:
        sys.stderr.write('simulated save failure\\n')
        raise SystemExit({save_exit!r})
    out = pathlib.Path(argv[argv.index('--output') + 1])
    shutil.copyfile(archive_template, out)
    raise SystemExit(0)
if argv and argv[0] == 'load':
    ref = {load_ref if load_ref is not None else image_ref!r}
    sys.stdout.write(f'Loaded image: {{ref}}\\n')
    raise SystemExit(0)
raise SystemExit(2)
'''
    path.write_text(script, encoding='utf-8')
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def write_fake_podman(path: Path, *, image_id=IMAGE_ID, exit_code=0, sleep_seconds=0.0, output_bytes=0):
    """Write an executable Python script that imitates `podman build` without a shell."""
    path.write_text(
        f'''#!{sys.executable}
import json, pathlib, sys, time
argv = sys.argv[1:]
log = pathlib.Path({str(path) + '.argv.json'!r})
log.write_text(json.dumps(argv))
if argv and argv[0] == 'build':
    if {sleep_seconds!r}:
        time.sleep({sleep_seconds!r})
    if {output_bytes!r}:
        sys.stdout.write('x' * {output_bytes!r})
        sys.stdout.flush()
    if '--iidfile' in argv:
        pathlib.Path(argv[argv.index('--iidfile') + 1]).write_text({image_id!r} + '\\n')
    raise SystemExit({exit_code!r})
if argv[:2] == ['image', 'inspect']:
    sys.stdout.write({image_id!r} + '\\n')
    raise SystemExit(0)
raise SystemExit(2)
''',
        encoding='utf-8',
    )
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path
