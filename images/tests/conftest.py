from __future__ import annotations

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
