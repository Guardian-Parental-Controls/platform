import io
import json
import os
import stat
import tarfile

import pytest

from guardian_supervisor.snapshots import SnapshotError, SnapshotStore

WS_ID = 'ws_abcdefghijklmnop'


def test_snapshot_round_trip_skips_symlinks_and_prunes(tmp_path):
    workspace = tmp_path / 'workspaces' / WS_ID
    project = workspace / 'project'
    (project / 'src').mkdir(parents=True)
    (project / 'src' / 'main.py').write_text('print("hi")\n')
    script = project / 'run.sh'
    script.write_text('#!/bin/sh\necho ok\n')
    script.chmod(0o755)
    outside = tmp_path / 'outside.txt'
    outside.write_text('host secret')
    os.symlink(outside, project / 'host-link')

    store = SnapshotStore(tmp_path / 'state')
    created = []
    for index in range(4):
        (project / 'counter.txt').write_text(str(index))
        created.append(store.create(WS_ID, project, max_bytes=1024 * 1024, keep=2))
    assert created[-1]['files'] == 3
    assert created[-1]['bytes'] > 0
    assert len(list((tmp_path / 'state' / 'snapshots' / WS_ID).glob('*.tar.gz'))) == 2
    latest = store.latest(WS_ID)
    assert latest is not None
    assert latest.stat().st_mode & 0o777 == 0o600
    with tarfile.open(latest, 'r:gz') as archive:
        names = archive.getnames()
        assert 'host-link' not in names
        assert 'src/main.py' in names
        member = archive.getmember('run.sh')
        assert member.mode & 0o111
        assert member.uid == 0 and member.gid == 0

    (project / 'src' / 'main.py').write_text('tampered')
    (project / 'extra.txt').write_text('should disappear')
    restored = store.restore(WS_ID, workspace, latest)
    assert restored['files'] == 3
    assert (project / 'src' / 'main.py').read_text() == 'print("hi")\n'
    assert (project / 'run.sh').stat().st_mode & 0o111
    assert not (project / 'extra.txt').exists()
    assert not (project / 'host-link').exists()


def test_snapshot_rejects_bad_limits_and_unsafe_archives(tmp_path):
    workspace = tmp_path / 'workspaces' / WS_ID
    project = workspace / 'project'
    project.mkdir(parents=True)
    (project / 'data.txt').write_bytes(b'x' * 100)
    store = SnapshotStore(tmp_path / 'state')
    with pytest.raises(SnapshotError):
        store.create(WS_ID, project, max_bytes=10)
    with pytest.raises(SnapshotError):
        store.create('bad-id', project, max_bytes=1000)
    with pytest.raises(SnapshotError):
        store.restore(WS_ID, workspace, tmp_path / 'missing.tar.gz')

    def malicious_tar(path, member_builder):
        with tarfile.open(path, 'w:gz') as archive:
            member_builder(archive)

    directory = tmp_path / 'state' / 'snapshots' / WS_ID
    directory.mkdir(parents=True, exist_ok=True)
    traversal = directory / 'traversal.tar.gz'
    def add_traversal(archive):
        info = tarfile.TarInfo('../escape.txt')
        info.size = 1
        archive.addfile(info, io.BytesIO(b'x'))
    malicious_tar(traversal, add_traversal)
    with pytest.raises(SnapshotError):
        store.restore(WS_ID, workspace, traversal)
    assert (project / 'data.txt').exists()

    symlink = directory / 'symlink.tar.gz'
    def add_symlink(archive):
        info = tarfile.TarInfo('link')
        info.type = tarfile.SYMTYPE
        info.linkname = '/etc/passwd'
        archive.addfile(info)
    malicious_tar(symlink, add_symlink)
    with pytest.raises(SnapshotError):
        store.restore(WS_ID, workspace, symlink)

    outside = tmp_path / 'outside.tar.gz'
    malicious_tar(outside, add_traversal)
    with pytest.raises(SnapshotError):
        store.restore(WS_ID, workspace, outside)


def test_snapshot_find_and_list_validate_workspace_store(tmp_path):
    workspace = tmp_path / 'workspaces' / WS_ID
    project = workspace / 'project'
    project.mkdir(parents=True)
    (project / 'data.txt').write_text('one')
    store = SnapshotStore(tmp_path / 'state')
    first = store.create(WS_ID, project, max_bytes=1024 * 1024, keep=5)
    (project / 'data.txt').write_text('two')
    second = store.create(WS_ID, project, max_bytes=1024 * 1024, keep=5)

    listed = store.list(WS_ID)
    assert [path.name for path in listed] == sorted([first['file'], second['file']])
    found = store.find(WS_ID, first['file'])
    assert found == store.root / WS_ID / first['file']
    assert found.is_file()

    with pytest.raises(SnapshotError):
        store.find(WS_ID, 'missing.tar.gz')
    with pytest.raises(SnapshotError):
        store.find(WS_ID, '../escape.tar.gz')
    with pytest.raises(SnapshotError):
        store.find(WS_ID, '/etc/passwd')
    with pytest.raises(SnapshotError):
        store.find(WS_ID, '')
    with pytest.raises(SnapshotError):
        store.find('bad-id', first['file'])

    directory = tmp_path / 'state' / 'snapshots' / WS_ID
    outside = tmp_path / 'outside.tar.gz'
    outside.write_bytes(b'not a snapshot')
    os.symlink(outside, directory / 'link.tar.gz')
    with pytest.raises(SnapshotError):
        store.find(WS_ID, 'link.tar.gz')
    assert not any(path.name == 'link.tar.gz' for path in store.list(WS_ID))
