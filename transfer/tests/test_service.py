import json
import os
import stat

import pytest

from guardian_transfer import service as service_module
from guardian_transfer.errors import (
    TransferConfigError,
    TransferConflict,
    TransferError,
    TransferGateError,
    TransferNotFound,
    TransferValidationError,
)
from guardian_transfer.service import TransferConfig, TransferService
from conftest import FakeGate


def test_config_rejects_overlapping_roots(tmp_path):
    base = tmp_path / 'base'
    with pytest.raises(TransferConfigError):
        TransferConfig.from_paths(
            project_root=base / 'project',
            import_root=base / 'project' / 'inbox',
            export_root=base / 'outbox',
            state_dir=base / 'state',
        )
    with pytest.raises(TransferConfigError):
        TransferConfig.from_paths(
            project_root=base / 'project',
            import_root=base / 'inbox',
            export_root=base / 'project',
            state_dir=base / 'state',
        )


def test_import_copies_regular_files_and_records_job(config, roots):
    inbox = roots['inbox']
    (inbox / 'notes.txt').write_text('hello', encoding='utf-8')
    (inbox / 'empty.txt').write_bytes(b'')
    (inbox / 'sub').mkdir()
    (inbox / 'sub' / 'data.bin').write_bytes(b'\x00\x01\xff')
    svc = TransferService(config)
    try:
        result = svc.import_files(['notes.txt', 'empty.txt', 'sub/data.bin'])
        assert result['status'] == 'completed'
        project = roots['project']
        assert (project / 'notes.txt').read_text() == 'hello'
        assert (project / 'empty.txt').read_bytes() == b''
        assert (project / 'sub' / 'data.bin').read_bytes() == b'\x00\x01\xff'
        assert (inbox / 'notes.txt').exists()
        assert result['files'][0]['path'] == 'notes.txt'
        assert len(result['files']) == 3
        assert result['manifest_digest']
        events = svc.list_events()
        assert events[0]['kind'] == 'import' and events[0]['outcome'] == 'completed'
        assert svc.get_job(result['job_id'])['status'] == 'completed'
    finally:
        svc.close()


def test_import_rejects_existing_files_without_partial_copy(config, roots):
    inbox = roots['inbox']
    (inbox / 'new.txt').write_text('new')
    (inbox / 'old.txt').write_text('incoming')
    (roots['project'] / 'old.txt').write_text('existing')
    svc = TransferService(config)
    try:
        with pytest.raises(TransferConflict) as captured:
            svc.import_files(['new.txt', 'old.txt'])
        assert captured.value.code == 'file_exists'
        assert not (roots['project'] / 'new.txt').exists()
        assert (roots['project'] / 'old.txt').read_text() == 'existing'
    finally:
        svc.close()


def test_import_rolls_back_when_write_fails(config, roots, monkeypatch):
    inbox = roots['inbox']
    (inbox / 'a.txt').write_text('a')
    (inbox / 'b.txt').write_text('b')
    real_write = service_module.write_new_file
    calls = {'count': 0}

    def failing_write(*args, **kwargs):
        calls['count'] += 1
        if calls['count'] == 2:
            raise OSError('disk full')
        return real_write(*args, **kwargs)

    monkeypatch.setattr(service_module, 'write_new_file', failing_write)
    svc = TransferService(config)
    try:
        with pytest.raises(TransferError) as captured:
            svc.import_files(['a.txt', 'b.txt'])
        assert captured.value.code == 'import_failed'
        assert not (roots['project'] / 'a.txt').exists()
        assert not (roots['project'] / 'b.txt').exists()
        assert svc.list_events()[0]['outcome'] == 'failed'
    finally:
        svc.close()


@pytest.mark.parametrize('bad', ['../secret.txt', '/etc/passwd', 'a/../b.txt', 'a\\b.txt', '', './x', 'a//b.txt'])
def test_import_rejects_unsafe_paths(config, roots, bad):
    (roots['inbox'] / 'ok.txt').write_text('ok')
    svc = TransferService(config)
    try:
        with pytest.raises(TransferValidationError):
            svc.import_files(['ok.txt', bad])
        assert not (roots['project'] / 'ok.txt').exists()
    finally:
        svc.close()


def test_import_rejects_symlink_source_and_intermediate(config, roots):
    inbox = roots['inbox']
    real = inbox / 'real.txt'
    real.write_text('secret')
    (inbox / 'link.txt').symlink_to(real)
    (inbox / 'dir').mkdir()
    outside = roots['state'].parent / 'outside'
    outside.mkdir()
    (outside / 'x.txt').write_text('x')
    (inbox / 'dir' / 'escape').symlink_to(outside)
    svc = TransferService(config)
    try:
        with pytest.raises(TransferValidationError) as captured:
            svc.import_files(['link.txt'])
        assert captured.value.code == 'unsafe_target'
        with pytest.raises(TransferValidationError) as captured:
            svc.import_files(['dir/escape/x.txt'])
        assert captured.value.code == 'unsafe_target'
    finally:
        svc.close()


def test_import_enforces_count_and_size_caps(config, roots, monkeypatch):
    inbox = roots['inbox']
    (inbox / 'big.bin').write_bytes(b'x' * 11)
    svc = TransferService(config)
    monkeypatch.setattr(service_module, 'MAX_IMPORT_FILE_BYTES', 10)
    try:
        with pytest.raises(TransferValidationError) as captured:
            svc.import_files(['big.bin'])
        assert captured.value.code == 'file_too_large'
        too_many = [f'f{i}' for i in range(201)]
        with pytest.raises(TransferValidationError) as captured:
            svc.import_files(too_many)
        assert captured.value.code == 'too_many_files'
        with pytest.raises(TransferValidationError):
            svc.import_files([])
    finally:
        svc.close()


def test_import_missing_file_and_duplicate_paths(config, roots):
    svc = TransferService(config)
    try:
        with pytest.raises(TransferValidationError) as captured:
            svc.import_files(['missing.txt'])
        assert captured.value.code == 'file_not_found'
        with pytest.raises(TransferValidationError):
            svc.import_files(['missing.txt', 'missing.txt'])
    finally:
        svc.close()


def test_export_allowed_copies_files_only_after_gate(config, roots):
    project = roots['project']
    (project / 'notes.txt').write_text('hello world\n', encoding='utf-8')
    (project / 'sub').mkdir()
    (project / 'sub' / 'app.py').write_text('print("hi")\n', encoding='utf-8')
    gate = FakeGate(['allowed'])
    svc = TransferService(config, gate=gate)
    try:
        assert list(roots['outbox'].iterdir()) == []
        result = svc.export_files(
            ['notes.txt', 'sub/app.py'], request_id='export-1',
            project_name='Notes', target='family-drive', description='Share notes',
        )
        assert result['allowed'] is True
        assert result['status'] == 'completed'
        assert len(gate.calls) == 1
        payload = gate.calls[0]
        assert payload['request_id'] == 'export-1'
        assert payload['action_type'] == 'export_file'
        assert payload['files'] == [
            {'path': 'notes.txt', 'content': 'hello world\n'},
            {'path': 'sub/app.py', 'content': 'print("hi")\n'},
        ]
        assert payload['snapshot_digest'] == result['manifest_digest']
        destination = roots['outbox'] / result['job_id']
        assert (destination / 'notes.txt').read_text() == 'hello world\n'
        assert (destination / 'sub' / 'app.py').read_text() == 'print("hi")\n'
        manifest = json.loads((destination / 'manifest.json').read_text())
        assert manifest['review_id'] == 41
        assert manifest['request_id'] == 'export-1'
        assert [item['path'] for item in manifest['files']] == ['notes.txt', 'sub/app.py']
        assert stat.S_IMODE(destination.stat().st_mode) == 0o700
        assert stat.S_IMODE((destination / 'notes.txt').stat().st_mode) == 0o600
        events = svc.list_events()
        assert {event['kind'] for event in events} >= {'export_review', 'export'}
        assert events[0]['outcome'] == 'completed'
        assert events[0]['detail']['review_id'] == 41
    finally:
        svc.close()


@pytest.mark.parametrize('status', ['needs_parent_review', 'blocked', 'held', 'not_allowed', 'learning_exercise'])
def test_export_non_allowed_never_writes_files(config, roots, status):
    (roots['project'] / 'notes.txt').write_text('hello')
    gate = FakeGate([status])
    svc = TransferService(config, gate=gate)
    try:
        result = svc.export_files(['notes.txt'], request_id=f'export-{status}', target='x')
        assert result['allowed'] is False
        assert result['status'] == status
        assert list(roots['outbox'].iterdir()) == []
        assert svc.list_events()[0]['outcome'] == status
        job = svc.get_job(result['job_id'])
        assert job['status'] == status
    finally:
        svc.close()


def test_export_pending_can_complete_after_parent_allows(config, roots):
    (roots['project'] / 'notes.txt').write_text('hello')
    gate = FakeGate(['needs_parent_review', 'allowed'])
    svc = TransferService(config, gate=gate)
    try:
        first = svc.export_files(['notes.txt'], request_id='export-retry', target='x')
        assert first['allowed'] is False
        assert list(roots['outbox'].iterdir()) == []
        second = svc.export_files(['notes.txt'], request_id='export-retry', target='x')
        assert second['allowed'] is True
        assert second['status'] == 'completed'
        assert len(gate.calls) == 2
        assert (roots['outbox'] / second['job_id'] / 'notes.txt').exists()
    finally:
        svc.close()


def test_export_completed_request_is_idempotent_and_conflicts_on_changed_content(config, roots):
    project = roots['project']
    (project / 'notes.txt').write_text('first')
    gate = FakeGate(['allowed'])
    svc = TransferService(config, gate=gate)
    try:
        first = svc.export_files(['notes.txt'], request_id='export-idem', target='x')
        assert first['allowed'] is True
        again = svc.export_files(['notes.txt'], request_id='export-idem', target='x')
        assert again['duplicate'] is True
        assert again['job_id'] == first['job_id']
        assert len(gate.calls) == 1
        assert len(list(roots['outbox'].iterdir())) == 1
        (project / 'notes.txt').write_text('changed')
        with pytest.raises(TransferConflict) as captured:
            svc.export_files(['notes.txt'], request_id='export-idem', target='x')
        assert captured.value.code == 'request_id_conflict'
        with pytest.raises(TransferValidationError):
            svc.export_files(['notes.txt'], request_id='bad id')
    finally:
        svc.close()


def test_export_rejects_binary_reserved_missing_and_symlink(config, roots):
    project = roots['project']
    (project / 'file.bin').write_bytes(b'\x00\xff\x01')
    (project / 'manifest.json').write_text('{}')
    (project / 'real.txt').write_text('ok')
    (project / 'link.txt').symlink_to(project / 'real.txt')
    gate = FakeGate(['allowed'])
    svc = TransferService(config, gate=gate)
    try:
        with pytest.raises(TransferError) as captured:
            svc.export_files(['file.bin'])
        assert captured.value.code == 'binary_review_unsupported'
        with pytest.raises(TransferValidationError) as captured:
            svc.export_files(['manifest.json'])
        assert captured.value.code == 'reserved_path'
        with pytest.raises(TransferValidationError) as captured:
            svc.export_files(['missing.txt'])
        assert captured.value.code == 'file_not_found'
        with pytest.raises(TransferValidationError) as captured:
            svc.export_files(['link.txt'])
        assert captured.value.code == 'unsafe_target'
        assert gate.calls == []
        assert list(roots['outbox'].iterdir()) == []
    finally:
        svc.close()


def test_export_requires_gate_and_handles_gate_failure(config, roots):
    (roots['project'] / 'notes.txt').write_text('hi')
    svc = TransferService(config)
    try:
        with pytest.raises(TransferGateError):
            svc.export_files(['notes.txt'])
    finally:
        svc.close()

    class BrokenGate:
        def submit_export_review(self, payload):
            raise TransferGateError('offline')

    svc = TransferService(config, gate=BrokenGate())
    try:
        with pytest.raises(TransferGateError):
            svc.export_files(['notes.txt'], request_id='export-fail')
        assert list(roots['outbox'].iterdir()) == []
        events = svc.list_events()
        assert events[0]['outcome'] == 'gate_failed'
        with pytest.raises(TransferNotFound):
            svc.get_job('missing')
    finally:
        svc.close()


def test_export_failure_during_copy_cleans_staging(config, roots, monkeypatch):
    (roots['project'] / 'notes.txt').write_text('hello')
    gate = FakeGate(['allowed'])
    real_write = service_module.write_new_file
    calls = {'count': 0}

    def failing_write(*args, **kwargs):
        calls['count'] += 1
        if calls['count'] == 2:
            raise OSError('disk full')
        return real_write(*args, **kwargs)

    monkeypatch.setattr(service_module, 'write_new_file', failing_write)
    svc = TransferService(config, gate=gate)
    try:
        with pytest.raises(TransferError) as captured:
            svc.export_files(['notes.txt'], request_id='export-copy-fail', target='x')
        assert captured.value.code == 'export_copy_failed'
        assert list(roots['outbox'].iterdir()) == []
        job = svc.store.get_job_by_request('export-copy-fail')
        assert job['status'] == 'copy_failed'
    finally:
        svc.close()
