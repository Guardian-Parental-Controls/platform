import pytest

from guardian_transfer.service import TransferConfig


@pytest.fixture
def roots(tmp_path):
    return {
        'project': tmp_path / 'project',
        'inbox': tmp_path / 'inbox',
        'outbox': tmp_path / 'outbox',
        'state': tmp_path / 'state',
    }


@pytest.fixture
def config(roots):
    return TransferConfig.from_paths(
        project_root=roots['project'],
        import_root=roots['inbox'],
        export_root=roots['outbox'],
        state_dir=roots['state'],
    )


class FakeGate:
    def __init__(self, statuses=None, duplicate=False):
        self.statuses = list(statuses or ['allowed'])
        self.duplicate = duplicate
        self.calls = []

    def submit_export_review(self, payload):
        self.calls.append(payload)
        status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        return {
            'success': True,
            'duplicate': self.duplicate,
            'review': {
                'id': 41,
                'request_id': payload['request_id'],
                'status': status,
                'outcome': 'allowed' if status == 'allowed' else 'blocked',
                'summary': f'Review status {status}',
                'findings': [],
            },
        }
