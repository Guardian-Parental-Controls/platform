import json

from guardian_supervisor.config import SupervisorConfig
from guardian_supervisor.errors import GatewayError
from guardian_supervisor.preflight import run_preflight
from guardian_supervisor.security import (
    key_id_for,
    load_or_create_signing_key,
    public_key_b64,
)

from guardian_supervisor.images import create_signed_manifest

WS_ID = 'ws_abcdefghijklmnop'
VALID_TOKEN = 'gws_sup_' + 'x' * 32
IMAGE = 'sha256:' + 'a' * 64


def _setup(tmp_path, *, with_catalogue=True, **overrides):
    key = load_or_create_signing_key(tmp_path / 'catalogue-signing.pem')
    key_id = key_id_for(key)
    trusted = tmp_path / 'trusted_keys.json'
    trusted.write_text(json.dumps({key_id: public_key_b64(key)}))
    images = tmp_path / 'images.json'
    if with_catalogue:
        images.write_text(json.dumps(create_signed_manifest({'starter@mvp-1': IMAGE}, key_id, key)))
    state = tmp_path / 'state'
    workspaces = tmp_path / 'workspaces'
    if not state.exists():
        state.mkdir(mode=0o700)
    if not workspaces.exists():
        workspaces.mkdir(mode=0o750)
    values = {
        'server_url': 'http://127.0.0.1:5000',
        'workspace_public_id': WS_ID,
        'token': VALID_TOKEN,
        'state_dir': state,
        'workspaces_root': workspaces,
        'images_file': images,
        'image_trusted_keys_file': trusted,
    }
    values.update(overrides)
    return SupervisorConfig(**values)


def _run(config, tmp_path, *, create=True, **overrides):
    kwargs = {
        'euid': 1000,
        'platform_name': 'linux',
        'podman_probe': lambda path: {'rootless': True, 'version': '5.0.0', 'seccomp_enabled': True},
        'cgroup_controllers': tmp_path / 'cgroup.controllers',
        'userns_clone': tmp_path / 'unprivileged_userns_clone',
        'max_user_namespaces': tmp_path / 'max_user_namespaces',
    }
    if create:
        (tmp_path / 'cgroup.controllers').write_text('cpuset cpu io memory pids\n')
        (tmp_path / 'unprivileged_userns_clone').write_text('1\n')
        (tmp_path / 'max_user_namespaces').write_text('15000\n')
    kwargs.update(overrides)
    return run_preflight(config, **kwargs)


def test_preflight_passes_ready_host_and_reports_warning_without_gateway(tmp_path):
    report = _run(_setup(tmp_path), tmp_path)
    assert report['ready'] is True
    by_name = {check['name']: check for check in report['checks']}
    assert by_name['linux']['status'] == 'pass'
    assert by_name['podman_rootless']['detail'].startswith('Podman 5.0.0 rootless')
    assert by_name['signed_image_catalogue']['status'] == 'pass'
    assert '1 image reference' in by_name['signed_image_catalogue']['detail']
    assert by_name['workspace_gateway']['status'] == 'warn'


def test_preflight_fails_closed_for_root_bad_podman_and_missing_cgroup(tmp_path):
    config = _setup(tmp_path)

    def broken(_path):
        raise RuntimeError('Podman is not running rootless.')

    report = _run(
        config, tmp_path, create=False, euid=0, podman_probe=broken,
        cgroup_controllers=tmp_path / 'missing-cgroup',
        userns_clone=tmp_path / 'unprivileged_userns_clone',
    )
    assert report['ready'] is False
    failures = {check['name'] for check in report['checks'] if check['status'] == 'fail'}
    assert {'dedicated_non_root_user', 'podman_rootless', 'cgroup_v2'} <= failures


def test_preflight_checks_sysctls_and_reports_absent_clone_sysctl_as_warning(tmp_path):
    config = _setup(tmp_path)
    report = _run(
        config, tmp_path, create=False,
        userns_clone=tmp_path / 'missing-clone',
        max_user_namespaces=tmp_path / 'zero-namespaces',
    )
    by_name = {check['name']: check for check in report['checks']}
    assert by_name['unprivileged_userns']['status'] == 'warn'
    assert by_name['user_namespace_budget']['status'] == 'fail'
    assert report['ready'] is False


def test_preflight_rejects_open_permissions_and_symlinked_directories(tmp_path):
    open_state = tmp_path / 'open-state'
    open_state.mkdir(mode=0o755)
    open_state.chmod(0o755)
    closed_state = tmp_path / 'closed-state'
    closed_state.mkdir(mode=0o700)
    config = _setup(tmp_path, state_dir=closed_state)
    open_report = _run(_setup(tmp_path, state_dir=open_state), tmp_path)
    by_name = {check['name']: check for check in open_report['checks']}
    assert by_name['state_directory']['status'] == 'fail'

    link = tmp_path / 'state-link'
    link.symlink_to(closed_state)
    raw_config = _setup(tmp_path, state_dir=closed_state)
    # Construct a config-like object with the resolved path replaced to exercise
    # the post-resolution symlink check directly.
    object.__setattr__(raw_config, 'state_dir', link)
    link_report = _run(raw_config, tmp_path)
    by_link = {check['name']: check for check in link_report['checks']}
    assert by_link['state_directory']['status'] == 'fail'
    assert 'symlink' in by_link['state_directory']['detail']


def test_preflight_fails_without_signed_images(tmp_path):
    config = _setup(tmp_path, with_catalogue=False)
    report = _run(config, tmp_path)
    by_name = {check['name']: check for check in report['checks']}
    assert by_name['signed_image_catalogue']['status'] == 'fail'
    assert report['ready'] is False


def test_preflight_checks_configured_gateway(tmp_path):
    class FakeGateway:
        def __init__(self, fail=False):
            self.fail = fail

        def get_policy(self):
            if self.fail:
                raise GatewayError('Gateway admin API is not reachable.')
            return {'web_enabled': True, 'grants': []}

    config = _setup(
        tmp_path, gateway_admin_url='http://127.0.0.1:8765',
        gateway_admin_token='gateway-admin-token-0001',
    )
    good = _run(config, tmp_path, gateway_client=FakeGateway())
    assert {c['name']: c for c in good['checks']}['workspace_gateway']['status'] == 'pass'
    bad = _run(config, tmp_path, gateway_client=FakeGateway(fail=True))
    by_name = {c['name']: c for c in bad['checks']}
    assert by_name['workspace_gateway']['status'] == 'fail'
    assert bad['ready'] is False


def test_cli_preflight_prints_report_without_taking_lock(tmp_path, monkeypatch, capsys):
    from guardian_supervisor import cli

    config = _setup(tmp_path)
    monkeypatch.setattr(cli, 'SupervisorConfig', type(
        'FakeConfig', (), {
            'from_values': staticmethod(lambda **kwargs: config),
        },
    ))
    monkeypatch.setattr(
        'guardian_supervisor.preflight.run_preflight',
        lambda cfg: {'ready': True, 'checks': []},
    )
    assert cli.main(['--preflight']) == 0
    assert json.loads(capsys.readouterr().out) == {'ready': True, 'checks': []}
