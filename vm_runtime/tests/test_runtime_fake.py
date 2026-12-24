import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from string import Template

import pytest

from guardian_vm_runtime import (
    BoundaryError,
    RuntimeFailure,
    VMRuntime,
    VMSpec,
    build_vm_argv,
)

from conftest import (
    QEMU_IMG,
    WS_ID,
    create_qcow2,
    make_spec,
    make_workspace_dirs,
    mode_of,
    sha256_file,
)

pytestmark = pytest.mark.skipif(not QEMU_IMG, reason='qemu-img is required for runtime tests')

FAKE_QEMU_TEMPLATE = Template(r'''#!$PYTHON
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

LOG_PATH = Path($LOG_PATH)
ENV_PATH = Path($ENV_PATH)
IGNORE_QUIT = Path($IGNORE_QUIT)
IGNORE_TERM = Path($IGNORE_TERM)


def cleanup(pidfile, sock_path):
    for path in (pidfile, sock_path):
        try:
            os.unlink(path)
        except OSError:
            pass


def serve(args):
    pidfile = Path(args[args.index('-pidfile') + 1])
    qmp = args[args.index('-qmp') + 1]
    assert qmp.startswith('unix:') and qmp.endswith(',server=on,wait=off'), qmp
    sock_path = Path(qmp[len('unix:'):-len(',server=on,wait=off')])
    status = 'running'
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        os.unlink(sock_path)
    except OSError:
        pass
    server.bind(str(sock_path))
    server.listen(5)
    server.settimeout(0.2)
    pidfile.write_text(str(os.getpid()))

    def on_term(signum, frame):
        if IGNORE_TERM.exists():
            return
        cleanup(pidfile, sock_path)
        os._exit(0)

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)

    stopping = False
    while not stopping:
        try:
            conn, _ = server.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        conn.settimeout(1.0)
        handle = conn.makefile('rwb')
        try:
            handle.write((json.dumps({'QMP': {'version': {'qemu': {'major': 11}}, 'capabilities': ['oob']}}) + '\n').encode())
            handle.flush()
            while True:
                line = handle.readline()
                if not line:
                    break
                message = json.loads(line.decode('utf-8'))
                cmd = message.get('execute')
                if cmd == 'qmp_capabilities':
                    reply = {'return': {}}
                elif cmd == 'query-status':
                    reply = {'return': {'status': status, 'running': status == 'running'}}
                elif cmd == 'stop':
                    status = 'paused'
                    handle.write((json.dumps({'event': 'STOP'}) + '\n').encode())
                    handle.flush()
                    reply = {'return': {}}
                elif cmd == 'cont':
                    status = 'running'
                    handle.write((json.dumps({'event': 'RESUME'}) + '\n').encode())
                    handle.flush()
                    reply = {'return': {}}
                elif cmd == 'quit':
                    if IGNORE_QUIT.exists():
                        continue
                    handle.write((json.dumps({'return': {}}) + '\n').encode())
                    handle.flush()
                    stopping = True
                    break
                else:
                    reply = {'error': {'class': 'CommandNotFound', 'desc': 'unknown'}}
                handle.write((json.dumps(reply) + '\n').encode())
                handle.flush()
        except Exception:
            pass
        finally:
            try:
                handle.close()
            except Exception:
                pass
            try:
                conn.close()
            except Exception:
                pass
    cleanup(pidfile, sock_path)
    try:
        server.close()
    except Exception:
        pass


def main():
    args = sys.argv[1:]
    if args and args[0] == '--child':
        serve(args[1:])
        return 0
    LOG_PATH.write_text(json.dumps({'argv': args, 'env': dict(os.environ)}))
    if $SLEEP > 0:
        time.sleep($SLEEP)
        return 0
    if $EXIT_CODE:
        print('fake qemu startup failure', file=sys.stderr)
        return $EXIT_CODE
    proc = subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), '--child', *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        start_new_session=True,
    )
    pidfile = Path(args[args.index('-pidfile') + 1])
    deadline = time.time() + 3.0
    while time.time() < deadline:
        if pidfile.exists():
            return 0
        if proc.poll() is not None:
            return proc.returncode or 1
        time.sleep(0.01)
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
''')


def make_fake_qemu(tmp_path, *, name='qemu-system-x86_64', sleep=0, exit_code=0):
    log_path = tmp_path / 'fake-qemu-log.json'
    env_path = tmp_path / 'fake-qemu-env.json'
    ignore_quit = tmp_path / 'ignore-quit'
    ignore_term = tmp_path / 'ignore-term'
    script = tmp_path / name
    script.write_text(FAKE_QEMU_TEMPLATE.safe_substitute(
        PYTHON=sys.executable,
        LOG_PATH=repr(str(log_path)),
        ENV_PATH=repr(str(env_path)),
        IGNORE_QUIT=repr(str(ignore_quit)),
        IGNORE_TERM=repr(str(ignore_term)),
        SLEEP=float(sleep),
        EXIT_CODE=int(exit_code),
    ))
    script.chmod(0o700)
    return script, log_path, env_path, ignore_quit, ignore_term


def make_runtime(tmp_path, script, *, timeout=5.0, qemu_img_path=None):
    return VMRuntime(
        qemu_path=str(script),
        qemu_img_path=str(qemu_img_path or QEMU_IMG),
        state_dir=tmp_path / 'state',
        command_timeout=timeout,
        require_kvm=False,
    )


def read_fake_record(log_path):
    return json.loads(log_path.read_text())


def test_fake_qemu_lifecycle_argv_env_and_cleanup(tmp_path):
    script, log_path, env_path, _ignore_quit, _ignore_term = make_fake_qemu(tmp_path)
    project, env = make_workspace_dirs(tmp_path)
    (project / 'main.py').write_text('print("hello")\n')
    (env / 'tool.txt').write_text('tool\n')
    base = create_qcow2(tmp_path / 'base.qcow2')
    spec = VMSpec(
        public_id=WS_ID,
        image_path=base,
        project_dir=project,
        env_dir=env,
        cpu_cores=2,
        memory_mb=1024,
        base_sha256=sha256_file(base),
    )
    runtime = make_runtime(tmp_path, script)
    assert runtime.status(WS_ID) is None

    os.environ['GUARDIAN_TEST_SECRET_TOKEN'] = 'super-secret-value'
    try:
        assert runtime.launch(spec) == WS_ID
    finally:
        os.environ.pop('GUARDIAN_TEST_SECRET_TOKEN', None)

    vm_dir = tmp_path / 'state' / 'vms' / WS_ID
    assert vm_dir.is_dir()
    assert mode_of(vm_dir) == 0o700
    assert (vm_dir / 'overlay.qcow2').is_file()
    assert (vm_dir / 'qmp.sock').exists()
    assert (vm_dir / 'qemu.pid').is_file()
    assert (vm_dir / 'qemu.log').is_file()
    assert mode_of(vm_dir / 'qemu.log') == 0o600
    assert runtime.status(WS_ID) == 'running'

    record = read_fake_record(log_path)
    argv = record['argv']
    env_snapshot = record['env']
    assert argv[:3] == ['-enable-kvm', '-machine', 'q35']
    assert argv[argv.index('-nic') + 1] == 'none'
    assert argv.count('-virtfs') == 2
    assert f'local,path={project},mount_tag=project,security_model=none,readonly=off' in argv
    assert f'local,path={env},mount_tag=env,security_model=none,readonly=off' in argv
    assert f'file={vm_dir / "overlay.qcow2"},if=virtio,format=qcow2' in argv
    assert argv[argv.index('-display') + 1] == 'none'
    assert argv[-1] == '-daemonize'
    assert env_snapshot.get('GUARDIAN_TEST_SECRET_TOKEN') is None
    assert 'PATH' in env_snapshot
    assert set(env_snapshot) <= {'PATH', 'LANG', 'LC_ALL', 'LC_CTYPE', 'LC_MESSAGES', 'TZ', 'TMPDIR'}

    info_result = subprocess.run(
        [QEMU_IMG, 'info', '--output=json', str(vm_dir / 'overlay.qcow2')],
        capture_output=True, text=True, timeout=10, check=True,
    )
    backing = json.loads(info_result.stdout)['backing-filename']
    assert Path(backing) == base

    assert runtime.pause(WS_ID) == 'paused'
    assert runtime.status(WS_ID) == 'paused'
    assert runtime.unpause(WS_ID) == 'running'
    assert runtime.status(WS_ID) == 'running'

    runtime.stop(WS_ID)
    assert runtime.status(WS_ID) == 'stopped'
    assert not (vm_dir / 'qemu.pid').exists()
    assert not (vm_dir / 'qmp.sock').exists()
    assert (vm_dir / 'overlay.qcow2').is_file()

    assert runtime.remove(WS_ID) is True
    assert not vm_dir.exists()
    assert runtime.status(WS_ID) is None
    assert (project / 'main.py').read_text() == 'print("hello")\n'
    assert (env / 'tool.txt').read_text() == 'tool\n'
    assert runtime.remove(WS_ID, missing_ok=True) is False
    with pytest.raises(RuntimeFailure):
        runtime.remove(WS_ID)
    with pytest.raises(BoundaryError):
        runtime.status('../escape')
    with pytest.raises(BoundaryError):
        runtime.remove('../escape', missing_ok=True)


def test_lifecycle_methods_on_missing_vm(tmp_path):
    script, *_ = make_fake_qemu(tmp_path)
    runtime = make_runtime(tmp_path, script)
    with pytest.raises(RuntimeFailure):
        runtime.pause(WS_ID)
    with pytest.raises(RuntimeFailure):
        runtime.unpause(WS_ID)
    assert runtime.stop(WS_ID) is None
    with pytest.raises(RuntimeFailure):
        runtime.remove(WS_ID)
    assert runtime.status(WS_ID) is None


def test_fake_qemu_seed_iso_copied_readonly_and_removed(tmp_path):
    script, log_path, _env_path, _ignore_quit, _ignore_term = make_fake_qemu(tmp_path)
    project, env = make_workspace_dirs(tmp_path)
    base = create_qcow2(tmp_path / 'base.qcow2')
    seed_bytes = b'ISO-9660-seed-payload' * 64
    seed = tmp_path / 'lab-seed.iso'
    seed.write_bytes(seed_bytes)
    spec = VMSpec(
        public_id=WS_ID,
        image_path=base,
        project_dir=project,
        env_dir=env,
        cpu_cores=1,
        memory_mb=512,
        seed_iso=seed,
    )
    runtime = make_runtime(tmp_path, script)
    runtime.launch(spec)
    vm_dir = tmp_path / 'state' / 'vms' / WS_ID
    seed_copy = vm_dir / 'seed.iso'
    assert seed_copy.is_file()
    assert seed_copy.read_bytes() == seed_bytes
    assert mode_of(seed_copy) == 0o400
    argv = read_fake_record(log_path)['argv']
    assert f'file={seed_copy},media=cdrom,readonly=on' in argv
    assert argv.count('-drive') == 2
    assert not any(str(seed) in value for value in argv)
    assert seed.exists()

    runtime.stop(WS_ID)
    assert runtime.status(WS_ID) == 'stopped'
    runtime.remove(WS_ID)
    assert not seed_copy.exists()
    assert seed.exists()


def test_fake_qemu_failed_launch_cleans_up_and_reports_log(tmp_path):
    script, _log, _env, _iq, _it = make_fake_qemu(tmp_path, exit_code=7)
    spec = make_spec(tmp_path)
    runtime = make_runtime(tmp_path, script)
    with pytest.raises(RuntimeFailure, match='fake qemu startup failure'):
        runtime.launch(spec)
    vm_dir = tmp_path / 'state' / 'vms' / WS_ID
    assert not vm_dir.exists()
    assert runtime.status(WS_ID) is None


def test_fake_qemu_startup_timeout_cleans_up(tmp_path):
    script, *_ = make_fake_qemu(tmp_path, sleep=5)
    spec = make_spec(tmp_path)
    runtime = make_runtime(tmp_path, script, timeout=0.3)
    started = time.monotonic()
    with pytest.raises(RuntimeFailure, match='did not respond in time'):
        runtime.launch(spec)
    assert time.monotonic() - started < 3.0
    vm_dir = tmp_path / 'state' / 'vms' / WS_ID
    assert not vm_dir.exists()
    assert runtime.status(WS_ID) is None


def test_launch_rejects_bad_checksum_and_non_qcow2(tmp_path):
    script, *_ = make_fake_qemu(tmp_path)
    runtime = make_runtime(tmp_path, script)
    spec = make_spec(tmp_path, base_sha256='0' * 64)
    with pytest.raises(BoundaryError, match='sha256'):
        runtime.launch(spec)
    vm_dir = tmp_path / 'state' / 'vms' / WS_ID
    assert not vm_dir.exists()
    assert runtime.status(WS_ID) is None

    raw = tmp_path / 'raw.bin'
    raw.write_bytes(b'this is not qcow2')
    project, env = make_workspace_dirs(tmp_path)
    raw_spec = VMSpec(WS_ID, raw, project, env, 1, 512)
    with pytest.raises(BoundaryError):
        runtime.launch(raw_spec)
    assert not vm_dir.exists()
    assert runtime.status(WS_ID) is None


def test_status_cleans_stale_control_files_without_killing_unrelated_pid(tmp_path):
    script, *_ = make_fake_qemu(tmp_path)
    runtime = make_runtime(tmp_path, script)
    vm_dir = runtime.vms_dir / WS_ID
    vm_dir.mkdir(mode=0o700)
    victim = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
    try:
        (vm_dir / 'overlay.qcow2').write_bytes(b'stale')
        (vm_dir / 'qemu.pid').write_text(str(victim.pid))
        (vm_dir / 'qmp.sock').write_text('not really a socket')

        assert runtime.status(WS_ID) == 'stopped'
        assert not (vm_dir / 'qemu.pid').exists()
        assert not (vm_dir / 'qmp.sock').exists()
        assert victim.poll() is None

        assert runtime.stop(WS_ID) is None
        assert victim.poll() is None

        (vm_dir / 'qemu.pid').write_text('not-a-pid')
        (vm_dir / 'qmp.sock').write_bytes(b'')
        assert runtime.status(WS_ID) == 'stopped'
        assert not (vm_dir / 'qemu.pid').exists()
        assert not (vm_dir / 'qmp.sock').exists()
        assert victim.poll() is None

        assert runtime.remove(WS_ID) is True
        assert victim.poll() is None
        assert not vm_dir.exists()
    finally:
        victim.terminate()
        try:
            victim.wait(timeout=5)
        except subprocess.TimeoutExpired:
            victim.kill()
            victim.wait(timeout=5)


def test_stop_escalates_quit_to_term_and_kill(tmp_path):
    script, _log, _env, ignore_quit, ignore_term = make_fake_qemu(tmp_path)
    spec = make_spec(tmp_path)
    runtime = make_runtime(tmp_path, script, timeout=0.5)
    vm_dir = tmp_path / 'state' / 'vms' / WS_ID

    runtime.launch(spec)
    ignore_quit.write_text('1')
    runtime.stop(WS_ID)
    assert runtime.status(WS_ID) == 'stopped'
    assert not (vm_dir / 'qemu.pid').exists()

    ignore_term.write_text('1')
    runtime.launch(spec)
    runtime.stop(WS_ID)
    assert runtime.status(WS_ID) == 'stopped'
    assert not (vm_dir / 'qemu.pid').exists()
    assert not (vm_dir / 'qmp.sock').exists()
    runtime.remove(WS_ID)


def test_qemu_img_invocations_are_fixed_argv(tmp_path):
    script, *_ = make_fake_qemu(tmp_path)
    calls = tmp_path / 'qemu-img-calls.jsonl'
    wrapper = tmp_path / 'qemu-img'
    wrapper.write_text(
        f'#!{sys.executable}\n'
        'import json, os, sys\n'
        f'from pathlib import Path\n'
        f'with Path({str(calls)!r}).open("a") as handle:\n'
        '    handle.write(json.dumps(sys.argv[1:]) + "\\n")\n'
        f'os.execv({QEMU_IMG!r}, [{QEMU_IMG!r}, *sys.argv[1:]])\n'
    )
    wrapper.chmod(0o700)
    spec = make_spec(tmp_path)
    runtime = make_runtime(tmp_path, script, qemu_img_path=wrapper)
    runtime.launch(spec)
    runtime.stop(WS_ID)
    runtime.remove(WS_ID)

    logged = [json.loads(line) for line in calls.read_text().splitlines()]
    assert logged[0] == ['info', '--output=json', str(spec.image_path)]
    vm_dir = tmp_path / 'state' / 'vms' / WS_ID
    assert logged[1] == [
        'create', '-f', 'qcow2', '-F', 'qcow2', '-b', str(spec.image_path),
        str(vm_dir / 'overlay.qcow2'),
    ]
    assert all(isinstance(entry, list) and all(isinstance(value, str) for value in entry) for entry in logged)


def test_launch_replaces_existing_running_vm(tmp_path):
    script, *_ = make_fake_qemu(tmp_path)
    spec = make_spec(tmp_path)
    runtime = make_runtime(tmp_path, script)
    runtime.launch(spec)
    vm_dir = tmp_path / 'state' / 'vms' / WS_ID
    first_pid = int((vm_dir / 'qemu.pid').read_text())
    assert runtime.launch(spec) == WS_ID
    second_pid = int((vm_dir / 'qemu.pid').read_text())
    assert first_pid != second_pid
    assert runtime.status(WS_ID) == 'running'
    runtime.stop(WS_ID)
    runtime.remove(WS_ID)
