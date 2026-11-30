"""Start the isolated local build instance without trusting a stale pid file."""
import argparse
import hashlib
import json
import os
import signal
import subprocess
import time
from pathlib import Path


def need(value, reason):
    if not value:
        raise RuntimeError(reason)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--boot-id', required=True)
    args = p.parse_args()
    need(os.geteuid() == 0 and os.uname().nodename.split('.')[0] == 'agent1', 'identity differs')
    need(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == args.boot_id, 'boot differs')
    work = Path('/home/jwk/root/benchmark55')
    base = Path('/home/jwk/root/shared-lower-87440b/server-r4')
    manifest = work / 'manifest.json'
    previous = work / 'previous-server-config.toml'
    current = base / 'config.toml'
    need(manifest.is_file() and previous.is_file(), 'retained build state missing')
    data = json.loads(manifest.read_bytes())
    need(len(data.get('cases', [])) == 55, 'manifest is not 55')
    need(all(row['case']['cpu_count'] == 2 and row['case']['memory_mib'] == 4096 for row in data['cases']),
         'manifest is not 2u4g')
    need(current.read_text() == previous.read_text(), 'current config changed unexpectedly')
    consumers = []
    server = None
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            exe = os.readlink(proc / 'exe')
            argv = (proc / 'cmdline').read_bytes().split(b'\0')
        except OSError:
            continue
        need(Path(exe).name != 'firecracker', 'live sandbox; preserve')
        if Path(exe).name in ('server', 'uvm-ublk-daemon') and str(current).encode() in argv:
            consumers.append((0 if Path(exe).name == 'server' else 1, int(proc.name), exe, argv))
            if Path(exe).name == 'server':
                server = Path(exe)
    for _, pid, exe, argv in sorted(consumers):
        proc = Path('/proc') / str(pid)
        if not (proc / 'exe').exists():
            continue
        try:
            if os.readlink(proc / 'exe') != exe or (proc / 'cmdline').read_bytes().split(b'\0') != argv:
                continue
        except OSError:
            continue
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + 30
        while (proc / 'exe').exists() and time.monotonic() < deadline:
            time.sleep(.2)
        need(not (proc / 'exe').exists(), 'consumer did not stop')
    if server is None:
        server = Path('/opt/aenv-shared-lower-87440b/bin/server')
    need(server.is_file() and os.access(server, os.X_OK), 'new server binary unavailable')
    runtime = Path('/run/aenv-benchmark55')
    runtime.mkdir(mode=0o700, exist_ok=True)
    config = previous.read_text().replace(str(base / 'h'), str(work / 'h')).replace(str(base / 'r'), str(runtime / 'server'))
    config = '\n'.join('snapshot_store = ' + json.dumps(str(work / 'snapshot-store'))
                       if line.strip().startswith('snapshot_store =') else line
                       for line in config.splitlines()) + '\n'
    current.write_text(config)
    env = dict(os.environ)
    env.update(API_ADDR='127.0.0.1:8000', AENV_API_KEY=(base / 'api-key').read_text().strip(),
               AENV_UBLK_DAEMON_BINARY_PATH='/opt/aenv-shared-lower-87440b/bin/uvm-ublk-daemon',
               RUST_LOG='info', TMPDIR='/run/aenv-shared-87440b-r4/firecracker',
               NO_PROXY='localhost,127.0.0.1', no_proxy='localhost,127.0.0.1')
    with (work / 'server-build-resume-066.log').open('xb') as output:
        child = subprocess.Popen([str(server), '--config', str(current)], env=env,
                                 extra_groups=[0, 1205], stdin=subprocess.DEVNULL,
                                 stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        need(child.poll() is None, 'build Server exited; inspect server log')
        health = subprocess.run(['/usr/bin/curl', '--noproxy', '*', '-fsS', '--max-time', '2',
                                 'http://127.0.0.1:8000/health'], capture_output=True, timeout=5)
        if health.returncode == 0:
            break
        time.sleep(1)
    else:
        raise RuntimeError('build Server health timeout')
    (base / 'pid').write_text(str(child.pid))
    ls = subprocess.run(['/usr/local/bin/aenv', 'ls'], capture_output=True, env=env, timeout=30)
    need(ls.returncode == 0, 'adapted CLI did not reach build Server')
    print(json.dumps({'status': 'BENCH55_LOCAL_BUILD_READY', 'node': 'agent1', 'pid': child.pid,
                      'port': 8000, 'mode': 'local', 'templatesToBuild': 55,
                      'manifest': str(manifest),
                      'manifestSha256': hashlib.sha256(manifest.read_bytes()).hexdigest(),
                      'snapshotStore': str(work / 'snapshot-store'), 'cliLsExit': ls.returncode}), flush=True)


if __name__ == '__main__':
    main()
