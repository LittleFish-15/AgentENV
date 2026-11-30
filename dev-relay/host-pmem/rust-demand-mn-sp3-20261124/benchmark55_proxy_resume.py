"""Correct Guest proxy bypass and resume native template preparation."""
import argparse
import json
import os
import runpy
import signal
import subprocess
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--boot-id', required=True)
    args = parser.parse_args()
    if os.geteuid() != 0 or os.uname().nodename.split('.')[0] != 'agent1' or Path('/proc/sys/kernel/random/boot_id').read_text().strip() != args.boot_id:
        raise RuntimeError('identity differs')
    base = Path('/home/jwk/root/shared-lower-87440b/server-r4')
    work = Path('/home/jwk/root/benchmark55')
    pid = int((base / 'pid').read_text())
    server = os.readlink(f'/proc/{pid}/exe')
    env = {key.decode(): value.decode() for item in Path(f'/proc/{pid}/environ').read_bytes().split(b'\0') if b'=' in item for key, value in [item.split(b'=', 1)]}
    processes = []
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            exe = os.readlink(proc / 'exe')
            argv = (proc / 'cmdline').read_bytes().split(b'\0')
        except OSError:
            continue
        if Path(exe).name == 'firecracker':
            raise RuntimeError('live Guest; preserve')
        if Path(exe).name in ('server', 'uvm-ublk-daemon') and str(base / 'config.toml').encode() in argv:
            processes.append((0 if Path(exe).name == 'server' else 1, int(proc.name), exe))
    for _, target, exe in sorted(processes):
        path = Path(f'/proc/{target}/exe')
        if not path.exists():
            continue
        if os.readlink(path) != exe:
            raise RuntimeError('process changed')
        os.kill(target, signal.SIGTERM)
        deadline = time.monotonic() + 30
        while path.exists() and time.monotonic() < deadline:
            time.sleep(.2)
        if path.exists():
            raise RuntimeError('consumer did not stop')
    bypass = 'localhost,127.0.0.1,169.254.0.0/16,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16'
    env.update(NO_PROXY=bypass, no_proxy=bypass)
    with (work / 'server-proxy-fix-072.log').open('xb') as log:
        child = subprocess.Popen([server, '--config', str(base / 'config.toml')], env=env,
                                 extra_groups=[0, 1205], stdin=subprocess.DEVNULL,
                                 stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    for attempt in range(120):
        if child.poll() is not None:
            raise RuntimeError('Server exited')
        if subprocess.run(['/usr/bin/curl', '--noproxy', '*', '-fsS', '--max-time', '2', 'http://127.0.0.1:8000/health'], capture_output=True).returncode == 0:
            break
        time.sleep(1)
    else:
        raise RuntimeError('Server health timeout')
    (base / 'pid').write_text(str(child.pid))
    state_path = work / 'build-state.json'
    original = state_path.read_bytes()
    (work / 'build-state-before-proxy-072.json').write_bytes(original)
    state = json.loads(original)
    for entry in state['cases'].values():
        if entry['state'] == 'ERROR':
            entry['failed_attempts'] = [dict(entry)]
            entry['state'] = 'NEW'
    state_path.write_text(json.dumps(state, indent=2))
    print('BENCH55_GUEST_PROXY_BYPASS_FIXED', flush=True)
    runpy.run_path('/root/agentenv-mn-sp3/relay-sp3-20261124/jobs/mn-sp3-benchmark55-build-067-node-m/task.py', run_name='__main__')


if __name__ == '__main__':
    main()
