"""Check registry transport before resuming retained eight-build scheduler."""
import hashlib
import json
import os
import runpy
import subprocess
from pathlib import Path


def main():
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            command = (proc / 'cmdline').read_bytes()
        except OSError:
            continue
        if b'/mn-sp3-benchmark55-parallel8-076-node-m/task.py' in command:
            raise RuntimeError('previous scheduler still running; preserve')
    base = Path('/home/jwk/root/shared-lower-87440b/server-r4')
    pid = int((base / 'pid').read_text())
    env = dict(item.split(b'=', 1) for item in Path(f'/proc/{pid}/environ').read_bytes().split(b'\0') if b'=' in item)
    env = {key.decode(): value.decode() for key, value in env.items()}
    rows = json.loads(Path('/home/jwk/root/benchmark55/manifest.json').read_bytes())['cases']
    regctl = '/home/jwk/agent/sp3-mn/relay-guest-assets-001/deps/regctl/v0.11.5/regctl'
    result = subprocess.run([regctl, 'manifest', 'get', '--format', 'raw-body', rows[-1]['pinnedImage']], env=env, capture_output=True, timeout=90)
    if result.returncode:
        print('REGISTRY_PREFLIGHT_FAILED_NO_BUILD_SUBMITTED', flush=True)
        raise RuntimeError('registry transport remains unavailable')
    source = Path('/root/agentenv-mn-sp3/relay-sp3-20261124/jobs/mn-sp3-benchmark55-parallel8-076-node-m/task.py')
    if hashlib.sha256(source.read_bytes()).hexdigest() != 'de9b3b847b341b2ea81d81093e15bdc60cb69167d78dda5b85af04596b231b13':
        raise RuntimeError('retained scheduler differs')
    runpy.run_path(str(source), run_name='__main__')


if __name__ == '__main__':
    main()

