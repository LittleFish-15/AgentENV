"""Read the failed build startup and restore the known local API deployment."""
import argparse
import json
import os
import re
import subprocess
import time
from pathlib import Path


def need(value, reason):
    if not value:
        raise RuntimeError(reason)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--boot-id', required=True)
    args = parser.parse_args()
    need(os.geteuid() == 0 and os.uname().nodename.split('.')[0] == 'agent1'
         and Path('/proc/sys/kernel/random/boot_id').read_text().strip() == args.boot_id, 'identity differs')
    work = Path('/home/jwk/root/benchmark55')
    base = Path('/home/jwk/root/shared-lower-87440b/server-r4')
    log = work / 'server-build.log'
    with log.open('rb') as stream:
        stream.seek(max(0, log.stat().st_size - 20000))
        text = stream.read(20000).decode('utf8', 'replace')
    lines = [line[:2000] for line in text.splitlines()
             if not re.search(r'(?i)token|password|authorization|api.key|private.key', line)]
    print(json.dumps({'buildServerStartupLog': lines[-100:]}), flush=True)
    manifest = json.loads((work / 'manifest.json').read_bytes())
    need(len(manifest['cases']) == 55, 'incomplete pinned manifest')
    print(json.dumps({'pinnedImages': len(manifest['cases']),
                      'all2u4g': all(row['case']['cpu_count'] == 2 and row['case']['memory_mib'] == 4096
                                     for row in manifest['cases'])}), flush=True)
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            exe = os.readlink(proc / 'exe')
        except OSError:
            continue
        need(Path(exe).name not in ('server', 'uvm-ublk-daemon', 'firecracker'),
             'runtime remains; preserve and reconcile before restore')
    config = (work / 'previous-server-config.toml').read_text()
    need('rootfs_backing_mode = "local"' in config, 'backup mode differs')
    (base / 'config.toml').write_text(config)
    env = {k: v for k, v in os.environ.items()
           if k.lower() not in ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy')}
    env.update(NO_PROXY='*', no_proxy='*', TMPDIR='/run/aenv-shared-87440b-r4/firecracker')
    with (work / 'server-restored-061.log').open('xb') as output:
        child = subprocess.Popen(['/usr/bin/unshare', '--net', '--', '/usr/bin/python3', '-I', '-B',
                                  str(base / 'launch-8000.py'), '--boot-id', args.boot_id, '--inside'],
                                 env=env, stdin=subprocess.DEVNULL, stdout=output,
                                 stderr=subprocess.STDOUT, start_new_session=True)
    deadline = time.monotonic() + 100
    while time.monotonic() < deadline:
        need(child.poll() is None, 'known deployment restore exited')
        result = subprocess.run(['/usr/bin/nsenter', '-t', str(child.pid), '-n', '--', '/usr/bin/curl',
                                 '--noproxy', '*', '-fsS', '--max-time', '2', 'http://127.0.0.1:8000/health'],
                                capture_output=True, timeout=5)
        if result.returncode == 0:
            break
        time.sleep(1)
    else:
        raise RuntimeError('restore health timeout')
    (base / 'pid').write_text(str(child.pid))
    result = subprocess.run(['/usr/local/bin/aenv', 'ls'], env=env, capture_output=True, timeout=30)
    need(result.returncode == 0, 'restored aenv ls failed')
    print(json.dumps({'status': 'BUILD_DIAGNOSED_API_8000_RESTORED', 'mode': 'local',
                      'pid': child.pid, 'lsExit': result.returncode, 'pinnedImagesRetained': 55}), flush=True)


if __name__ == '__main__':
    main()
