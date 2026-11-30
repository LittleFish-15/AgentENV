"""Run the required root host provisioning, then verify the existing local API."""
import argparse
import json
import os
import pwd
import grp
import subprocess
from pathlib import Path


def need(value, reason):
    if not value:
        raise RuntimeError(reason)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--boot-id', required=True)
    args = parser.parse_args()
    need(os.geteuid() == 0, 'root is required')
    need(os.uname().nodename.split('.')[0] == 'agent1', 'node differs')
    need(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == args.boot_id,
         'boot identity differs')

    base = Path('/home/jwk/root/shared-lower-87440b/server-r4')
    config = base / 'config.toml'
    binary_candidates = [
        Path('/opt/aenv-origin-fix-bc408d/bin/server'),
        Path('/opt/aenv-origin-fix-bc408d/sbin/server'),
        base / 'server',
    ]
    binary = next((path for path in binary_candidates if path.is_file() and os.access(path, os.X_OK)), None)
    need(binary is not None, 'server binary unavailable')
    runtime = pwd.getpwnam('jwk')
    runtime_group = grp.getgrgid(runtime.pw_gid).gr_name
    work = Path('/home/jwk/root/benchmark55')
    log = work / 'setup-host-062.log'
    env = {k: v for k, v in os.environ.items()
           if k.lower() not in ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy')}
    command = [str(binary), '--setup-host', '--runtime-user', 'jwk',
               '--runtime-group', runtime_group]
    if config.is_file():
        command += ['--config', str(config)]
    with log.open('xb') as output:
        result = subprocess.run(command, env=env, stdin=subprocess.DEVNULL,
                                stdout=output, stderr=subprocess.STDOUT, timeout=180)
    need(result.returncode == 0, f'server setup-host failed: {result.returncode}')
    need(Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() == '1',
         'host IPv4 forwarding remains disabled')
    pid_file = base / 'pid'
    need(pid_file.is_file(), 'existing local server pid file missing')
    pid = int(pid_file.read_text().strip())
    os.kill(pid, 0)
    health = subprocess.run(['/usr/bin/nsenter', '-t', str(pid), '-n', '--',
                             '/usr/bin/curl', '--noproxy', '*', '-fsS', '--max-time', '3',
                             'http://127.0.0.1:8000/health'],
                            capture_output=True, timeout=10)
    need(health.returncode == 0, 'existing local API did not remain healthy')
    print(json.dumps({'status': 'BUILD_HOST_SETUP_READY', 'node': 'agent1',
                      'server': str(binary), 'runtimeUser': 'jwk',
                      'runtimeGroup': runtime_group, 'apiPid': pid,
                      'api': 'private-netns:127.0.0.1:8000',
                      'ipForward': '1'}), flush=True)


if __name__ == '__main__':
    main()
