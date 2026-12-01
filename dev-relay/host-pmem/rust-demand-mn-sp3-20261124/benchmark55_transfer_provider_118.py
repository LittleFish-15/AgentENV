"""Transfer the verified 55-template bundle using the existing trusted host key."""

import argparse
import base64
import hashlib
import json
import os
import pwd
import stat
import subprocess
import shutil
from pathlib import Path


BUNDLE = Path('/home/jwk/agent/sp3-mn/provider-budget-118/agentenv-ub-provider')
REMOTE_HOST = '90.96.12.112'
REMOTE_USER = 'jwk'
REMOTE_PATH = '/home/jwk/agent/sp3-mn/agentenv-ub-provider-12fd6ef-118'
PINNED = 'SHA256:OWbB11cJjmHBjk27fV7+OP7/ksWj/AxB7g7iuh5bYzM'
BUNDLE_BYTES = 0
BUNDLE_SHA256 = 'b79b479644dd0e7d6458d10b17a24c387411ae14403517e8f31d8e16c38eac3e'


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(block)
    return value.hexdigest()


def fingerprint(key):
    raw = base64.b64decode(key, validate=True)
    return 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--boot-id', required=True)
    args = parser.parse_args()
    user = pwd.getpwnam('jwk')
    need(os.geteuid() == 0 and os.uname().nodename.split('.')[0] == 'agent1',
         'SCP must run as root on M')
    need(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == args.boot_id,
         'M boot identity differs')
    global BUNDLE_BYTES
    source=Path('/root/agentenv-sp3/shared-lower-build-015-h9592gm_/target/release/agentenv-ub-provider')
    need(digest(source)==BUNDLE_SHA256,'built provider changed')
    need(not BUNDLE.parent.exists(),'transfer staging exists; preserve')
    BUNDLE.parent.mkdir(mode=0o750);os.chown(BUNDLE.parent,0,1205)
    shutil.copyfile(source,BUNDLE);os.chown(BUNDLE,0,1205);BUNDLE.chmod(0o640)
    BUNDLE_BYTES=BUNDLE.stat().st_size
    stage = BUNDLE.parent
    stage_info = stage.lstat()
    need(stat.S_ISDIR(stage_info.st_mode) and not stage.is_symlink()
         and stage_info.st_uid == 0 and stage_info.st_gid == 1205
         and stat.S_IMODE(stage_info.st_mode) in (0o700, 0o750), 'staging directory differs')
    stage.chmod(0o750)
    subprocess.run(['/usr/sbin/runuser', '-u', 'jwk', '--', '/usr/bin/test', '-r', str(BUNDLE)], check=True)
    need(BUNDLE.is_file() and not BUNDLE.is_symlink(), 'SCP bundle is missing')
    info = BUNDLE.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_size == BUNDLE_BYTES and digest(BUNDLE) == BUNDLE_SHA256,
         'SCP bundle identity differs')
    known_hosts = Path(user.pw_dir) / '.ssh/known_hosts'
    info = known_hosts.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 1204 and info.st_gid == 1205
         and stat.S_IMODE(info.st_mode) == 0o600, 'known_hosts metadata differs')
    entries = subprocess.run(['/usr/bin/ssh-keygen', '-F', REMOTE_HOST, '-f', str(known_hosts)],
                             check=True, capture_output=True, text=True).stdout.splitlines()
    stored = []
    for line in entries:
        fields = line.split()
        if len(fields) >= 3 and fields[1] == 'ssh-ed25519':
            stored.append(fingerprint(fields[2]))
    need(PINNED in stored, 'trusted N fingerprint is absent from known_hosts')
    scan = subprocess.run(['/usr/bin/ssh-keyscan', '-T', '12', '-t', 'ed25519', REMOTE_HOST],
                          check=True, capture_output=True, text=True, timeout=20)
    network = []
    for line in scan.stdout.splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[0] == REMOTE_HOST and fields[1] == 'ssh-ed25519':
            network.append(fingerprint(fields[2]))
    need(network and set(network) == {PINNED}, 'N network fingerprint differs from trusted record')
    remote = REMOTE_USER + '@' + REMOTE_HOST
    with open('/dev/tty', 'r+b', buffering=0) as tty:
        tty.write(('N host key matched ' + PINNED +
                   '. Checking destination and transferring the bundle as jwk.\n').encode())
        check = subprocess.run(['/usr/sbin/runuser', '-u', 'jwk', '--', '/usr/bin/ssh',
                                '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=15',
                                remote, 'test', '!', '-e', REMOTE_PATH],
                               stdin=tty, stdout=tty, stderr=tty, timeout=60)
        need(check.returncode == 0, 'N destination already exists or is unavailable')
        transfer = subprocess.run(['/usr/sbin/runuser', '-u', 'jwk', '--', '/usr/bin/scp',
                                   '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=15',
                                   '--', str(BUNDLE), remote + ':' + REMOTE_PATH],
                                  stdin=tty, stdout=tty, stderr=tty, timeout=10800)
        need(transfer.returncode == 0, 'SCP transfer failed')
    print(json.dumps({'status': 'PROVIDER_BUDGET_SCP_TRANSFERRED', 'remote': remote + ':' + REMOTE_PATH,
                      'bytes': BUNDLE_BYTES, 'sha256': BUNDLE_SHA256}, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
