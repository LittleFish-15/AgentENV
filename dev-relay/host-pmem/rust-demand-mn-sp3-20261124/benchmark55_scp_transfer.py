"""Transfer the verified 55-template bundle from M to N over strict SCP."""

import argparse
import base64
import hashlib
import json
import os
import pwd
import stat
import subprocess
from pathlib import Path


BUNDLE = Path('/home/jwk/agent/sp3-mn/benchmark55-transfer-084/benchmark55-snapshot-store.tar')
REMOTE_HOST = '90.96.12.112'
REMOTE_USER = 'jwk'
REMOTE_PATH = '/home/jwk/agent/sp3-mn/benchmark55-snapshot-store-086.tar'
PINNED_FINGERPRINT = 'SHA256:OWbB11cJjmHBjk27nVf7+OP7/ksWj/AxB7g7iuh5bYzM'
BUNDLE_BYTES = 79191388160
BUNDLE_SHA256 = '67044355823e2c1f14b454068e9d577784253254670ebabc4fc0d1e90d88d4a3'


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--boot-id', required=True)
    args = parser.parse_args()
    user = pwd.getpwuid(os.getuid())
    need(user.pw_uid == 0 and os.uname().nodename.split('.')[0] == 'agent1',
         'SCP must run as root on M')
    need(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == args.boot_id,
         'M boot identity differs')
    need(BUNDLE.is_file() and not BUNDLE.is_symlink(), 'SCP bundle is missing')
    info = BUNDLE.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_size == BUNDLE_BYTES,
         'SCP bundle size differs')
    need(sha256(BUNDLE) == BUNDLE_SHA256, 'SCP bundle digest differs')
    ssh_dir = Path(user.pw_dir) / '.ssh'
    ssh_dir.mkdir(mode=0o700, exist_ok=True)
    ssh_info = ssh_dir.lstat()
    need(ssh_info.st_uid == user.pw_uid and stat.S_IMODE(ssh_info.st_mode) == 0o700,
         'jwk SSH directory differs')
    known_hosts = ssh_dir / 'known_hosts'
    need(not known_hosts.exists(), 'existing known_hosts requires explicit reconciliation')
    scan = subprocess.run(['/usr/bin/ssh-keyscan', '-T', '12', '-t', 'ed25519', REMOTE_HOST],
                          check=True, capture_output=True, text=True, timeout=20)
    rows = [line.split() for line in scan.stdout.splitlines() if line and not line.startswith('#')]
    need(rows, 'N SSH keyscan returned no key')
    keys = set()
    for row in rows:
        need(len(row) >= 3 and row[0] == REMOTE_HOST and row[1] == 'ssh-ed25519',
             'unexpected N SSH keyscan record')
        raw = base64.b64decode(row[2], validate=True)
        fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')
        need(fingerprint == PINNED_FINGERPRINT, 'N SSH fingerprint differs from verified value')
        keys.add(row[2])
    need(len(keys) == 1, 'N returned inconsistent host keys')
    host_line = REMOTE_HOST + ' ssh-ed25519 ' + next(iter(keys)) + '\n'
    fd = os.open(known_hosts, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchown(fd, user.pw_uid, user.pw_gid)
        os.write(fd, host_line.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    remote = f'{REMOTE_USER}@{REMOTE_HOST}'
    with open('/dev/tty', 'r+b', buffering=0) as tty:
        tty.write(('N host key matched ' + PINNED_FINGERPRINT +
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
    print(json.dumps({'status': 'BENCH55_SCP_TRANSFER_SUBMITTED', 'node': os.uname().nodename,
                      'remote': remote + ':' + REMOTE_PATH, 'bytes': BUNDLE_BYTES,
                      'sha256': BUNDLE_SHA256}, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
