"""Read-only disk and destination preflight for the 55-template SCP transfer."""

import json
import os
import pwd
import shutil
from pathlib import Path


STORE = Path('/home/jwk/root/benchmark55/snapshot-store')
TARGETS = [Path('/opt'), Path('/home/jwk')]


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def stat_path(path):
    try:
        info = path.lstat()
        return {'exists': True, 'directory': path.is_dir(), 'uid': info.st_uid,
                'gid': info.st_gid, 'mode': oct(info.st_mode & 0o7777),
                'symlink': path.is_symlink()}
    except FileNotFoundError:
        return {'exists': False}


def main():
    user = pwd.getpwuid(os.getuid())
    need(user.pw_uid == 0, 'preflight must run from the root relay worker')
    node = os.uname().nodename.split('.')[0]
    disks = {}
    for path in TARGETS:
        usage = shutil.disk_usage(path)
        disks[str(path)] = {'total': usage.total, 'used': usage.used, 'free': usage.free}
    result = {'status': 'BENCH55_TRANSFER_PREFLIGHT_READY', 'node': node,
              'bootId': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
              'disk': disks,
              'paths': {str(path): stat_path(path) for path in TARGETS}}
    if node == 'agent1':
        need(STORE.is_dir() and not STORE.is_symlink(), 'M snapshot store is missing or symlinked')
        result['sourceStore'] = {'path': str(STORE), 'bytes': sum(p.stat().st_size for p in STORE.rglob('*') if p.is_file()),
                                 'freeAtParent': disks['/home/jwk']['free']}
    if node == 'agent2':
        result['existingTransferPaths'] = {
            str(path): stat_path(path) for path in (Path('/opt/aenv-benchmark55-relay'),
                                                     Path('/home/jwk/agent/sp3-mn/benchmark55-transfer'))}
    print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
