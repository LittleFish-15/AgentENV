"""Stage the committed 55-template store as a verified SCP bundle on M."""

import hashlib
import json
import os
import pwd
import shutil
import stat
import subprocess
from pathlib import Path


WORK = Path('/home/jwk/root/benchmark55')
STORE = WORK / 'snapshot-store'
STAGE = Path('/home/jwk/agent/sp3-mn/benchmark55-transfer-084')
BUNDLE = STAGE / 'benchmark55-snapshot-store.tar'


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
    user = pwd.getpwuid(os.getuid())
    need(user.pw_uid == 0 and os.uname().nodename.split('.')[0] == 'agent1',
         'transfer staging must run as root on M')
    need(WORK.is_dir() and STORE.is_dir() and not STORE.is_symlink(), 'source store is missing')
    need(not STAGE.exists() and not BUNDLE.exists(), 'staging path already exists; preserve it')
    files = []
    source_bytes = 0
    for path in sorted(WORK.rglob('*')):
        relative = path.relative_to(WORK)
        if relative.parts[0] not in ('build-state.json', 'manifest.json', 'snapshot-store'):
            continue
        info = path.lstat()
        need(path.resolve(strict=True) == path, 'source path is symlinked: ' + str(path))
        need(not stat.S_ISLNK(info.st_mode), 'source symlink is not allowed: ' + str(path))
        if path.is_file():
            need(relative.name != 'lowers.ext4', 'compatibility lowers.ext4 is not allowed')
            files.append(str(relative))
            source_bytes += info.st_size
    need(len(files) > 100 and source_bytes > 70 * 1024 ** 3, 'source closure is unexpectedly small')
    free = shutil.disk_usage(STAGE.parent).free
    need(free > source_bytes + 2 * 1024 ** 3, 'insufficient staging space')
    STAGE.mkdir(mode=0o750)
    os.chown(STAGE, 0, 1205)
    command = ['/usr/bin/tar', '--create', '--file', str(BUNDLE), '--numeric-owner',
               '--sort=name', '--directory', str(WORK), 'build-state.json',
               'manifest.json', 'snapshot-store']
    subprocess.run(command, check=True, timeout=10800)
    info = BUNDLE.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_size > source_bytes,
         'bundle size is smaller than the source closure')
    digest = sha256(BUNDLE)
    os.chown(BUNDLE, 0, 1205)
    BUNDLE.chmod(0o440)
    print(json.dumps({'status': 'BENCH55_SCP_BUNDLE_READY', 'node': os.uname().nodename,
                      'sourceBytes': source_bytes, 'sourceFiles': len(files),
                      'bundlePath': str(BUNDLE), 'bundleBytes': BUNDLE.stat().st_size,
                      'bundleSha256': digest, 'membersRoot': ['build-state.json',
                      'manifest.json', 'snapshot-store']}, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
