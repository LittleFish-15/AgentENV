"""Read-only inspection of M's existing jwk known_hosts entry for N."""

import base64
import hashlib
import json
import os
import pwd
import stat
import subprocess
from pathlib import Path


HOST = '90.96.12.112'
EXPECTED = 'SHA256:OWbB11cJjmHBjk27nVf7+OP7/ksWj/AxB7g7iuh5bYzM'


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--boot-id', required=True)
    args = parser.parse_args()
    if os.geteuid() != 0 or os.uname().nodename.split('.')[0] != 'agent1':
        raise RuntimeError('known_hosts inspection must run as root on M')
    if Path('/proc/sys/kernel/random/boot_id').read_text().strip() != args.boot_id:
        raise RuntimeError('M boot identity differs')
    user = pwd.getpwnam('jwk')
    path = Path(user.pw_dir) / '.ssh/known_hosts'
    if not path.exists() or path.is_symlink() or not path.is_file():
        raise RuntimeError('known_hosts is missing or not a regular file')
    info = path.lstat()
    lookup = subprocess.run(['/usr/bin/ssh-keygen', '-F', HOST, '-f', str(path)],
                            capture_output=True, text=True, check=False)
    entries = []
    for line in lookup.stdout.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[1] != 'ssh-ed25519':
            continue
        key = base64.b64decode(fields[2], validate=True)
        entries.append({'host': fields[0], 'type': fields[1],
                        'fingerprint': 'SHA256:' + base64.b64encode(
                            hashlib.sha256(key).digest()).decode().rstrip('=')})
    print(json.dumps({
        'status': 'BENCH55_M_KNOWN_HOSTS_METADATA_READY',
        'node': os.uname().nodename,
        'path': str(path),
        'uid': info.st_uid,
        'gid': info.st_gid,
        'mode': oct(stat.S_IMODE(info.st_mode)),
        'bytes': info.st_size,
        'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
        'lookupExitCode': lookup.returncode,
        'entries': entries,
        'expectedPresent': any(item['fingerprint'] == EXPECTED for item in entries),
    }, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
