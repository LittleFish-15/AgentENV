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


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    parser = __import__('argparse').ArgumentParser()
    parser.add_argument('--boot-id', required=True)
    args = parser.parse_args()
    user = pwd.getpwuid(os.getuid())
    need(user.pw_uid == 0 and os.uname().nodename.split('.')[0] == 'agent1',
         'known_hosts inspection must run as root on M')
    need(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == args.boot_id,
         'M boot identity differs')
    path = Path(user.pw_dir) / '.ssh/known_hosts'
    need(path.is_file() and not path.is_symlink(), 'known_hosts is missing or symlinked')
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == user.pw_uid and info.st_gid == user.pw_gid
         and stat.S_IMODE(info.st_mode) == 0o600, 'known_hosts ownership or mode differs')
    raw = path.read_bytes()
    lookup = subprocess.run(['/usr/bin/ssh-keygen', '-F', HOST, '-f', str(path)],
                            capture_output=True, text=True, check=False)
    fingerprints = []
    rows = []
    for line in lookup.stdout.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[1] != 'ssh-ed25519':
            continue
        key = base64.b64decode(fields[2], validate=True)
        fp = 'SHA256:' + base64.b64encode(hashlib.sha256(key).digest()).decode().rstrip('=')
        fingerprints.append(fp)
        rows.append({'host': fields[0], 'type': fields[1], 'fingerprint': fp})
    print(json.dumps({'status': 'BENCH55_M_KNOWN_HOSTS_READY', 'node': os.uname().nodename,
                      'knownHostsBytes': len(raw),
                      'knownHostsSha256': hashlib.sha256(raw).hexdigest(),
                      'lookupExitCode': lookup.returncode, 'entries': rows,
                      'expectedPresent': EXPECTED in fingerprints,
                      'fingerprints': sorted(set(fingerprints))}, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
