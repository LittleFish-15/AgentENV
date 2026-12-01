"""Read-only collection of N's current SSH host key fingerprint."""

import base64
import hashlib
import json
import os
import pwd
import stat
import subprocess
from pathlib import Path


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    user = pwd.getpwuid(os.getuid())
    need(user.pw_uid == 0 and os.uname().nodename.split('.')[0] == 'agent2',
         'fingerprint collection must run as root on N')
    public = Path('/etc/ssh/ssh_host_ed25519_key.pub')
    need(public.is_file() and not public.is_symlink(), 'N Ed25519 public host key is missing')
    info = public.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_size < 4096,
         'N host key file attributes differ')
    fields = public.read_text().split()
    need(len(fields) >= 2 and fields[0] == 'ssh-ed25519', 'N host key type differs')
    raw = base64.b64decode(fields[1], validate=True)
    fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')
    check = subprocess.run(['/usr/bin/ssh-keygen', '-lf', str(public), '-E', 'sha256'],
                           check=True, capture_output=True, text=True)
    print(json.dumps({'status': 'BENCH55_N_HOST_FINGERPRINT_READY',
                      'node': os.uname().nodename,
                      'bootId': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                      'fingerprint': fingerprint, 'sshKeygen': check.stdout.strip(),
                      'publicKeySha256': hashlib.sha256(public.read_bytes()).hexdigest()},
                     sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
