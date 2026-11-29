"""Build missing ARM64 AgentENV layered-demand artifacts from pinned clean sources as root."""

import argparse
import fcntl
import hashlib
import json
import os
import pwd
import re
import signal
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


USER_HOME = Path('/home/jwk')
HOME = Path('/root')
WORK = HOME / 'agentenv-sp3'
AGENT_COMMIT = '1f4ee0155a840028802aa3057f5a7540ddd879ea'
AGENT_TREE = '668bb3cda08fcc91ce86ec864c1405189f43fb38'
KERNEL_COMMIT = 'bd8bc91e46e55418840e4cab751b19e5d08afc82'
KERNEL_TREE = '93f12be0b395a48bb11daab438405c8ac53169e8'
TARGET = 'aarch64-unknown-linux-gnu'
SYSTEM_PATH = '/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin'
ENV = {'PATH': SYSTEM_PATH, 'HOME': str(HOME), 'USER': 'root', 'LOGNAME': 'root', 'LANG': 'C', 'LC_ALL': 'C',
       'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_TERMINAL_PROMPT': '0',
       'CARGO_NET_GIT_FETCH_WITH_CLI': 'true', 'CARGO_NET_RETRY': '2', 'CARGO_HTTP_TIMEOUT': '60',
       'CARGO_BUILD_JOBS': '4', 'CMAKE_BUILD_PARALLEL_LEVEL': '4', 'CARGO_INCREMENTAL': '0',
       'LIBCLANG_PATH': '/usr/lib64', 'RUSTUP_HOME': str(USER_HOME / '.rustup'),
       'CARGO_HOME': str(HOME / '.cargo')}


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def require_root_worker():
    need(os.geteuid() == 0, 'build worker must run as root')
    info = Path(__file__).lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
         'untrusted root build worker')
    need(0 < info.st_size <= 128 * 1024, 'build worker exceeds size bound')


def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def checked_dir(path):
    info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
         and info.st_uid == 0 and not info.st_mode & 0o022,
         'Unexpected or writable root build directory: ' + str(path))


def run(argv, cwd, env, timeout=900):
    result = subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, check=False)
    tail = result.stdout[-10000:].decode('utf-8', 'replace')
    print(json.dumps({'argv': argv, 'cwd': str(cwd), 'exit': result.returncode,
                      'tail': tail[-3000:]}, sort_keys=True), flush=True)
    need(result.returncode == 0, 'command failed: ' + argv[0])
    return tail


def identity(args):
    user = pwd.getpwnam('jwk')
    need(os.geteuid() == 0 and user.pw_uid == 1204 and user.pw_gid == 1205
         and user.pw_dir == str(USER_HOME), 'root or jwk identity differs')
    need(os.uname().machine == 'aarch64' and os.uname().release == args.kernel,
         'native target kernel differs')
    need(Path('/etc/machine-id').read_text().strip() == args.machine_id
         and Path('/proc/sys/kernel/random/boot_id').read_text().strip() == args.boot_id,
         'node enrollment identity changed')


def toolchain(env):
    candidates = []
    candidates.extend(sorted((USER_HOME / '.rustup/toolchains').glob('1.93.0-aarch64-*/bin')))
    candidates.extend((USER_HOME / '.cargo/bin', USER_HOME / '.local/rustup/bin'))
    for parent in (USER_HOME, WORK, HOME / 'opt'):
        if parent.is_dir():
            candidates.extend(sorted(parent.glob('*rust*/bin')))
            candidates.extend(sorted(parent.glob('*rust*/*/bin')))
    for directory in dict.fromkeys(candidates):
        cargo, rustc = directory / 'cargo', directory / 'rustc'
        if not cargo.is_file() or not rustc.is_file():
            continue
        actual = dict(env, PATH=str(directory) + ':' + SYSTEM_PATH, RUSTC=str(rustc))
        result = subprocess.run([str(rustc), '-vV'], env=actual, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15, check=False)
        details = result.stdout.decode('utf-8', 'replace')
        if result.returncode == 0 and re.search(r'^release: 1\.93\.0$', details, re.M) and (
                'host: ' + TARGET in details):
            return str(cargo), actual, details
    raise RuntimeError('private Rust 1.93.0 ARM64 toolchain is unavailable')



def main():

    parser = argparse.ArgumentParser()
    for field in ('node', 'kernel', 'machine-id', 'boot-id', 'proxy'):
        parser.add_argument('--' + field, required=True)
    args = parser.parse_args()
    require_root_worker()
    identity(args)
    need(args.node == os.uname().nodename.split('.')[0] == 'agent1', 'Expected M')
    os.umask(0o077)
    checked_dir(WORK)
    attempt = Path(tempfile.mkdtemp(prefix='shared-lower-p0-', dir=WORK))
    source = attempt / 'AgentENV'
    source.mkdir(mode=0o700)
    target = attempt / 'target'
    env = dict(ENV, CARGO_TARGET_DIR=str(target), https_proxy=args.proxy, http_proxy=args.proxy)
    cargo, env, rust = toolchain(env)
    run(['/usr/bin/git', 'init', '--quiet'], source, env)
    run(['/usr/bin/git', 'fetch', '--depth=1', '--no-tags',
         'https://gitcode.com/Igali/AgentENV.git', AGENT_COMMIT], source, env)
    run(['/usr/bin/git', 'checkout', '--quiet', '--detach', 'FETCH_HEAD'], source, env)
    head = subprocess.check_output(['/usr/bin/git','rev-parse','HEAD','HEAD^{tree}'], cwd=source,env=env,text=True)
    need(head.splitlines() == [AGENT_COMMIT, AGENT_TREE], 'Fetched GitCode identity differs')
    run([cargo,'build','--release','--locked','--offline',
         '-p','agentenv','--bin','server','-p','uvm-ublk-daemon','--bin','uvm-ublk-daemon',
         '-p','agentenv-ub-provider','--bin','agentenv-ub-provider'], source, env, 7800)
    outputs = {name:sha(target/'release'/name) for name in ('server','uvm-ublk-daemon','agentenv-ub-provider')}
    print(json.dumps(dict(status='P0_NATIVE_BUILD_OK',commit=AGENT_COMMIT,tree=AGENT_TREE,
                          attempt=str(attempt),artifacts=outputs)),flush=True)

if __name__ == '__main__':
    main()
