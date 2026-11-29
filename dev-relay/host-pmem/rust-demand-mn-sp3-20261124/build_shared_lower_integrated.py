"""Build the shared-block lower implementation and run focused native tests on M."""

import argparse
import fcntl
import hashlib
import json
import os
import pwd
import re
import signal
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


USER_HOME = Path('/home/jwk')
HOME = Path('/root')
WORK = HOME / 'agentenv-sp3'
AGENT_COMMIT = 'deb8ffac13b6f3654652a2eb9180d70c68d95421'
AGENT_TREE = 'a9e57014a22c36807fc817fab75a9cb6afa8e16a'
KERNEL_COMMIT = 'bd8bc91e46e55418840e4cab751b19e5d08afc82'
KERNEL_TREE = '93f12be0b395a48bb11daab438405c8ac53169e8'
TARGET = 'aarch64-unknown-linux-gnu'
LOG_DIR = None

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
    if LOG_DIR is not None:
        path = LOG_DIR / ('step-%03d.log' % (len(list(LOG_DIR.glob('step-*.log'))) + 1))
        path.write_bytes(result.stdout)
    tail = result.stdout[-10000:].decode('utf-8', 'replace')
    print(json.dumps({'argv': argv, 'cwd': str(cwd), 'exit': result.returncode,
                      'log': str(path) if LOG_DIR is not None else None,
                      'tail': tail[-8000:] if result.returncode else tail[-3000:]}, sort_keys=True), flush=True)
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
    global LOG_DIR

    parser = argparse.ArgumentParser()
    for field in ('node', 'kernel', 'machine-id', 'boot-id', 'proxy'):
        parser.add_argument('--' + field, required=True)
    args = parser.parse_args()
    require_root_worker()
    identity(args)
    need(args.node == os.uname().nodename.split('.')[0] == 'agent1', 'Expected M')
    os.umask(0o077)
    checked_dir(WORK)
    attempt = Path(tempfile.mkdtemp(prefix='shared-lower-build-015-', dir=WORK))
    LOG_DIR = attempt / 'logs'
    LOG_DIR.mkdir(mode=0o700)
    source = attempt / 'AgentENV'
    source.mkdir(mode=0o700)
    target = attempt / 'target'
    prior = WORK / 'shared-lower-p0-c2tw0mpi'
    checked_dir(prior)
    checked_dir(prior / 'target')
    prior_hashes = {
        'server': '0bab6cf6ea7457e0cafe533e650c09e56cdfb5fdc3d9f50c17bd3a10ef803656',
        'uvm-ublk-daemon': '845462f6ca8b8df64355e1636021bddf6a0b2d7f24dbb9c4b897167f563c54d7',
        'agentenv-ub-provider': '0058f08307ea31691c05b93b305f6690e53efc3901e0bc9b7ad14b1518694932',
    }
    for name, digest in prior_hashes.items():
        need(sha(prior / 'target/release' / name) == digest, 'P0 artifact changed')
    size = subprocess.check_output(['/usr/bin/du', '-s', '-B1', str(prior / 'target')], text=True)
    cache_bytes = int(size.split()[0])
    need(shutil.disk_usage(WORK).free >= cache_bytes + 8 * 1024**3,
         'insufficient free disk for isolated build cache and tests')
    target.mkdir(mode=0o700)
    # Preserve the verified P0 build. Copy/reflink its cache into this attempt,
    # never hard-link mutable artifacts across build generations.
    run(['/usr/bin/cp', '-a', '--reflink=auto', str(prior / 'target') + '/.', str(target)],
        WORK, dict(ENV), 600)
    env = dict(ENV, CARGO_TARGET_DIR=str(target), https_proxy=args.proxy, http_proxy=args.proxy)
    cargo, env, rust = toolchain(env)
    run(['/usr/bin/git', 'init', '--quiet'], source, env)
    run(['/usr/bin/git', 'fetch', '--depth=1', '--no-tags',
         'https://gitcode.com/Igali/AgentENV.git', AGENT_COMMIT], source, env)
    run(['/usr/bin/git', 'checkout', '--quiet', '--detach', 'FETCH_HEAD'], source, env)
    head = subprocess.check_output(['/usr/bin/git','rev-parse','HEAD','HEAD^{tree}'], cwd=source,env=env,text=True)
    need(head.splitlines() == [AGENT_COMMIT, AGENT_TREE], 'Fetched GitCode identity differs')
    run([cargo,'build','--release','--locked','--offline',
         '--features','overlaybd/rootfs-read-trace,overlaybd/io-uring',
         '-p','agentenv','--bin','server','-p','uvm-ublk-daemon','--bin','uvm-ublk-daemon',
         '-p','agentenv-ub-provider','--bin','agentenv-ub-provider'], source, env, 7200)
    tests = [
        ('overlaybd', ['-p', 'overlaybd', '--lib', 'shared_']),
        ('provider', ['-p', 'agentenv-ub-provider', '--bin', 'agentenv-ub-provider', 'shared_']),
        ('server-config', ['-p', 'agentenv', '--lib', 'shared_rootfs_requires_only_a_node_local_broker']),
    ]
    for label, arguments in tests:
        log = run([cargo, 'test', '--release', '--locked', '--offline',
                   '--features', 'overlaybd/rootfs-read-trace,overlaybd/io-uring'] + arguments
                  + ['--', '--test-threads=1'], source, env, 900)
        counts = re.findall(r'test result: ok\. ([0-9]+) passed;', log)
        need(counts and sum(map(int, counts)) >= (2 if label in ('overlaybd', 'provider') else 1),
             'focused tests were not actually executed: ' + label)
        print(json.dumps({'nativeTests': label, 'passed': sum(map(int, counts))}), flush=True)
    for name, digest in prior_hashes.items():
        need(sha(prior / 'target/release' / name) == digest, 'P0 artifacts were modified')
    outputs = {name:sha(target/'release'/name) for name in ('server','uvm-ublk-daemon','agentenv-ub-provider')}
    print(json.dumps(dict(status='SHARED_LOWER_NATIVE_BUILD_AND_TESTS_OK',commit=AGENT_COMMIT,tree=AGENT_TREE,
                          attempt=str(attempt),artifacts=outputs,tests=[label for label, _ in tests])),flush=True)

if __name__ == '__main__':
    main()
