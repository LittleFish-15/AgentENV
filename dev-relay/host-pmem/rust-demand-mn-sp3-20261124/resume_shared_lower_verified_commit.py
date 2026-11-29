"""Build the shared-block lower implementation and run focused native tests on M."""

import argparse
import base64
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
AGENT_COMMIT = '1d185cf396a903ec1a5d35969812ea7b9812fc41'
AGENT_TREE = '981b3e9c0bca6017bd8b3fa25ec770a47418a6b3'
KERNEL_COMMIT = 'bd8bc91e46e55418840e4cab751b19e5d08afc82'
KERNEL_TREE = '93f12be0b395a48bb11daab438405c8ac53169e8'
OLD_BLOB = '06384a8d13be1533cd0db64307062984d4972c13'
NEW_BLOB = '77dd2070c9943bc37efa23db3d2fbcb39c86673c'
COMMIT_B64 = 'dHJlZSA5ODFiM2U5YzBiY2E2MDE3YmQ4YjNmYTI1ZWM3NzBhNDc0MThhNmIzCnBhcmVudCBkZWI4ZmZhYzEzYjZmMzY1NDY1MmEyZWI5MTgwZDcwYzY4ZDk1NDIxCmF1dGhvciBJZ2FsaSA8andrY2huQDE2My5jb20+IDE3OTU5NTM5NjcgKzA4MDAKY29tbWl0dGVyIElnYWxpIDxqd2tjaG5AMTYzLmNvbT4gMTc5NTk1Mzk2NyArMDgwMAoKRml4IGxlZ2FjeSBsYXllciBjb25maWcgdGVzdCBpbml0aWFsaXphdGlvbiBmb3Igc2hhcmVkIGJhY2tlbmQK'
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
    attempt = WORK / 'shared-lower-build-015-h9592gm_'
    checked_dir(attempt)
    LOG_DIR = attempt / 'logs'
    checked_dir(LOG_DIR)
    source = attempt / 'AgentENV'
    target = attempt / 'target'
    checked_dir(source)
    checked_dir(target)
    env = dict(ENV, CARGO_TARGET_DIR=str(target), https_proxy=args.proxy, http_proxy=args.proxy)
    cargo, env, rust = toolchain(env)
    old_head = subprocess.check_output(['/usr/bin/git', 'rev-parse', 'HEAD'], cwd=source, env=env, text=True).strip()
    need(old_head in ('deb8ffac13b6f3654652a2eb9180d70c68d95421', AGENT_COMMIT), 'resume source differs')
    clean = subprocess.check_output(['/usr/bin/git', 'status', '--porcelain', '--untracked-files=no'], cwd=source, env=env, text=True)
    need(not clean.strip(), 'resume source has tracked changes')
    if old_head != AGENT_COMMIT:
        relative = 'storage/overlaybd/src/config.rs'
        path = source / relative
        old_blob = subprocess.check_output(['/usr/bin/git', 'hash-object', str(path)], env=env, text=True).strip()
        need(old_blob == OLD_BLOB, 'existing source blob differs from GitCode parent')
        raw = path.read_bytes()
        before = b'                gzip_index: "../gzip/base.index".to_string(),\n                ub: None,'
        after = b'                gzip_index: "../gzip/base.index".to_string(),\n                shared_broker: None,\n                ub: None,'
        need(raw.count(before) == 1, 'expected one-line GitCode correction is not unique')
        updated = raw.replace(before, after, 1)
        actual_blob = hashlib.sha1(b'blob ' + str(len(updated)).encode() + b'\0' + updated).hexdigest()
        need(actual_blob == NEW_BLOB, 'corrected bytes differ from published GitCode blob')
        path.write_bytes(updated)
        run(['/usr/bin/git', 'add', '--', relative], source, env)
        tree = subprocess.check_output(['/usr/bin/git', 'write-tree'], cwd=source, env=env, text=True).strip()
        need(tree == AGENT_TREE, 'reconstructed GitCode source tree differs')
        saved = subprocess.check_output(['/usr/bin/git', 'hash-object', '-t', 'commit', '-w', '--stdin'],
            input=base64.b64decode(COMMIT_B64), cwd=source, env=env).decode().strip()
        need(saved == AGENT_COMMIT, 'published GitCode commit object differs')
        run(['/usr/bin/git', 'checkout', '--quiet', '--detach', AGENT_COMMIT], source, env)
    print(json.dumps({'sourceRecovery': 'GITCODE_COMMIT_RECONSTRUCTED_AND_VERIFIED',
                      'commit': AGENT_COMMIT, 'tree': AGENT_TREE}), flush=True)
    head = subprocess.check_output(['/usr/bin/git','rev-parse','HEAD','HEAD^{tree}'], cwd=source,env=env,text=True)
    need(head.splitlines() == [AGENT_COMMIT, AGENT_TREE], 'Fetched GitCode identity differs')
    run([cargo,'build','--release','--locked','--offline',
         '--features','overlaybd/rootfs-read-trace,overlaybd/io-uring',
         '-p','agentenv','--bin','server','-p','uvm-ublk-daemon','--bin','uvm-ublk-daemon',
         '-p','agentenv-ub-provider','--bin','agentenv-ub-provider'], source, env, 3600)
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
    outputs = {name:sha(target/'release'/name) for name in ('server','uvm-ublk-daemon','agentenv-ub-provider')}
    print(json.dumps(dict(status='SHARED_LOWER_NATIVE_BUILD_AND_TESTS_OK',commit=AGENT_COMMIT,tree=AGENT_TREE,
                          attempt=str(attempt),artifacts=outputs,tests=[label for label, _ in tests])),flush=True)

if __name__ == '__main__':
    main()
