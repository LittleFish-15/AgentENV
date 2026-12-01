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
AGENT_COMMIT = '87440b003898e0d55e39c49bb459d7666474b7e0'
AGENT_TREE = 'a12c9d6a32ea7b7e1a74ef6ca2f995333da924fa'
KERNEL_COMMIT = 'bd8bc91e46e55418840e4cab751b19e5d08afc82'
KERNEL_TREE = '93f12be0b395a48bb11daab438405c8ac53169e8'
OLD_BLOB = '13c6e43d754c968c62ef511dd3599ab88c4820e4'
NEW_BLOB = '633b97c64dd2296ab46807085792ec5b9b24db10'
COMMIT_B64 = 'dHJlZSBhMTJjOWQ2YTMyZWE3YjdlMWE3NGVmNmNhMmY5OTUzMzNkYTkyNGZhCnBhcmVudCAxZDE4NWNmMzk2YTkwM2VjMWE1ZDM1OTY5ODEyZWE3Yjk4MTJmYzQxCmF1dGhvciBJZ2FsaSA8andrY2huQDE2My5jb20+IDE3OTU5NTUxNzMgKzA4MDAKY29tbWl0dGVyIElnYWxpIDxqd2tjaG5AMTYzLmNvbT4gMTc5NTk1NTE3MyArMDgwMAoKQ29ycmVjdCBVQiB0ZXN0IGJyb2tlciBPUEVOIGZyYW1lIGxlbmd0aAo='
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





COMMIT='225ad5afca9e5c5595e05fc97ebc081a4e758647'
TREE='ece8fb1f9535655a7c2fc95bfea16bd0cc4179ba'

def main():
    global LOG_DIR
    ap=argparse.ArgumentParser()
    for name in ('boot-id','machine-id','kernel'):ap.add_argument('--'+name,required=True)
    args=ap.parse_args();require_root_worker();identity(args)
    need(os.uname().nodename.split('.')[0]=='agent1','M only')
    for p in Path('/proc').iterdir():
        if not p.name.isdecimal():continue
        try:exe=os.readlink(p/'exe')
        except FileNotFoundError:continue
        need(Path(exe).name!='firecracker','Guest workload is running; preserve measurement window')
    attempt=WORK/'shared-lower-build-015-h9592gm_';source=attempt/'AgentENV';target=attempt/'target'
    checked_dir(source);checked_dir(target)
    LOG_DIR=attempt/'logs-lease-admission-152';need(not LOG_DIR.exists(),'prior build evidence exists; resume explicitly');LOG_DIR.mkdir(mode=0o700)
    env=dict(ENV,CARGO_TARGET_DIR=str(target))
    env.update({k:v for k,v in os.environ.items() if k.lower() in ('http_proxy','https_proxy','all_proxy','no_proxy') or k in ('SSL_CERT_FILE','SSL_CERT_DIR','REQUESTS_CA_BUNDLE')})
    cargo,env,rust=toolchain(env)
    need(not subprocess.check_output(['/usr/bin/git','status','--porcelain','--untracked-files=no'],cwd=source,env=env,text=True).strip(),'tracked edits present; preserve')
    head=subprocess.check_output(['/usr/bin/git','rev-parse','HEAD'],cwd=source,env=env,text=True).strip()
    need(head in ('fb771449fb3ec4d05de4aa7d11fa00cf43185b85',COMMIT),'source checkout changed; preserve')
    run(['/usr/bin/git','fetch','--no-tags','https://gitcode.com/Igali/AgentENV.git','feat/ub-demand-layered-source'],source,env,180)
    pins=subprocess.check_output(['/usr/bin/git','rev-parse',COMMIT,COMMIT+'^{tree}'],cwd=source,env=env,text=True).splitlines()
    need(pins==[COMMIT,TREE],'GitCode commit/tree differs')
    run(['/usr/bin/git','update-ref','refs/agentenv/relay/previous-build-152',head,'0'*40],source,env)
    run(['/usr/bin/git','checkout','--detach',COMMIT],source,env)
    features='overlaybd/rootfs-read-trace,overlaybd/io-uring'
    run([cargo,'build','--release','--locked','--offline','--features',features,'-p','agentenv','--bin','server','-p','uvm-ublk-daemon','--bin','uvm-ublk-daemon','-p','agentenv-ub-provider','--bin','agentenv-ub-provider'],source,env,3600)
    checks=[('bounded-55-waiters',['-p','agentenv-ub-provider','--bin','agentenv-ub-provider','bounded_admission_serves_all_55_waiters_without_exceeding_limit'],1),('persistent-session-budget',['-p','agentenv-ub-provider','--bin','agentenv-ub-provider','persistent_sessions_do_not_share_the_short_read_count_limit'],1),('budget-boundaries',['-p','agentenv-ub-provider','--bin','agentenv-ub-provider','configurable_budget_limits'],1),('shared-lower',['-p','overlaybd','--lib','shared_'],6)]
    passed={}
    for name,arguments,minimum in checks:
        output=run([cargo,'test','--release','--locked','--offline','--features',features]+arguments+['--','--test-threads=1'],source,env,1800)
        counts=re.findall(r'test result: ok\. ([0-9]+) passed;',output)
        need(counts and sum(map(int,counts))>=minimum,'native test count missing: '+name)
        passed[name]=sum(map(int,counts))
    artifacts={name:{'path':str(target/'release'/name),'sha256':sha(target/'release'/name),'bytes':(target/'release'/name).stat().st_size} for name in ('server','uvm-ublk-daemon','agentenv-ub-provider')}
    manifest={'status':'BENCH55_LEASE_ADMISSION_NATIVE_BUILD_TESTS_OK','commit':COMMIT,'tree':TREE,'previousHead':head,'tests':passed,'artifacts':artifacts,'deployed':False,'real55SandboxRegressionPassed':False}
    (LOG_DIR/'build-manifest.json').write_text(json.dumps(manifest,indent=2));print(json.dumps(manifest),flush=True)
if __name__=='__main__':main()
