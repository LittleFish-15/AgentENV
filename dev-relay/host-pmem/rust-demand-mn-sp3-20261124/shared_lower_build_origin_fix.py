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




FIX_COMMIT='bc408d070a7dd036044d517ff033e7c95eeaa015'
FIX_TREE='c8c44683ef9f24e3b980682b5b670a4833c9c074'
FIX_SOURCE='Ly8hIEZpbmdlcnByaW50IE9CTU0gcmFuZ2VzIGFnYWluc3QgdGhlIHJldmlld2VkIFVCU0UgbWV0YWRhdGEgc2NoZW1hLgp1c2UgYW55aG93Ojp7ZW5zdXJlLCBDb250ZXh0LCBSZXN1bHR9Owp1c2Ugc2VyZGU6OlNlcmlhbGl6ZTsKdXNlIHNoYTI6OntEaWdlc3QsIFNoYTI1Nn07CnVzZSBzdGQ6OmNvbGxlY3Rpb25zOjpCVHJlZVNldDsKdXNlIHN0ZDo6ZnM6OntzZWxmLCBGaWxlfTsKdXNlIHN0ZDo6aW86OlJlYWQ7CnVzZSBzdGQ6Om9zOjpmZDo6e0FzUmF3RmQsIE93bmVkRmR9Owp1c2Ugc3RkOjpvczo6dW5peDo6ZnM6OntGaWxlVHlwZUV4dCwgTWV0YWRhdGFFeHR9Owp1c2Ugc3RkOjpwYXRoOjp7UGF0aCwgUGF0aEJ1Zn07Cgpjb25zdCBFTkdJTkVfU0hBMjU2OiAmc3RyID0gIjIyY2U3ZDJmNDMwOTc2NWQxOGU0ZGY0MWE4YTI5NDFhYWNkMDIzY2FjNDZkOGYxMzVhZWUwY2Q0YTJlMTlkNDUiOwpjb25zdCBFTkdJTkVfQllURVM6IHU2NCA9IDlfNzA0XzA1NjsKCnB1YiBzdHJ1Y3QgRW5naW5lIHsKICAgIHByb2NfcGF0aDogUGF0aEJ1ZiwKICAgIHN0YXJ0OiBTdHJpbmcsCiAgICBkZXZpY2U6IHU2NCwKICAgIGlub2RlOiB1NjQsCn0KCmltcGwgRW5naW5lIHsKICAgIHB1YiBmbiBhdHRlc3QocGlkOiB1MzIpIC0+IFJlc3VsdDxTZWxmPiB7CiAgICAgICAgZW5zdXJlIShwaWQgPiAwLCAibm8gVUJTRSBlbmdpbmUgUElEIik7CiAgICAgICAgbGV0IHByb2NfcGF0aCA9IFBhdGhCdWY6OmZyb20oZm9ybWF0ISgiL3Byb2Mve3BpZH0iKSk7CiAgICAgICAgbGV0IHN0YXJ0ID0gc3RhcnRfdGlja3MoJnByb2NfcGF0aCk/OwogICAgICAgIGxldCBtdXQgZXhlY3V0YWJsZSA9IEZpbGU6Om9wZW4ocHJvY19wYXRoLmpvaW4oImV4ZSIpKT87CiAgICAgICAgbGV0IG1ldGEgPSBleGVjdXRhYmxlLm1ldGFkYXRhKCk/OwogICAgICAgIGVuc3VyZSEoCiAgICAgICAgICAgIG1ldGEudWlkKCkgPT0gMCAmJiBtZXRhLm1vZGUoKSAmIDBvMDIyID09IDAgJiYgbWV0YS5sZW4oKSA9PSBFTkdJTkVfQllURVMsCiAgICAgICAgICAgICJ1bmV4cGVjdGVkIFVCU0UgZXhlY3V0YWJsZSIKICAgICAgICApOwogICAgICAgIGxldCBtdXQgc2hhMjU2ID0gU2hhMjU2OjpuZXcoKTsKICAgICAgICBsZXQgbXV0IGJ5dGVzID0gdmVjIVswOyA2NCAqIDEwMjRdOwogICAgICAgIGxldCBtdXQgZXhlY3V0YWJsZSA9IGV4ZWN1dGFibGUuYnlfcmVmKCkudGFrZShFTkdJTkVfQllURVMgKyAxKTsKICAgICAgICBsb29wIHsKICAgICAgICAgICAgbGV0IG4gPSBleGVjdXRhYmxlLnJlYWQoJm11dCBieXRlcyk/OwogICAgICAgICAgICBpZiBuID09IDAgewogICAgICAgICAgICAgICAgYnJlYWs7CiAgICAgICAgICAgIH0KICAgICAgICAgICAgc2hhMjU2LnVwZGF0ZSgmYnl0ZXNbLi5uXSk7CiAgICAgICAgfQogICAgICAgIGVuc3VyZSEoCiAgICAgICAgICAgIGZvcm1hdCEoIns6eH0iLCBzaGEyNTYuZmluYWxpemUoKSkgPT0gRU5HSU5FX1NIQTI1NiwKICAgICAgICAgICAgIlVCU0UgZW5naW5lIGRpZmZlcnMgZnJvbSByZXZpZXdlZCBPQk1NIG9yaWdpbiBzY2hlbWEiCiAgICAgICAgKTsKICAgICAgICBsZXQgZW5naW5lID0gU2VsZiB7CiAgICAgICAgICAgIHByb2NfcGF0aCwKICAgICAgICAgICAgc3RhcnQsCiAgICAgICAgICAgIGRldmljZTogbWV0YS5kZXYoKSwKICAgICAgICAgICAgaW5vZGU6IG1ldGEuaW5vKCksCiAgICAgICAgfTsKICAgICAgICBlbmdpbmUuY2hlY2soKT87CiAgICAgICAgT2soZW5naW5lKQogICAgfQoKICAgIGZuIGNoZWNrKCZzZWxmKSAtPiBSZXN1bHQ8KCk+IHsKICAgICAgICBsZXQgbWV0YSA9IGZzOjptZXRhZGF0YShzZWxmLnByb2NfcGF0aC5qb2luKCJleGUiKSk/OwogICAgICAgIGVuc3VyZSEoCiAgICAgICAgICAgIHN0YXJ0X3RpY2tzKCZzZWxmLnByb2NfcGF0aCk/ID09IHNlbGYuc3RhcnQKICAgICAgICAgICAgICAgICYmIChtZXRhLmRldigpLCBtZXRhLmlubygpKSA9PSAoc2VsZi5kZXZpY2UsIHNlbGYuaW5vZGUpLAogICAgICAgICAgICAiVUJTRSBlbmdpbmUgaWRlbnRpdHkgY2hhbmdlZCIKICAgICAgICApOwogICAgICAgIE9rKCgpKQogICAgfQoKICAgIHB1YiBmbiBvcmlnaW4oJnNlbGYsIHNlZ21lbnRzOiAmWyhPd25lZEZkLCB1NjQpXSwgb2JqZWN0OiAmc3RyLCB0b3RhbDogdTY0KSAtPiBSZXN1bHQ8U3RyaW5nPiB7CiAgICAgICAgc2VsZi5jaGVjaygpPzsKICAgICAgICBsZXQgbXV0IGxvZ2ljYWxfb2Zmc2V0ID0gMHU2NDsKICAgICAgICBsZXQgbXV0IGRldmljZXMgPSBCVHJlZVNldDo6bmV3KCk7CiAgICAgICAgbGV0IG11dCB0b3BvbG9neSA9IFZlYzo6bmV3KCk7CiAgICAgICAgZm9yIChmZCwgYnl0ZXMpIGluIHNlZ21lbnRzIHsKICAgICAgICAgICAgbGV0IGZkX3BhdGggPSBQYXRoQnVmOjpmcm9tKGZvcm1hdCEoIi9wcm9jL3NlbGYvZmQve30iLCBmZC5hc19yYXdfZmQoKSkpOwogICAgICAgICAgICBsZXQgcGF0aCA9IGZkX3BhdGgucmVhZF9saW5rKCk/OwogICAgICAgICAgICBsZXQgbWV0YSA9IGZkX3BhdGgubWV0YWRhdGEoKT87CiAgICAgICAgICAgIGVuc3VyZSEoCiAgICAgICAgICAgICAgICBtZXRhLmZpbGVfdHlwZSgpLmlzX2NoYXJfZGV2aWNlKCkgJiYgZGV2aWNlcy5pbnNlcnQobWV0YS5yZGV2KCkpLAogICAgICAgICAgICAgICAgImludmFsaWQgb3IgZHVwbGljYXRlIE9CTU0gY2hhcmFjdGVyIGRldmljZSIKICAgICAgICAgICAgKTsKICAgICAgICAgICAgbGV0IHBhdGggPSBwYXRoLnRvX3N0cigpLmNvbnRleHQoIm5vbi1VVEY4IE9CTU0gZGV2aWNlIHBhdGgiKT87CiAgICAgICAgICAgIGxldCBuYW1lID0gcGF0aAogICAgICAgICAgICAgICAgLnN0cmlwX3ByZWZpeCgiL2Rldi9vYm1tX3NobWRldiIpCiAgICAgICAgICAgICAgICAuY29udGV4dCgidW5leHBlY3RlZCBPQk1NIHJlZ2lvbiBkZXZpY2UiKT87CiAgICAgICAgICAgIGVuc3VyZSEoCiAgICAgICAgICAgICAgICAhbmFtZS5pc19lbXB0eSgpICYmIG5hbWUuYnl0ZXMoKS5hbGwofGJ5dGV8IGJ5dGUuaXNfYXNjaWlfZGlnaXQoKSksCiAgICAgICAgICAgICAgICAiaW52YWxpZCBPQk1NIHJlZ2lvbiBpZGVudGlmaWVyIgogICAgICAgICAgICApOwogICAgICAgICAgICBsZXQgbnVtYmVyOiB1NjQgPSBuYW1lLnBhcnNlKCk/OwogICAgICAgICAgICBsZXQgcm9vdCA9IFBhdGhCdWY6OmZyb20oZm9ybWF0ISgiL3N5cy9kZXZpY2VzL29ibW0vb2JtbV9zaG1kZXZ7bnVtYmVyfSIpKTsKICAgICAgICAgICAgbGV0IGtpbmQgPSBmczo6cmVhZF90b19zdHJpbmcocm9vdC5qb2luKCJ0eXBlIikpPzsKICAgICAgICAgICAgbGV0IGNvdW50OiB1c2l6ZSA9IGZzOjpyZWFkX3RvX3N0cmluZyhyb290LmpvaW4oInByaXZfbGVuIikpPy50cmltKCkucGFyc2UoKT87CiAgICAgICAgICAgIGVuc3VyZSEoCiAgICAgICAgICAgICAgICAoMjA0Li49NTEyKS5jb250YWlucygmY291bnQpLAogICAgICAgICAgICAgICAgInVuc3VwcG9ydGVkIE9CTU0gb3JpZ2luIHNjaGVtYSBzaXplIgogICAgICAgICAgICApOwogICAgICAgICAgICBsZXQgbXV0IGRhdGEgPSBWZWM6Om5ldygpOwogICAgICAgICAgICBGaWxlOjpvcGVuKHJvb3Quam9pbigicHJpdiIpKT8KICAgICAgICAgICAgICAgIC50YWtlKDUxMykKICAgICAgICAgICAgICAgIC5yZWFkX3RvX2VuZCgmbXV0IGRhdGEpPzsKICAgICAgICAgICAgZW5zdXJlISgKICAgICAgICAgICAgICAgIG9yaWdpbl9zY2hlbWFfbWF0Y2hlcygmZGF0YSwgY291bnQpLAogICAgICAgICAgICAgICAgInVuc3VwcG9ydGVkIE9CTU0gb3JpZ2luIHNjaGVtYSIKICAgICAgICAgICAgKTsKICAgICAgICAgICAgZW5zdXJlISgKICAgICAgICAgICAgICAgIHRleHQoJmRhdGFbMTUyLi4yMDRdKT8gPT0gb2JqZWN0LAogICAgICAgICAgICAgICAgIk9CTU0gcmVnaW9uIGJlbG9uZ3MgdG8gYSBkaWZmZXJlbnQgU0RLIG9iamVjdCIKICAgICAgICAgICAgKTsKICAgICAgICAgICAgbGV0IGV4cG9ydF9ub2RlID0gdGV4dCgmZGF0YVsxMDguLjEyNF0pPy50b19zdHJpbmcoKTsKICAgICAgICAgICAgbGV0IGV4cG9ydF9pZCA9IG1hdGNoIGtpbmQudHJpbSgpIHsKICAgICAgICAgICAgICAgICJleHBvcnQiID0+IG51bWJlciwKICAgICAgICAgICAgICAgICJpbXBvcnQiID0+IHU2NDo6ZnJvbV9sZV9ieXRlcyhkYXRhWzE0MC4uMTQ4XS50cnlfaW50bygpLnVud3JhcCgpKSwKICAgICAgICAgICAgICAgIF8gPT4gYW55aG93OjpiYWlsISgiT0JNTSByZWdpb24gaXMgbmVpdGhlciBleHBvcnQgbm9yIGltcG9ydCIpLAogICAgICAgICAgICB9OwogICAgICAgICAgICB0b3BvbG9neS5wdXNoKE9yaWdpbiB7CiAgICAgICAgICAgICAgICBleHBvcnRfbm9kZSwKICAgICAgICAgICAgICAgIGV4cG9ydF9pZCwKICAgICAgICAgICAgICAgIGxvZ2ljYWxfb2Zmc2V0LAogICAgICAgICAgICAgICAgYnl0ZXM6ICpieXRlcywKICAgICAgICAgICAgfSk7CiAgICAgICAgICAgIGxvZ2ljYWxfb2Zmc2V0ID0gbG9naWNhbF9vZmZzZXQKICAgICAgICAgICAgICAgIC5jaGVja2VkX2FkZCgqYnl0ZXMpCiAgICAgICAgICAgICAgICAuY29udGV4dCgiVUIgb3JpZ2luIGxlbmd0aCBvdmVyZmxvdyIpPzsKICAgICAgICB9CiAgICAgICAgZW5zdXJlISgKICAgICAgICAgICAgbG9naWNhbF9vZmZzZXQgPT0gdG90YWwgJiYgIXRvcG9sb2d5LmlzX2VtcHR5KCksCiAgICAgICAgICAgICJPQk1NIG9yaWdpbiBkb2VzIG5vdCBjb3ZlciB0aGUgc2hhcmVkIHBvb2wiCiAgICAgICAgKTsKICAgICAgICBzZWxmLmNoZWNrKCk/OwogICAgICAgIE9rKGZvcm1hdCEoCiAgICAgICAgICAgICJ7Onh9IiwKICAgICAgICAgICAgU2hhMjU2OjpkaWdlc3Qoc2VyZGVfanNvbjo6dG9fdmVjKCZ0b3BvbG9neSk/KQogICAgICAgICkpCiAgICB9Cn0KCiNbZGVyaXZlKFNlcmlhbGl6ZSldCnN0cnVjdCBPcmlnaW4gewogICAgZXhwb3J0X25vZGU6IFN0cmluZywKICAgIGV4cG9ydF9pZDogdTY0LAogICAgbG9naWNhbF9vZmZzZXQ6IHU2NCwKICAgIGJ5dGVzOiB1NjQsCn0KCmZuIHRleHQoYnl0ZXM6ICZbdThdKSAtPiBSZXN1bHQ8JnN0cj4gewogICAgbGV0IHRleHQgPSBieXRlcwogICAgICAgIC5zcGxpdCh8YnwgKmIgPT0gMCkKICAgICAgICAubmV4dCgpCiAgICAgICAgLmNvbnRleHQoIm1pc3Npbmcgb3JpZ2luIGlkZW50aXR5Iik/OwogICAgZW5zdXJlISgKICAgICAgICAhdGV4dC5pc19lbXB0eSgpICYmIHRleHQuaXNfYXNjaWkoKSwKICAgICAgICAiZW1wdHkgb3IgaW52YWxpZCBPQk1NIG9yaWdpbiBpZGVudGl0eSIKICAgICk7CiAgICBPayhzdGQ6OnN0cjo6ZnJvbV91dGY4KHRleHQpPykKfQoKZm4gc3RhcnRfdGlja3MocGF0aDogJlBhdGgpIC0+IFJlc3VsdDxTdHJpbmc+IHsKICAgIE9rKGZzOjpyZWFkX3RvX3N0cmluZyhwYXRoLmpvaW4oInN0YXQiKSk/CiAgICAgICAgLnJzcGxpdF9vbmNlKCcpJykKICAgICAgICAuY29udGV4dCgiaW52YWxpZCBVQlNFIHByb2Nlc3Mgc3RhdCIpPwogICAgICAgIC4xCiAgICAgICAgLnNwbGl0X3doaXRlc3BhY2UoKQogICAgICAgIC5udGgoMTkpCiAgICAgICAgLmNvbnRleHQoIm1pc3NpbmcgVUJTRSBwcm9jZXNzIHN0YXJ0IHRpbWUiKT8KICAgICAgICAudG9fc3RyaW5nKCkpCn0KCi8vIE9CTU0gc3lzZnMgZXhwb3NlcyBlaXRoZXIgdGhlIGRlY2xhcmVkIHByaXZhdGUgcGF5bG9hZCBvciBpdHMgZml4ZWQgNTEyLWJ5dGUKLy8gYmFja2luZyBidWZmZXIuIE9ubHkgdGhlIGRlY2xhcmVkIHByZWZpeCBpcyBwcm90b2NvbCBkYXRhLgpmbiBvcmlnaW5fc2NoZW1hX21hdGNoZXMoZGF0YTogJlt1OF0sIGRlY2xhcmVkOiB1c2l6ZSkgLT4gYm9vbCB7CiAgICAoMjA0Li49NTEyKS5jb250YWlucygmZGVjbGFyZWQpCiAgICAgICAgJiYgKGRhdGEubGVuKCkgPT0gZGVjbGFyZWQgfHwgZGF0YS5sZW4oKSA9PSA1MTIpCiAgICAgICAgJiYgZGF0YS5nZXQoMikgPT0gU29tZSgmMSkKICAgICAgICAmJiBkYXRhLmdldCgzKSA9PSBTb21lKCYyKQp9CgojW2NmZyh0ZXN0KV0KbW9kIG9yaWdpbl9zY2hlbWFfdGVzdHMgewogICAgdXNlIHN1cGVyOjpvcmlnaW5fc2NoZW1hX21hdGNoZXM7CgogICAgI1t0ZXN0XQogICAgZm4gZGVjbGFyZWRfcGF5bG9hZF9hbmRfZml4ZWRfc3lzZnNfYnVmZmVyKCkgewogICAgICAgIGxldCBtdXQgZGF0YSA9IHZlYyFbMF91ODsgNTEyXTsKICAgICAgICBkYXRhWzJdID0gMTsKICAgICAgICBkYXRhWzNdID0gMjsKICAgICAgICBhc3NlcnQhKG9yaWdpbl9zY2hlbWFfbWF0Y2hlcygmZGF0YSwgMzYyKSk7CiAgICAgICAgYXNzZXJ0IShvcmlnaW5fc2NoZW1hX21hdGNoZXMoJmRhdGFbLi4zNjJdLCAzNjIpKTsKICAgICAgICBhc3NlcnQhKCFvcmlnaW5fc2NoZW1hX21hdGNoZXMoJmRhdGFbLi4zNjFdLCAzNjIpKTsKICAgICAgICBhc3NlcnQhKCFvcmlnaW5fc2NoZW1hX21hdGNoZXMoJmRhdGFbLi40MDBdLCAzNjIpKTsKICAgICAgICBhc3NlcnQhKCFvcmlnaW5fc2NoZW1hX21hdGNoZXMoJmRhdGEsIDIwMykpOwogICAgICAgIGFzc2VydCEoIW9yaWdpbl9zY2hlbWFfbWF0Y2hlcygmZGF0YSwgNTEzKSk7CiAgICAgICAgZGF0YVszXSA9IDM7CiAgICAgICAgYXNzZXJ0ISghb3JpZ2luX3NjaGVtYV9tYXRjaGVzKCZkYXRhLCAzNjIpKTsKICAgIH0KfQo='
FIX_OBJECT='dHJlZSBjOGM0NDY4M2VmOWYyNGUzYjk4MDY4MmI1YjY3MGE0ODMzYzljMDc0CnBhcmVudCA4NzQ0MGIwMDM4OThlMGQ1NWUzOWM0OWJiNDU5ZDc2NjY0NzRiN2UwCmF1dGhvciBJZ2FsaSA8andrY2huQDE2My5jb20+IDE3OTYwMDY2MzYgKzA4MDAKY29tbWl0dGVyIElnYWxpIDxqd2tjaG5AMTYzLmNvbT4gMTc5NjAwNjYzNiArMDgwMAoKZml4OiBhY2NlcHQgZml4ZWQtc2l6ZSBPQk1NIHN5c2ZzIG9yaWdpbiBidWZmZXJzCg=='

def main():
    global LOG_DIR
    parser=argparse.ArgumentParser();parser.add_argument('--boot-id',required=True);args=parser.parse_args()
    require_root_worker()
    need(os.uname().nodename.split('.')[0]=='agent1' and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==args.boot_id,'identity differs')
    attempt=WORK/'shared-lower-build-015-h9592gm_';source=attempt/'AgentENV';target=attempt/'target';LOG_DIR=attempt/'logs-origin-fix'
    need(not LOG_DIR.exists(),'fix build already attempted; preserve logs');LOG_DIR.mkdir(mode=0o700)
    env=dict(ENV,CARGO_TARGET_DIR=str(target));cargo,env,rust=toolchain(env)
    head=subprocess.check_output(['/usr/bin/git','rev-parse','HEAD'],cwd=source,env=env,text=True).strip()
    need(head=='87440b003898e0d55e39c49bb459d7666474b7e0','parent source differs')
    need(not subprocess.check_output(['/usr/bin/git','status','--porcelain','--untracked-files=no'],cwd=source,env=env,text=True).strip(),'tracked changes present')
    relative='storage/ub-demand/src/provenance.rs';(source/relative).write_bytes(base64.b64decode(FIX_SOURCE))
    run(['/usr/bin/git','add','--',relative],source,env)
    need(subprocess.check_output(['/usr/bin/git','write-tree'],cwd=source,env=env,text=True).strip()==FIX_TREE,'GitCode tree differs')
    saved=subprocess.check_output(['/usr/bin/git','hash-object','-t','commit','-w','--stdin'],input=base64.b64decode(FIX_OBJECT),cwd=source,env=env).decode().strip();need(saved==FIX_COMMIT,'GitCode commit differs')
    run(['/usr/bin/git','checkout','--quiet','--detach',FIX_COMMIT],source,env)
    log=run([cargo,'test','--release','--locked','--offline','-p','agentenv-ub-provider','--bin','agentenv-ub-provider','origin_schema_tests','--','--test-threads=1'],source,env,1800)
    need('1 passed' in log,'origin regression did not pass')
    run([cargo,'build','--release','--locked','--offline','-p','agentenv-ub-provider','--bin','agentenv-ub-provider'],source,env,1800)
    binary=target/'release/agentenv-ub-provider'
    print(json.dumps({'status':'SHARED_LOWER_ORIGIN_FIX_BUILT','commit':FIX_COMMIT,'tree':FIX_TREE,'provider':str(binary),'sha256':sha(binary),'regressionPassed':1}))
if __name__=='__main__':main()
