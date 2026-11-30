"""Adapt the current manual deployment and root CLI for the 55-template run."""
import argparse
import hashlib
import json
import os
import signal
import stat
import subprocess
import time
from pathlib import Path

BASE = Path('/home/jwk/root/shared-lower-87440b/server-r4')
CLI = Path('/opt/aenv-origin-fix-bc408d/bin/aenv')
SERVER = '/opt/aenv-shared-lower-87440b/bin/server'
STATE = Path('/home/jwk/root/aenv-cli-8000')
WRAPPER = '''#!/usr/bin/python3 -I
import os,sys
from pathlib import Path
if os.geteuid()!=0:
    raise SystemExit('This deployment uses the root CLI. Run aenv from a root terminal.')
base=Path('/home/jwk/root/shared-lower-87440b/server-r4')
pid=int((base/'pid').read_text())
if os.readlink('/proc/'+str(pid)+'/exe')!='/opt/aenv-shared-lower-87440b/bin/server':
    raise SystemExit('Current Server PID identity differs.')
args=Path('/proc',str(pid),'cmdline').read_bytes().split(b'\\0')
if str(base/'config.toml').encode() not in args:
    raise SystemExit('Current Server configuration differs.')
env={k:v for k,v in os.environ.items() if k.lower() not in ('http_proxy','https_proxy','all_proxy','no_proxy')}
env.update(XDG_CONFIG_HOME='/home/jwk/root/aenv-cli-8000/config',NO_PROXY='*',no_proxy='*',AENV_URL='http://127.0.0.1:8000')
argv=['/usr/bin/nsenter','-t',str(pid),'-n','--','/opt/aenv-origin-fix-bc408d/bin/aenv']+sys.argv[1:]
os.execve(argv[0],argv,env)
'''


def need(value, message):
    if not value:
        raise RuntimeError(message)


def emit(value):
    print(json.dumps(value), flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--boot-id', required=True)
    args = parser.parse_args()
    host = os.uname().nodename.split('.')[0]
    need(os.geteuid() == 0 and host in ('agent1', 'agent2')
         and Path('/proc/sys/kernel/random/boot_id').read_text().strip() == args.boot_id,
         'node identity differs')
    need(hashlib.sha256(CLI.read_bytes()).hexdigest() ==
         '4ca811b81cf3020666a516b144f4ae272dcac197d08666960673c225fc15c082', 'CLI binary differs')
    need(hashlib.sha256(Path(SERVER).read_bytes()).hexdigest() ==
         'a53f02b3c0af7385b518a15289182f66b23ec95da8ffa76cca3939fb2a9afe9c', 'Server binary differs')
    need(not STATE.exists(), 'deployment staging already exists; preserve')
    need(not Path('/etc/profile.d/agentenv-mn.sh').exists(), 'profile entry already exists; preserve')
    need(not Path('/usr/local/bin/aenv.mn-8000-new').exists(), 'temporary CLI entry exists; preserve')
    STATE.mkdir(mode=0o700)
    entry = Path('/usr/local/bin/aenv')
    if os.path.lexists(entry):
        info = entry.lstat()
        need(stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode), 'unexpected aenv entry type')
        need(info.st_uid == 0, 'existing aenv entry not owned by root; preserve')
        if entry.is_symlink():
            (STATE / 'previous-aenv-symlink.txt').write_text(os.readlink(entry))
        data = entry.read_bytes()
        with (STATE / 'previous-aenv').open('xb') as stream:
            stream.write(data)
        (STATE / 'previous-aenv').chmod(0o600)
        emit({'event': 'EXISTING_AENV_SAVED', 'symlink': entry.is_symlink(),
              'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
              'sameAsNativeCli': data == CLI.read_bytes(),
              'referencesOldTitanicUnit': b'aenv-mn-titanic.service' in data})
    else:
        emit({'event': 'EXISTING_AENV_ABSENT'})
    original_config = (BASE / 'config.toml').read_bytes()
    (STATE / 'previous-config.toml').write_bytes(original_config)
    config = original_config.decode()
    need('rootfs_backing_mode = "ub_shared"' in config, 'expected current shared configuration')
    config = config.replace('rootfs_backing_mode = "ub_shared"', 'rootfs_backing_mode = "local"')
    config = '\n'.join(line for line in config.splitlines() if not line.strip().startswith('shared_broker =')) + '\n'
    launch_source = (BASE / 'launch-direct.py').read_text()
    need('127.0.0.1:19385' in launch_source, 'launch address differs')
    launch_source = launch_source.replace('127.0.0.1:19385', '127.0.0.1:8000')
    launcher = BASE / 'launch-8000.py'
    need(not launcher.exists(), 'new launch script already exists; preserve')
    launcher.write_text(launch_source)
    launcher.chmod(0o700)

    targets = []
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            exe = os.readlink(proc / 'exe')
            argv = (proc / 'cmdline').read_bytes().split(b'\0')
            ticks = (proc / 'stat').read_text().split(') ', 1)[1].split()[19]
        except OSError:
            continue
        need(Path(exe).name != 'firecracker', 'live sandbox; preserve')
        if Path(exe).name in ('server', 'uvm-ublk-daemon'):
            need(str(BASE / 'config.toml').encode() in argv, 'unrelated consumer; preserve')
            targets.append((0 if Path(exe).name == 'server' else 1, int(proc.name), exe, argv, ticks))
    for _, pid, exe, argv, ticks in sorted(targets):
        proc = Path('/proc') / str(pid)
        if not (proc / 'exe').exists():
            continue
        need(os.readlink(proc / 'exe') == exe and (proc / 'cmdline').read_bytes().split(b'\0') == argv
             and (proc / 'stat').read_text().split(') ', 1)[1].split()[19] == ticks, 'PID identity changed')
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + 30
        while (proc / 'exe').exists() and time.monotonic() < deadline:
            time.sleep(.2)
        need(not (proc / 'exe').exists(), 'consumer did not stop')

    (BASE / 'config.toml').write_text(config)
    env = {k: v for k, v in os.environ.items()
           if k.lower() not in ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy')}
    env.update(NO_PROXY='*', no_proxy='*', TMPDIR='/run/aenv-shared-87440b-r4/firecracker')
    with (STATE / 'server-8000.log').open('xb') as log:
        child = subprocess.Popen(['/usr/bin/unshare', '--net', '--', '/usr/bin/python3', '-I', '-B',
                                  str(launcher), '--boot-id', args.boot_id, '--inside'],
                                 env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                 start_new_session=True)
    deadline = time.monotonic() + 100
    while time.monotonic() < deadline:
        need(child.poll() is None, 'Server exited; inspect server-8000.log')
        result = subprocess.run(['/usr/bin/nsenter', '-t', str(child.pid), '-n', '--', '/usr/bin/curl',
                                 '--noproxy', '*', '-fsS', '--max-time', '2', 'http://127.0.0.1:8000/health'],
                                capture_output=True, timeout=5)
        if result.returncode == 0:
            break
        time.sleep(1)
    else:
        raise RuntimeError('Server health timeout')
    (BASE / 'pid').write_text(str(child.pid))
    cfg_dir = STATE / 'config/aenv'
    cfg_dir.mkdir(parents=True, mode=0o700)
    credentials = cfg_dir / 'credentials'
    credentials.write_text('url = "http://127.0.0.1:8000"\napi_key = '
                           + json.dumps((BASE / 'api-key').read_text().strip()) + '\n')
    credentials.chmod(0o600)
    entry_temp = entry.with_name('aenv.mn-8000-new')
    with entry_temp.open('x') as stream:
        stream.write(WRAPPER)
    entry_temp.chmod(0o755)
    os.replace(entry_temp, entry)
    profile = Path('/etc/profile.d/agentenv-mn.sh')
    need(not profile.exists(), 'profile entry already exists; preserve')
    profile.write_text('if [ "$(id -u)" = 0 ]; then\n'
                       '  export AENV_URL=http://127.0.0.1:8000\n'
                       '  export AENV_CONFIG_HOME=/home/jwk/root/aenv-cli-8000/config\n'
                       '  export PATH=/usr/local/bin:$PATH\nfi\n')
    profile.chmod(0o644)
    result = subprocess.run([str(entry), 'ls'], env=env, capture_output=True, text=True, timeout=30)
    (STATE / 'aenv-ls.stdout').write_text(result.stdout)
    (STATE / 'aenv-ls.stderr').write_text(result.stderr)
    need(result.returncode == 0, 'aenv ls failed; inspect saved output')
    emit({'status': 'SERVER_8000_LOCAL_AENV_LS_OK', 'node': host, 'pid': child.pid,
          'address': '127.0.0.1:8000', 'network': 'isolated Server namespace; wrapper enters it',
          'mode': 'local', 'entry': str(entry), 'nativeCli': str(CLI), 'credentialFile': str(credentials),
          'lsExit': result.returncode, 'lsStdoutBytes': len(result.stdout.encode()), 'backup': str(STATE)})
    for cmd in [['/usr/bin/nsenter', '-t', str(child.pid), '-n', '--', '/usr/sbin/ip', 'route'],
                ['/usr/bin/df', '-B1', '/home/jwk', '/opt', '/root']]:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        emit({'admissionCommand': cmd, 'exit': result.returncode, 'stdout': result.stdout[:5000],
              'stderr': result.stderr[:1000]})
    memory = {line.split(':', 1)[0]: line.split(':', 1)[1].strip()
              for line in Path('/proc/meminfo').read_text().splitlines()}
    emit({'memoryAdmission': {k: memory.get(k) for k in ('MemTotal', 'MemAvailable', 'SwapTotal', 'SwapFree')}})


if __name__ == '__main__':
    main()
