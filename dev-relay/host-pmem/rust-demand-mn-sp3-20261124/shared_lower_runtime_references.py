#!/usr/bin/env python3
"""Read-only inventory of active AENV/UB runtime references before deployment."""
import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path

INTEREST = ('aenv', 'agentenv', 'ublk', 'obmm', 'dax', 'pmem', 'overlay', 'rootfs', 'pool', 'ub', 'firecracker')
SAFE_CONFIG_KEYS = {
    'poolid', 'pool_id', 'pooluuid', 'pool_uuid', 'devicepath', 'device_path', 'dev', 'device',
    'socket', 'socketpath', 'socket_path', 'rootfs', 'rootfs_path', 'lower', 'lowers',
    'lowerdir', 'lower_dir', 'indexroot', 'index_root', 'mount', 'mountpoint', 'mount_point',
    'backingfile', 'backing_file', 'imageid', 'image_id', 'templateid', 'template_id',
    'runid', 'run_id', 'name', 'id', 'path', 'directory', 'dir', 'source', 'target',
}
SECRET = re.compile(r'token|secret|password|passwd|credential|private|cert|key|auth', re.I)


def run(args, timeout=8):
    try:
        x = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout)
        return {'exit': x.returncode, 'stdout': x.stdout[:12000].decode('utf8', 'replace'),
                'stderr': x.stderr[:2000].decode('utf8', 'replace')}
    except (OSError, subprocess.TimeoutExpired) as e:
        return {'exit': None, 'error': type(e).__name__}


def proc_info(pid):
    p = Path('/proc') / str(pid)
    try:
        exe = os.readlink(p / 'exe')
        raw = (p / 'cmdline').read_bytes().split(b'\0')
        argv = [x.decode('utf8', 'replace')[:240] for x in raw if x]
        comm = (p / 'comm').read_text(errors='replace').strip()
        cwd = os.readlink(p / 'cwd')
    except (OSError, ProcessLookupError):
        return None
    if not any(s in (exe + ' ' + comm + ' ' + ' '.join(argv)).lower() for s in INTEREST):
        return None
    cgroup = []
    try:
        cgroup = (p / 'cgroup').read_text(errors='replace').splitlines()[:12]
    except OSError:
        pass
    fds = []
    try:
        for fd in list((p / 'fd').iterdir())[:160]:
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if any(s in target.lower() for s in INTEREST) or target.startswith('socket:'):
                fds.append({'fd': fd.name, 'target': target[:400]})
    except OSError:
        pass
    maps = []
    try:
        for line in (p / 'maps').read_text(errors='replace').splitlines():
            if '/' in line and any(s in line.lower() for s in INTEREST):
                maps.append(line[-500:])
            if len(maps) >= 80:
                break
    except OSError:
        pass
    return {'pid': int(pid), 'comm': comm, 'exe': exe, 'cwd': cwd, 'argv': argv,
            'cgroup': cgroup, 'relevantFds': fds, 'relevantMaps': maps}


def path_tree(path, max_depth=3, max_entries=240):
    root = Path(path)
    rows = []
    def add(p, depth):
        if len(rows) >= max_entries:
            return
        try:
            st = p.lstat()
        except FileNotFoundError:
            return
        except OSError as e:
            rows.append({'path': str(p), 'error': type(e).__name__})
            return
        row = {'path': str(p), 'mode': oct(stat.S_IMODE(st.st_mode)), 'uid': st.st_uid,
               'gid': st.st_gid, 'bytes': st.st_size,
               'type': 'dir' if stat.S_ISDIR(st.st_mode) else 'symlink' if stat.S_ISLNK(st.st_mode) else 'file'}
        if stat.S_ISLNK(st.st_mode):
            try:
                row['target'] = os.readlink(p)[:400]
            except OSError:
                pass
        rows.append(row)
        if stat.S_ISDIR(st.st_mode) and depth < max_depth:
            try:
                children = sorted(p.iterdir(), key=lambda x: x.name)[:max_entries]
            except OSError:
                return
            for child in children:
                add(child, depth + 1)
    add(root, 0)
    return {'root': path, 'entries': rows, 'truncated': len(rows) >= max_entries}


def safe_config(path):
    p = Path(path)
    try:
        raw = p.read_bytes()
        if len(raw) > 2 * 1024 * 1024:
            return {'path': path, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(), 'omitted': 'too-large'}
        keys, refs = [], []
        try:
            doc = json.loads(raw)
        except Exception:
            try:
                import tomllib
                doc = tomllib.loads(raw.decode('utf8'))
            except Exception:
                doc = None
        def walk(value, prefix=''):
            if isinstance(value, dict):
                for k, v in value.items():
                    key = str(k)
                    full = (prefix + '.' + key).strip('.')
                    keys.append(full[:240])
                    if not SECRET.search(key) and key.lower() in SAFE_CONFIG_KEYS and isinstance(v, (str, int, float, bool)):
                        refs.append({'key': full[:240], 'value': str(v)[:300]})
                    walk(v, full)
            elif isinstance(value, list):
                for i, v in enumerate(value[:100]):
                    walk(v, prefix + '[' + str(i) + ']')
        if doc is not None:
            walk(doc)
        return {'path': path, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                'parsed': doc is not None, 'keys': keys[:500], 'safeReferences': refs[:200]}
    except FileNotFoundError:
        return {'path': path, 'present': False}
    except OSError as e:
        return {'path': path, 'error': type(e).__name__}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--node', choices=('agent1', 'agent2'), required=True)
    ap.add_argument('--machine-id', required=True)
    ap.add_argument('--boot-id', required=True)
    a = ap.parse_args()
    if os.geteuid() != 0 or os.uname().nodename.split('.')[0] != a.node:
        raise RuntimeError('root/node identity differs')
    if Path('/etc/machine-id').read_text().strip() != a.machine_id or Path('/proc/sys/kernel/random/boot_id').read_text().strip() != a.boot_id:
        raise RuntimeError('boot or machine identity differs')
    processes = []
    for p in Path('/proc').iterdir():
        if p.name.isdecimal():
            row = proc_info(p.name)
            if row:
                processes.append(row)
    dirs = ['/run/aenv-t0005', '/run/aenv-v4-b', '/root/aenv-t0005',
            '/home/jwk/agent/sp3-mn/t0005-exp/v4', '/root/agentenv-sp3',
            '/run/overlaybd', '/var/lib/overlaybd']
    trees = [path_tree(x) for x in dirs]
    configs = set()
    for proc in processes:
        for arg in proc['argv']:
            if arg.startswith('/') and arg.lower().endswith(('.json', '.toml', '.yaml', '.yml')):
                configs.add(arg)
    for p in ('/etc/aenv/ub/device.json', '/etc/aenv/ub/sdk.json',
              '/run/aenv-t0005/sdk-conf/device.json', '/run/aenv-v4-b/sdk-conf/device.json',
              '/run/aenv-v4-b/root.json', '/root/aenv-t0005/device.json',
              '/home/jwk/agent/sp3-mn/t0005-exp/v4/config.toml',
              '/home/jwk/agent/sp3-mn/t0005-exp/v4/h/overlaybd/overlaybd-global.json'):
        configs.add(p)
    mounts = []
    try:
        for line in Path('/proc/self/mountinfo').read_text(errors='replace').splitlines():
            if any(s in line.lower() for s in INTEREST):
                mounts.append(line[:1200])
    except OSError:
        pass
    sockets = run(['/usr/bin/ss', '-xap'], timeout=10)
    if sockets.get('stdout'):
        sockets['stdout'] = '\n'.join(line[:1200] for line in sockets['stdout'].splitlines()
                                       if any(s in line.lower() for s in INTEREST))[:16000]
    result = {'status': 'SHARED_LOWER_ACTIVE_REFERENCE_INVENTORY_READ_ONLY', 'node': a.node,
              'hostname': os.uname().nodename, 'machineId': a.machine_id, 'bootId': a.boot_id,
              'processes': processes, 'runtimeTrees': trees,
              'configs': [safe_config(x) for x in sorted(configs)], 'mounts': mounts[:160],
              'matchingUnixSockets': sockets,
              'devices': {p: path_tree(p, 0, 4) for p in ('/dev/obmm_pmem', '/dev/ublk-control', '/dev/ublk_ctrl')},
              'services': {s: run(['/usr/bin/systemctl', 'show', s, '-p', 'LoadState', '-p', 'ActiveState', '-p', 'SubState', '-p', 'MainPID'])
                           for s in ('aenv.service', 'agentenv.service', 'ubse.service', 'ubsmd.service', 'agentenv-ub-sdk.service', 'agentenv-ub-device.service')},
              'actionsTaken': []}
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    main()
