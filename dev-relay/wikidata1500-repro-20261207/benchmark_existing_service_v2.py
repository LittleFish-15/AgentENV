"""Run one controlled lifecycle benchmark against an existing local AgentENV service."""
import argparse
from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import pwd
import re
import signal
import stat
import subprocess
import tempfile
import urllib.error
import urllib.request

try:
    import tomllib
except ImportError:
    tomllib = None


def command(*args):
    try:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, errors='replace', timeout=8)
        return result.stdout if result.returncode == 0 else ''
    except (OSError, subprocess.TimeoutExpired):
        return ''


def bounded(path, limit=262144):
    try:
        with path.open('rb') as stream:
            data = stream.read(limit + 1)
        return data if len(data) <= limit else b''
    except OSError:
        return b''


def lookup(value, *keys):
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def settings(path):
    data = bounded(path)
    if not data:
        return None
    item = {'path': str(path), 'sha256': hashlib.sha256(data).hexdigest()}
    if tomllib is None:
        return item
    try:
        parsed = tomllib.loads(data.decode('utf-8'))
    except (UnicodeError, ValueError):
        return item
    for keys in (('pool', 'low_watermark'), ('pool', 'high_watermark'),
                 ('pool', 'firecracker', 'fill_concurrency'), ('pool', 'firecracker', 'enabled'),
                 ('pool', 'firecracker', 'startup_prewarm'), ('pool', 'network', 'maintenance_enabled'),
                 ('pool', 'block', 'enabled')):
        value = lookup(parsed, *keys)
        if type(value) in (int, bool):
            item['.'.join(keys)] = value
    return item


def worker_threads(proc):
    count = Counter()
    for task in (proc / 'task').glob('*'):
        name = bounded(task / 'comm', 128).decode(errors='replace').strip()
        if name.startswith(('tokio-runtime', 'ublk-rpc-worker')):
            count[name] += 1
    return dict(count)


def process(pid, uid, comm):
    proc = Path('/proc') / pid
    try:
        exe = Path(os.readlink(proc / 'exe'))
        cwd = Path(os.readlink(proc / 'cwd'))
    except OSError:
        return None
    if comm == 'server' and not re.search(r'agentenv|aenv', str(exe), re.I):
        return None
    row = {'pid': int(pid), 'uid': int(uid), 'comm': comm, 'exe': str(exe), 'cwd': str(cwd)}
    if comm != 'server':
        row['tokioThreadNames'] = worker_threads(proc)
        return row

    # Extract candidate filenames only. Do not return full command lines or the environment.
    candidates = []
    for part in bounded(proc / 'cmdline', 32768).split(b'\0')[1:]:
        arg = part.decode(errors='replace').split('=', 1)[-1]
        if re.fullmatch(r'[A-Za-z0-9_/.-]+\.toml', arg):
            candidates.append(cwd / arg)
    candidates += [cwd / 'runtime.toml', cwd / 'config/runtime.toml']
    row['configCandidates'] = [item for path in list(dict.fromkeys(candidates))[:12]
                               if (item := settings(path)) is not None]
    return row


def inventory():
    listing = command('ps', '-e', '-o', 'pid=,uid=,comm=')
    if not listing:
        raise SystemExit('Process inventory unavailable')
    counts = Counter()
    services = []
    benchmarks = []
    for line in listing.splitlines():
        fields = line.split(None, 2)
        if len(fields) != 3:
            continue
        pid, uid, comm = fields
        if not pid.isdecimal() or not uid.isdecimal():
            continue
        if comm.startswith('firecracker'):
            counts[uid] += 1
        elif comm.startswith('agent-benchmark') or (comm.startswith(('python', 'uv'))
                and b'benchmark_sandbox_lifecycle.py' in bounded(Path('/proc') / pid / 'cmdline', 32768)):
            benchmarks.append(int(pid))
        elif comm == 'server' or comm.startswith(('agentenv', 'uvm-ublk', 'ublk-daemon')):
            row = process(pid, uid, comm)
            if row is not None and len(services) < 24:
                services.append(row)
    deployment_pids = {row['pid'] for row in services}
    listeners = []
    for line in command('ss', '-H', '-ltnp').splitlines():
        fields = line.split()
        owners = {int(pid) for pid in re.findall(r'pid=(\d+)', line)} & deployment_pids
        if owners and len(fields) >= 5:
            listeners.append({'local': fields[3], 'pids': sorted(owners)})
    service_state = command('systemctl', 'show', 'aenv.service', '-p', 'LoadState',
                            '-p', 'ActiveState', '-p', 'SubState', '-p', 'MainPID', '-p', 'User')
    return {'services': services, 'unitState': service_state.splitlines(),
            'firecrackerByUid': dict(counts), 'listeners': listeners[:32],
            'otherBenchmarkPids': benchmarks[:32],
            'ublkBlockCount': sum(1 for _ in Path('/sys/block').glob('ublkb*')),
            'loadavg': bounded(Path('/proc/loadavg'), 128).decode().strip(),
            'tomlParsingAvailable': tomllib is not None}


def emit(value):
    print(json.dumps(value, separators=(',', ':')), flush=True)


def refuse(message):
    emit({'stage': 'preflight', 'reason': message})
    raise SystemExit(1)


def sandbox_activity(api, token):
    active = {}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for state in ('running', 'paused'):
        req = urllib.request.Request(f'{api}/v2/sandboxes?limit=1&state={state}',
                                     headers={'X-API-Key': token})
        try:
            with opener.open(req, timeout=12) as response:
                raw = response.read(65537)
            if len(raw) > 65536 or not isinstance(rows := json.loads(raw), list):
                return {'queryError': 'unexpected list response'}
            active[state] = bool(rows)
        except (OSError, ValueError, urllib.error.URLError) as error:
            return {'queryError': type(error).__name__, 'status': getattr(error, 'code', None)}
    return active


def result_rows(output, uid):
    # Open results beneath a fixed directory descriptor. Reject links and unexpected owners.
    fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if os.fstat(fd).st_uid != uid:
            raise ValueError('output owner differs')
        def read(name, limit):
            source = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(source, 'rb') as stream:
                info = os.fstat(stream.fileno())
                if info.st_uid != uid or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError('output file owner or type differs')
                raw = stream.read(limit + 1)
                if len(raw) > limit:
                    raise ValueError('output exceeds bound')
                return raw

        summary = json.loads(read('summary.json', 2 * 1024**2))
        config = json.loads(read('config.json', 65536))
        phase_rows = {phase: [] for phase in ('create', 'pause', 'resume', 'delete')}
        for line in read('operations.jsonl', 12 * 1024**2).splitlines():
            row = json.loads(line)
            if row['round'] == 1 and row['phase'] in phase_rows and row['status'] == 'ok':
                seconds = float(row['elapsed_sec'])
                if seconds < 0 or not math.isfinite(seconds):
                    raise ValueError('invalid request latency')
                phase_rows[row['phase']].append(seconds)
        return summary, config, phase_rows
    finally:
        os.close(fd)


def benchmark_account(args):
    possible = []
    try:
        possible.append(pwd.getpwnam(args.owner))
    except KeyError:
        pass
    # The directory name is not necessarily a system login. Prefer its real
    # account when one exists, otherwise try the enrolled benchmark user.
    try:
        possible.append(pwd.getpwuid(args.checkout.stat().st_uid))
    except (KeyError, OSError):
        pass
    if args.fallback_owner:
        try:
            possible.append(pwd.getpwnam(args.fallback_owner))
        except KeyError:
            pass
    for user in {item.pw_uid: item for item in possible if item.pw_uid != 0}.values():
        child = ['/usr/sbin/runuser', '-u', user.pw_name, '--']
        env = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'LC_ALL': 'C.UTF-8', 'HOME': user.pw_dir}
        check = subprocess.run([*child, '/usr/bin/test', '-r', str(args.api_key)],
                               cwd='/', stdin=subprocess.DEVNULL, env=env, timeout=10)
        if check.returncode == 0:
            return user, child, env
    refuse('No eligible benchmark account already has read access to the API key file')


def stage_asset(source, destination, limit, mode):
    raw = bounded(source, limit)
    if not raw:
        refuse('Existing client source or binary could not be read')
    with destination.open('xb') as stream:
        stream.write(raw)
    destination.chmod(mode)
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('checkout', type=Path)
    parser.add_argument('server', type=Path)
    parser.add_argument('owner')
    parser.add_argument('api_key', type=Path)
    parser.add_argument('port', type=int, choices=range(1, 65536), metavar='LOOPBACK_PORT')
    parser.add_argument('template')
    parser.add_argument('--fallback-owner')
    args = parser.parse_args()
    if os.geteuid() != 0:
        refuse('Run through the enrolled root entry')
    api = f'http://127.0.0.1:{args.port}'
    entry = args.checkout / 'benchmarks/lifecycle/benchmark_sandbox_lifecycle.py'
    binary = args.checkout / 'go-client/bin/agent-benchmark-go'
    if not entry.is_file() or not binary.is_file():
        refuse('Existing lifecycle entry or Go binary missing')
    before = inventory()
    emit({'stage': 'inventory', **before})
    if before['otherBenchmarkPids']:
        refuse('Another lifecycle client is still running')
    service_pids = {row['pid'] for row in before['services'] if row['exe'] == str(args.server)}
    if not any(service_pids.intersection(item['pids']) and item['local'].rsplit(':', 1)[-1] == str(args.port)
               for item in before['listeners']):
        refuse('Expected AgentENV server does not own the local API port')
    user, child, env = benchmark_account(args)
    token = bounded(args.api_key, 8192).decode().strip()
    if not token:
        refuse('Existing API key file is empty or invalid')
    active = sandbox_activity(api, token)
    if active != {'running': False, 'paused': False}:
        emit({'stage': 'sandboxActivity', **active})
        refuse('The API is not confirmed idle')
    run = Path(tempfile.mkdtemp(prefix='agentenv-lifecycle-', dir='/var/tmp'))
    # Only the benchmark account owns the work directory. Keep the outer directory root-owned.
    run.chmod(0o711)
    assets = run / 'assets'
    assets.mkdir(mode=0o700)
    assets.chmod(0o755)
    launcher = assets / entry.name
    go_client = assets / binary.name
    launcher_sha = stage_asset(entry, launcher, 1024 * 1024, 0o444)
    go_sha = stage_asset(binary, go_client, 128 * 1024**2, 0o555)
    work = run / 'benchmark'
    work.mkdir(mode=0o700)
    os.chown(work, user.pw_uid, user.pw_gid)
    output = work / 'output'
    cmd = [*child, '/usr/bin/python3', '-I', '-B', str(launcher), '--client', 'go', '--go-client-bin', str(go_client),
           '--template', args.template, '--total', '1500', '--batch-size', '1500', '--rounds', '1',
           '--request-timeout', '600', '--sandbox-timeout', '86400', '--api-url', api,
           '--api-key-file', str(args.api_key), '--output-dir', str(output)]
    emit({'stage': 'benchmarkStarted', 'output': str(output), 'benchmarkUid': user.pw_uid,
          'launcherSHA256': launcher_sha, 'goClientSHA256': go_sha, 'total': 1500, 'batchSize': 1500, 'rounds': 1})
    with (run / 'benchmark.log').open('xb') as log:
        proc = subprocess.Popen(cmd, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            code = proc.wait(timeout=3400)
        except subprocess.TimeoutExpired:
            # runuser forwards termination to the Python launcher, which forwards it to Go for cleanup.
            proc.send_signal(signal.SIGTERM)
            try:
                code = proc.wait(timeout=120)
            except subprocess.TimeoutExpired:
                emit({'stage': 'needsReconciliation', 'output': str(output)})
                return 1
    if work.is_symlink() or work.stat().st_uid != user.pw_uid:
        raise ValueError('benchmark work directory was replaced')
    try:
        summary, config, raw = result_rows(output, user.pw_uid)
    except (OSError, ValueError, KeyError) as error:
        with (run / 'benchmark.log').open('rb') as stream:
            stream.seek(max(0, stream.seek(0, os.SEEK_END) - 4096))
            tail = stream.read(4096).decode(errors='replace').replace(token, '<redacted>')
        emit({'stage': 'resultsUnavailable', 'exit': code, 'error': type(error).__name__, 'logTail': tail})
        return 1
    per_round = summary.get('rounds', [])
    stages = {}
    if len(per_round) == 1:
        for phase, values in raw.items():
            values.sort()
            stats = per_round[0].get(phase, {})
            stages[phase] = {key: stats.get(key) for key in
                             ('succeeded', 'failed', 'wall_sec', 'mean_sec', 'p50_sec', 'p95_sec')}
            stages[phase]['p99_sec'] = values[math.ceil(len(values) * .99) - 1] if values else None
    after = sandbox_activity(api, token)
    observed_go_sha = config.get('client_metadata', {}).get('binary_sha256')
    valid = (code == 0 and summary.get('valid') is True and observed_go_sha == go_sha and len(stages) == 4
             and all(stats['succeeded'] == len(raw[phase]) == 1500 for phase, stats in stages.items()))
    emit({'stage': 'result', 'exit': code, 'valid': valid, 'stages': stages, 'sandboxActivityAfter': after,
          'goClientSHA256': observed_go_sha,
          'log': str(run / 'benchmark.log'), 'output': str(output)})
    return 0 if valid and after == {'running': False, 'paused': False} else 1


if __name__ == '__main__':
    raise SystemExit(main())
