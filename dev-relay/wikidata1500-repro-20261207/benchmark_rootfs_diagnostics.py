"""Prewarm an existing local AgentENV service, then measure three lifecycle rounds."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import tempfile
import time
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
        if name:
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
        row['threadNames'] = worker_threads(proc)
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


def process_start(pid):
    try:
        raw = bounded(Path('/proc') / str(pid) / 'stat', 4096)
        return int(raw.rsplit(b')', 1)[1].split()[19])
    except (IndexError, ValueError):
        return None


def fc_pids(parent):
    rows = (line.split(None, 2) for line in command('ps', '-e', '-o', 'pid=,ppid=,comm=').splitlines())
    return [int(row[0]) for row in rows if len(row) == 3 and row[1:] == [str(parent), 'firecracker']]


def fc_state(pid):
    proc = Path('/proc') / str(pid)
    started = process_start(pid)
    try:
        arguments = bounded(proc / 'cmdline', 16384).rstrip(b'\0').split(b'\0')
        if b'--api-sock' in arguments:
            name = arguments[arguments.index(b'--api-sock') + 1]
        else:
            name = next(arg.split(b'=', 1)[1] for arg in arguments if arg.startswith(b'--api-sock='))
        path = Path(os.fsdecode(name))
        if not path.is_absolute():
            path = Path(os.readlink(proc / 'cwd')) / path
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(.75)
            connection.connect(str(path))
            conn = http.client.HTTPConnection('localhost', timeout=.75)
            conn.sock = connection
            try:
                conn.request('GET', '/')
                with conn.getresponse() as response:
                    status = json.loads(response.read(16384)).get('state') if response.status == 200 else None
            finally:
                conn.close()
        if started is not None and started == process_start(pid) and status in ('Not started', 'Running', 'Paused'):
            return status
    except (OSError, ValueError, IndexError, StopIteration, AttributeError, http.client.HTTPException):
        pass
    return 'unverified'


def pool_snapshot(parent):
    started = time.monotonic()
    pids = fc_pids(parent)
    with ThreadPoolExecutor(max_workers=48) as pool:
        states = Counter(pool.map(fc_state, pids[:3000]))
    return {'ownedFirecrackerProcesses': len(pids), 'apiStates': dict(states),
            'seconds': round(time.monotonic() - started, 3)}


SAMPLE = re.compile(rb'^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^\n]*\})?\s+(\S+)')
LABEL = re.compile(rb'(operation|stage|mode|status|result|outcome|pool)="([A-Za-z0-9_.:-]{1,80})"')


def scrape(endpoints, folder, label):
    result = {}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for endpoint, url in endpoints.items():
        try:
            with opener.open(url, timeout=4) as response:
                raw = response.read(8 * 1024**2 + 1)
            if not raw or len(raw) > 8 * 1024**2:
                raise ValueError('metric response outside allowed size')
            (folder / f'{label}-{endpoint}.prom').write_bytes(raw)
            series = Counter()
            for row in raw.splitlines():
                found = SAMPLE.match(row)
                if found is None:
                    continue
                name, labels, value = found.groups()
                tags = dict(LABEL.findall(labels or b''))
                relevant = (
                    name.startswith((b'agentenv_ublk_runtime_create_stage_duration_seconds_',
                                     b'agentenv_ublk_operation_duration_seconds_',
                                     b'agentenv_sandbox_stage_duration_seconds_'))
                    and name.endswith((b'_sum', b'_count'))
                ) or (name.endswith(b'_total') and b'pool' in name
                      and (b'hit' in name or b'miss' in name or tags.get(b'result') in (b'hit', b'miss')))
                if not relevant:
                    continue
                if name.startswith(b'agentenv_ublk_operation_') and tags.get(b'operation') != b'create_runtime_overlaybd':
                    continue
                if name.startswith(b'agentenv_sandbox_stage_') and tags.get(b'stage') not in (b'create_sandbox', b'load_snapshot'):
                    continue
                number = float(value)
                if math.isfinite(number) and number >= 0:
                    key = name.decode() + ''.join(f' {k.decode()}={v.decode()}' for k, v in sorted(tags.items()))
                    series[key] += number
            result[endpoint] = {'values': dict(series)}
        except (OSError, ValueError) as error:
            result[endpoint] = {'error': type(error).__name__, 'httpStatus': getattr(error, 'code', None)}
    return result


def metric_delta(before, after):
    out = {}
    for endpoint, old in before.items():
        new = after[endpoint]
        if 'values' not in old or 'values' not in new:
            out[endpoint] = {'beforeError': old.get('error'), 'afterError': new.get('error'),
                             'beforeHttpStatus': old.get('httpStatus'), 'afterHttpStatus': new.get('httpStatus')}
            continue
        a, b = old['values'], new['values']
        if any(name not in b or b[name] < value for name, value in a.items()):
            out[endpoint] = {'error': 'observed counter reset or series disappeared'}
            continue
        out[endpoint] = {'availableSeries': sorted(b)[:80], 'delta': {
            name: round(b[name] - a.get(name, 0), 6) for name in sorted(b)[:80] if b[name] != a.get(name, 0)}}
    return out


LOG_EVENTS = {
    'fcWarmHitEvents': b'using warm firecracker from pool',
    'ublkExclusiveReusedEvents': b'acquired exclusive overlaybd device (reused)',
    'ublkExclusiveNewEvents': b'acquired exclusive overlaybd device (new)',
}


def log_cursor(pids):
    logs = {}
    for pid in pids:
        for fd in (1, 2):
            path = Path('/proc') / str(pid) / 'fd' / str(fd)
            try:
                st = path.stat()
                if stat.S_ISREG(st.st_mode):
                    logs.setdefault((st.st_dev, st.st_ino), (path, st.st_size))
            except OSError:
                pass
    return logs


def observed_log_events(logs):
    counts = Counter()
    readable = 0
    for ident, (path, offset) in logs.items():
        try:
            if not stat.S_ISREG(path.stat().st_mode):
                continue
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as stream:
                st = os.fstat(stream.fileno())
                if (st.st_dev, st.st_ino) != ident or not stat.S_ISREG(st.st_mode):
                    continue
                size = st.st_size - offset
                if not 0 <= size <= 16 * 1024**2:
                    continue
                stream.seek(offset)
                raw = stream.read(size)
                if len(raw) != size:
                    continue
                readable += 1
                for name, event in LOG_EVENTS.items():
                    hits = raw.count(event)
                    if hits:
                        counts[name] += hits
        except OSError:
            pass
    return {'filesObserved': readable, 'filesAtStart': len(logs), 'observedEvents': dict(counts)}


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


def stage_asset(source, destination, limit, mode):
    if source.resolve(strict=True) != source:
        refuse('Client input resolves through a symbolic link: ' + source.name)
    for parent in source.parents:
        metadata = parent.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o022:
            refuse('Client input directory is not protected for root execution: ' + str(parent))
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o022:
            refuse('Client input is not protected for root execution: ' + source.name)
        raw = stream.read(limit + 1)
        if not 0 < len(raw) <= limit:
            refuse('Existing client source or binary exceeds its expected size: ' + source.name)
    with destination.open('xb') as stream:
        stream.write(raw)
    destination.chmod(mode)
    return hashlib.sha256(raw).hexdigest()


def run_lifecycle(base, run, label, token, go_sha):
    output = run / label
    log_path = run / f'{label}.log'
    env = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'LC_ALL': 'C.UTF-8', 'HOME': '/root'}
    with log_path.open('xb') as log:
        proc = subprocess.Popen([*base, '--output-dir', str(output)], cwd=run, env=env, stdin=subprocess.DEVNULL,
                                stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            code = proc.wait(timeout=2450)
        except subprocess.TimeoutExpired:
            # The Python launcher forwards termination to the Go client for cleanup.
            proc.send_signal(signal.SIGTERM)
            try:
                code = proc.wait(timeout=100)
            except subprocess.TimeoutExpired:
                return {'needsReconciliation': True, 'output': str(output)}
    try:
        summary, config, raw = result_rows(output, 0)
    except (OSError, ValueError, KeyError) as error:
        with log_path.open('rb') as stream:
            stream.seek(max(0, stream.seek(0, os.SEEK_END) - 4096))
            tail = stream.read(4096).decode(errors='replace').replace(token, '<redacted>')
        return {'exit': code, 'error': type(error).__name__, 'logTail': tail, 'output': str(output)}
    per_round = summary.get('rounds', [])
    stages = {}
    if len(per_round) == 1:
        for phase, values in raw.items():
            values.sort()
            stats = per_round[0].get(phase, {})
            stages[phase] = {key: stats.get(key) for key in
                             ('succeeded', 'failed', 'wall_sec', 'mean_sec', 'p50_sec', 'p95_sec')}
            stages[phase]['p99_sec'] = values[math.ceil(len(values) * .99) - 1] if values else None
    observed_go_sha = config.get('client_metadata', {}).get('binary_sha256')
    valid = (code == 0 and summary.get('valid') is True and observed_go_sha == go_sha and len(stages) == 4
             and all(stats['succeeded'] == len(raw[phase]) == 1500 for phase, stats in stages.items()))
    return {'exit': code, 'valid': valid, 'stages': stages, 'goClientSHA256': observed_go_sha,
            'log': str(log_path), 'output': str(output)}



"""Diagnostic round with separate lifecycle windows and neighbor statistics."""
from datetime import datetime
from threading import Event


PHASES = ('create', 'pause', 'resume', 'delete')
IDLE = {'running': False, 'paused': False}
ARP_FIELDS = ('allocs', 'res_failed', 'unres_discards', 'table_fulls',
              'forced_gc_runs', 'periodic_gc_runs', 'destroys')
OBSERVED_METRICS = (b'agentenv_sandbox_stage_duration_seconds_',
                    b'agentenv_ublk_operation_duration_seconds_')


def read_arp(pid):
    raw = bounded(Path('/proc') / str(pid) / 'net/stat/arp_cache', 1024 * 1024)
    if not raw:
        return {}
    try:
        header, *lines = raw.decode('ascii').splitlines()
        keys = header.split()
        rows = [dict(zip(keys, (int(part, 16) for part in row.split()))) for row in lines if row.strip()]
        if not rows or any(set(row) != set(keys) for row in rows):
            return {}
        result = {key: sum(row[key] for row in rows) for key in ARP_FIELDS if key in keys}
        if 'unresolved_discards' in keys:
            result['unres_discards'] = sum(row['unresolved_discards'] for row in rows)
        # Entries is a table gauge repeated on each CPU row, not a per-CPU counter.
        if 'entries' in keys:
            result['entries'] = max(row['entries'] for row in rows)
        return result
    except (ValueError, UnicodeError):
        return {}


def network_state(server_pid):
    own_ns = os.readlink('/proc/self/ns/net')
    server_ns = os.readlink(f'/proc/{server_pid}/ns/net')
    prefix = [] if own_ns == server_ns else ['nsenter', '-t', str(server_pid), '-n', '--']
    thresholds = {}
    for n in (1, 2, 3):
        name = f'gc_thresh{n}'
        value = command(*prefix, 'sysctl', '-n', 'net.ipv4.neigh.default.' + name).strip()
        thresholds[name] = int(value) if value.isdecimal() else None
    counts = Counter()
    raw = command(*prefix, 'ip', '-j', '-4', 'neigh', 'show', 'nud', 'all')
    if raw:
        try:
            for row in json.loads(raw):
                state = row.get('state') or []
                counts.update(state if isinstance(state, list) else [state])
        except (ValueError, AttributeError, TypeError):
            raw = ''
    return {'namespace': server_ns, 'sameNamespaceAsWorker': own_ns == server_ns,
            'thresholds': thresholds, 'visibleNeighborStates': dict(counts) if raw else None,
            'arp': read_arp(server_pid)}


def observed_series(opener, endpoint):
    series = Counter()
    with opener.open(endpoint, timeout=2) as response:
        raw = response.read(4 * 1024**2 + 1)
    if not raw or len(raw) > 4 * 1024**2:
        raise ValueError('invalid metrics response size')
    for row in raw.splitlines():
        found = SAMPLE.match(row)
        if found is None:
            continue
        name, labels, value = found.groups()
        if not name.startswith(OBSERVED_METRICS) or not name.endswith((b'_sum', b'_count')):
            continue
        tags = dict(LABEL.findall(labels or b''))
        if name.startswith(OBSERVED_METRICS[1]) and tags.get(b'operation') != b'create_runtime_overlaybd':
            continue
        if tags.get(b'status') not in (None, b'ok'):
            continue
        number = float(value)
        if math.isfinite(number) and number >= 0 and len(series) < 256:
            key = name.decode() + ''.join(f' {k.decode()}={v.decode()}' for k, v in sorted(tags.items()))
            series[key] += number
    return dict(series)


def collect_series(stop, endpoint, server_pid, path):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    samples = []
    with path.open('x') as storage:
        while not stop.is_set() and len(samples) < 1800:
            started = time.time_ns()
            arp = read_arp(server_pid)
            arp_end = time.time_ns()
            try:
                series = observed_series(opener, endpoint)
                error = None
            except (OSError, ValueError) as failure:
                series = None
                error = type(failure).__name__
            sample = {'startNs': started, 'arpEndNs': arp_end, 'endNs': time.time_ns(),
                      'arp': arp, 'server': series, 'metricsError': error}
            samples.append(sample)
            storage.write(json.dumps(sample, separators=(',', ':')) + '\n')
            stop.wait(0.8)
    return samples


def phase_times(output):
    windows = {phase: [] for phase in PHASES}
    with (Path(output) / 'operations.jsonl').open() as stream:
        for line in stream:
            row = json.loads(line)
            if row['round'] != 1 or row['phase'] not in windows:
                continue
            times = [int(datetime.fromisoformat(row[key].replace('Z', '+00:00')).timestamp() * 1e9)
                     for key in ('started_at', 'completed_at')]
            windows[row['phase']].append(times)
    return {phase: (min(x[0] for x in rows), max(x[1] for x in rows))
            for phase, rows in windows.items() if len(rows) == 1500}


def arp_delta(before, after):
    if not before or not after:
        return None
    return {key: after[key] - before[key] if after[key] >= before[key] else None
            for key in ARP_FIELDS if key in before and key in after}


def phase_samples(samples, windows):
    out = {}
    for name, (began, ended) in windows.items():
        # Both metric scrapes must start and finish entirely inside this phase.
        inside = [sample for sample in samples if sample['server'] is not None
                  and began <= sample['startNs'] <= sample['endNs'] <= ended]
        head = next((s for s in reversed(samples) if s['arpEndNs'] <= began and s['arp']), None)
        tail = next((s for s in samples if s['startNs'] >= ended and s['arp']), None)
        delta = None
        if len(inside) >= 2:
            first, last = inside[0], inside[-1]
            delta = metric_delta({'agentenv': {'values': first['server']}},
                                 {'agentenv': {'values': last['server']}})['agentenv']
            delta.pop('availableSeries', None)
        out[name] = {'metricSamplesInside': len(inside), 'metricsInsidePhase': delta,
                     'arpApproximateWindow': arp_delta(head['arp'], tail['arp']) if head and tail else None,
                     'arpBoundaryPaddingMs': [round((began - head['arpEndNs']) / 1e6, 1),
                                              round((tail['startNs'] - ended) / 1e6, 1)] if head and tail else None}
    return out


def runtime_metadata(row):
    proc = Path('/proc') / str(row['pid'])
    meta = {k: row[k] for k in ('pid', 'exe', 'comm', 'cwd')}
    meta['sourceHead'] = command('git', '--no-optional-locks', '-C', row['cwd'], 'rev-parse', 'HEAD').strip() or None
    details = bounded(proc / 'environ', 1024 * 1024)
    allow = {b'RUST_LOG', b'AENV_LOG_FORMAT', b'AENV_LOG_SPAN_EVENTS'}
    meta['logSettings'] = {k.decode(): v.decode() for k, _, v in (item.partition(b'=') for item in details.split(b'\0'))
                           if k in allow and re.fullmatch(rb'[A-Za-z0-9_.,:=-]{1,400}', v)}
    if 'threadNames' in row:
        meta['tokioWorkers'] = sum(value for key, value in row['threadNames'].items() if key.startswith('tokio-'))
        meta['remoteIoWorkers'] = row['threadNames'].get('obd-remote-io', 0)
    digest = hashlib.sha256()
    try:
        with (proc / 'exe').open('rb') as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b''):
                digest.update(block)
        meta['runningBinarySha256'] = digest.hexdigest()
    except OSError:
        meta['runningBinarySha256'] = None
    return meta



"""Identify the active storage stack and sample daemon CPU, waits and block I/O."""
import shutil
from urllib.parse import quote


SCHED_GROUPS = ('tokio', 'remoteIo')


def option(proc, flag):
    args = bounded(proc / 'cmdline', 32768).split(b'\0')[1:]
    key = flag.encode()
    for i, arg in enumerate(args):
        if arg == key and i + 1 < len(args):
            return os.fsdecode(args[i + 1])
        if arg.startswith(key + b'='):
            return os.fsdecode(arg[len(key) + 1:])
    return None


def config_details(row):
    proc = Path('/proc') / str(row['pid'])
    env = dict(item.split(b'=', 1) for item in bounded(proc / 'environ', 1024**2).split(b'\0') if b'=' in item)
    explicit = option(proc, '--config') or os.fsdecode(env.get(b'AENV_CONFIG_PATH', b''))
    candidates = [explicit] if explicit else ['config/default.toml']
    configs = []
    for path in candidates:
        path = Path(row['cwd']) / path
        item = settings(path)
        if item is None:
            continue
        item['explicitPath'] = bool(explicit)
        if tomllib is not None:
            try:
                values = tomllib.loads(bounded(path).decode())
                for keys in (('snapshot', 'repository_backend'), ('snapshot', 'p2p_enabled'),
                             ('p2p', 'enabled'), ('p2p', 'transport'), ('pool', 'block', 'startup_prewarm'),
                             ('ublk', 'remote_io_workers'), ('snapshot', 'local_cache_path'), ('home_path',)):
                    value = lookup(values, *keys)
                    if type(value) in (bool, int) or isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_./$-]{1,300}', value):
                        item['.'.join(keys)] = value
            except (ValueError, UnicodeError):
                pass
        configs.append(item)
    glob = option(proc, '--global-config')
    if glob:
        path = Path(row['cwd']) / glob
        raw = bounded(path)
        info = {'path': str(path), 'sha256': hashlib.sha256(raw).hexdigest() if raw else None}
        try:
            config = json.loads(raw)
            for key in ('registryCacheDir', 'cacheDir', 'cacheType', 'ioEngine'):
                value = config.get(key)
                if isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_./$-]{1,300}', value):
                    info[key] = value
        except (AttributeError, ValueError):
            pass
        configs.append(info)
    return configs


def template_id(api, token, alias):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def get(path):
        request = urllib.request.Request(api + path, headers={'X-API-Key': token})
        with opener.open(request, timeout=5) as response:
            raw = response.read(65537)
        return json.loads(raw) if len(raw) <= 65536 else {}
    try:
        result = get('/templates/aliases/' + quote(alias, safe=''))
        target = result.get('templateID') or result.get('templateId') or result.get('template_id')
        if not isinstance(target, str) or target == alias or not re.fullmatch(r'[A-Za-z0-9-]{8,80}', target):
            return {'verified': False, 'reason': 'alias endpoint did not return a distinct template identifier'}
        record = get('/templates/' + quote(target, safe=''))
        actual = record.get('templateID') or record.get('templateId') or record.get('template_id')
        if actual != target:
            return {'verified': False, 'reason': 'template endpoint did not confirm the identifier'}
        return {'verified': True, 'id': target}
    except (AttributeError, OSError, ValueError) as error:
        return {'verified': False, 'reason': type(error).__name__, 'httpStatus': getattr(error, 'code', None)}


def sched_groups(pid):
    groups = {name: [] for name in SCHED_GROUPS}
    for task in (Path('/proc') / str(pid) / 'task').iterdir():
        comm = bounded(task / 'comm', 128).strip()
        if comm.startswith(b'tokio-') or comm == b'ublk-rpc-worker':
            groups['tokio'].append(task)
        elif comm == b'obd-remote-io':
            groups['remoteIo'].append(task)
    return groups


def thread_read(groups):
    data = {}
    for group, tasks in groups.items():
        values = {}
        for task in tasks:
            try:
                stats = bounded(task / 'schedstat', 128).split()
                state = bounded(task / 'stat', 4096).rsplit(b')', 1)[1].split()[0].decode()
                site = bounded(task / 'wchan', 128).decode(errors='replace').strip()
                if len(stats) >= 3:
                    values[task.name] = [int(stats[0]), int(stats[1]), state, site]
            except (IndexError, ValueError):
                continue
        data[group] = values
    return data


def block_stats(names):
    data = {}
    for line in bounded(Path('/proc/diskstats'), 4 * 1024**2).splitlines():
        fields = line.decode().split()
        if len(fields) >= 14 and fields[2] in names:
            cols = [int(x) for x in fields[3:14]]
            data[fields[2]] = [cols[0], cols[2], cols[3], cols[4], cols[6], cols[7], cols[8], cols[10]]
    return data


def target_devices():
    return {entry.name for entry in Path('/sys/block').iterdir()
            if re.fullmatch(r'(?:sd[a-z]+|nvme\d+n\d+|vd[a-z]+|dm-\d+|md\d+|mmcblk\d+)', entry.name)}


def storage_logs(pid, daemon_pid):
    logs = log_cursor((pid, daemon_pid))
    proc = Path('/proc') / str(daemon_pid)
    declared = option(proc, '--log-file')
    if declared:
        path = (proc / 'cwd' / declared).resolve()
        try:
            info = path.stat()
            if stat.S_ISREG(info.st_mode) and info.st_uid == proc.stat().st_uid:
                logs.setdefault((info.st_dev, info.st_ino), (path, info.st_size))
        except OSError:
            pass
    return logs


def observe_backend(stop, endpoint, pid, daemon_pid, path):
    groups = sched_groups(daemon_pid)
    devices = target_devices()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    rows = []
    with path.open('x') as stream:
        while not stop.is_set() and len(rows) < 1200:
            start = time.time_ns()
            threads = thread_read(groups)
            storage = block_stats(devices)
            proc = Path('/proc') / str(daemon_pid)
            io = {key.decode(): int(value) for key, _, value in
                  (line.partition(b':') for line in bounded(proc / 'io', 4096).splitlines())
                  if key in (b'read_bytes', b'write_bytes', b'syscr', b'syscw') and value.strip().isdigit()}
            fault = {key.decode(): int(value) for key, _, value in
                     (line.partition(b' ') for line in bounded(Path('/proc/vmstat'), 65536).splitlines())
                     if key in (b'pgfault', b'pgmajfault', b'pgscan_direct') and value.strip().isdigit()}
            arp = read_arp(pid)
            arp_end = time.time_ns()
            try:
                series, error = observed_series(opener, endpoint), None
            except (OSError, ValueError) as failure:
                series, error = None, type(failure).__name__
            row = {'startNs': start, 'endNs': time.time_ns(), 'arpEndNs': arp_end, 'arp': arp,
                   'server': series, 'metricsError': error, 'threads': threads, 'storage': storage,
                   'daemonIo': io, 'hostFault': fault}
            rows.append(row)
            stream.write(json.dumps(row, separators=(',', ':')) + '\n')
            stop.wait(.8)
    return rows


def monotone_delta(first, last):
    return {key: last[key] - value for key, value in first.items() if key in last and last[key] >= value}


def backend_summary(samples, windows):
    result = {}
    for phase, (begin, end) in windows.items():
        items = [row for row in samples if begin <= row['startNs'] <= row['endNs'] <= end]
        if len(items) < 2:
            continue
        first, last = items[0], items[-1]
        seconds = (last['startNs'] - first['startNs']) / 1e9
        if seconds <= 0:
            continue
        groups = {}
        for name in SCHED_GROUPS:
            a, b = (row['threads'][name] for row in (first, last))
            tids = a.keys() & b.keys()
            states = Counter((v[2], v[3] if v[2] in ('D', 'S') else '') for row in items
                             for v in row['threads'][name].values())
            groups[name] = {'threads': len(tids), 'cpuSeconds': round(sum(max(0, b[t][0] - a[t][0]) for t in tids)/1e9, 4),
                            'runQueueSeconds': round(sum(max(0, b[t][1] - a[t][1]) for t in tids)/1e9, 4),
                            'states': [{'state': state, 'wait': wait, 'observations': count}
                                       for (state, wait), count in states.most_common(8)]}
        disks = []
        for dev in first['storage'].keys() & last['storage'].keys():
            old, new = first['storage'][dev], last['storage'][dev]
            d = [n - o for n, o in zip(new, old)]
            if min(d[:6]) < 0 or not (d[0] or d[3]):
                continue
            disks.append({'device': dev, 'readOps': d[0], 'writeOps': d[3],
                          'readMiB': round(d[1] / 2048, 3), 'writeMiB': round(d[4] / 2048, 3),
                          'readAwaitMs': round(d[2] / d[0], 3) if d[0] else None,
                          'writeAwaitMs': round(d[5] / d[3], 3) if d[3] else None})
        result[phase] = {'windowSeconds': round(seconds, 3), 'samples': len(items), 'daemonWorkers': groups,
                         'daemonIo': monotone_delta(first['daemonIo'], last['daemonIo']),
                         'hostFault': monotone_delta(first['hostFault'], last['hostFault']),
                         'hostTopBlockDevices': sorted(disks, key=lambda row: -(row['readMiB'] + row['writeMiB']))[:6]}
    return result


def profile_start(daemon, duration, run, label):
    tool = shutil.which('perf')
    if tool is None:
        return None, None
    data = run / (label + '.perf.data')
    error_path = run / (label + '.perf.stderr')
    with error_path.open('xb') as err:
        try:
            proc = subprocess.Popen([tool, 'record', '-q', '-F', '49', '-e', 'cpu-clock', '-g', '-m', '64',
                                     '-p', str(daemon), '-o', str(data), '--', 'sleep', str(duration)],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err)
            return proc, data
        except OSError:
            return None, None


def profile_stop(proc, data):
    if proc is None:
        return {'available': False}
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
    try:
        code = proc.wait(timeout=12)
    except subprocess.TimeoutExpired:
        proc.terminate()
        return {'available': False, 'reason': 'perf did not exit normally'}
    text = command('perf', 'report', '--stdio', '--no-children', '--percent-limit', '1', '-i', str(data))
    lines = [line.strip()[:250] for line in text.splitlines() if re.match(r'^\s*\d', line)][:25]
    return {'available': bool(lines), 'exit': code, 'topCpuSamples': lines, 'scope': 'daemon on-CPU, whole round'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('checkout', 'server', 'api_key'):
        parser.add_argument(name, type=Path)
    parser.add_argument('port', type=int)
    for name in ('template', 'launcher_sha', 'go_sha'):
        parser.add_argument(name)
    args = parser.parse_args()
    if os.geteuid() != 0:
        refuse('Run through the enrolled root entry')
    api = f'http://127.0.0.1:{args.port}'
    before = inventory()
    listeners = {pid for row in before['listeners'] if row['local'].rsplit(':', 1)[-1] == str(args.port)
                 for pid in row['pids']}
    servers = [row for row in before['services'] if row['pid'] in listeners and row['exe'] == str(args.server)]
    daemons = [row for row in before['services'] if row['comm'].startswith(('uvm-ublk', 'ublk-daemon'))]
    if len(servers) != 1 or len(daemons) != 1 or before['otherBenchmarkPids']:
        refuse('Expected idle AgentENV server and its daemon not confirmed')
    server, daemon = servers[0], daemons[0]
    pid, daemon_pid = server['pid'], daemon['pid']
    identity = {proc: process_start(proc) for proc in (pid, daemon_pid)}
    token = bounded(args.api_key, 8192).decode().strip()
    if not token or None in identity.values() or sandbox_activity(api, token) != IDLE:
        refuse('The API is not confirmed idle')
    run = Path(tempfile.mkdtemp(prefix='rootfs-', dir=Path.cwd()))
    launcher, go_client = run / 'benchmark_sandbox_lifecycle.py', run / 'agent-benchmark-go'
    actual = stage_asset(args.checkout / 'benchmarks/lifecycle' / launcher.name, launcher, 1024**2, 0o400)
    go_sha = stage_asset(args.checkout / 'go-client/bin' / go_client.name, go_client, 128 * 1024**2, 0o500)
    if (actual, go_sha) != (args.launcher_sha, args.go_sha):
        refuse('Benchmark client differs from previous rounds')
    alias = template_id(api, token, args.template)
    emit({'stage': 'identity', 'server': runtime_metadata(server), 'daemon': runtime_metadata(daemon),
          'configs': [config_details(row) for row in (server, daemon)], 'templateAliasCheck': alias,
          'schedstatsEnabled': bounded(Path('/proc/sys/kernel/sched_schedstats'), 128).decode().strip(),
          'output': str(run)})
    base = ['/usr/bin/python3', '-I', '-B', str(launcher), '--client', 'go', '--go-client-bin', str(go_client),
            '--total', '1500', '--batch-size', '1500', '--rounds', '1', '--request-timeout', '600',
            '--sandbox-timeout', '86400', '--api-url', api, '--api-key-file', str(args.api_key)]
    warm = run_lifecycle([*base, '--template', args.template], run, 'warmup', token, go_sha)
    emit({'stage': 'warmup', **warm})
    if not warm.get('valid') or sandbox_activity(api, token) != IDLE:
        return 1
    arms = [('alias', args.template)]
    if alias['verified']:
        arms.append(('id', alias['id']))
    for label, template in arms:
        pool = pool_snapshot(pid)
        if any(process_start(proc) != start for proc, start in identity.items()) or sandbox_activity(api, token) != IDLE:
            refuse('Service identity or idle state changed')
        if alias['verified'] and template_id(api, token, args.template) != alias:
            refuse('Template alias mapping changed during the test')
        initial_arp = read_arp(pid)
        cursor = storage_logs(pid, daemon_pid)
        stop = Event()
        perf, perf_data = profile_start(daemon_pid, 80, run, label)
        with ThreadPoolExecutor(max_workers=1) as collector:
            future = collector.submit(observe_backend, stop, api + '/metrics', pid, daemon_pid, run / f'{label}-timeline.jsonl')
            try:
                time.sleep(1.3)
                outcome = run_lifecycle([*base, '--template', template], run, label, token, go_sha)
                time.sleep(1.1)
            finally:
                stop.set()
                profile = profile_stop(perf, perf_data)
            try:
                samples, sampler_error = future.result(), None
            except Exception as error:
                samples, sampler_error = [], type(error).__name__
        idle = sandbox_activity(api, token)
        unchanged = all(process_start(proc) == start for proc, start in identity.items())
        windows = phase_times(outcome['output']) if outcome.get('valid') else {}
        emit({'stage': 'round', 'arm': label, 'poolBefore': pool, 'phaseMetrics': phase_samples(samples, windows) if unchanged else None,
              'backendSamples': backend_summary(samples, windows) if unchanged else None, 'samplerError': sampler_error,
              'phaseProfile': profile, 'logEvents': observed_log_events(cursor), 'hostArpDelta': arp_delta(initial_arp, read_arp(pid)),
              'serversUnchanged': unchanged, 'sandboxActivityAfter': idle, **outcome})
        if not outcome.get('valid') or idle != IDLE or not unchanged:
            return 1
    emit({'stage': 'complete', 'measuredArms': [label for label, _ in arms], 'output': str(run)})
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
