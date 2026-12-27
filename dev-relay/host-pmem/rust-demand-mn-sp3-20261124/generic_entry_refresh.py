"""Install a pinned private-artifact reader in an existing manual job runner.

The supervising runner owns the exclusive operation lock. The installer
does not connect to a service, launch a job, or change login settings.
"""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()


def hex_id(value, length=64):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{%d}' % length, value) is not None


def parameters(args):
    require(len(args) == 4 and all(len(s) <= 512 for s in args), 'Expected four metadata records')
    header, source, pairs, policy = map(json.loads, args)
    require(set(header) == {'old', 'new', 'boot', 'node', 'session', 'job'}
            and all(hex_id(header[k]) for k in ('old', 'new', 'boot'))
            and header['old'] != header['new']
            and all(re.fullmatch('[a-z0-9-]{1,96}', header[k]) for k in ('node', 'session', 'job')),
            'Invalid version metadata')
    require(set(source) == {'repo', 'path', 'bytes', 'sha256', 'blob'}
            and re.fullmatch(r'[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+', source['repo'])
            and re.fullmatch(r'[a-z0-9-]+/[a-z0-9-]+/private-workers/[a-z0-9_-]+\.json', source['path'])
            and source['path'].split('/')[1] == header['session']
            and type(source['bytes']) is int and 0 < source['bytes'] <= 256 * 1024
            and hex_id(source['sha256']) and hex_id(source['blob'], 40), 'Invalid artifact metadata')
    require(isinstance(pairs, dict) and 1 <= len(pairs) <= 3
            and all(hex_id(k) and hex_id(v) for k, v in pairs.items()), 'Invalid wrapper versions')
    require(set(policy) == {'label', 'args', 'seconds'} and re.fullmatch('[A-Za-z]{1,24}', policy['label'])
            and isinstance(policy['args'], list) and len(policy['args']) <= 16
            and all(re.fullmatch('[a-zA-Z0-9_-]{1,64}', s) for s in policy['args'])
            and type(policy['seconds']) is int and 1 <= policy['seconds'] <= 10800, 'Invalid invocation policy')
    return header, source, pairs, policy


def render(original, header, source, policy):
    require(digest(original) == header['old'], 'Installed runner differs')
    tree = ast.parse(original)
    owners = [ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
              and any(isinstance(a, ast.Name) and a.id == 'CONTROL' for a in n.targets)]
    require(owners == [source['repo']], 'Artifact must use the existing control repository')
    # Accept only the exact reader previously installed by the approved
    # installer. Never add a new worker route or change its invocation policy.
    names = ('repo', 'path', 'bytes', 'sha256', 'blob')
    def artifact(value):
        require(type(value) is dict and set(value) == set(names)
                and value['repo'] == owners[0] and isinstance(value['repo'], str)
                and re.fullmatch(r'[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+', value['repo'])
                and isinstance(value['path'], str)
                and re.fullmatch(r'[a-z0-9-]+/[a-z0-9-]+/private-workers/[a-z0-9_-]+\.json', value['path'])
                and value['path'].split('/')[1] == header['session']
                and type(value['bytes']) is int and 0 < value['bytes'] <= 256 * 1024
                and hex_id(value['sha256']) and hex_id(value['blob'], 40),
                'Invalid private artifact')
        return {k: value[k] for k in names}

    stores = [n for n in ast.walk(tree) if isinstance(n, ast.Name)
              and n.id == 'approved' and isinstance(n.ctx, ast.Store)]
    require(len(stores) == 1, 'Expected a single approved descriptor')
    assignments = [n for n in ast.walk(tree) if isinstance(n, ast.Assign)
                   and n.targets == stores and isinstance(n.value, ast.Dict)]
    require(len(assignments) == 1, 'Expected a literal approved descriptor')
    value = assignments[0].value
    fixed = artifact(ast.literal_eval(value))
    updated = artifact(source)
    require(fixed['path'].rsplit('/', 1)[0] == updated['path'].rsplit('/', 1)[0]
            and fixed != updated, 'Unexpected artifact directory or unchanged version')
    label = policy['label']
    function = 'private_' + label.lower()
    reader = f"""def {function}(control,job):
    entry=job['entry']
    worker_address(entry)
    need(job['node']=={header['node']!r} and job['scope']=='approved-root-operation'
         and job['argv']=={str(policy['args']).replace(', ', ',')} and job['seconds']=={policy['seconds']},
         'Unexpected private {label} invocation')
    code,data,_=control.contents(CONTROL,entry['path'],entry['commit'])
    need(code==200 and 0<len(data)<=384*1024,'Private program unavailable')
    doc=json.loads(data)
    need(set(doc)=={{'base64'}} and isinstance(doc['base64'],str),'Private document differs')
    raw=base64.b64decode(doc['base64'],validate=True)
    need(len(raw)==entry['bytes'] and sha(raw)==entry['sha256'],'Private program differs')
    return raw

def worker_address(entry):
    if entry['repo']==CONTROL:
        approved={fixed!r}
        need(re.fullmatch('[0-9a-f]{{40}}',entry['commit']) and
             entry==dict(approved,commit=entry['commit']),'Unapproved private program')
        return None"""
    route = ("entry=job['entry'];raw=(" + function + "(control,job) if entry['repo']==CONTROL "
             "else fetch_worker(entry))").encode()
    lines = original.splitlines(keepends=True)
    defs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and n.name in (function, 'worker_address')]
    require(len(defs) == 2 and [n.name for n in defs] == [function, 'worker_address']
            and all(n in tree.body and isinstance(n, ast.FunctionDef)
                    and not n.decorator_list for n in defs)
            and b''.join(lines[defs[0].lineno - 1:]).startswith(reader.encode() + b'\n')
            and value.lineno == defs[1].lineno + 2 and value.end_lineno == value.lineno,
            'Installed private reader or policy differs')
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and isinstance(n.func, ast.Name) and n.func.id == function]
    require(len(calls) == 1 and original.count(route) == 1
            and lines[calls[0].lineno - 1].strip() == route, 'Private dispatch differs')
    start = sum(map(len, lines[:value.lineno - 1])) + value.col_offset
    end = start + value.end_col_offset - value.col_offset
    require(original[start:end] == repr(fixed).encode(), 'Descriptor literal differs')
    data = original[:start] + repr(updated).encode() + original[end:]
    require(len(data) <= 256 * 1024 and digest(data) == header['new'], 'Candidate runner differs')
    compile(data, '<runner>', 'exec')
    return data


def directory(path):
    st = path.lstat()
    require(path.resolve() == path and stat.S_ISDIR(st.st_mode) and st.st_uid == 0
            and not st.st_mode & 0o022, 'Unexpected directory')


def read(path, limit=256 * 1024):
    require(path.resolve() == path, 'Redirected file')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW), 'rb') as src:
        st = os.fstat(src.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
                and stat.S_IMODE(st.st_mode) == 0o600 and st.st_size <= limit, 'Unexpected private file')
        data = src.read(limit + 1)
        require(len(data) <= limit, 'Oversized file')
        return data


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def replace(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.update-', delete=False) as dst:
        tmp = Path(dst.name)
        dst.write(data)
        dst.flush()
        os.fsync(dst.fileno())
    try:
        require(read(tmp) == data, 'Staging verification failed')
        os.replace(tmp, path)
        sync(path.parent)
        require(read(path) == data, 'Readback differs')
    finally:
        if tmp.exists():
            tmp.unlink()


def install(job, header, source, pairs, policy):
    state = job.parent.parent
    top = state.parent
    require(job.name == header['job'] and job.parent.name == 'jobs', 'Wrong task directory')
    for path in (top, state, job.parent, job):
        directory(path)
    running = json.loads(read(job / 'state.json', 32768))
    boot = json.loads(read(state / 'current-boot.json', 32768))
    require(running['state'] == 'running' and running['identity'] == boot['identity']
            and digest(canonical(boot['identity'])) == header['boot']
            and boot['node'] == header['node'] and boot['entrySha256'] == header['old']
            and not os.path.lexists(job / 'report.json'), 'Active job or boot differs')
    entry, wrapper, record = state / 'entry.py', top / 'recover_root_entry.py', state / 'enrollment.json'
    previous = {p: read(p, limit) for p, limit in
                ((entry, 256 * 1024), (wrapper, 32 * 1024), (record, 192 * 1024))}
    reg = json.loads(previous[record])
    require(reg['schema'] == 1 and reg['node'] == header['node'] and reg['sessionId'] == header['session']
            and reg['entrySha256'] == header['old']
            and all(reg['identity'][k] == boot['identity'][k]
                    for k in ('hostname', 'machineId', 'kernel', 'architecture')), 'Registration differs')
    pin = header['old'].encode()
    wrapper_id = digest(previous[wrapper])
    require(wrapper_id in pairs and previous[wrapper].count(pin) == 1, 'Wrapper differs')
    updated = previous[wrapper].replace(pin, header['new'].encode())
    require(digest(updated) == pairs[wrapper_id], 'Wrapper readback digest differs')
    compile(updated, '<wrapper>', 'exec')
    candidate = {entry: render(previous[entry], header, source, policy),
                 record: canonical(dict(reg, entrySha256=header['new'])), wrapper: updated}
    backups = job / 'previous'
    backups.mkdir(mode=0o700)
    directory(backups)
    for path, data in previous.items():
        dest = backups / path.name
        with os.fdopen(os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        require(read(dest) == data, 'Backup readback differs')
    sync(backups)
    sync(job)
    require(all(read(p) == data for p, data in previous.items()), 'Concurrent change')
    try:
        for path, data in candidate.items():
            replace(path, data)
        require(all(read(p) == data for p, data in candidate.items()), 'Final readback differs')
    except BaseException:
        for path, data in candidate.items():
            if read(path) == data:
                replace(path, previous[path])
        raise
    return dict(status='ENTRY_UPDATE_INSTALLED', previous=header['old'], current=header['new'],
                wrapper=digest(updated), backupsVerified=True)


if __name__ == '__main__':
    require(os.getuid() == os.geteuid() == 0 and sys.platform == 'linux', 'Use the approved manual runner')
    os.umask(0o077)
    require(Path(__file__).resolve() == Path.cwd() / 'task.py', 'Runner context required')
    print(json.dumps(install(Path.cwd(), *parameters(sys.argv[1:]))), flush=True)
