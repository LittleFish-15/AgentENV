"""Update the identity check for opted-in, read-only diagnostics.

The supervising runner owns the exclusive operation lock. The installer
does not connect to a service, launch a job, or change login settings.
"""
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
    require(len(args) == 2 and all(len(s) <= 512 for s in args), 'Expected two metadata records')
    header, pairs = map(json.loads, args)
    require(set(header) == {'old', 'new', 'boot', 'node', 'session', 'job'}
            and all(hex_id(header[k]) for k in ('old', 'new', 'boot'))
            and header['old'] != header['new']
            and all(re.fullmatch('[a-z0-9-]{1,96}', header[k]) for k in ('node', 'session', 'job')),
            'Invalid version metadata')
    require(isinstance(pairs,dict) and 1<=len(pairs)<=2 and
            all(hex_id(k) and hex_id(v) for k,v in pairs.items()), 'Invalid wrapper pins')
    return header,pairs


BEFORE = b"""    need(job['schema']==1 and job['sessionId']==SESSION and job['node']==node and job['identity']==current,'Task node/boot differs')"""
AFTER = b"""    need(job['schema']==1 and job['sessionId']==SESSION and job['node']==node,'Task node or session differs')
    expected=job['identity']
    need(isinstance(expected,dict) and set(expected)==set(current)=={'hostname','machineId','kernel','architecture','bootId'}
         and dict(expected,bootId=current['bootId'])==current, 'Task machine or kernel differs')
    policy=job.get('bootPolicy','exact')
    if policy=='same-machine':
        need(job['scope']=='read-only-diagnosis' and job['humanApproved'] is True, 'Only approved diagnostics may follow a reboot')
        need(all(isinstance(v,str) and re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',v)
                 for v in (expected['bootId'],current['bootId'])), 'Invalid boot identity')
        if expected!=current:
            boot=json.loads(read(STATE/'current-boot.json',32768))
            need(boot==dict(node=node,entrySha256=pin,identity=current),'Current boot record differs')
    else:
        need(policy=='exact' and expected==current,'Task requires its original boot')"""


def render(original, header):
    require(digest(original)==header['old'] and original.count(BEFORE)==1, 'Installed runner differs')
    candidate=original.replace(BEFORE,AFTER)
    require(len(candidate)<=256*1024 and digest(candidate)==header['new'],'New runner differs')
    compile(candidate,'<runner>','exec')
    return candidate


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


def install(job, header, pairs):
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
    candidate = {entry: render(previous[entry], header),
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
