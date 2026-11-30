"""Install the pinned build-006 and validate a fresh Datree layered configuration."""

import argparse
import errno
import fcntl
import hashlib
import json
import os
import re
import shutil
import struct
import stat
import subprocess
import time
import traceback
import uuid
from pathlib import Path


INSTALL = Path('/opt/aenv-layered-006-012107ba')
PROVIDER = INSTALL / 'agentenv-ub-provider'
ROOT = Path('/etc/aenv/ub')
SDK = Path('/var/lib/aenv-ub-sdk')
HOST_WORK = Path('/home/jwk/agent/sp3-mn')
APP = HOST_WORK / 'aenv-datree-layered-011'
OWNER_SNAPSHOT_STORE = Path('/opt/aenv-datree-import-001/snapshot-store')
IMPORTER_SNAPSHOT_STORE = HOST_WORK / 'aenv-tit-d01/h/snapshot-store'
BOOT_PATH = Path('/proc/sys/kernel/random/boot_id')
SRCVERSION = '29F10664C1EE59D7127F8C7'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/root', 'LANG': 'C', 'LC_ALL': 'C'}
ROLE_ENV = {key: ENV[key] for key in ('PATH', 'LANG', 'LC_ALL')}
UID, GID = 1204, 1205
ROOTS = (Path('/root/aenv-pmem'), ROOT, SDK)
VOLUME_LAYOUT = struct.Struct('<II16sIIII7Q')


def need(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def file_sha(path):
    state = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            state.update(block)
    return state.hexdigest()


def record_json(path, maximum=2 * 1024 * 1024):
    need(path.resolve(strict=True) == path and path.is_file() and path.stat().st_size <= maximum,
         'Unexpected staged JSON input: ' + str(path))
    return json.loads(path.read_bytes())


def direct_dir(path, allowed_owners):
    info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode) and
         info.st_uid in allowed_owners and not info.st_mode & 0o022, 'Unexpected directory: ' + str(path))


def newdir(path, uid, gid, mode):
    path.mkdir(mode=mode)
    os.chown(path, uid, gid)
    path.chmod(mode)


def save(path, data, uid, gid, mode):
    with path.open('xb') as stream:
        os.fchown(stream.fileno(), uid, gid)
        os.fchmod(stream.fileno(), mode)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def as_jwk(action):
    child = os.fork()
    if child == 0:
        try:
            os.setgroups([])
            os.setgid(GID)
            os.setuid(UID)
            action()
        except BaseException:
            traceback.print_exc()
            os._exit(1)
        os._exit(0)
    _, status = os.waitpid(child, 0)
    need(status == 0, 'Private staging as jwk failed')


def create_app():
    APP.mkdir(mode=0o700)
    (APP / 'h').mkdir(mode=0o700)
    (APP / 'r').mkdir(mode=0o700)


def declared_lowers(record, template):
    need(record['id'] == template and record['alias'] == 'datree-mn-n', 'Snapshot identity differs')
    committed = record['committed']
    layers = [layer['Managed'] for layer in committed['rootfs_layers']]
    memory = committed['memory_layers']
    need(len(layers) == 8 and len(memory) == 1 and not committed.get('attached_drives') and not committed.get('volume_snapshots')
         and sum(row['size'] for row in layers) == 1817998336, 'Expected original committed template layers')
    need(all(re.fullmatch(r'sha256:[a-f0-9]{64}', row['digest']) and row['size'] > 0 for row in layers + memory),
         'Invalid committed layer descriptor')
    lowers = [{'name': row['digest'].replace(':', '_') + '.overlaybd.commit',
               'digest': row['digest'], 'bytes': row['size']} for row in layers]
    return lowers, memory[0]


def json_file(path):
    need(path.resolve(strict=True) == path and path.is_file() and path.stat().st_size <= 2 * 1024 * 1024,
         'Unexpected configuration or journal file: ' + str(path))
    return json.loads(path.read_bytes())


def start(label, argv, home, logs):
    output = logs / (label + '.log')
    with output.open('xb') as stream:
        child = subprocess.Popen(argv, env={**ROLE_ENV, 'HOME': home}, cwd='/', stdin=subprocess.DEVNULL,
                                 stdout=stream, stderr=subprocess.STDOUT, start_new_session=True,
                                 close_fds=True)
    print(json.dumps({'event': 'role_dispatched', 'role': label, 'launcherPid': child.pid,
                      'log': str(output)}), flush=True)
    return child


def print_tail(label, path):
    with path.open('rb') as stream:
        stream.seek(max(0, path.stat().st_size - 4096))
        raw = stream.read(4096).decode('utf-8', 'replace')
    lines = [line for line in raw.splitlines()
             if not re.search(r'(?i)password|authorization|private.key|token', line)]
    print(json.dumps({'event': 'current_role_log', 'role': label, 'tail': lines[-20:]}), flush=True)


def engine():
    for unit in ('ubse.service', 'ubsmd.service'):
        result = subprocess.run(['/usr/bin/systemctl', 'show', unit, '-p', 'ActiveState', '-p', 'MainPID'],
                                capture_output=True, text=True, env=ENV, check=True, timeout=10)
        values = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
        need(values['ActiveState'] == 'active' and int(values['MainPID']) > 0, unit + ' is not active')
        if unit == 'ubse.service':
            pid = int(values['MainPID'])
    return pid


def read_text(path, limit=128 * 1024):
    return read_bytes(path, limit).decode('utf-8', 'replace')


def read_bytes(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('expected a regular file')
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('file exceeds collection bound')
    return raw


EXPECTED = {
    'agent1': {
        'attempt': '/root/agentenv-sp3/layered-baseline-build/attempt-aflp3z9b',
        'volume': '01a21fe3-9305-7e31-ac60-cb28b9532df5',
        'artifacts': {
            'server': ('target/release/server', 'a64852ff4dc991a72a6d7bb064c560b3c2cd3f31a6dfb117aa737b6c993c3cca'),
            'uvm-ublk-daemon': ('target/release/uvm-ublk-daemon', '5cde4369450526b930eb8c6967dcac497d19ac6ce70536946d8236b8566c61b7'),
            'agentenv-ub-provider': ('target/release/agentenv-ub-provider', 'bd5a833a67e27ece65eafead7ef4547941d06d4f10ee957d321ffd05981ee8c9'),
            'libaenv-ub.so': ('libaenv-ub.so', 'b729412a67e56d0c8545f07228930b5e4a01463f7acd6c3aa3813343a42332e7'),
        },
    },
    'agent2': {
        'attempt': '/root/agentenv-sp3/layered-baseline-build/attempt-_gun1gos',
        'volume': '01a21fe1-048a-7740-94a6-62f9e6927ecd',
        'artifacts': {
            'server': ('target/release/server', 'd8962860eb35749569fb21cfc3e7d15cd48a09c95d9d4bb82992ac281697d9fb'),
            'uvm-ublk-daemon': ('target/release/uvm-ublk-daemon', '18a1902501737ae71e90f5193768cadb61bf0876beab2f4a817152992d39b31c'),
            'agentenv-ub-provider': ('target/release/agentenv-ub-provider', '44f800cf1a50299a656561fd9a21a0ae7693ecff3f4ce56cd5705d988e68992e'),
            'libaenv-ub.so': ('libaenv-ub.so', 'b729412a67e56d0c8545f07228930b5e4a01463f7acd6c3aa3813343a42332e7'),
        },
    },
}
POOL_OBJECT = 'aenv_01a21fe47e167442b4e7592d12958c40'
VOLUMES = {'agent1': '01a21fe3-9305-7e31-ac60-cb28b9532df5',
           'agent2': '01a21fe1-048a-7740-94a6-62f9e6927ecd'}
BOOTS = {'agent1': 'adca3a33-8bfd-4e89-b448-4f93385c68de',
         'agent2': '8b37b961-2b42-4c52-8aa7-8335cc52f52d'}
MACHINE_IDS = {'agent1': '498c7bb42c72427a8ce412b91776bc63',
               'agent2': '7579df430de64560b8d09b83baf1e2b0'}


def volume_query(volume):
    need(Path('/sys/module/obmm/srcversion').read_text().strip() == SRCVERSION,
         'loaded OBMM source version differs')
    ident = uuid.UUID(volume)
    wire = bytearray(VOLUME_LAYOUT.size)
    struct.pack_into('<II16s', wire, 0, 1, 0, ident.bytes)
    try:
        fd = os.open('/dev/obmm_pmem', os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise RuntimeError('OBMM query device unavailable: ' + str(error.errno))
    try:
        try:
            fcntl.ioctl(fd, 0xc060b801, wire, True)
        except OSError as error:
            if error.errno == errno.ENOENT:
                return {'status': 'absent'}
            raise
    finally:
        os.close(fd)
    names = ('version', 'reserved', 'uuid', 'id', 'state', 'major', 'minor', 'bytes',
             'openers', 'activeIo', 'blockReads', 'blockBytes', 'daxAccesses', 'daxSpanBytes')
    row = dict(zip(names, VOLUME_LAYOUT.unpack(wire)))
    need(row['version'] == 1 and row['reserved'] == 0 and row['uuid'] == ident.bytes,
         'OBMM exact-volume reply differs')
    row['uuid'] = volume
    row['status'] = 'present'
    return row


def named_shmdevs(name):
    matches, unreadable = [], 0
    paths = sorted(Path('/sys/devices/obmm').glob('obmm_shmdev*'))
    for path in paths[:256]:
        try:
            size = int(read_text(path / 'priv_len', 32))
            raw = read_bytes(path / 'priv', 512)
            if 204 <= size <= len(raw) and raw[152:204].partition(b'\x00')[0] == name.encode('ascii'):
                matches.append({'name': path.name, 'type': read_text(path / 'type', 128).strip(),
                                'privBytes': size})
        except (OSError, ValueError):
            unreadable += 1
    return {'matches': matches, 'unreadable': unreadable, 'truncated': len(paths) > 256}


def command(*argv):
    try:
        result = subprocess.run(argv, env=ENV, capture_output=True, stdin=subprocess.DEVNULL,
                                timeout=12, check=False, text=True)
        return result.returncode, result.stdout[:8192]
    except (OSError, subprocess.TimeoutExpired):
        return None, ''


def tls_material(files, role):
    paths = {kind: Path(files[kind]) for kind in ('ca', 'cert', 'key')}
    root_pki = ROOTS[1] / 'pki'
    if not all((path.is_relative_to(root_pki) or path.is_relative_to(ROOTS[2])) and path.resolve(strict=True) == path for path in paths.values()):
        raise ValueError('Unexpected TLS material path')
    facts = {}
    for kind, path in paths.items():
        info = path.lstat()
        facts[kind] = {'path': str(path), 'uid': info.st_uid, 'gid': info.st_gid,
                       'mode': oct(stat.S_IMODE(info.st_mode)), 'regular': stat.S_ISREG(info.st_mode)}
    private_rc, private_pub = command('/usr/bin/openssl', 'pkey', '-in', str(paths['key']),
                                       '-passin', 'pass:', '-pubout')
    public_rc, cert_pub = command('/usr/bin/openssl', 'x509', '-in', str(paths['cert']), '-pubkey', '-noout')
    verify_rc, _ = command('/usr/bin/openssl', 'verify', '-CAfile', str(paths['ca']),
                           '-purpose', 'ssl' + role, str(paths['cert']))
    cert = subprocess.run(['/usr/bin/openssl', 'x509', '-in', str(paths['cert']), '-outform', 'DER'],
                          env=ENV, capture_output=True, check=True, timeout=12)
    return {'files': facts, 'keyMatchesCert': private_rc == public_rc == 0 and bool(private_pub)
            and private_pub.strip() == cert_pub.strip(), 'certificateVerified': verify_rc == 0,
            'leafSha256': hashlib.sha256(cert.stdout).hexdigest()}


def install_private_client(seeds, new_root, host):
    root_tls = seeds[0]['tlsClient']['files']
    sdk_tls = seeds[1]['tlsClient']['files']
    client = tls_material(root_tls, 'client')
    peer = tls_material(sdk_tls, 'client')
    expected = {'agent1': '10c55e71d349a1d61d5178153a96931feb5846fdf36b0d8fe5ba56849772fd70',
                'agent2': '7cde769a9c75e6e59c2363eff6d47edac85053010184cce3a393d55bca5a548c'}
    need(all(row['keyMatchesCert'] and row['certificateVerified'] and row['leafSha256'] == expected[host]
             for row in (client, peer)), 'Client certificate or private key differs')
    if host == 'agent1':
        server = seeds[1]['tlsServer']
        proof = tls_material(server['files'], 'server')
        meta = proof['files']['key']
        need(proof['certificateVerified'] and proof['keyMatchesCert'] and meta['uid'] == UID
             and meta['mode'] == '0o600' and server['peerCertSha256'] == expected,
             'Owner SDK listener private key or certificate pins differ')
    original = Path(root_tls['key'])
    meta = client['files']['key']
    need(original == ROOT / 'pki' / (host + '.key') and meta['uid'] == 0 and meta['regular']
         and meta['mode'] in ('0o600', '0o640'), 'Root TLS key identity or permissions differ')
    protected = new_root / 'device-state/client.key'
    save(protected, read_bytes(original, 128 * 1024), 0, 0, 0o600)
    # The SDK retains its original client key path. Only the root role reads this copy.
    root_tls['key'] = str(protected)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--boot-id',required=True)
    args=parser.parse_args()
    host=os.uname().nodename.split('.')[0]
    need(os.geteuid()==0 and host in ('agent1','agent2') and BOOT_PATH.read_text().strip()==args.boot_id,'identity differs')
    need(Path('/sys/module/obmm/srcversion').read_text().strip()==SRCVERSION and Path('/dev/obmm_pmem').is_char_device(),'OBMM unavailable')
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():continue
        try:name=Path(os.readlink(proc/'exe')).name
        except OSError:continue
        need(name not in ('server','uvm-ublk-daemon','firecracker','agentenv-ub-provider'),'active runtime requires reconciliation')
    run='87440b003898e0d55e39c49bb459d766'
    root=Path('/home/jwk/root/shared-lower-87440b')
    sdk=Path('/var/lib/aenv-ub-sdk/shared-lower-87440b')
    need(not root.exists() and not sdk.exists(),'generation already exists; preserve')
    oldrun='b5f5c334b2e64671a0bd4415ee99b385'
    seeds=[record_json(ROOT/'device-root.json'),record_json(SDK/'conf/device-sdk.json')]
    for seed in seeds:
        need(seed['node']==host and seed['ownerNode']=='agent1' and seed['run']==oldrun,'seed identity differs')
    adapter=Path('/opt/aenv/libaenv-ub.so')
    need(adapter.is_file() and not adapter.is_symlink() and file_sha(adapter)=='a5379bbd70fbd244de07c312076a9ece23ce38452682dfed31b60f6fe3912dbc','retained adapter differs')
    source=Path('/opt/aenv-datree-import-001/snapshot-store/repository/managed-layers')
    if host=='agent1':need(source.is_dir() and not source.is_symlink(),'Datree source repository absent')
    parent=root.parent
    need(parent.is_dir() and not parent.is_symlink() and parent.stat().st_uid==0,'root parent differs')
    newdir(root,0,0,0o755)
    for leaf,group,mode in [('device-state',0,0o700),('rootctl',GID,0o750),('broker',GID,0o750),('launch-evidence',0,0o700)]:newdir(root/leaf,0,group,mode)
    newdir(sdk,UID,GID,0o700)
    install_private_client(seeds,root,host)
    pid=engine()
    for seed,path,uid,gid in [(seeds[0],root/'device-root.json',0,0),(seeds[1],sdk/'device-sdk.json',UID,GID)]:
        for key in ('manifest','manifestSha256'):seed.pop(key,None)
        seed.update(run=run,rootSocket=str(root/'rootctl/root.sock'),sdkSocket=str(sdk/'sdk.sock'))
        seed['sdk'].update(adapter=str(adapter),adapterSha256=file_sha(adapter),stateDir=str(sdk/'state'))
        dev=seed['device']
        for key in ('sourceImage','sources','lowers','index','mountDir','sourceRepository'):dev.pop(key,None)
        dev.update(sharedBlocks=True,stateDir=str(root/'device-state'),brokerSocket=str(root/'broker/broker.sock'),readerUid=0,readerGid=0,bootId=args.boot_id,enginePid=pid,kernelRelease=os.uname().release,moduleSrcversion=SRCVERSION)
        if host=='agent1':dev['sourceRepository']=str(source)
        save(path,(json.dumps(seed,indent=2)+'\n').encode(),uid,gid,0o600)
        argv=['/opt/aenv-shared-lower-87440b/bin/agentenv-ub-provider','validate',str(path)]
        if uid:argv=['/usr/sbin/runuser','-u','jwk','--']+argv
        subprocess.run(argv,env=ENV,stdin=subprocess.DEVNULL,check=True,timeout=20)
    print(json.dumps({'status':'SHARED_LOWER_FRESH_CONFIG_VALIDATED','node':host,'run':run,'rootConfig':str(root/'device-root.json'),'sdkConfig':str(sdk/'device-sdk.json'),'enginePid':pid,'adapterSha256':file_sha(adapter),'indexPublished':False}))
if __name__=='__main__':main()

