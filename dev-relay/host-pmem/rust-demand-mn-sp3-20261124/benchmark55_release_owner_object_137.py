"""Reconcile the SDK object after retiring both volumes of generation d53fc66d7a6e56baa53ef33303e3caf6."""

import argparse
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import re
import select
import stat
import struct
import subprocess
import uuid
from pathlib import Path


RUN = 'd53fc66d7a6e56baa53ef33303e3caf6'
POOL = '01a230e8-615b-7921-8871-a20d88185104'
POOL_OBJECT = 'aenv_01a230e8615b79218871a20d88185104'
VOLUMES = {'agent1': '01a2309d-583e-7203-9734-0cd6b3866aff',
           'agent2': '01a22a49-a3bf-7b41-9bb2-367a846cae88'}
BOOTS = {'agent1': '1e92d6eb-2614-47ea-95f0-92acf113bad3',
         'agent2': 'c1d97db2-0fc3-41bb-a825-4710682be5c5'}
MACHINE_IDS = {'agent1': '498c7bb42c72427a8ce412b91776bc63',
               'agent2': '7579df430de64560b8d09b83baf1e2b0'}
SRCVERSION = '29F10664C1EE59D7127F8C7'
ADAPTER = Path('/opt/aenv/libaenv-ub.so')
ADAPTER_SHA = 'a5379bbd70fbd244de07c312076a9ece23ce38452682dfed31b60f6fe3912dbc'
SDK_ROOT = Path('/var/lib/aenv-ub-sdk/shared-lower-87440b')
SDK_STATE = SDK_ROOT / 'state-r3/sdk.json'
VOLUME_LAYOUT = struct.Struct('<II16sIIII7Q')


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def read_journal(path):
    value = json.loads(path.read_text(encoding='utf-8'))
    need(isinstance(value, dict) and value.get('run') == RUN,
         'journal identity differs: ' + str(path))
    return value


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


def process_inventory():
    rows = []
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            exe = os.readlink(proc / 'exe')
            argv = (proc / 'cmdline').read_bytes().split(b'\0')
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
        name = Path(exe).name
        if name in ('server', 'uvm-ublk-daemon', 'firecracker') or 'agentenv-ub-provider' in exe:
            rows.append({'pid': int(proc.name), 'exe': exe,
                         'argv': [part.decode('utf-8', 'replace')[:256] for part in argv[:6]]})
    return rows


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


def deallocate_owner_object():
    info = ADAPTER.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid in (0, 1204)
         and not info.st_mode & 0o022, 'SDK adapter metadata differs')
    digest = hashlib.sha256(ADAPTER.read_bytes()).hexdigest()
    need(digest == ADAPTER_SHA, 'SDK adapter digest differs from audited cleanup adapter')
    pid = os.fork()
    if pid == 0:
        try:
            os.initgroups('jwk', 1205)
            os.setgid(1205)
            os.setuid(1204)
            status = Path('/proc/self/status').read_text()
            need(all(re.search(r'^' + key + r':\s+0+$', status, re.M)
                     for key in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb')),
                 'SDK caller retained capabilities')
            os.environ.clear()
            os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LANG='C',
                              LC_ALL='C', HOME='/home/jwk', USER='jwk', LOGNAME='jwk')
            library = ctypes.CDLL(str(ADAPTER), mode=os.RTLD_LOCAL | os.RTLD_NOW)
            signatures = {'aenv_ub_abi_version': [], 'aenv_ub_configure_region': [ctypes.c_char_p],
                          'aenv_ub_initialize': [], 'aenv_ub_deallocate': [ctypes.c_char_p],
                          'aenv_ub_finalize': []}
            for name, arguments in signatures.items():
                function = getattr(library, name)
                function.argtypes = arguments
                function.restype = ctypes.c_int
            need(library.aenv_ub_abi_version() == 3, 'SDK adapter ABI differs')
            need(library.aenv_ub_configure_region(b'default') == 0, 'SDK region configuration failed')
            need(library.aenv_ub_initialize() == 0, 'SDK initialize failed')
            result = library.aenv_ub_deallocate(POOL_OBJECT.encode('ascii'))
            final = library.aenv_ub_finalize()
            print(json.dumps({'event': 'SDK_DEALLOCATE_RESULT', 'object': POOL_OBJECT,
                              'deallocateRc': result, 'finalizeRc': final}), flush=True)
            need(result in (0, 6020) and final == 0, 'exact owner-object deallocation failed')
            os._exit(0)
        except Exception as error:
            print(json.dumps({'event': 'SDK_CLEANUP_FAILED', 'reason': str(error)[:300]}), flush=True)
            os._exit(1)
    handle = os.pidfd_open(pid)
    try:
        poller = select.poll()
        poller.register(handle, select.POLLIN)
        need(poller.poll(30000), 'SDK cleanup child did not exit')
        _, status = os.waitpid(pid, 0)
    finally:
        os.close(handle)
    need(status == 0, 'ordinary-user SDK deallocation failed')
    return {'object': POOL_OBJECT, 'adapterSha256': digest, 'sdkUid': 1204,
            'result': 'deallocated-or-already-absent'}


SEGMENT='f754040b-2a49-8827-ae2b-52ea3b66fb9a'
SLOT=struct.Struct('<II16sQII32s')

def no_refs():
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():continue
        try:
            for link in (proc/'fd').iterdir():
                try:target=os.readlink(link)
                except FileNotFoundError:continue
                need('/dev/obmm_shmdev1' not in target,'pool FD remains: '+str(link))
            need('/dev/obmm_shmdev1' not in (proc/'maps').read_text(),'pool mmap remains: '+proc.name)
        except (FileNotFoundError,ProcessLookupError):continue

def query(fd):
    wire=bytearray(SLOT.pack(1,0,uuid.UUID(SEGMENT).bytes,0,0,0,bytes(32)))
    try:fcntl.ioctl(fd,0xc048b80b,wire,True)
    except OSError as e:
        if e.errno==errno.ENOENT:return {'status':'absent'}
        raise
    version,state,segment,offset,size,reserved,digest=SLOT.unpack(wire)
    need((version,segment,offset,reserved)==(1,uuid.UUID(SEGMENT).bytes,0,0) and state in range(4),'slot reply differs')
    return {'status':'present','state':state,'bytes':size,'sha256':digest.hex()}

def main():
    parser=argparse.ArgumentParser()
    for name in ('node','boot-id','machine-id'):parser.add_argument('--'+name,required=True)
    args=parser.parse_args()
    need(os.geteuid()==0 and args.node==os.uname().nodename.split('.')[0]=='agent1','M root only')
    need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==args.boot_id==BOOTS['agent1'],'boot differs')
    need(Path('/etc/machine-id').read_text().strip()==args.machine_id==MACHINE_IDS['agent1'],'machine differs')
    need(not process_inventory(),'runtime remains')
    need(volume_query(VOLUMES['agent1'])['status']=='absent','old volume remains')
    root=read_journal(Path('/run/aenv-benchmark55-100/state/root.json'))
    sdk=read_journal(Path('/var/lib/aenv-ub-sdk/benchmark55-100/state/sdk.json'))
    need(root.get('volume')==VOLUMES['agent1'] and set(root.get('pools',{}))=={POOL}
         and root.get('pool_segments')=={POOL:[SEGMENT]},'root provenance differs')
    owner=sdk.get('pools',{}).get(POOL,{})
    need(set(sdk.get('pools',{}))=={POOL} and owner.get('allocationOwner') is True
         and owner.get('descriptor')==root['pools'][POOL]
         and owner['descriptor']['objectName']==POOL_OBJECT
         and owner['descriptor']['bytes']==134217728,'SDK provenance differs')
    before=named_shmdevs(POOL_OBJECT)
    need(not before['unreadable'] and not before['truncated']
         and all(x['name']=='obmm_shmdev1' for x in before['matches']),'mapping inventory differs')
    no_refs()
    out=Path('/home/jwk/root/benchmark55-release-object-137');out.mkdir(mode=0o700,exist_ok=True)
    for name,value in [('root-before.json',root),('sdk-before.json',sdk)]:
        target=out/name;data=json.dumps(value,sort_keys=True).encode()
        if target.exists():need(target.read_bytes()==data,'saved journal differs')
        else:target.write_bytes(data)
    fd=os.open('/dev/obmm_pmem',os.O_RDWR|os.O_CLOEXEC|os.O_NOFOLLOW)
    try:
        before_segment=query(fd)
        if before_segment['status']=='present':fcntl.ioctl(fd,0x4048b80d,SLOT.pack(1,0,uuid.UUID(SEGMENT).bytes,0,0,0,bytes(32)))
        after_segment=query(fd);need(after_segment['status']=='absent','segment remains')
    finally:os.close(fd)
    result={'segment':SEGMENT,'before':before_segment,'after':after_segment}
    (out/'segment-receipt.json').write_text(json.dumps(result,sort_keys=True))
    no_refs();result['sdk']=deallocate_owner_object()
    after=named_shmdevs(POOL_OBJECT)
    need(not after['matches'] and not after['unreadable'] and not after['truncated'],'object mapping remains')
    (out/'release-receipt.json').write_text(json.dumps(result,sort_keys=True))
    print(json.dumps({'status':'STOPPED_RUN_OWNER_OBJECT_RELEASED','run':RUN,'result':result}),flush=True)

if __name__=='__main__':main()
