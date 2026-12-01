"""Retire the exact idle OBMM volumes from the audited dabd generation."""

import argparse,signal,time,http.client
import errno
import fcntl
import json
import os
import struct
import subprocess
import uuid
from pathlib import Path


RUN = 'dabd65d32a1c5c3e91a994bbcbbb9e6f'
VOLUMES = {'agent1': '01a21fe3-9305-7e31-ac60-cb28b9532df5',
           'agent2': '01a21fe1-048a-7740-94a6-62f9e6927ecd'}
BOOTS = {'agent1': 'adca3a33-8bfd-4e89-b448-4f93385c68de',
         'agent2': '8b37b961-2b42-4c52-8aa7-8335cc52f52d'}
MACHINE_IDS = {'agent1': '498c7bb42c72427a8ce412b91776bc63',
               'agent2': '7579df430de64560b8d09b83baf1e2b0'}
SRCVERSION = '29F10664C1EE59D7127F8C7'
VOLUME_IDS = {'agent1': 10, 'agent2': 9}
VOLUME_LAYOUT = struct.Struct('<II16sIIII7Q')


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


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


def validate_volume(row):
    if row['status'] == 'absent':
        return
    need(row['state']==2 and row['id']==0 and row['bytes']>0,'old volume identity differs')
    need(row['openers']==0 and row['activeIo']==0,'old volume has live references')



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


def destroy_exact_volume(volume, before):
    if before['status'] == 'absent':
        return {'before': before, 'after': before, 'action': 'already-absent'}
    validate_volume(before)
    ident = uuid.UUID(volume)
    wire = bytearray(VOLUME_LAYOUT.size)
    struct.pack_into('<II16sI', wire, 0, 1, 0, ident.bytes, before['id'])
    fd = os.open('/dev/obmm_pmem', os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        fcntl.ioctl(fd, 0x4060b802, wire, True)
    finally:
        os.close(fd)
    after = volume_query(volume)
    need(after['status'] == 'absent', 'exact old volume remains after retirement')
    return {'before': before, 'after': after, 'action': 'retired-exact-uuid'}



def main():
 host=os.uname().nodename.split('.')[0];need(os.geteuid()==0 and host in ('agent1','agent2'),'identity differs')
 cfg=Path('/home/jwk/root/benchmark55-provider-100/device-root.json');d=json.loads(cfg.read_bytes())
 root=json.loads((Path(d['device']['stateDir'])/'root.json').read_bytes())
 volume={'agent1':'01a2309d-583e-7203-9734-0cd6b3866aff','agent2':'01a2309d-62cb-7222-ac55-282999749d21'}[host]
 need(d['run']==root['run']=='d53fc66d7a6e56baa53ef33303e3caf6' and root['volume']==volume,'run or volume differs')
 rows=process_inventory();need(not any(Path(r['exe']).name=='firecracker' for r in rows),'live sandbox; preserve')
 allowed={'/opt/aenv-shared-lower-87440b/bin/server','/opt/aenv-shared-lower-87440b/bin/uvm-ublk-daemon','/opt/aenv-provider-budget-12fd6ef/agentenv-ub-provider'}
 for row in rows:
  need(row['exe'] in allowed,'unrelated runtime; preserve')
  expected=str(cfg) if row['exe'].endswith('agentenv-ub-provider') and 'root' in row['argv'] else '/var/lib/aenv-ub-sdk/benchmark55-100/device-sdk.json' if row['exe'].endswith('agentenv-ub-provider') else '/home/jwk/root/shared-lower-87440b/server-r4/config.toml'
  need(expected in row['argv'],'runtime configuration differs')
 if host=='agent2':
  c=http.client.HTTPConnection('127.0.0.1',8000,timeout=15);key=Path('/home/jwk/root/shared-lower-87440b/server-r4/api-key').read_text().strip();c.request('GET','/sandboxes',headers={'X-API-Key':key});r=c.getresponse();data=r.read();need(r.status==200 and json.loads(data)==[],'sandbox inventory not empty');c.close()
 evidence=Path('/home/jwk/root/benchmark55-retire-stopped-135');need(not evidence.exists(),'prior retirement evidence exists');evidence.mkdir(mode=0o700);(evidence/'root-before.json').write_text(json.dumps(root))
 for row in sorted(rows,key=lambda x:Path(x['exe']).name!='server'):
  p=Path('/proc')/str(row['pid'])
  if not (p/'exe').exists():continue
  need(os.readlink(p/'exe')==row['exe'] and (p/'cmdline').read_bytes().split(b'\0')[:len(row['argv'])]==[x.encode() for x in row['argv']],'process changed')
  os.kill(row['pid'],signal.SIGTERM)
  for _ in range(150):
   if not (p/'exe').exists():break
   time.sleep(.1)
  need(not (p/'exe').exists(),'runtime did not exit')
 need(not process_inventory(),'runtime still present')
 before=volume_query(volume);result=destroy_exact_volume(volume,before)
 (evidence/'volume-retired.json').write_text(json.dumps(result));print(json.dumps({'status':'STOPPED_RUN_EXACT_VOLUME_RETIRED','node':host,'result':result,'poolReleasePending':True}),flush=True)
if __name__=='__main__':main()
