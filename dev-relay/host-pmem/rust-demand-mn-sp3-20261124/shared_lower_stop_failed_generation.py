import argparse,json,os,signal,time
from pathlib import Path

def main():
 p=argparse.ArgumentParser();p.add_argument('--boot-id',required=True);a=p.parse_args()
 host=os.uname().nodename.split('.')[0]
 if os.geteuid()!=0 or host not in ('agent1','agent2') or Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=a.boot_id:raise RuntimeError('identity differs')
 rows=[]
 for proc in Path('/proc').iterdir():
  if not proc.name.isdecimal():continue
  try:exe=os.readlink(proc/'exe');args=(proc/'cmdline').read_bytes().split(b'\0')
  except OSError:continue
  if Path(exe).name=='firecracker':raise RuntimeError('live sandbox; preserve')
  if exe.startswith('/opt/aenv-shared-lower-87440b/bin/'):
   name=Path(exe).name
   if name not in ('server','uvm-ublk-daemon','agentenv-ub-provider'):raise RuntimeError('unexpected release process')
   if name=='agentenv-ub-provider':
    role=args[1].decode();cfg=args[2].decode()
    expected={'root':'/home/jwk/root/shared-lower-87440b/device-root-r3.json','sdk':'/var/lib/aenv-ub-sdk/shared-lower-87440b/device-sdk-r3.json'}
    if expected.get(role)!=cfg:raise RuntimeError('unexpected Provider generation')
    rank={'root':2,'sdk':3}[role]
   else:
    if b'/home/jwk/root/shared-lower-87440b/server/config.toml' not in args:raise RuntimeError('unexpected consumer configuration')
    rank={'server':0,'uvm-ublk-daemon':1}[name]
   rows.append((rank,int(proc.name),exe,args,(proc/'stat').read_text().split(') ',1)[1].split()[19]))
 for rank,pid,exe,args,ticks in sorted(rows):
  proc=Path('/proc')/str(pid)
  try:
   if os.readlink(proc/'exe')!=exe or (proc/'cmdline').read_bytes().split(b'\0')!=args or (proc/'stat').read_text().split(') ',1)[1].split()[19]!=ticks:raise RuntimeError('process identity changed')
  except FileNotFoundError:continue
  os.kill(pid,signal.SIGTERM)
  deadline=time.monotonic()+25
  while (proc/'exe').exists() and time.monotonic()<deadline:time.sleep(.2)
  if (proc/'exe').exists():raise RuntimeError('process retained after TERM '+str(pid))
  print(json.dumps({'stoppedPid':pid,'exe':exe}),flush=True)
 refs=[]
 for proc in Path('/proc').iterdir():
  if not proc.name.isdecimal():continue
  try:
   for fd in (proc/'fd').iterdir():
    try:target=os.readlink(fd)
    except OSError:continue
    if 'obmm' in target or 'ublk' in target:refs.append({'pid':int(proc.name),'target':target})
  except OSError:pass
 print(json.dumps({'status':'FAILED_GENERATION_STOPPED_REFERENCES_REPORTED','references':refs}),flush=True)
 for q in (Path('/run/aenv-shared-87440b-r3/state/root.json'),Path('/var/lib/aenv-ub-sdk/shared-lower-87440b/state-r3/sdk.json')):
  print(json.dumps({'path':str(q),'state':json.loads(q.read_bytes())}))
if __name__=='__main__':main()
