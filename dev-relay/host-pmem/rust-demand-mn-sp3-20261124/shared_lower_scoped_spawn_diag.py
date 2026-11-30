import argparse,json,os,re
from pathlib import Path
def main():
 p=argparse.ArgumentParser();p.add_argument('--boot-id',required=True);a=p.parse_args()
 if os.geteuid()!=0 or os.uname().nodename.split('.')[0]!='agent1' or Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=a.boot_id:raise RuntimeError('identity differs')
 base=Path('/home/jwk/root/shared-lower-87440b')
 paths=[base/'server-r4/server.log',base/'server-r4/h/logs/ublk-daemon.log',base/'launch-evidence-r4/root.log',base/'launch-evidence-r4/sdk.log']
 for name in ['/home','/home/jwk','/home/jwk/root','/home/jwk/root/shared-lower-87440b','/home/jwk/root/shared-lower-87440b/server-r4','/usr/bin/prlimit','/home/jwk/agent/sp3-mn/artifacts/deps/firecracker/firecracker']:
  q=Path(name);st=q.stat();print(json.dumps({'permissionPath':name,'uid':st.st_uid,'gid':st.st_gid,'mode':oct(st.st_mode & 0o7777)}))
 pid=int((base/'server-r4/pid').read_text())
 print(json.dumps({'serverStatus':Path('/proc',str(pid),'status').read_text()}))
 for parent,dirs,files in os.walk(base/'server-r4/r'):
  if len(Path(parent).relative_to(base/'server-r4/r').parts)>3:dirs[:]=[];continue
  st=Path(parent).stat();print(json.dumps({'runtimeDir':parent,'uid':st.st_uid,'gid':st.st_gid,'mode':oct(st.st_mode & 0o7777)}))
 for p in paths:
  if not p.is_file():print(json.dumps({'path':str(p),'present':False}));continue
  with p.open('rb') as f:f.seek(max(0,p.stat().st_size-80000));raw=f.read(80000).decode('utf8','replace')
  lines=[s[:1500] for s in raw.splitlines() if not re.search(r'(?i)token|password|authorization|api.key|e2b_|private.key',s)]
  print(json.dumps({'path':str(p),'tail':lines[-85:]}))
 for p in Path('/sys/devices/obmm').glob('obmm_shmdev*'):
  row={'path':str(p)}
  for key in ('type','priv_len'):
   try:row[key]=(p/key).read_text().strip()
   except OSError as e:row[key]=str(e)
  try:
   with (p/'priv').open('rb') as f:raw=f.read(513)
   row['actualBytes']=len(raw);row['headerHex']=raw[:16].hex();row['sha256']=__import__('hashlib').sha256(raw).hexdigest()
  except OSError as e:row['privError']=str(e)
  print(json.dumps({'originMetadata':row}))
 for p in [Path('/var/lib/aenv-ub-sdk/shared-lower-87440b/state-r4/sdk.json'),Path('/var/lib/aenv-ub-sdk/shared-lower-87440b/directory-87440b003898e0d55e39c49bb459d768.json'),Path('/run/aenv-shared-87440b-r4/state/root.json')]:
  doc=json.loads(p.read_bytes());print(json.dumps({'path':str(p),'state':doc}))
if __name__=='__main__':main()

