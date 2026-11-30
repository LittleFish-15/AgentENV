#!/usr/bin/env python3
"""Read-only pre-deployment inventory for the shared-lower M/N release."""
import argparse,hashlib,json,os,stat,subprocess
from pathlib import Path
EXPECTED={
 'agent1':('/root/agentenv-sp3/shared-lower-build-015-h9592gm_/target/release',{
 'server':'a53f02b3c0af7385b518a15289182f66b23ec95da8ffa76cca3939fb2a9afe9c',
 'uvm-ublk-daemon':'f999382ff063db5b13c23e14f1b54d99de70e3982b1ece15493a1e0f7ae0aa1d',
 'agentenv-ub-provider':'c5fee730a28980e1844c79d8f771534b5c31e2b0dba3fc4fd843b4a2a762a2ac'}),
 'agent2':(None,{})}
def run(args):
 try:
  x=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
  return {'exit':x.returncode,'stdout':x.stdout[:12000].decode('utf8','replace'),'stderr':x.stderr[:3000].decode('utf8','replace')}
 except (OSError,subprocess.TimeoutExpired) as e:return {'exit':None,'error':type(e).__name__}
def facts(path,digest=None):
 p=Path(path)
 try:
  st=p.lstat();row={'path':str(p),'regular':stat.S_ISREG(st.st_mode),'symlink':stat.S_ISLNK(st.st_mode),'uid':st.st_uid,'mode':oct(stat.S_IMODE(st.st_mode)),'bytes':st.st_size}
  if row['regular'] and st.st_size<256*1024**2:
   h=hashlib.sha256()
   with p.open('rb') as f:
    for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
   row['sha256']=h.hexdigest()
  if digest:row['matchesExpected']=row.get('sha256')==digest
  return row
 except FileNotFoundError:return {'path':str(p),'present':False}
def main():
 p=argparse.ArgumentParser();p.add_argument('--node',choices=tuple(EXPECTED),required=True);p.add_argument('--machine-id',required=True);p.add_argument('--boot-id',required=True);a=p.parse_args();node=a.node
 if os.geteuid()!=0 or os.uname().nodename.split('.')[0]!=node:raise RuntimeError('root/node identity differs')
 if Path('/etc/machine-id').read_text().strip()!=a.machine_id or Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=a.boot_id:raise RuntimeError('boot or machine identity differs')
 attempt,hashes=EXPECTED[node];artifacts={}
 if attempt:
  for name,digest in hashes.items():artifacts[name]=facts(Path(attempt)/name,digest)
 processes=[]
 for proc in Path('/proc').iterdir():
  if not proc.name.isdecimal():continue
  try:
   exe=os.readlink(proc/'exe');cmd=(proc/'cmdline').read_bytes().split(b'\0')
  except (OSError,ProcessLookupError):continue
  if Path(exe).name in ('server','agentenv','uvm-ublk-daemon','firecracker') or 'agentenv-ub-provider' in exe:processes.append({'pid':int(proc.name),'exe':exe,'cmdline':[x.decode('utf8','replace')[:200] for x in cmd[:5]]})
 units={name:run(['/usr/bin/systemctl','show',name,'-p','LoadState','-p','ActiveState','-p','SubState','-p','MainPID']) for name in ('aenv.service','agentenv.service','ubse.service','ubsmd.service','agentenv-ub-sdk.service','agentenv-ub-device.service')}
 paths=['/home/jwk/agent/sp3-mn/src/kernel.partial/drivers/ub/obmm/obmm.ko','/usr/local/bin/server','/usr/local/bin/uvm-ublk-daemon','/usr/local/bin/agentenv-ub-provider','/opt/aenv/libaenv-ub.so','/etc/aenv/ub/sdk.json','/etc/aenv/ub/device.json']
 result={'status':'SHARED_LOWER_PREDEPLOY_READ_ONLY','node':node,'bootId':a.boot_id,'machineId':a.machine_id,'kernel':os.uname().release,'architecture':os.uname().machine,'buildArtifacts':artifacts,'processes':processes,'systemd':units,'knownPaths':{x:facts(x) for x in paths},'module':{'loaded':run(['/usr/sbin/lsmod']),'candidate':run(['/usr/sbin/modinfo','/home/jwk/agent/sp3-mn/src/kernel.partial/drivers/ub/obmm/obmm.ko'])},'devices':{x:Path(x).exists() for x in ('/dev/obmm_pmem','/dev/ublk-control','/dev/ublk_ctrl')},'actionsTaken':[]}
 print(json.dumps(result,sort_keys=True,separators=(',',':')))
if __name__=='__main__':main()

