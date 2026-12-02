"""Read exact AWS-LC abort branch and the authorized172 cleanup receipt."""
import json,os,shutil,subprocess
from pathlib import Path

def run(args,limit=42000):
 try:
  p=subprocess.run(args,capture_output=True,timeout=30);return {'exit':p.returncode,'stdout':p.stdout[:limit].decode(errors='replace'),'stderr':p.stderr[:2000].decode(errors='replace')}
 except (OSError,subprocess.TimeoutExpired) as e:return {'error':type(e).__name__}

def main():
 host=os.uname().nodename.split('.')[0]
 if os.geteuid()!=0 or host not in ('agent1','agent2'):raise RuntimeError('identity differs')
 out=Path('/home/jwk/root/benchmark55-rand-branch-receipt-178')
 if out.exists():raise RuntimeError('prior evidence preserved')
 out.mkdir(mode=0o700);report={'node':host}
 if host=='agent1':
  p=Path('/home/jwk/root/benchmark55-symbols-cleanup-177/cleanup-result.json')
  report['cleanupResult']=json.loads(p.read_bytes()) if p.is_file() else {'missing':True}
 else:
  binary='/opt/aenv-origin-fix-bc408d/bin/firecracker';objdump=shutil.which('objdump')
  report['objdump']=objdump
  if objdump:
   report['randImplementation']=run([objdump,'-d','--start-address=0x5d7900','--stop-address=0x5d8160',binary])
   report['mmdsCaller']=run([objdump,'-d','--start-address=0x5735c0','--stop-address=0x573720',binary],16000)
  report['limits']={}
  for proc in Path('/proc').iterdir():
   if not proc.name.isdecimal():continue
   try:
    if Path(os.readlink(proc/'exe')).name=='server':report['limits'][proc.name]=(proc/'limits').read_text()
   except OSError:continue
 (out/'report.json').write_text(json.dumps(report,indent=2));print(json.dumps(report),flush=True)
if __name__=='__main__':main()
