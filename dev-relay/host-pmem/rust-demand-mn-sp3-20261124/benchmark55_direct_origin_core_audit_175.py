"""Read existing six FC cores locally; return metadata/backtraces, never core data."""
import hashlib,json,os,shutil,subprocess
from pathlib import Path
OUT=Path('/home/jwk/root/benchmark55-direct-origin-core-audit-175')
PIDS=(1692252,1692294,1692349,1692284,1692257,1692345)
BIN='/opt/aenv-origin-fix-bc408d/bin/firecracker'

def run(args,limit=28000):
 try:
  p=subprocess.run(args,capture_output=True,timeout=50,env={**os.environ,'DEBUGINFOD_URLS':''})
  return {'exit':p.returncode,'stdout':p.stdout[:limit].decode('utf-8','replace'),'stderr':p.stderr[:4000].decode('utf-8','replace')}
 except (OSError,subprocess.TimeoutExpired) as e:return {'error':type(e).__name__}

def main():
 if os.geteuid()!=0 or os.uname().nodename.split('.')[0]!='agent2':raise RuntimeError('N root only')
 if Path('/proc/sys/kernel/random/boot_id').read_text().strip()!='c1d97db2-0fc3-41bb-a825-4710682be5c5':raise RuntimeError('boot changed')
 if OUT.exists():raise RuntimeError('evidence already exists')
 OUT.mkdir(mode=0o700)
 gdb=shutil.which('gdb');report={'operation':'existing-cores-backtrace','gdb':gdb,'binarySha256':hashlib.sha256(Path(BIN).read_bytes()).hexdigest(),'cores':[]}
 for pid in PIDS:
  row={'pid':pid,'info':run(['/usr/bin/coredumpctl','--no-pager','info',str(pid)],15000)}
  if gdb:
   core=OUT/('firecracker-'+str(pid)+'.core')
   row['dump']=run(['/usr/bin/coredumpctl','--no-pager','--output='+str(core),'dump',str(pid)],1500)
   if row['dump'].get('exit')==0 and core.is_file():
    core.chmod(0o600);row['coreBytes']=core.stat().st_size
    if core.stat().st_size>64*1024**2:raise RuntimeError('unexpected core size; preserve')
    row['backtrace']=run([gdb,'--nx','--batch','-iex','set auto-load off','-ex','set pagination off','-ex','set print frame-arguments none','-ex','info threads','-ex','thread apply all bt 24',BIN,str(core)])
  report['cores'].append(row)
 (OUT/'report.json').write_text(json.dumps(report,indent=2));print(json.dumps(report),flush=True)
if __name__=='__main__':main()
