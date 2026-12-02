"""N-only read-only172 failed snapshot diagnostics; leave M queue untouched."""
import hashlib,json,os,re,subprocess,time
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
STAGE=BASE.parent/'benchmark55-ub-formal-172'
OUT=Path('/home/jwk/root/benchmark55-direct-origin-n-audit-173')
def need(x,m):
 if not x:raise RuntimeError(m)
def main():
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent2','N root only')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()=='c1d97db2-0fc3-41bb-a825-4710682be5c5','boot changed')
 need(not OUT.exists(),'prior audit exists; preserve');OUT.mkdir(mode=0o700)
 key=(BASE/'api-key').read_text().strip()
 def clean(s):return s.replace(key,'[REDACTED_API_KEY]')
 summary=json.loads((STAGE/'summary.json').read_bytes());need(summary['run']=='703d541316574392bdd2182d928af366','run changed')
 errors=[e for e in summary['errors'] if 'create HTTP' in e]
 ids=sorted(set(sid for e in errors for sid in re.findall(r'sandbox ([0-9a-f-]{36})',e)))
 need(len(ids)==6,'failed sandbox IDs differ')
 report={'node':'agent2','operation':'read-only172-snapshot-failures','timeUnix':time.time(),'failedIDs':ids,'errors':errors,'logs':{},'processes':[]}
 def log(p,limit=16000):
  if not p.is_file() or p.is_symlink():return
  with p.open('rb') as f:
   head=f.read(limit//2);f.seek(max(len(head),p.stat().st_size-limit//2));tail=f.read(limit//2)
  report['logs'][str(p)]={'bytes':p.stat().st_size,'head':clean(head.decode('utf-8','replace')),'tail':clean(tail.decode('utf-8','replace'))}
 for sid in ids:
  directory=Path('/run/aenv-shared-87440b-r4/serial')/sid
  for name in ('firecracker.log','firecracker-stdout.log','firecracker-stderr.log'):log(directory/name,12000)
 server=Path('/home/jwk/root/benchmark55-provider-172/server.log')
 if server.is_file():
  lines=server.read_bytes()[-4*1024**2:].decode('utf-8','replace').splitlines()
  found=[i for i,line in enumerate(lines) if any(sid in line for sid in ids)]
  report['serverContexts']=[clean('\n'.join(lines[max(0,i-2):i+5]))[:3500] for i in found[:18]]
 daemon=None
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   exe=os.readlink(p/'exe')
   if Path(exe).name not in ('server','uvm-ublk-daemon','agentenv-ub-provider','firecracker'):continue
   argv=(p/'cmdline').read_bytes().split(b'\0')
   report['processes'].append({'pid':int(p.name),'exe':exe,'status':[line for line in (p/'status').read_text().splitlines() if line.startswith(('State:','Threads:','VmRSS:'))]})
   if Path(exe).name=='uvm-ublk-daemon':
    for i,arg in enumerate(argv[:-1]):
     if arg==b'--log-file':daemon=Path(os.fsdecode(argv[i+1]))
  except (FileNotFoundError,ProcessLookupError):continue
 if daemon and daemon.is_file():
  with daemon.open('rb') as f:f.seek(max(0,daemon.stat().st_size-8*1024**2));lines=f.read(8*1024**2).decode('utf-8','replace').splitlines()
  matches=[i for i,line in enumerate(lines) if '2026-12-02T07:' in line and any(w in line.lower() for w in ('error','panic','failed','short direct','o_direct')) and 'queue slot task finished' not in line]
  report['daemonLog']={'path':str(daemon),'matched':len(matches),'contexts':[clean('\n'.join(lines[max(0,i-1):i+5]))[:2400] for i in matches[:20]]}
 uptime=float(Path('/proc/uptime').read_text().split()[0]);now=time.time()
 after=summary.get('measurements',{}).get('baseline',{}).get('timeUnix',now-900)
 threshold=uptime-(now-after)-5
 result=subprocess.run(['/usr/bin/dmesg','--level=err,warn'],capture_output=True,timeout=15)
 warnings=[]
 for line in result.stdout.decode('utf-8','replace').splitlines():
  stamp=re.match(r'\[\s*([0-9.]+)\]',line)
  if stamp and float(stamp.group(1))>=threshold:warnings.append(clean(line)[:2000])
 report['kernelWarningsSinceBaseline']=warnings[-45:]
 (OUT/'report.json').write_text(json.dumps(report,indent=2));print(json.dumps(report),flush=True)
if __name__=='__main__':main()
