"""Read-only evidence for the exact current159 runtime shutdown failure."""
import hashlib,http.client,json,os,stat,subprocess,time
from pathlib import Path
OLD='/opt/aenv-read-backpressure-a3aecb0/'
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
BOOTS={'agent1':'1e92d6eb-2614-47ea-95f0-92acf113bad3','agent2':'c1d97db2-0fc3-41bb-a825-4710682be5c5'}
def need(x,m):
 if not x:raise RuntimeError(m)
def text(p,limit=6000):
 try:
  with p.open('rb') as f:return f.read(limit).decode('utf-8','replace')
 except OSError as e:return {'error':type(e).__name__,'errno':e.errno}
def main():
 host=os.uname().nodename.split('.')[0];need(os.geteuid()==0 and host in BOOTS,'identity differs')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==BOOTS[host],'boot changed; preserve')
 key=(BASE/'api-key').read_text().strip()
 def clean(v):return v.replace(key,'[REDACTED_API_KEY]')
 def tail(p,limit=12000):
  try:
   s=p.lstat();need(stat.S_ISREG(s.st_mode),'not a regular log')
   with p.open('rb') as f:f.seek(max(0,s.st_size-limit));data=f.read(limit)
   return {'bytes':s.st_size,'tail':clean(data.decode('utf-8','replace'))}
  except OSError as e:return {'error':type(e).__name__,'errno':e.errno}
 out={'node':host,'timeUnix':time.time(),'operation':'read-only-current159-shutdown','processes':[],'api':{},'states':{},'logs':{}}
 for path in ('/health','/sandboxes'):
  c=http.client.HTTPConnection('127.0.0.1',8000,timeout=5)
  try:
   c.request('GET',path,headers={'X-API-Key':key});r=c.getresponse();raw=r.read(65537)
   out['api'][path]={'status':r.status,'body':clean(raw[:65536].decode('utf-8','replace'))}
  except OSError as e:out['api'][path]={'error':type(e).__name__,'errno':e.errno}
  finally:c.close()
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   exe=os.readlink(p/'exe')
   if Path(exe).name not in ('server','uvm-ublk-daemon','firecracker','agentenv-ub-provider'):continue
   argv=(p/'cmdline').read_bytes().split(b'\0');logpaths=[]
   for i,arg in enumerate(argv[:-1]):
    if arg==b'--log-file':logpaths.append(Path(os.fsdecode(argv[i+1])))
   for arg in argv:
    if arg.startswith(b'--log-file='):logpaths.append(Path(os.fsdecode(arg.split(b'=',1)[1])))
   for log in logpaths:
    if log.is_absolute() and log.is_file():out['logs'][str(log)]=tail(log,90000)
   row={'pid':int(p.name),'exe':exe,'cmdline':clean((p/'cmdline').read_bytes().replace(b'\0',b' ').decode('utf-8','replace')),'stat':text(p/'stat',2500),'status':text(p/'status',4500),'wchan':text(p/'wchan'),'stack':text(p/'stack'),'fds':[],'threads':[]}
   for fd in (p/'fd').iterdir():
    try:target=os.readlink(fd)
    except OSError:continue
    if len(row['fds'])<100:row['fds'].append({'fd':fd.name,'target':target})
    if fd.name in ('1','2') and target.startswith('/home/jwk/root/') and target.endswith('.log'):out['logs'][target]=tail(Path(target))
   for thread in (p/'task').iterdir():
    state=text(thread/'stat',2500);wchan=text(thread/'wchan',200)
    # Include blocked/non-futex threads first; also retain a small ordinary sample.
    if len(row['threads'])<6 or (isinstance(wchan,str) and 'futex' not in wchan and wchan.strip() not in ('0','ep_poll','do_epoll_wait') and len(row['threads'])<50):
     row['threads'].append({'tid':thread.name,'stat':state,'wchan':wchan,'stack':text(thread/'stack',3500)})
   out['processes'].append(row)
  except (FileNotFoundError,ProcessLookupError):continue
 for name,p in [('root',Path('/run/aenv-benchmark55-159/state/root.json')),('sdk',Path('/var/lib/aenv-ub-sdk/benchmark55-159/state/sdk.json')),('directory',Path('/var/lib/aenv-ub-sdk/benchmark55-159/directory-152014e90b6642e8a518673a799ba1fd.json'))]:
  if not p.exists():continue
  raw=p.read_bytes();d=json.loads(raw)
  if name=='directory':out['states'][name]={k:v for k,v in d.items() if k not in ('units','pools')};out['states'][name].update(units=len(d.get('units',{})),poolCount=len(d.get('pools',[])))
  else:out['states'][name]={k:v for k,v in d.items() if k not in ('bindings','written','pools','imports')};out['states'][name].update(bindings=len(d.get('bindings',{})),poolCount=len(d.get('pools',{})),sha256=hashlib.sha256(raw).hexdigest())
 for name in ('server.log','root.log','sdk.log'):
  log=Path('/home/jwk/root/benchmark55-provider-159')/name;out['logs'][name]=tail(log)
  if log.exists():
   with log.open('rb') as f:f.seek(max(0,log.stat().st_size-8*1024**2));lines=f.read(8*1024**2).decode('utf-8','replace').splitlines()
   hits=[clean(line)[:1800] for line in lines if any(w in line.lower() for w in ('error','failed','deadline','wouldblock','timed out','shared lower read:','eagain'))]
   out.setdefault('errorContexts',{})[name]={'count':len(hits),'first':hits[:20],'last':hits[-20:]}
 for base in (Path('/run/aenv-shared-87440b-r4/serial'),Path('/run/aenv-benchmark55/server'),BASE/'r'):
  if not base.exists():continue
  files=[]
  for log in base.rglob('*'):
   if len(files)>=400:break
   if log.is_file() and not log.is_symlink() and ('log' in log.name or 'stdout' in log.name):files.append(log)
  out.setdefault('logInventory',{})[str(base)]=[{'path':str(log),'bytes':log.stat().st_size,'mtime':log.stat().st_mtime} for log in files]
  for log in sorted(files,key=lambda p:p.stat().st_mtime,reverse=True)[:8]:out['logs'][str(log)]=tail(log,9000)
 for p in sorted(Path('/sys/class/block').glob('ublkb*')):
  out.setdefault('ublkDevices',[]).append({'name':p.name,'dev':text(p/'dev',100),'inflight':text(p/'inflight',200),'stat':text(p/'stat',600),'holders':[x.name for x in (p/'holders').iterdir()]})
 for p in Path('/home/jwk/root/benchmark55-upgrade-159').glob('*.json'):out.setdefault('upgradeEvidence',{})[p.name]={'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size}
 result=subprocess.run(['/usr/bin/dmesg','--level=err,warn'],capture_output=True,timeout=15)
 lines=result.stdout.decode('utf-8','replace').splitlines()
 out['kernelWarnings']=[clean(x)[:1500] for x in lines[-1000:] if any(w in x.lower() for w in ('ublk','obmm','blocked for more','hung','oom','segfault'))][-35:]
 saved=Path('/home/jwk/root/benchmark55-runtime-inspection-160');need(not saved.exists(),'prior diagnosis exists; preserve');saved.mkdir(mode=0o700)
 (saved/'report.json').write_text(json.dumps(out,indent=2));print(json.dumps(out),flush=True)
if __name__=='__main__':main()
