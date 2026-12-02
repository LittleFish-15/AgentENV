"""Read-only evidence for the exact old153 runtime shutdown failure."""
import hashlib,http.client,json,os,stat,subprocess,time
from pathlib import Path
OLD='/opt/aenv-lease-admission-225ad5a/'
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
 out={'node':host,'timeUnix':time.time(),'operation':'read-only-old153-shutdown','processes':[],'api':{},'states':{},'logs':{}}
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
 for name,p in [('root',Path('/run/aenv-benchmark55-153/state/root.json')),('sdk',Path('/var/lib/aenv-ub-sdk/benchmark55-153/state/sdk.json')),('directory',Path('/var/lib/aenv-ub-sdk/benchmark55-153/directory-5da33522f554462bb8179a9c8c910247.json'))]:
  if not p.exists():continue
  raw=p.read_bytes();d=json.loads(raw)
  if name=='directory':out['states'][name]={k:v for k,v in d.items() if k not in ('units','pools')};out['states'][name].update(units=len(d.get('units',{})),poolCount=len(d.get('pools',[])))
  else:out['states'][name]={k:v for k,v in d.items() if k not in ('bindings','written','pools','imports')};out['states'][name].update(bindings=len(d.get('bindings',{})),poolCount=len(d.get('pools',{})),sha256=hashlib.sha256(raw).hexdigest())
 for name in ('server.log','root.log','sdk.log'):out['logs'][name]=tail(Path('/home/jwk/root/benchmark55-provider-153')/name)
 for p in sorted(Path('/sys/class/block').glob('ublkb*')):
  out.setdefault('ublkDevices',[]).append({'name':p.name,'dev':text(p/'dev',100),'inflight':text(p/'inflight',200),'stat':text(p/'stat',600),'holders':[x.name for x in (p/'holders').iterdir()]})
 for p in Path('/home/jwk/root/benchmark55-upgrade-157').glob('*.json'):out.setdefault('upgradeEvidence',{})[p.name]={'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size}
 result=subprocess.run(['/usr/bin/dmesg','--level=err,warn'],capture_output=True,timeout=15)
 lines=result.stdout.decode('utf-8','replace').splitlines()
 out['kernelWarnings']=[clean(x)[:1500] for x in lines[-1000:] if any(w in x.lower() for w in ('ublk','obmm','blocked for more','hung','oom','segfault'))][-35:]
 saved=Path('/home/jwk/root/benchmark55-shutdown-inspection-158');need(not saved.exists(),'prior diagnosis exists; preserve');saved.mkdir(mode=0o700)
 (saved/'report.json').write_text(json.dumps(out,indent=2));print(json.dumps(out),flush=True)
if __name__=='__main__':main()
