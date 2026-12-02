"""Read-only symbol correction; stage the explicitly authorized scoped API cleanup."""
import hashlib,json,os,shutil,struct,subprocess
from pathlib import Path
OUT=Path('/home/jwk/root/benchmark55-symbols-cleanup-177')
CLEANUP=r'''import concurrent.futures,http.client,json,os,time
from pathlib import Path
OUT=Path('/home/jwk/root/benchmark55-symbols-cleanup-177')
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
def need(x,m):
 if not x:raise RuntimeError(m)
def main():
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent1','M root only')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()=='1e92d6eb-2614-47ea-95f0-92acf113bad3','boot differs')
 saved=OUT/'cleanup-result.json';need(not saved.exists(),'prior cleanup result exists; preserve')
 audit=json.loads(Path('/home/jwk/root/benchmark55-interrupted-core-audit-176/report.json').read_bytes())
 expected={x['sandboxID'] for x in audit['inventory']['body']}
 need(len(expected)==55 and all(x['metadata'].get('purpose')=='benchmark55-ub-formal-172' for x in audit['inventory']['body']),'176 cohort differs')
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:cmd=(p/'cmdline').read_bytes()
  except OSError:continue
  need(b'benchmark55-ub-formal-172/worker.py' not in cmd and b'/measure172.py' not in cmd,'172 measurement process remains')
 key=(BASE/'api-key').read_text().strip()
 def api(method,path,timeout=120):
  c=http.client.HTTPConnection('127.0.0.1',8000,timeout=timeout)
  try:
   c.request(method,path,headers={'X-API-Key':key});r=c.getresponse();body=r.read(1000000);return r.status,body
  finally:c.close()
 code,body=api('GET','/sandboxes');need(code==200,'inventory unavailable');live=json.loads(body)
 need(all(x['sandboxID'] in expected and x['metadata'].get('purpose')=='benchmark55-ub-formal-172' for x in live),'foreign/new Guest; preserve')
 report={'operation':'authorized172-sandbox-cleanup','run':'703d541316574392bdd2182d928af366','startedUnix':time.time(),'before':len(live),'results':[],'providerStopped':False}
 def delete(x):
  code,body=api('DELETE','/sandboxes/'+x['sandboxID']);return {'sandboxID':x['sandboxID'],'code':code,'error':None if code in (200,204) else body.decode(errors='replace')[:1000].replace(key,'[REDACTED]')}
 with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
  for result in pool.map(delete,live):report['results'].append(result)
 code,body=api('GET','/sandboxes');report['afterInventoryCode']=code;report['afterInventory']=json.loads(body)
 remain=[]
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   if Path(os.readlink(p/'exe')).name=='firecracker':remain.append(int(p.name))
  except OSError:continue
 report['remainingFC']=remain;report['finishedUnix']=time.time();report['status']='SANDBOXES_REMOVED_PROVIDER_RETAINED' if code==200 and not report['afterInventory'] and not remain and all(x['error'] is None for x in report['results']) else 'CLEANUP_INCOMPLETE_PRESERVE'
 saved.write_text(json.dumps(report,indent=2));saved.chmod(0o600);print(json.dumps(report),flush=True)
 need(report['status']=='SANDBOXES_REMOVED_PROVIDER_RETAINED','cleanup incomplete; preserve Provider')
if __name__=='__main__':main()
'''

def run(args,limit=22000):
 try:
  p=subprocess.run(args,capture_output=True,timeout=45);return {'exit':p.returncode,'stdout':p.stdout[:limit].decode(errors='replace'),'stderr':p.stderr[:2000].decode(errors='replace')}
 except (OSError,subprocess.TimeoutExpired) as e:return {'error':type(e).__name__}

def main():
 host=os.uname().nodename.split('.')[0]
 if os.geteuid()!=0 or host not in ('agent1','agent2'):raise RuntimeError('identity differs')
 if OUT.exists():raise RuntimeError('prior artifact exists; preserve')
 OUT.mkdir(mode=0o700);report={'node':host,'operation':'read-only-symbols-and-cleanup-stage'}
 if host=='agent1':
  p=OUT/'cleanup_172.py';p.write_text(CLEANUP);p.chmod(0o600)
  report.update(cleanupStaged=str(p),cleanupSha256=hashlib.sha256(p.read_bytes()).hexdigest(),cleanupExecuted=False)
 else:
  data=json.loads(Path('/home/jwk/root/benchmark55-interrupted-core-audit-176/report.json').read_bytes())
  binary='/opt/aenv-origin-fix-bc408d/bin/firecracker'
  with open(binary,'rb') as f:header=f.read(64)
  kind=struct.unpack_from('<H',header,16)[0]
  if kind!=2:raise RuntimeError('expected ET_EXEC; stop rather than guess bias')
  addresses=sorted({int(x['address'],16) for t in data['coreThreads'] for x in t['frames'] if x.get('map',{} ) and x['map']['file']==binary})
  tool=shutil.which('addr2line');report['elfType']='ET_EXEC';report['symbolization']=run([tool,'-a','-f','-C','-i','-e',binary]+[hex(x) for x in addresses]) if tool else {'error':'addr2line unavailable'}
  report['returnAddressCallSites']=run([tool,'-a','-f','-C','-i','-e',binary]+[hex(x-4) for x in addresses]) if tool else None
  report['symbols']=run(['/usr/bin/nm','-n','-C',binary],1500)
 (OUT/'report.json').write_text(json.dumps(report,indent=2));print(json.dumps(report),flush=True)
if __name__=='__main__':main()
