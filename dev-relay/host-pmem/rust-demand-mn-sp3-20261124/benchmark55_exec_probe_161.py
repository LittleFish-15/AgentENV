"""Collect159 cohort logs and run a bounded warm diagnostic, not a measurement."""
import collections,hashlib,http.client,json,os,stat,subprocess,time
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
STAGE=BASE.parent/'benchmark55-ub-formal-159'
OUT=Path('/home/jwk/root/benchmark55-exec-probe-161')
BOOTS={'agent1':'1e92d6eb-2614-47ea-95f0-92acf113bad3','agent2':'c1d97db2-0fc3-41bb-a825-4710682be5c5'}
def need(x,m):
 if not x:raise RuntimeError(m)
def main():
 host=os.uname().nodename.split('.')[0];need(os.geteuid()==0 and host in BOOTS,'identity differs')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==BOOTS[host],'boot changed')
 need(not OUT.exists(),'prior probe exists; preserve');OUT.mkdir(mode=0o700)
 key=(BASE/'api-key').read_text().strip()
 def clean(s):return s.replace(key,'[REDACTED_API_KEY]')
 def api(method,path,body=None,timeout=20):
  c=http.client.HTTPConnection('127.0.0.1',8000,timeout=timeout)
  try:
   c.request(method,path,body=None if body is None else json.dumps(body).encode(),headers={'X-API-Key':key,'Content-Type':'application/json'});r=c.getresponse();raw=r.read(1048577);need(len(raw)<=1048576,'API oversized');return r.status,raw
  finally:c.close()
 rows=[]
 for line in (STAGE/'events.jsonl').read_text().splitlines():rows.append(json.loads(line))
 starts=[r for r in rows if r.get('event')=='REAL_REPLAY_STARTED']
 steps=[r for r in rows if r.get('event')=='REAL_REPLAY_STEP']
 result={'node':host,'diagnosticOnly':True,'created159':len(starts),'stepOutcomes':dict(collections.Counter(str((r.get('transportExit'),r.get('commandExit'))) for r in steps)),'logs':{},'probe':{}}
 def collect(sids,label):
  for sid in sids:
   directory=Path('/run/aenv-shared-87440b-r4/serial')/sid
   for name in ('firecracker.log','firecracker-stdout.log','firecracker-stderr.log'):
    p=directory/name
    if not p.is_file():continue
    with p.open('rb') as f:data=f.read(32001)
    result['logs'][label+'/'+sid+'/'+name]={'bytes':p.stat().st_size,'text':clean(data[:32000].decode('utf-8','replace')),'truncated':len(data)>32000}
 collect([r['sandboxId'] for r in starts[:5]],'159')
 # Read the entire bounded daemon log, selecting errors from159 rather than
 # only the later teardown tail. Preserve contexts and cap relay output.
 daemon=Path('/home/jwk/root/benchmark55/h/logs/ublk-daemon.log' if host=='agent1' else '/home/jwk/root/benchmark55-import-093/h/logs/ublk-daemon.log')
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   if os.readlink(p/'exe')!='/opt/aenv-read-backpressure-a3aecb0/uvm-ublk-daemon':continue
   argv=(p/'cmdline').read_bytes().split(b'\0')
   for i,a in enumerate(argv[:-1]):
    if a==b'--log-file':daemon=Path(os.fsdecode(argv[i+1]))
  except (FileNotFoundError,ProcessLookupError):continue
 if daemon.is_file():
  with daemon.open('rb') as f:f.seek(max(0,daemon.stat().st_size-8*1024**2));lines=f.read(8*1024**2).decode('utf-8','replace').splitlines()
  indices=[i for i,line in enumerate(lines) if '2026-12-02T01:' in line and any(w in line.lower() for w in ('overlaybd request failed','shared lower','error','warn','failed')) and 'queue slot task finished' not in line]
  result['daemonContexts']={'path':str(daemon),'matched':len(indices),'first':[clean('\n'.join(lines[max(0,i-1):i+4]))[:2200] for i in indices[:20]]}
 cli=Path('/opt/aenv-origin-fix-bc408d/bin/aenv')
 need(hashlib.sha256(cli.read_bytes()).hexdigest()=='4ca811b81cf3020666a516b144f4ae272dcac197d08666960673c225fc15c082','CLI differs')
 code,raw=api('GET','/sandboxes');inventory=json.loads(raw) if code==200 else None
 live=[]
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   if Path(os.readlink(p/'exe')).name=='firecracker':live.append(int(p.name))
  except (FileNotFoundError,ProcessLookupError):continue
 result['probe']['preflight']={'inventoryStatus':code,'sandboxCount':len(inventory) if isinstance(inventory,list) else None,'firecrackerPids':live}
 if inventory==[] and not live:
  store=Path('/home/jwk/root/benchmark55' if host=='agent1' else '/home/jwk/root/benchmark55-import-093')
  cases=json.loads((store/'build-state.json').read_bytes())['cases']
  names=[n for n in cases if 'datree' in n.lower()];need(len(names)==1,'datree template lookup ambiguous')
  template=cases[names[0]]['build_id'];sid=None
  try:
   begin=time.time();code,raw=api('POST','/sandboxes',{'templateID':template,'timeout':600,'autoPause':False,'secure':True,'allow_internet_access':False,'metadata':{'purpose':'diagnostic161-warm'}},180)
   result['probe']['create']={'status':code,'seconds':time.time()-begin,'template':template}
   if code in (200,201):
    guest=json.loads(raw);sid=guest['sandboxID'];result['probe']['sandboxId']=sid
    cfg=OUT/'config/aenv';cfg.mkdir(parents=True,mode=0o700)
    (cfg/'credentials').write_text('url = "http://127.0.0.1:8000"\napi_key = '+json.dumps(key)+'\n');(cfg/'credentials').chmod(0o600)
    env=dict(os.environ);env.update(XDG_CONFIG_HOME=str(OUT/'config'),AENV_URL='http://127.0.0.1:8000',NO_PROXY='*',no_proxy='*')
    for label,command in [('direct-echo',['/bin/echo','AENV_DIAGNOSTIC161_OK']),('bash-echo',['/bin/bash','-c','printf AENV_BASH161_OK'])]:
     begin=time.time()
     try:
      r=subprocess.run([str(cli),'exec',sid]+command,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=40)
      result['probe'][label]={'exit':r.returncode,'seconds':time.time()-begin,'stdout':clean(r.stdout[-4096:].decode('utf-8','replace')),'stderr':clean(r.stderr[-4096:].decode('utf-8','replace'))}
     except subprocess.TimeoutExpired:result['probe'][label]={'timeout':True,'seconds':time.time()-begin}
    collect([sid],'161-before-delete')
   else:result['probe']['create']['error']=clean(raw[:4000].decode('utf-8','replace'))
  except (OSError,ValueError) as error:result['probe']['error']=type(error).__name__+': '+str(error)[:500]
  finally:
   if sid:
    try:
     code,raw=api('DELETE','/sandboxes/'+sid,timeout=95);result['probe']['delete']={'status':code,'body':clean(raw[:3000].decode('utf-8','replace'))}
    except OSError as error:result['probe']['delete']={'error':type(error).__name__}
    collect([sid],'161-after-delete')
 else:result['probe']['skipped']='existing inventory or Guest; preserve'
 (OUT/'report.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
if __name__=='__main__':main()
