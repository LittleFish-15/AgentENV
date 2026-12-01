import concurrent.futures,collections,http.client,json,os,re,time
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
STAGE=BASE.parent/'benchmark55-ub-formal-154'
RUN='5da33522f554462bb8179a9c8c910247'
def need(v,m):
 if not v:raise RuntimeError(m)
def main():
 host=os.uname().nodename.split('.')[0];need(os.geteuid()==0 and host in ('agent1','agent2'),'root/node differs')
 key=(BASE/'api-key').read_text().strip()
 def clean(text):return re.sub(r'github_pat_[A-Za-z0-9_]+','[REDACTED_TOKEN]',text.replace(key,'[REDACTED_API_KEY]'))
 def bounded(path,limit=6000):
  if not path.exists():return {'absent':True}
  size=path.stat().st_size
  with path.open('rb') as f:
   if size>limit:
    first=f.read(limit//3);f.seek(max(0,size-limit*2//3));raw=first+b'\n[...truncated...]\n'+f.read(limit*2//3)
   else:raw=f.read(limit)
  return {'bytes':size,'text':clean(raw.decode('utf-8','replace'))}
 def api(method,path,timeout=30):
  c=http.client.HTTPConnection('127.0.0.1',8000,timeout=timeout)
  try:
   c.request(method,path,headers={'X-API-Key':key});r=c.getresponse();raw=r.read(262145);need(len(raw)<=262144,'API oversized');return {'status':r.status,'body':clean(raw.decode('utf-8','replace'))}
  except OSError as e:return {'error':type(e).__name__}
  finally:c.close()
 rootpath=Path('/run/aenv-benchmark55-153/state/root.json');root=json.loads(rootpath.read_bytes());need(root['run']==RUN,'run changed; preserve')
 events=[]
 with (STAGE/'events.jsonl').open() as f:
  for line in f:
   x=json.loads(line)
   if x.get('event') in ('REAL_REPLAY_STEP','REAL_REPLAY_STARTED','REAL_REPLAY_SANDBOX_DELETED'):events.append(x)
 started={x['sandboxId'] for x in events if x.get('event')=='REAL_REPLAY_STARTED'};deleted={x['sandboxId'] for x in events if x.get('event')=='REAL_REPLAY_SANDBOX_DELETED'}
 owned={};dirs=[]
 for p in sorted(STAGE.iterdir()):
  if not p.is_dir() or not (p/'sandbox.json').exists():continue
  d=json.loads((p/'sandbox.json').read_bytes());owned[d['sandboxID']]=d;dirs.append(p)
 need(len(owned)==55 and started==set(owned) and deleted<=started,'cohort IDs differ; preserve')
 remaining=sorted(started-deleted);need(len(remaining)<=6,'unexpected unfinished count; preserve')
 steps=[x for x in events if x.get('event')=='REAL_REPLAY_STEP']
 out={'node':host,'run':RUN,'operation':'diagnose-exec-and-retry-own-deletes','started':len(started),'deletedEvents':len(deleted),'stepRecordCount':len(steps),'stepOutcomes':dict(collections.Counter(str((x.get('transportExit'),x.get('commandExit'))) for x in steps)),'sampleCommands':[],'logs':{},'deleteRetry':{},'apiBefore':api('GET','/sandboxes'),'processes':[],'rootSummary':{'phase':root['phase'],'bindings':len(root['bindings']),'written':len(root.get('written',[])),'pools':root['pools']}}
 # Include both ordinary CLI failures and subprocess timeouts (which have files but no STEP event).
 recorded={x['trajectory'] for x in steps}
 samples=[p for p in dirs if p.name not in recorded][:6]+[p for p in dirs if p.name in recorded][:6]
 for p in samples:
  d=json.loads((p/'sandbox.json').read_bytes());matching=[x for x in steps if x['trajectory']==p.name]
  row={'case':p.name,'sandboxID':d['sandboxID'],'stepRecords':matching[:2],'createSeconds':d.get('createSeconds')}
  for suffix in ('stdout','stderr'):
   files=sorted(p.glob('*.'+suffix))
   row[suffix]=[{'file':q.name,**bounded(q,4000)} for q in files[:2]]
  out['sampleCommands'].append(row)
 for name in ('server.log','root.log','sdk.log'):
  p=Path('/home/jwk/root/benchmark55-provider-153')/name
  out['logs'][str(p)]=bounded(p,18000 if name!='server.log' else 30000)
 serverlog=Path('/home/jwk/root/benchmark55-provider-153/server.log')
 if serverlog.exists():
  with serverlog.open('rb') as f:f.seek(max(0,serverlog.stat().st_size-2*1024**2));lines=f.read(2*1024**2).decode('utf-8','replace').splitlines()
  indices=[i for i,line in enumerate(lines) if re.search('exec|envd|grpc|process.*(start|fail)|command.*(fail|timeout)',line,re.I)]
  out['serverExecContexts']=[clean('\n'.join(lines[max(0,i-1):i+3]))[:2400] for i in indices[:20]]
 cfg=(BASE/'config.toml').read_text();out['runtimeConfigLines']=[x for x in cfg.splitlines() if ('ublk' in x.lower() or 'log_' in x.lower() or 'serial' in x.lower()) and 'key' not in x.lower()]
 for base in (Path('/run/aenv-benchmark55/server'),BASE/'r',Path('/run/aenv-shared-87440b-r4/serial')):
  if not base.exists():continue
  files=[]
  for p in base.rglob('*.log'):
   try:
    if p.is_file() and not p.is_symlink():files.append(p)
   except FileNotFoundError:continue
  for p in sorted(files,key=lambda p:p.stat().st_mtime,reverse=True)[:5]:out['logs'][str(p)]=bounded(p,5000)
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   exe=os.readlink(p/'exe')
   if Path(exe).name not in ('server','uvm-ublk-daemon','firecracker','agentenv-ub-provider'):continue
   out['processes'].append({'pid':int(p.name),'exe':exe,'fdCount':len(list((p/'fd').iterdir())),'status':[x for x in (p/'status').read_text().splitlines() if x.startswith(('State:','Threads:','VmRSS:'))]})
  except (FileNotFoundError,ProcessLookupError):continue
 directory=Path('/var/lib/aenv-ub-sdk/benchmark55-153/directory-'+RUN+'.json')
 if directory.exists():
  d=json.loads(directory.read_bytes());out['directory']={k:d[k] for k in ('closed','faulted','released','pending','drained')};out['directory'].update(readyUnits=sum(x['ready'] for x in d['units'].values()),allocatedBytes=sum(x['descriptor']['bytes'] for x in d['pools']))
 with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
  futures={pool.submit(api,'DELETE','/sandboxes/'+sid,90):sid for sid in remaining}
  for future,sid in futures.items():out['deleteRetry'][sid]=future.result()
 out['apiAfter']=api('GET','/sandboxes')
 saved=Path('/home/jwk/root/benchmark55-exec-diagnosis-155');need(not saved.exists(),'prior diagnosis exists; preserve');saved.mkdir(mode=0o700);(saved/'report.json').write_text(json.dumps(out,indent=2))
 print(json.dumps(out),flush=True)
if __name__=='__main__':main()
