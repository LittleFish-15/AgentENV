"""Collect166 local completion evidence; never rerun or invent its endpoint."""
import collections,hashlib,http.client,json,os,stat,subprocess,time
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
STAGE=BASE.parent/'benchmark55-ub-formal-166'
OUT=Path('/home/jwk/root/benchmark55-completion-audit-167')
PROVIDER='/opt/aenv-incremental-8e746d4/agentenv-ub-provider'
CFG='/home/jwk/root/benchmark55-provider-166/device-root.json'
RUN='d36b437456e747a4b9efc4e88fe5689b'
BOOTS={'agent1':'1e92d6eb-2614-47ea-95f0-92acf113bad3','agent2':'c1d97db2-0fc3-41bb-a825-4710682be5c5'}
def need(x,m):
 if not x:raise RuntimeError(m)
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
def main():
 host=os.uname().nodename.split('.')[0];need(os.geteuid()==0 and host in BOOTS,'identity differs')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==BOOTS[host],'boot changed; preserve')
 need(not OUT.exists(),'audit already exists; preserve');OUT.mkdir(mode=0o700)
 key=(BASE/'api-key').read_text().strip()
 def clean(s):return s.replace(key,'[REDACTED_API_KEY]')
 store=Path('/home/jwk/root/benchmark55' if host=='agent1' else '/home/jwk/root/benchmark55-import-093')
 cases=json.loads((store/'build-state.json').read_bytes())['cases']
 raw=(STAGE/'benchmark55-replay-actions.private.json').read_bytes()
 need(hashlib.sha256(raw).hexdigest()=='c21ba6a9a05db5cd3d6459e55c2b18fbd7f577f4320910e4e8392a09f4582e03','trajectory input differs')
 actions=json.loads(raw);need(len(cases)==len(actions)==55 and set(cases)==set(actions),'case identities differ')
 events=[]
 with (STAGE/'events.jsonl').open() as f:
  for line in f:events.append(json.loads(line))
 starts={e['trajectory']:e for e in events if e.get('event')=='REAL_REPLAY_STARTED'}
 steps=collections.defaultdict(list)
 for e in events:
  if e.get('event')=='REAL_REPLAY_STEP':steps[e['trajectory']].append(e)
 report={'node':host,'run':RUN,'readOnlyAudit':True,'timeUnix':time.time(),'cases':[],
   'eventCounts':dict(collections.Counter(e.get('event') for e in events)),'artifacts':{},'samples':[]}
 full_results={}
 for name,entry in sorted(cases.items()):
  work=STAGE/name;created=json.loads((work/'sandbox.json').read_bytes());need(created['template']==entry['build_id'],'template mismatch: '+name)
  need(name in starts and starts[name]['sandboxId']==created['sandboxID'],'sandbox event differs')
  expected=[]
  for index,item in enumerate(actions[name]['trajectory']):
   action=item.get('action','')
   if not action.strip():continue
   if action.strip().lower() in ('submit','finish','done'):break
   expected.append((index,hashlib.sha256(action.encode()).hexdigest(),float(item.get('delay_time',0))))
  rows=steps[name];actual=[(r['index'],r['commandSha256'],float(r['delaySeconds'])) for r in rows]
  row={'case':name,'sandboxId':created['sandboxID'],'template':entry['build_id'],'expectedSteps':len(expected),
       'eventSteps':len(rows),'actionsAndDelaysMatch':actual==expected,'createSeconds':created['createSeconds'],
       'transportFailures':sum(r['transportExit']!=0 or r['commandExit'] is None for r in rows),
       'commandTimeouts':sum(bool(r.get('commandTimedOut',r.get('commandExit')==124)) for r in rows),
       'nonzeroCommands':sum(r['commandExit'] not in (0,None) for r in rows),
       'nonzeroSamples':[{'index':r['index'],'exit':r['commandExit'],'seconds':r['finished']-r['started']} for r in rows if r['commandExit'] not in (0,None)][:12]}
  result=work/'result.json';row['localResultExists']=result.is_file()
  if result.is_file():
   value=json.loads(result.read_bytes());need(value['sandboxId']==created['sandboxID'] and value['template']==entry['build_id'],'local result identity differs')
   need(value['rows']==[{k:v for k,v in r.items() if k not in ('event','node','trajectory')} for r in rows],'local result and STEP events differ')
   full_results[name]=value
   row.update(resultSha256=sha(result),resultSteps=value['steps'],started=value['started'],finished=value['finished'],
              replaySeconds=value['finished']-value['started'])
  row['trajectoryCompleted']=row['localResultExists'] and row['actionsAndDelaysMatch'] and row['transportFailures']==0 and row['commandTimeouts']==0
  failure=work/'execution-error.json'
  if failure.is_file():row['executionError']=json.loads(failure.read_bytes())
  report['cases'].append(row)
  if (not row['trajectoryCompleted'] or row['nonzeroCommands']) and len(report['samples'])<8:
   indices=[r['index'] for r in rows if r['commandExit'] not in (0,None) or r.get('commandTimedOut')][:2]
   for index in indices:
    item={'case':name,'index':index}
    for suffix in ('stdout','stderr'):
     p=work/('%03d.%s'%(index,suffix))
     if p.is_file():
      with p.open('rb') as f:f.seek(max(0,p.stat().st_size-1800));tail=f.read(1800)
      item[suffix]={'bytes':p.stat().st_size,'tail':clean(tail.decode('utf-8','replace'))}
    report['samples'].append(item)
 (OUT/'full-results.json').write_text(json.dumps(full_results))
 for label in ('baseline','endpoint','after-delete','cohort-start','peer-ready','peer-finished'):
  p=STAGE/(label+'.json')
  if p.is_file():report['artifacts'][p.name]={'bytes':p.stat().st_size,'sha256':sha(p),'value':json.loads(p.read_bytes()) if label in ('cohort-start','peer-finished') else None}
 begin=STAGE/'all_trajectories_finished_before_delete-root.json'
 report['preDeleteEndpointExists']=begin.is_file()
 samples=STAGE/'samples.jsonl';sample_count=0;errors=0;last=None;peak_fc=0
 if samples.is_file():
  with samples.open() as f:
   for line in f:
    sample_count+=1
    try:d=json.loads(line)
    except ValueError:errors+=1;continue
    if 'sampleError' in d:errors+=1;continue
    last={k:d.get(k) for k in ('timeUnix','bindings','volumeCount','poolCount','poolBytes','providerPhase','rootJournal')}
    peak_fc=max(peak_fc,sum(Path(p['exe']).name=='firecracker' for p in d.get('processes',[])))
  report['periodicSamples']={'count':sample_count,'errors':errors,'last':last,'peakFirecrackerCount':peak_fc,'sha256':sha(samples)}
 r=subprocess.run([PROVIDER,'status',CFG],capture_output=True,text=True,timeout=90)
 need(r.returncode==0,'live status failed: '+clean(r.stderr[-1500:]))
 status=json.loads(r.stdout);need(status['root']['run']==status['directory']['run']==RUN,'live run changed')
 report['liveStatus']=status
 c=http.client.HTTPConnection('127.0.0.1',8000,timeout=10)
 try:
  c.request('GET','/sandboxes',headers={'X-API-Key':key});response=c.getresponse();body=response.read(1048577)
  report['inventory']={'status':response.status,'sandboxes':json.loads(body) if response.status==200 else clean(body[:1000].decode('utf-8','replace'))}
 finally:c.close()
 report['firecrackerPids']=[]
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   if Path(os.readlink(p/'exe')).name=='firecracker':report['firecrackerPids'].append(int(p.name))
  except (FileNotFoundError,ProcessLookupError):continue
 report['totals']={'created':len(starts),'localResults':len(full_results),'completedTrajectories':sum(c['trajectoryCompleted'] for c in report['cases']),
    'expectedSteps':sum(c['expectedSteps'] for c in report['cases']),'recordedSteps':sum(c['eventSteps'] for c in report['cases']),
    'commandTimeouts':sum(c['commandTimeouts'] for c in report['cases']),'transportFailures':sum(c['transportFailures'] for c in report['cases']),
    'nonzeroCommands':sum(c['nonzeroCommands'] for c in report['cases'])}
 report['status']='LOCAL_TRAJECTORIES_VERIFIED_ENDPOINT_BARRIER_FAILED' if report['totals']['completedTrajectories']==55 else 'LOCAL_TRAJECTORY_AUDIT_INCOMPLETE'
 # Do not synthesize the lost simultaneous pre-delete endpoint from current state.
 (OUT/'report.json').write_text(json.dumps(report,indent=2));print(json.dumps(report),flush=True)
if __name__=='__main__':main()
