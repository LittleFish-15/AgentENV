"""55-template warm diagnostic separating transport, shell and first action."""
import collections,concurrent.futures,hashlib,http.client,json,os,shlex,subprocess,threading,time
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
OUT=Path('/home/jwk/root/benchmark55-staged-exec-164')
BOOTS={'agent1':'1e92d6eb-2614-47ea-95f0-92acf113bad3','agent2':'c1d97db2-0fc3-41bb-a825-4710682be5c5'}
def need(x,m):
 if not x:raise RuntimeError(m)
def main():
 host=os.uname().nodename.split('.')[0];need(os.geteuid()==0 and host in BOOTS,'identity differs')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==BOOTS[host],'boot changed')
 need(not OUT.exists(),'prior diagnostic exists; preserve');OUT.mkdir(mode=0o700)
 key=(BASE/'api-key').read_text().strip()
 def clean(s):return s.replace(key,'[REDACTED_API_KEY]')
 def api(method,path,body=None,timeout=30):
  c=http.client.HTTPConnection('127.0.0.1',8000,timeout=timeout)
  try:
   c.request(method,path,body=None if body is None else json.dumps(body).encode(),headers={'X-API-Key':key,'Content-Type':'application/json'});r=c.getresponse();raw=r.read(1048577);need(len(raw)<=1048576,'API oversized');return r.status,raw
  finally:c.close()
 code,raw=api('GET','/sandboxes');need(code==200 and json.loads(raw)==[],'existing sandboxes; preserve')
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:need(Path(os.readlink(p/'exe')).name!='firecracker','existing Guest; preserve')
  except (FileNotFoundError,ProcessLookupError):continue
 cli=Path('/opt/aenv-origin-fix-bc408d/bin/aenv');need(hashlib.sha256(cli.read_bytes()).hexdigest()=='4ca811b81cf3020666a516b144f4ae272dcac197d08666960673c225fc15c082','CLI differs')
 cfg=OUT/'config/aenv';cfg.mkdir(parents=True,mode=0o700);(cfg/'credentials').write_text('url = "http://127.0.0.1:8000"\napi_key = '+json.dumps(key)+'\n');(cfg/'credentials').chmod(0o600)
 env=dict(os.environ);env.update(XDG_CONFIG_HOME=str(OUT/'config'),AENV_URL='http://127.0.0.1:8000',NO_PROXY='*',no_proxy='*')
 store=Path('/home/jwk/root/benchmark55' if host=='agent1' else '/home/jwk/root/benchmark55-import-093')
 cases=json.loads((store/'build-state.json').read_bytes())['cases'];need(len(cases)==55,'55 cases differ')
 source=Path('/home/jwk/agent/sp3-mn/benchmark55-replay-actions.json').read_bytes()
 need(hashlib.sha256(source).hexdigest()=='c21ba6a9a05db5cd3d6459e55c2b18fbd7f577f4320910e4e8392a09f4582e03','input differs')
 actions=json.loads(source)
 # Input format follows the already deployed formal worker.
 if isinstance(actions,dict) and 'cases' in actions:actions=actions['cases']
 result={'node':host,'diagnosticOnly':True,'warmRun':'2b70dbaca0a64d9dac61894c570039ca','created':[],'createErrors':[],'phases':[],'cleanup':[]}
 def snapshot(label):
  row={'label':label,'timeUnix':time.time()}
  p=Path('/run/aenv-benchmark55-163/state/root.json')
  d=json.loads(p.read_bytes());row.update(bindings=len(d['bindings']),written=len(d.get('written',[])),phase=d['phase'])
  row['processIO']=[]
  for p in Path('/proc').iterdir():
   if not p.name.isdecimal():continue
   try:
    exe=os.readlink(p/'exe')
    if not exe.startswith('/opt/aenv-read-backpressure-a3aecb0/'):continue
    io={k:int(v.strip()) for k,v in (line.split(':',1) for line in (p/'io').read_text().splitlines())}
    row['processIO'].append({'pid':int(p.name),'exe':exe,'io':io})
   except (FileNotFoundError,ProcessLookupError):continue
  return row
 wait_hist=collections.Counter();syscall_hist=collections.Counter();hist_lock=threading.Lock()
 def sample_waits():
  for p in Path('/proc').iterdir():
   if not p.name.isdecimal():continue
   try:
    exe=os.readlink(p/'exe')
    if not exe.startswith('/opt/aenv-read-backpressure-a3aecb0/') or Path(exe).name not in ('agentenv-ub-provider','uvm-ublk-daemon'):continue
    for t in (p/'task').iterdir():
     try:
      w=(t/'wchan').read_text().strip();call=(t/'syscall').read_text().split()[0]
      with hist_lock:wait_hist[Path(exe).name+':'+w]+=1;syscall_hist[Path(exe).name+':'+call]+=1
     except (OSError,IndexError):continue
   except (FileNotFoundError,ProcessLookupError):continue
 stop=threading.Event()
 def observe():
  with (OUT/'progress.jsonl').open('x') as f:
   while not stop.is_set():
    try:
     sample_waits();row=snapshot('during');row['clients']=[]
     for p in Path('/proc').iterdir():
      if not p.name.isdecimal():continue
      try:
       if Path(os.readlink(p/'exe')).name!='aenv':continue
       fields=(p/'stat').read_text().split(') ',1)[1].split()
       row['clients'].append({'pid':int(p.name),'state':fields[0],'userTicks':int(fields[11]),'systemTicks':int(fields[12]),'threads':int(fields[17])})
      except (FileNotFoundError,ProcessLookupError):continue
     f.write(json.dumps(row)+'\n');f.flush()
    except Exception:pass
    stop.wait(.5)
 observer=threading.Thread(target=observe,daemon=True);observer.start()
 def create(item):
  name,c=item;start=time.time();code,raw=api('POST','/sandboxes',{'templateID':c['build_id'],'timeout':1800,'autoPause':False,'secure':True,'allow_internet_access':False,'metadata':{'purpose':'diagnostic164-warm'}},240)
  need(code in (200,201),'create '+str(code)+' '+clean(raw[:500].decode('utf-8','replace')))
  sid=json.loads(raw)['sandboxID'];work=OUT/name;work.mkdir(mode=0o700)
  row={'case':name,'sandboxID':sid,'createSeconds':time.time()-start};(work/'sandbox.json').write_text(json.dumps(row));return row
 def command(row,phase):
  name=row['case'];sid=row['sandboxID'];marker='AENV164_'+phase
  if phase=='direct':argv=['/bin/echo',marker];timeout=45
  elif phase=='plain-bash-trace':argv=['/bin/bash','--noprofile','--norc','-x','-c','printf '+marker];timeout=45
  elif phase=='timeout-wrapper':
   wrapped='/agentenv/bin/busybox timeout -s TERM -k 5 20 /bin/bash -c '+shlex.quote('printf '+marker)
   argv=['/bin/bash','-c',wrapped];timeout=45
  else:
   spec=actions[name];steps=spec['trajectory'];action=next(x['action'] for x in steps if x.get('action','').strip())
   inner='set +o pipefail; export PAGER=cat MANPAGER=cat GIT_PAGER=cat LESS=-FRX; cd '+shlex.quote(spec['workdir'])+' || exit 125; '+action
   wrapped='printf AENV164_WRAPPER_ENTERED; set +e; /agentenv/bin/busybox timeout -s TERM -k 5 90 /bin/bash -c '+shlex.quote(inner)+'; code=$?; printf "\nAENV164_ACTION_DONE %s\n" "$code"; exit 0'
   argv=['/bin/bash','-c',wrapped];timeout=110
  begin=time.time();record={'case':name,'phase':phase,'commandSha256':hashlib.sha256(json.dumps(argv).encode()).hexdigest()}
  out=OUT/name/(phase+'.stdout');err=OUT/name/(phase+'.stderr')
  with out.open('xb') as o,err.open('xb') as e:
   try:r=subprocess.run([str(cli),'exec',sid]+argv,env=env,stdin=subprocess.DEVNULL,stdout=o,stderr=e,timeout=timeout);record['exit']=r.returncode
   except subprocess.TimeoutExpired:record['timeout']=True
  record.update(seconds=time.time()-begin,stdoutBytes=out.stat().st_size,stderrBytes=err.stat().st_size)
  for p,k in ((out,'stdoutTail'),(err,'stderrTail')):
   with p.open('rb') as f:f.seek(max(0,p.stat().st_size-1500));record[k]=clean(f.read(1500).decode('utf-8','replace'))
  (OUT/name/(phase+'.json')).write_text(json.dumps(record));return record
 # A bounded real fsync diagnostic, in a new private child of the actual
 # coordinator directory, never replacing its live journal or SDK state.
 directory=Path('/var/lib/aenv-ub-sdk/benchmark55-163')
 probe=directory/'.diagnostic-164';need(not probe.exists(),'prior storage probe exists; preserve');probe.mkdir(mode=0o700)
 source=directory/'directory-2b70dbaca0a64d9dac61894c570039ca.json'
 result['storageProbe']={'ownerDirectoryExists':source.is_file()}
 if source.is_file():
  raw=source.read_bytes();times=[]
  for _ in range(8):
   begin=time.monotonic();temp=probe/'next';final=probe/'committed'
   with temp.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
   synced=time.monotonic();os.replace(temp,final);fd=os.open(probe,os.O_RDONLY|os.O_DIRECTORY)
   try:os.fsync(fd)
   finally:os.close(fd)
   times.append({'fileSyncMs':(synced-begin)*1000,'totalMs':(time.monotonic()-begin)*1000});final.unlink()
  result['storageProbe'].update(bytes=len(raw),samples=times)
 probe.rmdir()
 result['baseline']=snapshot('before')
 try:
  with concurrent.futures.ThreadPoolExecutor(max_workers=55) as pool:
   futures=[pool.submit(create,item) for item in cases.items()]
   for f in concurrent.futures.as_completed(futures):
    try:result['created'].append(f.result())
    except Exception as e:result['createErrors'].append(type(e).__name__+': '+str(e)[:1000])
   if len(result['created'])==55:
    for phase in ('direct','plain-bash-trace','timeout-wrapper','first-action'):
     before=snapshot(phase+'-before')
     with hist_lock:wait_hist.clear();syscall_hist.clear()
     guest_samples=[]
     def inspect_live():
      if stop.wait(12):return
      for row in result['created'][:3]:
       try:
        r=subprocess.run([str(cli),'exec',row['sandboxID'],'/agentenv/bin/busybox','ps','-o','pid,ppid,stat,comm'],env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=15)
        guest_samples.append({'case':row['case'],'exit':r.returncode,'stdout':clean(r.stdout[-5000:].decode('utf-8','replace')),'stderr':clean(r.stderr[-1000:].decode('utf-8','replace'))})
       except subprocess.TimeoutExpired:guest_samples.append({'case':row['case'],'timeout':True})
     inspector=threading.Thread(target=inspect_live,daemon=True) if phase!='direct' else None
     if inspector:inspector.start()
     futures=[pool.submit(command,row,phase) for row in result['created']];records=[]
     for f in concurrent.futures.as_completed(futures):
      try:records.append(f.result())
      except Exception as e:records.append({'phase':phase,'error':type(e).__name__+': '+str(e)[:300]})
     if inspector:inspector.join(timeout=60)
     with hist_lock:waits=dict(wait_hist.most_common(15));syscalls=dict(syscall_hist.most_common(15))
     summary={'guestProcessSamples':guest_samples,'waitSamples':waits,'syscallSamples':syscalls,'phase':phase,'before':before,'after':snapshot(phase+'-after'),'records':records};result['phases'].append(summary)
     print(json.dumps({'event':'STAGED_EXEC_PHASE','node':host,**summary}),flush=True)
     if phase!='first-action' and any(r.get('exit')!=0 or 'AENV164_'+phase not in r.get('stdoutTail','') for r in records):break
 finally:
  def delete(row):
   try:
    code,raw=api('DELETE','/sandboxes/'+row['sandboxID'],timeout=95);return {'sandboxID':row['sandboxID'],'status':code,'body':clean(raw[:1000].decode('utf-8','replace'))}
   except OSError as e:return {'sandboxID':row['sandboxID'],'error':type(e).__name__}
  with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:result['cleanup']=list(pool.map(delete,result['created']))
  stop.set();observer.join(timeout=10)
  result['after']=snapshot('after-delete');(OUT/'report.json').write_text(json.dumps(result,indent=2))
  print(json.dumps({'status':'WARM55_STAGED_DIAGNOSTIC_FINISHED','node':host,'created':len(result['created']),'createErrors':result['createErrors'],'phaseOutcomes':[{'phase':p['phase'],'outcomes':dict(collections.Counter(str((r.get('exit'),r.get('timeout'))) for r in p['records']))} for p in result['phases']],'storageProbe':result['storageProbe'],'cleanupOutcomes':dict(collections.Counter(str(r.get('status',r.get('error'))) for r in result['cleanup']))}),flush=True)
if __name__=='__main__':main()
