import argparse,hashlib,http.client,json,os,secrets,subprocess,time,urllib.parse
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
TEMPLATE='01a21c5a-b2bf-7400-94a3-f860187d7df7'
def need(x,m):
 if not x:raise RuntimeError(m)
def call(method,path,headers=None,body=None,timeout=30):
 c=http.client.HTTPConnection('127.0.0.1',8000,timeout=timeout)
 try:
  c.request(method,path,body,headers or {});r=c.getresponse();data=r.read(1048577);need(len(data)<=1048576,'response oversized');return r.status,data
 finally:c.close()
def require(result,codes,label):
 code,data=result;need(code in codes,label+' HTTP '+str(code));return data
def main():
 import concurrent.futures,shlex,re,threading
 ap=argparse.ArgumentParser();ap.add_argument('--boot-id',required=True);ap.add_argument('--inside',action='store_true');a=ap.parse_args()
 need(os.geteuid()==0 and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==a.boot_id,'identity differs')
 host=os.uname().nodename.split('.')[0];need(host in ('agent1','agent2'),'hostname differs')
 stage=BASE.parent/'benchmark55-ub-formal-132';cli=Path('/opt/aenv-origin-fix-bc408d/bin/aenv')
 need(hashlib.sha256(cli.read_bytes()).hexdigest()=='4ca811b81cf3020666a516b144f4ae272dcac197d08666960673c225fc15c082','CLI differs')
 if not a.inside:
  need('rootfs_backing_mode = "ub_shared"' in (BASE/'config.toml').read_text(),'not UB mode')
  initial=json.loads(Path('/run/aenv-benchmark55-100/state/root.json').read_bytes())
  need(initial['run']=='d53fc66d7a6e56baa53ef33303e3caf6' and initial['phase']=='serving' and not initial['pools'] and not initial['bindings'],'UB not empty cold; preserve')
  for proc in Path('/proc').iterdir():
   if not proc.name.isdecimal():continue
   try:exe=os.readlink(proc/'exe')
   except OSError:continue
   need(Path(exe).name!='firecracker' and not exe.startswith('/home/fje/'),'other active workload; coordinate measurement window')
  auth={'X-API-Key':(BASE/'api-key').read_text().strip()}
  inventory=json.loads(require(call('GET','/sandboxes',auth),(200,),'inventory'))
  need(isinstance(inventory,list) and not inventory,'existing sandbox; preserve')
  pid=int((BASE/'pid').read_text());need(os.readlink('/proc/'+str(pid)+'/exe')=='/opt/aenv-shared-lower-87440b/bin/server','Server identity differs')
  input_path=Path('/home/jwk/agent/sp3-mn/benchmark55-replay-actions.json')
  input_raw=input_path.read_bytes()
  need(hashlib.sha256(input_raw).hexdigest()=='c21ba6a9a05db5cd3d6459e55c2b18fbd7f577f4320910e4e8392a09f4582e03','trajectory input bytes differ')
  stage.mkdir(mode=0o700);script=stage/'worker.py';script.write_bytes(Path(__file__).read_bytes())
  (stage/'benchmark55-replay-actions.private.json').write_bytes(input_raw)
  cfg=stage/'config/aenv';cfg.mkdir(parents=True,mode=0o700)
  (cfg/'credentials').write_text('url = "http://127.0.0.1:8000"\napi_key = '+json.dumps((BASE/'api-key').read_text().strip())+'\n');(cfg/'credentials').chmod(0o600)
  env={k:v for k,v in os.environ.items() if k.lower() not in ('http_proxy','https_proxy','all_proxy','no_proxy')};env.update(XDG_CONFIG_HOME=str(stage/'config'),NO_PROXY='*',no_proxy='*')
  r=subprocess.run(['/usr/bin/nsenter','-t',str(pid),'-n','--','/usr/bin/python3','-I','-B',str(script),'--boot-id',a.boot_id,'--inside'],env=env,timeout=7200)
  need(r.returncode==0,'real replay failed; scoped evidence retained');return
 barrier=threading.Barrier(55, timeout=900)
 endpoint_barrier=threading.Barrier(55, timeout=7200)
 sample_stop=threading.Event()
 def snapshot(label):
  root=json.loads(Path('/run/aenv-benchmark55-100/state/root.json').read_bytes())
  memory={}
  for line in Path('/proc/meminfo').read_text().splitlines():
   key,_,value=line.partition(':')
   if key in ('MemAvailable','Cached','Buffers','AnonPages','Shmem'):memory[key]=int(value.split()[0])*1024
  processes=[]
  for proc in Path('/proc').iterdir():
   if not proc.name.isdecimal():continue
   try:
    exe=os.readlink(proc/'exe')
    if Path(exe).name not in ('server','uvm-ublk-daemon','firecracker','agentenv-ub-provider'):continue
    values={}
    for line in (proc/'smaps_rollup').read_text().splitlines():
     field,_,tail=line.partition(':')
     if field in ('Rss','Pss','Pss_Anon','Pss_File','Pss_Shmem'):values[field]=int(tail.split()[0])*1024
    processes.append({'pid':int(proc.name),'exe':exe,**values})
   except OSError:continue
  extra={'processes':processes}
  directory=Path('/var/lib/aenv-ub-sdk/benchmark55-100/directory-d53fc66d7a6e56baa53ef33303e3caf6.json')
  if directory.exists():
   d=json.loads(directory.read_bytes())
   extra['directory']={'allocatedBytes':sum(p['descriptor']['bytes'] for p in d['pools']),'readyBytes':sum(u['unit']['length'] for u in d['units'].values() if u['ready']),'readyUnits':sum(u['ready'] for u in d['units'].values()),'faulted':d['faulted'],'pending':len(d['pending'])}
   if label!='periodic':(stage/(label+'-directory.json')).write_bytes(directory.read_bytes())
  if label!='periodic':(stage/(label+'-root.json')).write_text(json.dumps(root))
  return {**extra,'label':label,'timeUnix':time.time(),'memory':memory,'providerPhase':root['phase'],'bindings':len(root['bindings']),'pools':root['pools']}
 def sample():
  with (stage/'samples.jsonl').open('x') as stream:
   while not sample_stop.is_set():
    try:stream.write(json.dumps(snapshot('periodic'))+'\n');stream.flush()
    except Exception as e:stream.write(json.dumps({'sampleError':str(e),'timeUnix':time.time()})+'\n');stream.flush()
    sample_stop.wait(2)
 (stage/'baseline.json').write_text(json.dumps(snapshot('before_restore'),indent=2))
 sampler=threading.Thread(target=sample,daemon=True);sampler.start()
 auth={'X-API-Key':(BASE/'api-key').read_text().strip()};lock=threading.Lock();results=[]
 host_store=Path('/home/jwk/root/benchmark55') if host=='agent1' else Path('/home/jwk/root/benchmark55-import-093')
 cases=json.loads((host_store/'build-state.json').read_bytes())['cases']
 actions=json.loads((Path(__file__).parent/'benchmark55-replay-actions.private.json').read_bytes())
 need(len(cases)==len(actions)==55 and set(cases)==set(actions),'55-case input set differs')
 specs=[(name,entry['build_id'],actions[name]['sha256']) for name,entry in sorted(cases.items())]

 def emit(row):
  with lock:
   with (stage/'events.jsonl').open('a') as events:events.write(json.dumps(row)+'\n')
   if row.get('event')!='REAL_REPLAY_STEP':print(json.dumps(row),flush=True)
 def replay(spec):
  name,template,digest=spec;raw=json.dumps(actions[name]).encode();need(actions[name]['sha256']==digest,'trajectory identity differs')
  steps=json.loads(raw)['trajectory'];work=stage/name;work.mkdir(mode=0o700)
  payload={'templateID':template,'timeout':7200,'autoPause':False,'secure':True,'allow_internet_access':False,'metadata':{'purpose':'benchmark55-ub-formal-132','node':host}}
  guest=json.loads(require(call('POST','/sandboxes',{**auth,'Content-Type':'application/json'},json.dumps(payload).encode(),200),(200,201),'create'))
  sid=guest['sandboxID'];began=time.time();rows=[];deleted=False
  (work/'sandbox.json').write_text(json.dumps({'sandboxID':sid,'template':template,'createFinished':began}))
  emit({'event':'REAL_REPLAY_STARTED','node':host,'trajectory':name,'sandboxId':sid,'timeUnix':began})
  try:
   barrier.wait()
   began=time.time()
   for index,item in enumerate(steps):
    action=item.get('action','')
    if not action.strip():continue
    if action.strip().lower() in ('submit','finish','done'):break
    need(time.time()-began<6600,'replay deadline reached')
    delay=float(item.get('delay_time',0));need(0<=delay<3600,'invalid delay')
    marker='AENV_STEP_'+secrets.token_hex(12)
    inner='set +o pipefail; export PAGER=cat MANPAGER=cat GIT_PAGER=cat LESS=-FRX; cd / || exit 125; '+action
    wrapped='set +e; /agentenv/bin/busybox timeout -s TERM -k 5 300 /bin/bash -l -c '+shlex.quote(inner)+'; code=$?; printf "\n'+marker+' %s\n" "$code"; exit 0'
    out=work/('%03d.stdout'%index);err=work/('%03d.stderr'%index);started=time.time()
    with out.open('xb') as o,err.open('xb') as e:
     r=subprocess.run([str(cli),'exec',sid,'/bin/bash','-c',wrapped],stdin=subprocess.DEVNULL,stdout=o,stderr=e,timeout=330)
    with out.open('rb') as f:f.seek(max(0,out.stat().st_size-4096));tail=f.read()
    match=re.search(re.escape(marker.encode())+rb' (\d+)',tail)
    row={'index':index,'commandSha256':hashlib.sha256(action.encode()).hexdigest(),'transportExit':r.returncode,'commandExit':int(match.group(1)) if match else None,'started':started,'finished':time.time(),'delaySeconds':delay,'stdoutBytes':out.stat().st_size,'stderrBytes':err.stat().st_size}
    rows.append(row);emit({'event':'REAL_REPLAY_STEP','node':host,'trajectory':name,**row})
    need(r.returncode==0 and match is not None,'CLI transport or command completion failed')
    time.sleep(delay)
   result={'trajectory':name,'template':template,'sandboxId':sid,'started':began,'finished':time.time(),'steps':len(rows),'nonzeroCommands':sum(x['commandExit']!=0 for x in rows),'commandTimeouts':sum(x['commandExit']==124 for x in rows),'rows':rows}
   (work/'result.json').write_text(json.dumps(result,indent=2))
   arrival=endpoint_barrier.wait()
   if arrival==0:(stage/'endpoint.json').write_text(json.dumps(snapshot('all_trajectories_finished_before_delete'),indent=2))
   endpoint_barrier.wait()
   return result
  finally:
   require(call('DELETE','/sandboxes/'+sid,auth,timeout=90),(200,204),'delete sandbox');emit({'event':'REAL_REPLAY_SANDBOX_DELETED','node':host,'sandboxId':sid})
 def coordinated(spec):
  try:return replay(spec)
  except BaseException:
   barrier.abort();endpoint_barrier.abort()
   raise
 with concurrent.futures.ThreadPoolExecutor(max_workers=55) as pool:
  futures=[pool.submit(coordinated,s) for s in specs];errors=[]
  for f in concurrent.futures.as_completed(futures):
   try:results.append(f.result())
   except Exception as e:errors.append(str(e));emit({'event':'REAL_REPLAY_FAILED','reason':str(e)})
 sample_stop.set();sampler.join(timeout=10)
 summary={'status':'REAL_TRAJECTORIES_COMPLETED' if not errors else 'REAL_TRAJECTORIES_FAILED','node':host,'results':[{k:v for k,v in r.items() if k!='rows'} for r in results],'errors':errors}
 (stage/'summary.json').write_text(json.dumps(summary,indent=2));emit(summary);need(not errors,'real replay transport failed')
if __name__=='__main__':main()
