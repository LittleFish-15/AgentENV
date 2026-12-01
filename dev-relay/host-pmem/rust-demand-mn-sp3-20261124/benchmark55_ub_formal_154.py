import argparse,base64,ctypes,email.utils,hashlib,http.client,json,os,secrets,stat,subprocess,sys,time,urllib.parse,urllib.request,urllib.error
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
RUN='5da33522f554462bb8179a9c8c910247'

def need(x,m):
 if not x:raise RuntimeError(m)
def call(method,path,headers=None,body=None,timeout=30):
 c=http.client.HTTPConnection('127.0.0.1',8000,timeout=timeout)
 try:
  c.request(method,path,body,headers or {});r=c.getresponse();data=r.read(1048577);need(len(data)<=1048576,'response oversized');return r.status,data
 finally:c.close()
def require(result,codes,label):
 code,data=result
 if code not in codes:
  text=data.decode('utf-8','replace')[:4000];key=(BASE/'api-key').read_text().strip();text=text.replace(key,'[REDACTED_API_KEY]')
  raise RuntimeError(label+' HTTP '+str(code)+' '+text)
 return data
LIBC=ctypes.CDLL(None,use_errno=True)
LIBC.mmap.restype=ctypes.c_void_p
LIBC.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long]
LIBC.mincore.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p]
LIBC.munmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t]
def lower_files(host):
 store=Path('/home/jwk/root/benchmark55' if host=='agent1' else '/home/jwk/root/benchmark55-import-093')
 repo=store/'snapshot-store/repository';cases=json.loads((store/'build-state.json').read_bytes())['cases'];rows={}
 for entry in cases.values():
  tid=entry['build_id'];doc=json.loads((repo/'catalog/records'/(tid+'.json')).read_bytes())
  need(doc['resources']['cpu_count']==2 and doc['resources']['memory_mib']==4096,'template resources differ')
  for item in doc['committed']['rootfs_layers']:
   layer=item['Managed'];p=repo/'managed-layers'/(layer['digest'].replace(':','_')+'.overlaybd.commit');info=p.lstat()
   need(stat.S_ISREG(info.st_mode) and info.st_size==layer['size'],'rootfs lower identity differs')
   key=(info.st_dev,info.st_ino)
   if key not in rows:rows[key]={'path':str(p),'digest':layer['digest'],'bytes':info.st_size,'device':info.st_dev,'inode':info.st_ino,'templates':[]}
   rows[key]['templates'].append(tid)
 need(len(rows)==307 and sum(x['bytes'] for x in rows.values())==66793914368,'55-template lower closure differs')
 return list(rows.values())
def resident(row,evict=False):
 fd=os.open(row['path'],os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  st=os.fstat(fd);need((st.st_dev,st.st_ino,st.st_size)==(row['device'],row['inode'],row['bytes']),'lower changed during measurement')
  if evict:os.posix_fadvise(fd,0,0,os.POSIX_FADV_DONTNEED)
  size=st.st_size;page=os.sysconf('SC_PAGE_SIZE');addr=LIBC.mmap(None,size,0,1,fd,0)
  need(addr!=ctypes.c_void_p(-1).value,'mincore mmap failed')
  try:
   vector=(ctypes.c_ubyte*((size+page-1)//page))();need(LIBC.mincore(addr,size,vector)==0,'mincore failed')
   return sum(min(page,size-i*page) for i,value in enumerate(vector) if value&1)
  finally:LIBC.munmap(addr,size)
 finally:os.close(fd)
def rendezvous(host,label,stage,timeout,announce_only=False):
 # Small readiness records use the already authorized private relay; no trajectory or binary payload.
 credentials=Path('/root/agentenv-mn-sp3/relay-sp3-20261124/unified-credentials.json')
 st=credentials.lstat();need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077,'relay credential metadata differs')
 secret=json.loads(credentials.read_bytes());token=secret['resultToken'];need(token==secret['controlToken'],'single relay credential differs')
 node='node-m' if host=='agent1' else 'node-n';peer='node-n' if host=='agent1' else 'node-m'
 prefix='benchmark55-ready-v1/'+RUN+'/'
 opener=urllib.request.build_opener()
 server_clock=[None,None]
 def api(method,path,body=None):
  url='https://api.github.com/repos/LittleFish-15/AgentENV-relay-results/contents/'+path
  if method=='GET':url+='?ref=main'
  data=None if body is None else json.dumps(body).encode()
  req=urllib.request.Request(url,data=data,method=method,headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'aenv-benchmark55-relay','Content-Type':'application/json','Cache-Control':'no-cache'})
  try:
   with opener.open(req,timeout=30) as response:
    stamp=response.headers.get('Date');need(stamp is not None,'relay Date header absent')
    server_clock[:]=[email.utils.parsedate_to_datetime(stamp).timestamp()+float(response.headers.get('Age','0')),time.monotonic()]
    raw=response.read(65537);need(len(raw)<=65536,'relay response oversized');return response.status,json.loads(raw)
  except urllib.error.HTTPError as e:
   if e.code==404:return 404,None
   raise RuntimeError('relay readiness HTTP '+str(e.code)) from None
  except (OSError,urllib.error.URLError):raise RuntimeError('relay readiness HTTPS unavailable') from None
 row={'run':RUN,'node':node,'phase':label,'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'workerSha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'timeUnix':time.time()}
 path=prefix+node+'-'+label+'.json';code,_=api('GET',path);need(code==404,'readiness already exists; preserve')
 # PUT of distinct files may conflict on the shared branch; retry only conflict responses.
 payload={'message':'Record benchmark55 '+label+' '+node,'content':base64.b64encode(json.dumps(row).encode()).decode(),'branch':'main'}
 for attempt in range(3):
  try:code,_=api('PUT',path,payload);break
  except RuntimeError as e:
   if str(e) not in ('relay readiness HTTP 409','relay readiness HTTP 422') or attempt==2:raise
   time.sleep(2)
 need(code==201,'readiness publication failed')
 if announce_only:return
 def common_start():
  # Use the trusted relay HTTP clock to avoid depending on equal M/N wall clocks.
  path=prefix+'cohort-start.json'
  if node=='node-m':
   code,_=api('GET',path);need(code==404,'cohort start already exists; preserve')
   need(server_clock[0] is not None,'relay clock unavailable')
   begin=server_clock[0]+(time.monotonic()-server_clock[1])+60
   go={'run':RUN,'workerSha256':row['workerSha256'],'startAtRelayUnix':begin,'readyNodes':['node-m','node-n']}
   body={'message':'Schedule benchmark55 cohort start','content':base64.b64encode(json.dumps(go).encode()).decode(),'branch':'main'}
   code,_=api('PUT',path,body);need(code==201,'cohort start publication failed')
  deadline=time.monotonic()+900
  while True:
   code,value=api('GET',path)
   if code==200:break
   failed,_=api('GET',prefix+peer+'-failed.json');need(failed==404,'peer failed before scheduled start')
   need(time.monotonic()<deadline,'waiting for owner start deadline');time.sleep(2)
  go=json.loads(base64.b64decode(value['content']))
  need(go['run']==RUN and go['workerSha256']==row['workerSha256'] and go['readyNodes']==['node-m','node-n'],'cohort start differs')
  estimate=server_clock[0]+time.monotonic()-server_clock[1]
  remaining=go['startAtRelayUnix']-estimate
  need(5<=remaining<=90,'cohort start arrived too late; preserve cold state')
  local_deadline=time.monotonic()+remaining
  (stage/'cohort-start.json').write_text(json.dumps({**go,'relayUnixEstimate':estimate,'localUnix':time.time(),'localWaitSeconds':remaining}))
  while time.monotonic()<local_deadline:
   failed,_=api('GET',prefix+peer+'-failed.json');need(failed==404,'peer failed before scheduled start')
   time.sleep(max(0,min(2,local_deadline-time.monotonic())))
  print(json.dumps({'event':'COHORT_RESTORE_BEGIN','node':node,'run':RUN,'timeUnix':time.time(),'startAtRelayUnix':go['startAtRelayUnix']}),flush=True)
 deadline=time.monotonic()+timeout
 while time.monotonic()<deadline:
  failed,_=api('GET',prefix+peer+'-failed.json');need(failed==404,'peer benchmark reported failure')
  code,data=api('GET',prefix+peer+'-'+label+'.json')
  if code==200:
   remote=json.loads(base64.b64decode(data['content']));need(remote['run']==RUN and remote['node']==peer and remote['phase']==label and remote['workerSha256']==row['workerSha256'],'peer readiness differs')
   (stage/('peer-'+label+'.json')).write_text(json.dumps(remote))
   if label=='ready':common_start()
   return
  time.sleep(10)
 raise RuntimeError('peer benchmark readiness deadline: '+label)

WRAPPER_BEFORE_B64='IyEvdXNyL2Jpbi9weXRob24zIC1JCmltcG9ydCBvcyxzeXMKZnJvbSBwYXRobGliIGltcG9ydCBQYXRoCmlmIG9zLmdldGV1aWQoKSE9MDoKICAgIHJhaXNlIFN5c3RlbUV4aXQoJ1RoaXMgZGVwbG95bWVudCB1c2VzIHRoZSByb290IENMSS4gUnVuIGFlbnYgZnJvbSBhIHJvb3QgdGVybWluYWwuJykKYmFzZT1QYXRoKCcvaG9tZS9qd2svcm9vdC9zaGFyZWQtbG93ZXItODc0NDBiL3NlcnZlci1yNCcpCnBpZD1pbnQoKGJhc2UvJ3BpZCcpLnJlYWRfdGV4dCgpKQppZiBvcy5yZWFkbGluaygnL3Byb2MvJytzdHIocGlkKSsnL2V4ZScpIT0nL29wdC9hZW52LXNoYXJlZC1sb3dlci04NzQ0MGIvYmluL3NlcnZlcic6CiAgICByYWlzZSBTeXN0ZW1FeGl0KCdDdXJyZW50IFNlcnZlciBQSUQgaWRlbnRpdHkgZGlmZmVycy4nKQphcmdzPVBhdGgoJy9wcm9jJyxzdHIocGlkKSwnY21kbGluZScpLnJlYWRfYnl0ZXMoKS5zcGxpdChiJ1wwJykKaWYgc3RyKGJhc2UvJ2NvbmZpZy50b21sJykuZW5jb2RlKCkgbm90IGluIGFyZ3M6CiAgICByYWlzZSBTeXN0ZW1FeGl0KCdDdXJyZW50IFNlcnZlciBjb25maWd1cmF0aW9uIGRpZmZlcnMuJykKZW52PXtrOnYgZm9yIGssdiBpbiBvcy5lbnZpcm9uLml0ZW1zKCkgaWYgay5sb3dlcigpIG5vdCBpbiAoJ2h0dHBfcHJveHknLCdodHRwc19wcm94eScsJ2FsbF9wcm94eScsJ25vX3Byb3h5Jyl9CmVudi51cGRhdGUoWERHX0NPTkZJR19IT01FPScvaG9tZS9qd2svcm9vdC9hZW52LWNsaS04MDAwL2NvbmZpZycsTk9fUFJPWFk9JyonLG5vX3Byb3h5PScqJyxBRU5WX1VSTD0naHR0cDovLzEyNy4wLjAuMTo4MDAwJykKYXJndj1bJy91c3IvYmluL25zZW50ZXInLCctdCcsc3RyKHBpZCksJy1uJywnLS0nLCcvb3B0L2FlbnYtb3JpZ2luLWZpeC1iYzQwOGQvYmluL2FlbnYnXStzeXMuYXJndlsxOl0Kb3MuZXhlY3ZlKGFyZ3ZbMF0sYXJndixlbnYpCg=='
def repair_cli():
 path=Path('/usr/local/bin/aenv');info=path.lstat()
 need(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022,'CLI wrapper metadata differs')
 before=base64.b64decode(WRAPPER_BEFORE_B64);after=before.replace(b'/opt/aenv-shared-lower-87440b/bin/server',b'/opt/aenv-lease-admission-225ad5a/server')
 raw=path.read_bytes();need(raw in (before,after),'CLI wrapper changed beyond known Server identity pin; preserve')
 if raw==before:
  backup=Path('/home/jwk/root/benchmark55-provider-153/cli-wrapper-before-151')
  need(not backup.exists(),'wrapper backup exists; reconcile');backup.write_bytes(raw);backup.chmod(0o600)
  tmp=path.with_name('aenv.mn-151-new');need(not tmp.exists(),'unfinished wrapper update exists')
  with tmp.open('xb') as f:f.write(after);f.flush();os.fsync(f.fileno())
  tmp.chmod(0o755);os.replace(tmp,path)
 env=dict(os.environ);env.update(NO_PROXY='*',no_proxy='*')
 r=subprocess.run([str(path),'ls'],env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
 need(r.returncode==0,'updated CLI cannot reach new Server')
 print(json.dumps({'event':'CLI_SERVER_PIN_UPDATED','node':os.uname().nodename,'cliLsExit':0,'wrapperSha256':hashlib.sha256(after).hexdigest()}),flush=True)
def failure_evidence():
 key=(BASE/'api-key').read_text().strip();rows={}
 for name in ('server.log','root.log','sdk.log'):
  p=Path('/home/jwk/root/benchmark55-provider-153')/name
  if p.exists():
   with p.open('rb') as f:f.seek(max(0,p.stat().st_size-48000));raw=f.read(48000)
   rows[name]={'bytes':p.stat().st_size,'tail':raw.decode('utf-8','replace').replace(key,'[REDACTED_API_KEY]')}
 print(json.dumps({'event':'RESTORE_FAILURE_LOGS','node':os.uname().nodename,'logs':rows}),flush=True)

def main():
 import concurrent.futures,shlex,re,threading
 ap=argparse.ArgumentParser();ap.add_argument('--boot-id',required=True);ap.add_argument('--inside',action='store_true');a=ap.parse_args()
 need(os.geteuid()==0 and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==a.boot_id,'identity differs')
 host=os.uname().nodename.split('.')[0];need(host in ('agent1','agent2'),'hostname differs')
 stage=BASE.parent/'benchmark55-ub-formal-154';cli=Path('/opt/aenv-origin-fix-bc408d/bin/aenv')
 need(hashlib.sha256(cli.read_bytes()).hexdigest()=='4ca811b81cf3020666a516b144f4ae272dcac197d08666960673c225fc15c082','CLI differs')
 if not a.inside:
  repair_cli()
  need('rootfs_backing_mode = "ub_shared"' in (BASE/'config.toml').read_text(),'not UB mode')
  initial=json.loads(Path('/run/aenv-benchmark55-153/state/root.json').read_bytes())
  need(initial['run']=='5da33522f554462bb8179a9c8c910247' and initial['phase']=='serving' and not initial['pools'] and not initial['bindings'],'UB not empty cold; preserve')
  for proc in Path('/proc').iterdir():
   if not proc.name.isdecimal():continue
   try:exe=os.readlink(proc/'exe')
   except OSError:continue
   need(Path(exe).name!='firecracker' and not exe.startswith('/home/fje/'),'other active workload; coordinate measurement window')
  auth={'X-API-Key':(BASE/'api-key').read_text().strip()}
  inventory=json.loads(require(call('GET','/sandboxes',auth),(200,),'inventory'))
  need(isinstance(inventory,list) and not inventory,'existing sandbox; preserve')
  pid=int((BASE/'pid').read_text());need(os.readlink('/proc/'+str(pid)+'/exe')=='/opt/aenv-lease-admission-225ad5a/server','Server identity differs')
  input_path=Path('/home/jwk/agent/sp3-mn/benchmark55-replay-actions.json')
  input_raw=input_path.read_bytes()
  need(hashlib.sha256(input_raw).hexdigest()=='c21ba6a9a05db5cd3d6459e55c2b18fbd7f577f4320910e4e8392a09f4582e03','trajectory input bytes differ')
  stage.mkdir(mode=0o700);script=stage/'worker.py';script.write_bytes(Path(__file__).read_bytes())
  (stage/'benchmark55-replay-actions.private.json').write_bytes(input_raw)
  cfg=stage/'config/aenv';cfg.mkdir(parents=True,mode=0o700)
  (cfg/'credentials').write_text('url = "http://127.0.0.1:8000"\napi_key = '+json.dumps((BASE/'api-key').read_text().strip())+'\n');(cfg/'credentials').chmod(0o600)
  env=dict(os.environ);env.update(XDG_CONFIG_HOME=str(stage/'config'),NO_PROXY='localhost,127.0.0.1,169.254.0.0/16',no_proxy='localhost,127.0.0.1,169.254.0.0/16')
  r=subprocess.run(['/usr/bin/nsenter','-t',str(pid),'-n','--','/usr/bin/python3','-I','-B',str(script),'--boot-id',a.boot_id,'--inside'],env=env,timeout=10200)
  need(r.returncode==0,'real replay failed; scoped evidence retained');return
 barrier=threading.Barrier(55, timeout=900)
 endpoint_barrier=threading.Barrier(55, timeout=7200)
 sample_stop=threading.Event()
 abort_event=threading.Event()
 failure_lock=threading.Lock()
 failure_sent=[False]
 files=lower_files(host)
 for row in files:resident(row,evict=True)
 cold=[{**row,'residentBytes':resident(row)} for row in files]
 (stage/'cold-lowers.json').write_text(json.dumps(cold))
 need(sum(x['residentBytes'] for x in cold)==0,'rootfs lower cache not cold; preserve before any restore')
 def snapshot(label):
  root=json.loads(Path('/run/aenv-benchmark55-153/state/root.json').read_bytes())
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
    processes.append({'pid':int(proc.name),'exe':exe,'fdCount':len(list((proc/'fd').iterdir())),'threads':next((int(x.split(':',1)[1]) for x in (proc/'status').read_text().splitlines() if x.startswith('Threads:')),None),**values})
   except OSError:continue
  extra={'processes':processes}
  if label!='periodic':
   lower_rows=[{**row,'residentBytes':resident(row)} for row in files]
   extra.update(lowers=lower_rows,lowerResidentBytes=sum(x['residentBytes'] for x in lower_rows),lowerFileBytes=sum(x['bytes'] for x in lower_rows))
  directory=Path('/var/lib/aenv-ub-sdk/benchmark55-153/directory-5da33522f554462bb8179a9c8c910247.json')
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
 rendezvous(host,'ready',stage,900)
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
  guest_workdir=actions[name]['workdir'];need(guest_workdir.startswith('/') and '\0' not in guest_workdir,'invalid guest workdir')
  payload={'templateID':template,'timeout':7200,'autoPause':False,'secure':True,'allow_internet_access':False,'metadata':{'purpose':'benchmark55-ub-formal-154','node':host}}
  create_started=time.time()
  guest=json.loads(require(call('POST','/sandboxes',{**auth,'Content-Type':'application/json'},json.dumps(payload).encode(),300),(200,201),'create'))
  sid=guest['sandboxID'];began=time.time();create_finished=began;create_seconds=began-create_started;rows=[];deleted=False
  (work/'sandbox.json').write_text(json.dumps({'sandboxID':sid,'template':template,'createStarted':create_started,'createFinished':began,'createSeconds':began-create_started}))
  emit({'event':'REAL_REPLAY_STARTED','node':host,'trajectory':name,'sandboxId':sid,'timeUnix':began})
  try:
   barrier.wait()
   began=time.time()
   for index,item in enumerate(steps):
    need(not abort_event.is_set(),'cohort aborted after another sandbox failed')
    action=item.get('action','')
    if not action.strip():continue
    if action.strip().lower() in ('submit','finish','done'):break
    need(time.time()-began<6600,'replay deadline reached')
    delay=float(item.get('delay_time',0));need(0<=delay<3600,'invalid delay')
    marker='AENV_STEP_'+secrets.token_hex(12)
    inner='set +o pipefail; export PAGER=cat MANPAGER=cat GIT_PAGER=cat LESS=-FRX; cd '+shlex.quote(guest_workdir)+' || exit 125; '+action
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
   result={'trajectory':name,'template':template,'sandboxId':sid,'createStarted':create_started,'createFinished':create_finished,'createSeconds':create_seconds,'started':began,'finished':time.time(),'steps':len(rows),'nonzeroCommands':sum(x['commandExit']!=0 for x in rows),'commandTimeouts':sum(x['commandExit']==124 for x in rows),'rows':rows}
   (work/'result.json').write_text(json.dumps(result,indent=2))
   arrival=endpoint_barrier.wait()
   if arrival==0:
    rendezvous(host,'finished',stage,7200)
    (stage/'endpoint.json').write_text(json.dumps(snapshot('all_trajectories_finished_before_delete'),indent=2))
   endpoint_barrier.wait()
   return result
  finally:
   require(call('DELETE','/sandboxes/'+sid,auth,timeout=90),(200,204),'delete sandbox');emit({'event':'REAL_REPLAY_SANDBOX_DELETED','node':host,'sandboxId':sid})
 def coordinated(spec):
  try:return replay(spec)
  except BaseException:
   abort_event.set();barrier.abort();endpoint_barrier.abort()
   with failure_lock:
    if not failure_sent[0]:
     failure_sent[0]=True
     try:rendezvous(host,'failed',stage,0,True)
     except Exception:pass
   raise
 with concurrent.futures.ThreadPoolExecutor(max_workers=55) as pool:
  futures=[pool.submit(coordinated,s) for s in specs];errors=[]
  for f in concurrent.futures.as_completed(futures):
   try:results.append(f.result())
   except Exception as e:errors.append(type(e).__name__+': '+str(e));emit({'event':'REAL_REPLAY_FAILED','reason':type(e).__name__+': '+str(e)})
 sample_stop.set();sampler.join(timeout=10)
 summary={'run':RUN,'measurementDirectory':str(stage),'lowerUniqueFiles':len(files),'lowerFileBytes':sum(x['bytes'] for x in files),'status':'REAL_TRAJECTORIES_COMPLETED' if not errors else 'REAL_TRAJECTORIES_FAILED','node':host,'results':[{k:v for k,v in r.items() if k!='rows'} for r in results],'errors':errors}
 (stage/'after-delete.json').write_text(json.dumps(snapshot('after_delete'),indent=2))
 measures={}
 for label in ('baseline','endpoint','after-delete'):
  f=stage/(label+'.json')
  if f.exists():
   value=json.loads(f.read_bytes());processes=value.get('processes',[]);fc=[x for x in processes if Path(x['exe']).name=='firecracker']
   measures[label]={k:value[k] for k in ('timeUnix','memory','lowerResidentBytes','lowerFileBytes','providerPhase','bindings','directory') if k in value}
   measures[label]['processTotals']={k:sum(x.get(k,0) for x in processes) for k in ('Rss','Pss','Pss_Anon','Pss_File','Pss_Shmem')}
   measures[label]['firecrackerTotals']={k:sum(x.get(k,0) for x in fc) for k in ('Rss','Pss','Pss_Anon','Pss_File','Pss_Shmem')}
   measures[label]['firecrackerCount']=len(fc)
   measures[label]['poolBytes']=sum(x['bytes'] for x in value['pools'].values())
 summary['measurements']=measures
 endpoint_root=stage/'all_trajectories_finished_before_delete-root.json'
 if endpoint_root.exists():
  raw=endpoint_root.read_bytes();root=json.loads(raw);indices=sorted(root['bindings'])
  summary['bindingEvidence']={'rootSha256':hashlib.sha256(raw).hexdigest(),'totalBindings':len(indices),'sampleBoundUnitIndices':indices[:4096],'sampleWrittenUnitIndices':sorted(root.get('written',[]))[:4096],'indicesTruncated':len(indices)>4096}
  directory=stage/'all_trajectories_finished_before_delete-directory.json'
  if directory.exists():
   d=json.loads(directory.read_bytes());units=d['units']
   summary['bindingEvidence']['sampleCoordinatorUnits']=[units[str(i)]['unit'] for i in indices[:64] if str(i) in units]
 (stage/'summary.json').write_text(json.dumps(summary,indent=2));emit(summary);need(not errors,'real replay transport failed')
if __name__=='__main__':
 try:main()
 except Exception:
  if '--inside' in sys.argv:
   try:failure_evidence()
   except Exception:pass
  stage=BASE.parent/'benchmark55-ub-formal-154'
  if stage.exists():
   try:rendezvous(os.uname().nodename.split('.')[0],'failed',stage,0,True)
   except Exception:pass
  raise
