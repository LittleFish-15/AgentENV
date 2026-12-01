import argparse,base64,errno,fcntl,hashlib,http.client,json,os,pwd,resource,shutil,signal,socket,stat,struct,subprocess,tarfile,time,uuid
from pathlib import Path
NEW='5da33522f554462bb8179a9c8c910247'
OLD='c39d640d147e49ccb7f86b02c8e2b5f5'
BIN='/opt/aenv-lease-admission-225ad5a/agentenv-ub-provider'
SERVER='/opt/aenv-lease-admission-225ad5a/server'
DAEMON='/opt/aenv-lease-admission-225ad5a/uvm-ublk-daemon'
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
OUT=Path('/home/jwk/root/benchmark55-provider-153')
SDK=Path('/var/lib/aenv-ub-sdk/benchmark55-153')
RUNTIME=Path('/run/aenv-benchmark55-153')
VOLUMES={'agent1':'01a2309d-583e-7203-9734-0cd6b3866aff','agent2':'01a2309d-62cb-7222-ac55-282999749d21'}
def need(v,m):
 if not v:raise RuntimeError(m)
def mkdir(p,uid,gid,mode):
 need(not os.path.lexists(p),'new path already exists; preserve: '+str(p))
 p.mkdir(mode=mode);os.chown(p,uid,gid);p.chmod(mode)
def verify(path,digest):
 p=Path(path);i=p.lstat();need(stat.S_ISREG(i.st_mode) and i.st_uid==0 and not i.st_mode&0o022 and hashlib.sha256(p.read_bytes()).hexdigest()==digest,'binary identity differs: '+path)
def call(path,key=None):
 c=http.client.HTTPConnection('127.0.0.1',8000,timeout=15)
 try:
  c.request('GET',path,headers={'X-API-Key':key} if key else {});r=c.getresponse();raw=r.read(2*1024**2+1);need(len(raw)<=2*1024**2,'API response oversized');return r.status,raw
 finally:c.close()
PINS={'server':(84714320,'43255fd652a6a768dab09d29d6f1f597c2e55599eb809e95328b0dbd5cf47306'),'uvm-ublk-daemon':(25136672,'a75e81396f4639873ccd0d3508ee7152d35a3004531704a98e2e906b7d97652d'),'agentenv-ub-provider':(4237776,'58e2c2f509bb6550235c78709c64f3ab1028610867839684cc227af8d36c584a')}
STAGE=Path('/home/jwk/agent/sp3-mn/lease-admission-225ad5a-153')
REMOTE='/home/jwk/agent/sp3-mn/benchmark55-lease-admission-225ad5a-153.tar'
BUNDLE=STAGE/'benchmark55-lease-admission-225ad5a-153.tar'
PIN='SHA256:OWbB11cJjmHBjk27fV7+OP7/ksWj/AxB7g7iuh5bYzM'
UPGRADE=Path('/home/jwk/root/benchmark55-upgrade-153')
OLD_BIN='/opt/aenv-backpressure-fb77144/agentenv-ub-provider'
OLD_CFG=Path('/home/jwk/root/benchmark55-provider-150/device-root.json')
def digest(path):
 h=hashlib.sha256()
 with path.open('rb') as f:
  for block in iter(lambda:f.read(1024*1024),b''):h.update(block)
 return h.hexdigest()
def fingerprint(key):return 'SHA256:'+base64.b64encode(hashlib.sha256(base64.b64decode(key,validate=True)).digest()).decode().rstrip('=')
def bundle_transfer(host):
 if host=='agent1':
  mkdir(STAGE,0,1205,0o750)
  source=Path('/root/agentenv-sp3/shared-lower-build-015-h9592gm_/target/release')
  with tarfile.open(BUNDLE,'w',format=tarfile.USTAR_FORMAT) as tar:
   for name,(size,sha) in PINS.items():
    p=source/name;need(p.is_file() and not p.is_symlink() and p.stat().st_size==size and digest(p)==sha,'149 artifact changed: '+name)
    info=tarfile.TarInfo(name);info.size=size;info.mode=0o755;info.mtime=0
    with p.open('rb') as f:tar.addfile(info,f)
  os.chown(BUNDLE,0,1205);BUNDLE.chmod(0o640)
  known=Path('/home/jwk/.ssh/known_hosts');st=known.lstat();need(stat.S_ISREG(st.st_mode) and st.st_uid==1204 and st.st_gid==1205 and stat.S_IMODE(st.st_mode)==0o600,'known_hosts metadata differs')
  result=subprocess.run(['/usr/bin/ssh-keygen','-F','90.96.12.112','-f',str(known)],capture_output=True,text=True,check=True)
  keys=[x.split()[2] for x in result.stdout.splitlines() if len(x.split())>=3 and x.split()[1]=='ssh-ed25519'];need(PIN in [fingerprint(x) for x in keys],'N trusted fingerprint absent')
  scan=subprocess.run(['/usr/bin/ssh-keyscan','-T','12','-t','ed25519','90.96.12.112'],capture_output=True,text=True,check=True,timeout=20)
  keys=[x.split()[2] for x in scan.stdout.splitlines() if len(x.split())>=3 and x.split()[0]=='90.96.12.112' and x.split()[1]=='ssh-ed25519'];need(keys and {fingerprint(x) for x in keys}=={PIN},'N host key differs')
  with open('/dev/tty','r+b',buffering=0) as tty:
   tty.write(b'Trusted N host key matched. Enter jwk password for destination check and SCP when prompted.\n')
   result=subprocess.run(['/usr/sbin/runuser','-u','jwk','--','/usr/bin/ssh','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=15','jwk@90.96.12.112','test','!','-e',REMOTE],stdin=tty,stdout=tty,stderr=tty,timeout=120);need(result.returncode==0,'N target exists/unavailable; preserve')
   result=subprocess.run(['/usr/sbin/runuser','-u','jwk','--','/usr/bin/scp','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=15','--',str(BUNDLE),'jwk@90.96.12.112:'+REMOTE],stdin=tty,stdout=tty,stderr=tty,timeout=900);need(result.returncode==0,'SCP failed; preserve partial file')
  archive=BUNDLE;print(json.dumps({'event':'BACKPRESSURE_BUNDLE_TRANSFERRED','bytes':BUNDLE.stat().st_size,'sha256':digest(BUNDLE)}),flush=True)
 else:
  archive=Path(REMOTE);deadline=time.monotonic()+1200
  while not archive.exists():
   need(time.monotonic()<deadline,'waiting for M SCP deadline');time.sleep(2)
  # SCP is a streaming file transfer. Wait for its final fixed size, then verify all member hashes.
  expected=((sum(512+((size+511)//512)*512 for size,_ in PINS.values())+1024+10239)//10240)*10240
  while archive.stat().st_size<expected:
   need(time.monotonic()<deadline,'SCP incomplete; retain file');time.sleep(2)
  need(not archive.is_symlink() and archive.stat().st_size==expected,'bundle size/type differs')
 dest=Path('/opt/aenv-lease-admission-225ad5a')
 if not dest.exists():mkdir(dest,0,0,0o755)
 need(dest.is_dir() and not dest.is_symlink() and dest.stat().st_uid==0 and not dest.stat().st_mode&0o022,'installation directory differs')
 seen=set()
 with tarfile.open(archive,'r:') as tar:
  for member in tar:
   need(member.name in PINS and member.name not in seen and member.isfile() and member.size==PINS[member.name][0],'bundle member differs')
   seen.add(member.name);target=dest/member.name;size,sha=PINS[member.name]
   if target.exists():need(target.is_file() and not target.is_symlink() and target.stat().st_size==size and digest(target)==sha,'installed artifact differs');continue
   temp=dest/(member.name+'.next-153');need(not temp.exists(),'unfinished installation remains')
   stream=tar.extractfile(member)
   with temp.open('xb') as f:shutil.copyfileobj(stream,f,1024*1024)
   need(temp.stat().st_size==size and digest(temp)==sha,'SCP member digest differs');temp.chmod(0o755);os.replace(temp,target)
 need(seen==set(PINS),'bundle incomplete')
 print(json.dumps({'event':'BACKPRESSURE_ARTIFACTS_VERIFIED','node':host,'commit':'225ad5afca9e5c5595e05fc97ebc081a4e758647'}),flush=True)
def scoped_processes():
 rows=[]
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   exe=os.readlink(p/'exe');argv=(p/'cmdline').read_bytes().split(b'\0');ticks=(p/'stat').read_text().split(') ',1)[1].split()[19]
  except (FileNotFoundError,ProcessLookupError):continue
  if Path(exe).name in ('server','uvm-ublk-daemon','firecracker','agentenv-ub-provider'):rows.append((p,exe,argv,ticks))
 return rows
def stop_exact(row):
 p,exe,argv,ticks=row
 if not (p/'exe').exists():return
 need(os.readlink(p/'exe')==exe and (p/'cmdline').read_bytes().split(b'\0')==argv and (p/'stat').read_text().split(') ',1)[1].split()[19]==ticks,'process identity changed')
 os.kill(int(p.name),signal.SIGTERM)
 for _ in range(150):
  if not (p/'exe').exists():return
  time.sleep(.2)
 raise RuntimeError('scoped process did not stop; preserve')
def retire_and_stage(args):
 host=args.node;cfg=json.loads(OLD_CFG.read_bytes());rootpath=Path(cfg['device']['stateDir'])/'root.json';old=json.loads(rootpath.read_bytes())
 need(cfg['run']==old['run']==OLD and cfg['node']==host and cfg['device']['bootId']==args.boot_id,'old generation differs')
 key=(BASE/'api-key').read_text().strip();code,raw=call('/sandboxes',key);need(code==200 and json.loads(raw)==[],'active or unknown sandboxes; preserve')
 roles=scoped_processes()
 for p,exe,argv,ticks in roles:
  need(Path(exe).name!='firecracker','Guest still running; preserve')
  if Path(exe).name in ('server','uvm-ublk-daemon'):need(exe in ('/opt/aenv-backpressure-fb77144/server','/opt/aenv-backpressure-fb77144/uvm-ublk-daemon'),'foreign runtime; preserve')
  else:need(exe==OLD_BIN and (str(OLD_CFG).encode() in argv or b'/var/lib/aenv-ub-sdk/benchmark55-150/device-sdk.json' in argv),'foreign Provider; preserve')
 need(sum(Path(x[1]).name=='server' for x in roles)==1 and sum(Path(x[1]).name=='agentenv-ub-provider' for x in roles)==2,'old roles differ')
 bundle_transfer(host)
 mkdir(UPGRADE,0,0,0o700);(UPGRADE/'root-before.json').write_bytes(rootpath.read_bytes());(UPGRADE/'old-root-config.json').write_bytes(OLD_CFG.read_bytes())
 for row in sorted((x for x in roles if Path(x[1]).name in ('server','uvm-ublk-daemon')),key=lambda x:Path(x[1]).name!='server'):stop_exact(row)
 def invoke(action):
  r=subprocess.run([OLD_BIN,action,str(OLD_CFG)],capture_output=True,text=True,timeout=50)
  (UPGRADE/(action+'-last.log')).write_text(r.stdout+r.stderr)
  return r.returncode,r.stderr[-4000:]
 def wait_action(action,allowed,seconds):
  deadline=time.monotonic()+seconds
  while True:
   rc,err=invoke(action)
   if rc==0:return
   need(any(x in err for x in allowed),'native '+action+' failed: '+err)
   need(time.monotonic()<deadline,'peer '+action+' deadline; state retained: '+err);time.sleep(2)
 if host=='agent1':
  rc,err=invoke('close');need(rc==0,'close failed: '+err)
 wait_action('drain',['close coordinator admission after stopping both nodes','DAX descriptors are still leased'],600)
 drained=json.loads(rootpath.read_bytes());need(drained['run']==OLD and drained['phase']=='drained','old drain not confirmed');(UPGRADE/'root-drained.json').write_bytes(rootpath.read_bytes())
 print(json.dumps({'event':'OLD_RUN_DRAINED','node':host,'run':OLD}),flush=True)
 if host=='agent1':wait_action('finish',['both nodes must drain before global release'],600)
 for row in roles:
  if Path(row[1]).name=='agentenv-ub-provider':stop_exact(row)
 VOLUMES[host]=old['volume']
 print(json.dumps({'event':'OLD_RUN_PROVIDER_STOPPED','node':host,'ownerFinishConfirmed':host=='agent1'}),flush=True)

CLI_BEFORE_B64='IyEvdXNyL2Jpbi9weXRob24zIC1JCmltcG9ydCBvcyxzeXMKZnJvbSBwYXRobGliIGltcG9ydCBQYXRoCmlmIG9zLmdldGV1aWQoKSE9MDoKICAgIHJhaXNlIFN5c3RlbUV4aXQoJ1RoaXMgZGVwbG95bWVudCB1c2VzIHRoZSByb290IENMSS4gUnVuIGFlbnYgZnJvbSBhIHJvb3QgdGVybWluYWwuJykKYmFzZT1QYXRoKCcvaG9tZS9qd2svcm9vdC9zaGFyZWQtbG93ZXItODc0NDBiL3NlcnZlci1yNCcpCnBpZD1pbnQoKGJhc2UvJ3BpZCcpLnJlYWRfdGV4dCgpKQppZiBvcy5yZWFkbGluaygnL3Byb2MvJytzdHIocGlkKSsnL2V4ZScpIT0nL29wdC9hZW52LWJhY2twcmVzc3VyZS1mYjc3MTQ0L3NlcnZlcic6CiAgICByYWlzZSBTeXN0ZW1FeGl0KCdDdXJyZW50IFNlcnZlciBQSUQgaWRlbnRpdHkgZGlmZmVycy4nKQphcmdzPVBhdGgoJy9wcm9jJyxzdHIocGlkKSwnY21kbGluZScpLnJlYWRfYnl0ZXMoKS5zcGxpdChiJ1wwJykKaWYgc3RyKGJhc2UvJ2NvbmZpZy50b21sJykuZW5jb2RlKCkgbm90IGluIGFyZ3M6CiAgICByYWlzZSBTeXN0ZW1FeGl0KCdDdXJyZW50IFNlcnZlciBjb25maWd1cmF0aW9uIGRpZmZlcnMuJykKZW52PXtrOnYgZm9yIGssdiBpbiBvcy5lbnZpcm9uLml0ZW1zKCkgaWYgay5sb3dlcigpIG5vdCBpbiAoJ2h0dHBfcHJveHknLCdodHRwc19wcm94eScsJ2FsbF9wcm94eScsJ25vX3Byb3h5Jyl9CmVudi51cGRhdGUoWERHX0NPTkZJR19IT01FPScvaG9tZS9qd2svcm9vdC9hZW52LWNsaS04MDAwL2NvbmZpZycsTk9fUFJPWFk9JyonLG5vX3Byb3h5PScqJyxBRU5WX1VSTD0naHR0cDovLzEyNy4wLjAuMTo4MDAwJykKYXJndj1bJy91c3IvYmluL25zZW50ZXInLCctdCcsc3RyKHBpZCksJy1uJywnLS0nLCcvb3B0L2FlbnYtb3JpZ2luLWZpeC1iYzQwOGQvYmluL2FlbnYnXStzeXMuYXJndlsxOl0Kb3MuZXhlY3ZlKGFyZ3ZbMF0sYXJndixlbnYpCg=='
def update_cli():
 path=Path('/usr/local/bin/aenv');info=path.lstat();need(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022,'CLI wrapper metadata differs')
 before=base64.b64decode(CLI_BEFORE_B64);after=before.replace(b'/opt/aenv-backpressure-fb77144/server',b'/opt/aenv-lease-admission-225ad5a/server')
 raw=path.read_bytes();need(raw in (before,after),'CLI wrapper changed; preserve')
 if raw==before:
  backup=OUT/'cli-wrapper-before-153';need(not backup.exists(),'CLI backup exists');backup.write_bytes(raw);backup.chmod(0o600)
  temp=path.with_name('aenv.mn-153-new');need(not temp.exists(),'unfinished CLI update exists')
  with temp.open('xb') as f:f.write(after);f.flush();os.fsync(f.fileno())
  temp.chmod(0o755);os.replace(temp,path)

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--node',required=True);ap.add_argument('--boot-id',required=True);a=ap.parse_args()
 host=os.uname().nodename.split('.')[0];need(os.geteuid()==0 and host==a.node and host in VOLUMES,'identity differs')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==a.boot_id,'boot differs')
 need(Path('/sys/module/ublk_drv/parameters/ublks_max').read_text().strip()=='2048','ublk capacity differs')
 retire_and_stage(a)
 verify(BIN,'58e2c2f509bb6550235c78709c64f3ab1028610867839684cc227af8d36c584a')
 verify(SERVER,'43255fd652a6a768dab09d29d6f1f597c2e55599eb809e95328b0dbd5cf47306')
 verify(DAEMON,'a75e81396f4639873ccd0d3508ee7152d35a3004531704a98e2e906b7d97652d')
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:exe=os.readlink(p/'exe')
  except FileNotFoundError:continue
  need(Path(exe).name not in ('agentenv-ub-provider','server','uvm-ublk-daemon','firecracker'),'runtime already active; preserve: '+exe)
 with socket.socket() as probe:
  probe.settimeout(2);need(probe.connect_ex(('127.0.0.1',8000))!=0,'8000 already occupied')
 wire=bytearray(96);struct.pack_into('<II16s',wire,0,1,0,uuid.UUID(VOLUMES[host]).bytes)
 fd=os.open('/dev/obmm_pmem',os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
 try:
  try:fcntl.ioctl(fd,0xc060b801,wire,True)
  except OSError as e:need(e.errno==errno.ENOENT,'old volume query failed: '+str(e.errno))
  else:raise RuntimeError('old volume remains')
 finally:os.close(fd)
 root=json.loads(Path('/home/jwk/root/benchmark55-provider-150/device-root.json').read_bytes())
 sdk=json.loads(Path('/var/lib/aenv-ub-sdk/benchmark55-150/device-sdk.json').read_bytes())
 store=Path('/home/jwk/root/benchmark55' if host=='agent1' else '/home/jwk/root/benchmark55-import-093')
 expected={x['build_id'] for x in json.loads((store/'build-state.json').read_bytes())['cases'].values()};need(len(expected)==55,'55 template identities differ')
 for cfg in (root,sdk):
  need(cfg['run']==OLD and cfg['node']==host and cfg['device']['bootId']==a.boot_id,'previous config identity differs')
  need(cfg['device']['sharedBlocks'] and not cfg.get('manifest') and not cfg['device'].get('sourceImage'),'not shared raw lower config')
  need(cfg['sdk']['logicalBudgetBytes']==64*1024**3 and cfg['sdk']['uid']==1204 and cfg['sdk']['gid']==1205,'budget or SDK identity differs')
  need(os.readlink('/proc/'+str(cfg['device']['enginePid'])+'/exe')=='/usr/bin/ubse','UB engine changed')
  cfg['run']=NEW;cfg['rootSocket']=str(RUNTIME/'rootctl/root.sock');cfg['sdkSocket']=str(SDK/'sdk.sock')
  cfg['sdk']['stateDir']=str(SDK/'state');cfg['device']['stateDir']=str(RUNTIME/'state');cfg['device']['brokerSocket']=str(RUNTIME/'broker/broker.sock')
  if host=='agent1':need(cfg['device']['sourceRepository']==str(store/'snapshot-store/repository/managed-layers'),'source repository differs')
  else:need(not cfg['device'].get('sourceRepository'),'N unexpectedly has source repository')
 oldserver=(BASE/'config.toml').read_bytes();oldbroker=b'/run/aenv-benchmark55-150/broker/broker.sock'
 need(b'rootfs_backing_mode = "ub_shared"' in oldserver and oldserver.count(oldbroker)==1,'previous server config differs')
 candidate=oldserver.replace(oldbroker,str(RUNTIME/'broker/broker.sock').encode())
 for p in (OUT,SDK,RUNTIME):need(not os.path.lexists(p),'new generation already exists; preserve')
 mkdir(OUT,0,0,0o700);mkdir(SDK,1204,1205,0o700);mkdir(RUNTIME,0,1205,0o750)
 for p,uid,gid,mode in [(RUNTIME/'rootctl',0,1205,0o750),(RUNTIME/'broker',0,0,0o700),(RUNTIME/'state',0,0,0o700)]:mkdir(p,uid,gid,mode)
 rcfg=OUT/'device-root.json';scfg=SDK/'device-sdk.json'
 for p,cfg,uid,gid in ((rcfg,root,0,0),(scfg,sdk,1204,1205)):
  p.write_text(json.dumps(cfg,indent=2));os.chown(p,uid,gid);p.chmod(0o600)
  argv=[BIN,'validate',str(p)]
  if uid:argv=['/usr/sbin/runuser','-u','jwk','--']+argv
  r=subprocess.run(argv,capture_output=True,text=True,timeout=30);need(r.returncode==0,'validation failed: '+r.stderr[-3000:])
 need(not (SDK/'state').exists(),'SDK must create its own stateDir')
 (OUT/'server-before.toml').write_bytes(oldserver);(OUT/'server-candidate.toml').write_bytes(candidate)
 env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','LC_ALL':'C'}
 def launch(label,args,environment=env,**kw):
  def fd_budget():
   soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE);resource.setrlimit(resource.RLIMIT_NOFILE,(min(65536,hard),hard))
  kw['preexec_fn']=fd_budget
  with (OUT/(label+'.log')).open('xb') as f:p=subprocess.Popen(args,env=environment,cwd='/',stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,start_new_session=True,**kw)
  (OUT/(label+'.pid')).write_text(str(p.pid));return p
 def logs():
  return '\n'.join(label+': '+(OUT/(label+'.log')).read_text(errors='replace')[-2400:] for label in ('sdk','root') if (OUT/(label+'.log')).exists())
 sp=launch('sdk',['/usr/sbin/runuser','-u','jwk','--',BIN,'sdk',str(scfg)])
 for _ in range(100):
  need(sp.poll() is None,'SDK exited: '+logs())
  if Path(root['sdkSocket']).exists():break
  time.sleep(.2)
 else:raise RuntimeError('SDK socket unavailable: '+logs())
 rp=launch('root',[BIN,'root',str(rcfg)])
 journal=RUNTIME/'state/root.json'
 for _ in range(600):
  need(sp.poll() is None and rp.poll() is None,'Provider exited: '+logs())
  if journal.exists():
   d=json.loads(journal.read_bytes())
   if d.get('phase')=='serving':break
  time.sleep(.5)
 else:raise RuntimeError('Provider startup deadline: '+logs())
 need(d['run']==NEW and not d['pools'] and not d['bindings'],'new Provider is not cold/empty')
 need(stat.S_ISSOCK((RUNTIME/'broker/broker.sock').stat().st_mode),'broker missing')
 (BASE/'config.toml').write_bytes(candidate)
 key=(BASE/'api-key').read_text().strip()
 serverenv={**env,'API_ADDR':'127.0.0.1:8000','AENV_API_KEY':key,'AENV_UBLK_DAEMON_BINARY_PATH':DAEMON,'NO_PROXY':'*','no_proxy':'*','TMPDIR':'/run/aenv-shared-87440b-r4/firecracker','RUST_LOG':'info'}
 need(Path(serverenv['TMPDIR']).is_dir(),'runtime TMPDIR missing')
 srv=launch('server',[SERVER,'--config',str(BASE/'config.toml')],serverenv,extra_groups=[0,1205])
 health=None
 for _ in range(100):
  need(srv.poll() is None,'Server exited: '+(OUT/'server.log').read_text(errors='replace')[-5000:])
  try:
   health,_=call('/health')
   if health in (200,204):break
  except OSError:pass
  time.sleep(1)
 else:raise RuntimeError('Server health deadline')
 need(os.readlink('/proc/'+str(srv.pid)+'/ns/net')==os.readlink('/proc/1/ns/net'),'Server not host network')
 (BASE/'pid').write_text(str(srv.pid))
 code,data=call('/v2/templates',key);need(code==200,'catalog failed');templates=json.loads(data)
 need(len(templates)==55 and expected=={x['buildID'] for x in templates},'catalog IDs differ')
 code,data=call('/sandboxes',key);need(code==200 and json.loads(data)==[],'unexpected sandboxes')
 final=json.loads(journal.read_bytes());need(final['run']==NEW,'run differs after Server startup')
 update_cli()
 cli=subprocess.run(['/usr/local/bin/aenv','ls'],capture_output=True,env=serverenv,timeout=30)
 (OUT/'cli-ls-error.log').write_text(cli.stderr.decode('utf-8','replace').replace(key,'[REDACTED]'))
 need(cli.returncode==0,'new CLI failed; see retained cli-ls-error.log')
 print(json.dumps({'event':'CLI_LS_CHECK','node':host,'exitCode':cli.returncode}),flush=True)
 print(json.dumps({'event':'PROVIDER_LIMITS','node':host,'limits':[x for x in Path('/proc/'+str(rp.pid)+'/limits').read_text().splitlines() if 'open files' in x]}),flush=True)
 print(json.dumps({'status':'BENCH55_LEASE_ADMISSION_SERVICES_READY','node':host,'run':NEW,'rootPid':rp.pid,'sdkLauncherPid':sp.pid,'serverPid':srv.pid,'healthStatus':health,'catalogCount':len(templates),'verifiedTemplates':55,'rootConfig':str(rcfg),'sdkConfig':str(scfg),'rootState':str(journal),'mode':'ub_shared','budgetBytes':64*1024**3,'ublksMax':2048,'poolCount':len(final['pools']),'bindings':len(final['bindings']),'providerPhase':final['phase'],'formalMeasurementStarted':False}),flush=True)
if __name__=='__main__':main()
