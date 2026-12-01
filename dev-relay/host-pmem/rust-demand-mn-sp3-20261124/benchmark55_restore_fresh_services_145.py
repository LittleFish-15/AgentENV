import argparse,errno,fcntl,hashlib,http.client,json,os,socket,stat,struct,subprocess,time,uuid
from pathlib import Path
NEW='eeed483c756a45a88be78687c100ee08'
OLD='d53fc66d7a6e56baa53ef33303e3caf6'
BIN='/opt/aenv-provider-budget-12fd6ef/agentenv-ub-provider'
SERVER='/opt/aenv-shared-lower-87440b/bin/server'
DAEMON='/opt/aenv-shared-lower-87440b/bin/uvm-ublk-daemon'
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
OUT=Path('/home/jwk/root/benchmark55-provider-145')
SDK=Path('/var/lib/aenv-ub-sdk/benchmark55-145')
RUNTIME=Path('/run/aenv-benchmark55-145')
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
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--node',required=True);ap.add_argument('--boot-id',required=True);a=ap.parse_args()
 host=os.uname().nodename.split('.')[0];need(os.geteuid()==0 and host==a.node and host in VOLUMES,'identity differs')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==a.boot_id,'boot differs')
 need(Path('/sys/module/ublk_drv/parameters/ublks_max').read_text().strip()=='2048','ublk capacity differs')
 verify(BIN,'b79b479644dd0e7d6458d10b17a24c387411ae14403517e8f31d8e16c38eac3e')
 verify(SERVER,'a53f02b3c0af7385b518a15289182f66b23ec95da8ffa76cca3939fb2a9afe9c')
 verify(DAEMON,'f999382ff063db5b13c23e14f1b54d99de70e3982b1ece15493a1e0f7ae0aa1d')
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
 for p in Path('/sys/devices/obmm').glob('obmm_shmdev*'):
  need(b'aenv_01a230e8615b79218871a20d88185104' not in (p/'priv').read_bytes()[:512],'old physical mapping remains; preserve')
 if host=='agent1':
  receipt=json.loads(Path('/home/jwk/root/benchmark55-release-object-137/release-receipt.json').read_bytes())
  need(receipt['after']['status']=='absent' and receipt['sdk']['object']=='aenv_01a230e8615b79218871a20d88185104','old release receipt differs')
 root=json.loads(Path('/home/jwk/root/benchmark55-provider-100/device-root.json').read_bytes())
 sdk=json.loads(Path('/var/lib/aenv-ub-sdk/benchmark55-100/device-sdk.json').read_bytes())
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
 oldserver=(BASE/'config.toml').read_bytes();oldbroker=b'/run/aenv-benchmark55-100/broker/broker.sock'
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
 print(json.dumps({'status':'BENCH55_NEW_RUN_UB_SERVICES_READY','node':host,'run':NEW,'rootPid':rp.pid,'sdkLauncherPid':sp.pid,'serverPid':srv.pid,'healthStatus':health,'catalogCount':len(templates),'verifiedTemplates':55,'rootConfig':str(rcfg),'sdkConfig':str(scfg),'rootState':str(journal),'mode':'ub_shared','budgetBytes':64*1024**3,'ublksMax':2048,'poolCount':len(final['pools']),'bindings':len(final['bindings']),'providerPhase':final['phase'],'formalMeasurementStarted':False}),flush=True)
if __name__=='__main__':main()
