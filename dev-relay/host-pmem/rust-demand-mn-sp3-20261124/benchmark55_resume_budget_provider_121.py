import hashlib,json,os,signal,stat,subprocess,time,shutil,socket
from pathlib import Path
BIN='/opt/aenv-provider-budget-12fd6ef/agentenv-ub-provider'
OLD='87440b003898e0d55e39c49bb459d768';NEW='d53fc66d7a6e56baa53ef33303e3caf6'
ROOT=Path('/home/jwk/root/benchmark55-provider-100/device-root.json');SDK=Path('/var/lib/aenv-ub-sdk/benchmark55-100/device-sdk.json')
def need(x,m):
 if not x:raise RuntimeError(m)
def mkdir(p,uid,gid,mode):
 if not p.exists():p.mkdir(mode=mode)
 need(not p.is_symlink() and p.is_dir(),'unexpected directory: '+str(p))
 os.chown(p,uid,gid);p.chmod(mode)
def main():
 host=os.uname().nodename.split('.')[0];need(os.geteuid()==0 and host in ('agent1','agent2'),'identity differs')
 cfg=json.loads(ROOT.read_bytes());sdk=json.loads(SDK.read_bytes())
 need(cfg['run']==sdk['run']==NEW and cfg['node']==host and cfg['device']['sharedBlocks'],'candidate identity differs')
 need(cfg['sdk']['logicalBudgetBytes']==64*1024**3,'budget differs')
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:exe=os.readlink(p/'exe')
  except OSError:continue
  need(Path(exe).name!='agentenv-ub-provider','Provider already running; preserve')
 for state in (Path(cfg['device']['stateDir']),Path(cfg['sdk']['stateDir'])):
  need(not list(state.glob('*.json')),'failed generation has resource journal; reconcile')
 source=Path('/home/jwk/agent/sp3-mn/provider-budget-118/agentenv-ub-provider' if host=='agent1' else '/home/jwk/agent/sp3-mn/agentenv-ub-provider-12fd6ef-118')
 digest='b79b479644dd0e7d6458d10b17a24c387411ae14403517e8f31d8e16c38eac3e'
 need(source.is_file() and not source.is_symlink() and hashlib.sha256(source.read_bytes()).hexdigest()==digest,'transferred binary differs')
 destination=Path(BIN)
 need(destination.parent.is_dir() and not destination.parent.is_symlink() and destination.parent.stat().st_uid==0,'installation directory differs')
 need(destination.is_file() and not destination.is_symlink() and destination.stat().st_uid==0,'installation binary differs')
 need(hashlib.sha256(destination.read_bytes()).hexdigest()==digest,'installed binary changed')
 destination.parent.chmod(0o755);destination.chmod(0o755)
 need(hashlib.sha256(destination.read_bytes()).hexdigest()==digest,'installed binary differs')
 oldlog=ROOT.parent/'launch-120/sdk.log'
 need('create fresh SDK state directory (existing state is preserved)' in oldlog.read_text() and 'File exists (os error 17)' in oldlog.read_text(),'previous failure changed')
 sock=Path(cfg['sdkSocket'])
 if os.path.lexists(sock):
  need(stat.S_ISSOCK(sock.lstat().st_mode),'unexpected failed socket type')
  with socket.socket(socket.AF_UNIX) as probe:
   probe.settimeout(2)
   try:probe.connect(str(sock))
   except ConnectionRefusedError:pass
   else:raise RuntimeError('SDK socket still live; preserve')
  sock.unlink()
 for c in (ROOT,SDK):
  argv=[BIN,'validate',str(c)]
  if c==SDK:argv=['/usr/sbin/runuser','-u','jwk','--']+argv
  check=subprocess.run(argv,capture_output=True,text=True,timeout=30)
  need(check.returncode==0,'new runtime budget validation failed: '+check.stderr[-2000:])
 base=Path('/run/aenv-benchmark55-100');mkdir(base,0,1205,0o750)
 for p,uid,gid,mode in [(Path(cfg['rootSocket']).parent,0,1205,0o750),(Path(cfg['device']['brokerSocket']).parent,0,0,0o700),(Path(cfg['device']['stateDir']),0,0,0o700)]:mkdir(p,uid,gid,mode)
 sdkstate=Path(cfg['sdk']['stateDir'])
 if sdkstate.exists():
  need(sdkstate.is_dir() and not sdkstate.is_symlink() and sdkstate.stat().st_uid==1204 and not list(sdkstate.iterdir()),'SDK state not empty; preserve')
  sdkstate.rmdir()
 journal=Path(cfg['device']['stateDir'])/'root.json';need(not journal.exists(),'new generation already has journal; reconcile')
 for p in (Path(cfg['rootSocket']),Path(cfg['sdkSocket']),Path(cfg['device']['brokerSocket'])):need(not os.path.lexists(p),'new socket exists; preserve')
 logs=ROOT.parent/'launch-121';logs.mkdir(mode=0o700)
 env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','LC_ALL':'C'}
 def launch(label,args):
  with (logs/(label+'.log')).open('xb') as f:return subprocess.Popen(args,env=env,cwd='/',stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
 s=launch('sdk',['/usr/sbin/runuser','-u','jwk','--',BIN,'sdk',str(SDK)])
 for _ in range(100):
  need(s.poll() is None,'new SDK exited: '+(logs/'sdk.log').read_text()[-4000:])
  if Path(cfg['sdkSocket']).exists():break
  time.sleep(.2)
 else:raise RuntimeError('new SDK socket missing')
 r=launch('root',[BIN,'root',str(ROOT)])
 for _ in range(600):
  need(s.poll() is None and r.poll() is None,'new Provider exited: '+(logs/'sdk.log').read_text()[-3000:]+(logs/'root.log').read_text()[-3000:])
  if journal.exists():
   d=json.loads(journal.read_bytes())
   if d.get('phase')=='serving':
    need(d['run']==NEW and stat.S_ISSOCK(Path(cfg['device']['brokerSocket']).stat().st_mode),'serving identity differs')
    print(json.dumps({'status':'BENCH55_PROVIDER_SERVING','node':host,'run':NEW,'rootPid':r.pid,'sdkLauncherPid':s.pid,'serverMode':'local','coldReadVerified':False}),flush=True);return
  time.sleep(.5)
 raise RuntimeError('new Provider startup timeout; preserve generation')
if __name__=='__main__':main()
