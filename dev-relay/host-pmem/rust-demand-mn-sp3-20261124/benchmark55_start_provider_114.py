import hashlib,json,os,signal,stat,subprocess,time
from pathlib import Path
BIN='/opt/aenv-origin-fix-bc408d/bin/agentenv-ub-provider'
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
 oldcfg=json.loads(Path('/home/jwk/root/shared-lower-87440b/device-root-r4.json').read_bytes())
 oldroot=json.loads((Path(oldcfg['device']['stateDir'])/'root.json').read_bytes())
 need(oldroot['run']==OLD and oldroot['phase']=='drained','old local drain not confirmed')
 if host=='agent1':
  d=json.loads((Path('/var/lib/aenv-ub-sdk/shared-lower-87440b')/('directory-'+OLD+'.json')).read_bytes())
  need(d['released'] and not d['faulted'],'old global release not confirmed')
 else:
  d=json.loads((Path(oldcfg['sdk']['stateDir'])/'sdk.json').read_bytes());need(d['finalizeAcknowledged'],'old importer not finalized')
 roles=[]
 allowed={'/home/jwk/root/shared-lower-87440b/device-root-r4.json','/var/lib/aenv-ub-sdk/shared-lower-87440b/device-sdk-r4.json'}
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   exe=os.readlink(p/'exe');args=(p/'cmdline').read_bytes().split(b'\0')
   if Path(exe).name!='agentenv-ub-provider':continue
   need(exe==BIN and len(args)>=3 and args[2].decode() in allowed,'unexpected Provider process; preserve')
   roles.append((p,exe,args,(p/'stat').read_text().split(') ',1)[1].split()[19]))
  except FileNotFoundError:continue
 for p,exe,args,ticks in roles:
  if not (p/'exe').exists():continue
  need(os.readlink(p/'exe')==exe and (p/'cmdline').read_bytes().split(b'\0')==args and (p/'stat').read_text().split(') ',1)[1].split()[19]==ticks,'old process changed')
  os.kill(int(p.name),signal.SIGTERM)
  for _ in range(150):
   if not (p/'exe').exists():break
   time.sleep(.1)
  need(not (p/'exe').exists(),'old Provider did not exit')
 base=Path('/run/aenv-benchmark55-100');mkdir(base,0,1205,0o750)
 for p,uid,gid,mode in [(Path(cfg['rootSocket']).parent,0,1205,0o750),(Path(cfg['device']['brokerSocket']).parent,0,0,0o700),(Path(cfg['device']['stateDir']),0,0,0o700),(Path(cfg['sdk']['stateDir']),1204,1205,0o700)]:mkdir(p,uid,gid,mode)
 journal=Path(cfg['device']['stateDir'])/'root.json';need(not journal.exists(),'new generation already has journal; reconcile')
 for p in (Path(cfg['rootSocket']),Path(cfg['sdkSocket']),Path(cfg['device']['brokerSocket'])):need(not os.path.lexists(p),'new socket exists; preserve')
 logs=ROOT.parent/'launch-114';logs.mkdir(mode=0o700)
 env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','LC_ALL':'C'}
 def launch(label,args):
  with (logs/(label+'.log')).open('xb') as f:return subprocess.Popen(args,env=env,cwd='/',stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
 s=launch('sdk',['/usr/sbin/runuser','-u','jwk','--',BIN,'sdk',str(SDK)])
 for _ in range(100):
  need(s.poll() is None,'new SDK exited; inspect launch-114/sdk.log')
  if Path(cfg['sdkSocket']).exists():break
  time.sleep(.2)
 else:raise RuntimeError('new SDK socket missing')
 r=launch('root',[BIN,'root',str(ROOT)])
 for _ in range(600):
  need(s.poll() is None and r.poll() is None,'new Provider exited; inspect launch-114 logs')
  if journal.exists():
   d=json.loads(journal.read_bytes())
   if d.get('phase')=='serving':
    need(d['run']==NEW and stat.S_ISSOCK(Path(cfg['device']['brokerSocket']).stat().st_mode),'serving identity differs')
    print(json.dumps({'status':'BENCH55_PROVIDER_SERVING','node':host,'run':NEW,'rootPid':r.pid,'sdkLauncherPid':s.pid,'serverMode':'local','coldReadVerified':False}),flush=True);return
  time.sleep(.5)
 raise RuntimeError('new Provider startup timeout; preserve generation')
if __name__=='__main__':main()
