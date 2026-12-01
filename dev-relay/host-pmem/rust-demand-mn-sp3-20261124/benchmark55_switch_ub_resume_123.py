import hashlib,http.client,json,os,signal,subprocess,time
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4');CFG=BASE/'config.toml'
SERVER='/opt/aenv-shared-lower-87440b/bin/server';DAEMON='/opt/aenv-shared-lower-87440b/bin/uvm-ublk-daemon'
OUT=Path('/home/jwk/root/benchmark55-switch-ub-123')
def need(v,m):
 if not v:raise RuntimeError(m)
def call(path,key=None):
 c=http.client.HTTPConnection('127.0.0.1',8000,timeout=15)
 try:
  c.request('GET',path,headers={'X-API-Key':key} if key else {});r=c.getresponse();return r.status,r.read(2*1024**2)
 finally:c.close()
def main():
 host=os.uname().nodename.split('.')[0];need(os.geteuid()==0 and host in ('agent1','agent2'),'identity differs')
 root=json.loads(Path('/run/aenv-benchmark55-100/state/root.json').read_bytes())
 need(root['run']=='d53fc66d7a6e56baa53ef33303e3caf6' and root['phase']=='serving','new Provider not serving')
 need(Path('/sys/module/ublk_drv/parameters/ublks_max').read_text().strip()=='2048','ublk capacity differs')
 raw=CFG.read_bytes();need(b'rootfs_backing_mode = "local"' in raw,'current mode differs')
 candidate=Path('/home/jwk/root/benchmark55-preparation-099/server-ub-candidate.toml').read_bytes()
 need(candidate==raw.replace(b'rootfs_backing_mode = "local"',b'rootfs_backing_mode = "ub_shared"').replace(b'[snapshot]\n',b'[snapshot]\nshared_broker = "/run/aenv-benchmark55-100/broker/broker.sock"\n'),'candidate differs beyond expected shared backing fields')
 store=Path('/home/jwk/root/benchmark55' if host=='agent1' else '/home/jwk/root/benchmark55-import-093')
 cases=json.loads((store/'build-state.json').read_bytes())['cases'];expected={x['build_id'] for x in cases.values()};need(len(expected)==55,'template identities differ')
 key=(BASE/'api-key').read_text().strip();server_absent=False
 try:code,data=call('/sandboxes',key)
 except ConnectionRefusedError:server_absent=True
 if not server_absent:
  need(code==200,'sandbox inventory unavailable')
  rows=json.loads(data);need(isinstance(rows,list) and not rows,'this server has active sandboxes; preserve')
 roles=[]
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   exe=os.readlink(p/'exe');argv=(p/'cmdline').read_bytes().split(b'\0')
   if Path(exe).name=='firecracker':
    need(not any(b'/run/aenv-shared-87440b-r4/' in x for x in argv),'scoped sandbox still active; preserve')
   if exe not in (SERVER,DAEMON) or str(CFG).encode() not in argv:continue
   roles.append((p,exe,argv,(p/'stat').read_text().split(') ',1)[1].split()[19]))
  except FileNotFoundError:continue
 need((not roles) if server_absent else sum(e==SERVER for _,e,_,_ in roles)==1,'scoped runtime inconsistent with API; preserve')
 need(not OUT.exists(),'prior switch exists; reconcile');OUT.mkdir(mode=0o700);(OUT/'local-config.toml').write_bytes(raw)
 for p,exe,argv,ticks in sorted(roles,key=lambda x:x[1]!=SERVER):
  if not (p/'exe').exists():continue
  need(os.readlink(p/'exe')==exe and (p/'cmdline').read_bytes().split(b'\0')==argv and (p/'stat').read_text().split(') ',1)[1].split()[19]==ticks,'scoped process changed')
  os.kill(int(p.name),signal.SIGTERM)
  for _ in range(150):
   if not (p/'exe').exists():break
   time.sleep(.2)
  need(not (p/'exe').exists(),'scoped runtime did not stop')
 CFG.write_bytes(candidate)
 env={k:v for k,v in os.environ.items() if k.lower() not in ('http_proxy','https_proxy','all_proxy','no_proxy')}
 env.update(API_ADDR='127.0.0.1:8000',AENV_API_KEY=key,AENV_UBLK_DAEMON_BINARY_PATH=DAEMON,NO_PROXY='*',no_proxy='*',TMPDIR='/run/aenv-shared-87440b-r4/firecracker',RUST_LOG='info')
 with (OUT/'server.log').open('xb') as log:child=subprocess.Popen([SERVER,'--config',str(CFG)],env=env,extra_groups=[0,1205],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
 for _ in range(100):
  need(child.poll() is None,'UB server exited: '+(OUT/'server.log').read_text()[-6000:])
  try:
   code,_=call('/health')
   if code in (200,204):break
  except OSError:pass
  time.sleep(1)
 else:raise RuntimeError('UB server health timeout; preserve scoped evidence')
 need(os.readlink('/proc/'+str(child.pid)+'/ns/net')==os.readlink('/proc/1/ns/net'),'not host network')
 (BASE/'pid').write_text(str(child.pid));code,data=call('/v2/templates',key);need(code==200,'template API failed')
 templates=json.loads(data);need(expected<={x['buildID'] for x in templates},'55 templates missing')
 print(json.dumps({'status':'BENCH55_UB_SHARED_SERVER_READY','node':host,'pid':child.pid,'healthStatus':code,'mode':'ub_shared','catalogCount':len(templates),'verifiedTemplates':55,'coldReadVerified':False}),flush=True)
if __name__=='__main__':main()
