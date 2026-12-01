import hashlib,http.client,json,os,time
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
def need(v,m):
 if not v:raise RuntimeError(m)
def main():
 host=os.uname().nodename.split('.')[0];need(os.geteuid()==0 and host in ('agent1','agent2'),'identity differs')
 out=Path('/home/jwk/root/benchmark55-measurement-124');need(not out.exists(),'prior admission exists; preserve');out.mkdir(mode=0o700)
 cfg=(BASE/'config.toml').read_text();need('rootfs_backing_mode = "ub_shared"' in cfg,'server mode differs')
 key=(BASE/'api-key').read_text().strip()
 def call(path):
  c=http.client.HTTPConnection('127.0.0.1',8000,timeout=15)
  try:
   c.request('GET',path,headers={'X-API-Key':key});r=c.getresponse();data=r.read(2*1024**2);return r.status,data
  finally:c.close()
 health,_=call('/health');need(health in (200,204),'health failed')
 code,data=call('/v2/templates');need(code==200,'templates unavailable');templates=json.loads(data)
 store=Path('/home/jwk/root/benchmark55' if host=='agent1' else '/home/jwk/root/benchmark55-import-093')
 cases=json.loads((store/'build-state.json').read_bytes())['cases'];need(len(cases)==55 and {v['build_id'] for v in cases.values()}<={r['buildID'] for r in templates},'template identities differ')
 code,data=call('/sandboxes');need(code==200,'sandbox inventory unavailable');guests=json.loads(data);need(isinstance(guests,list) and not guests,'existing sandboxes; preserve')
 journal=json.loads(Path('/run/aenv-benchmark55-100/state/root.json').read_bytes());need(journal['run']=='d53fc66d7a6e56baa53ef33303e3caf6','provider run differs')
 trajectory=Path('/home/jwk/agent/sp3-mn/benchmark55-replay-actions.json');input_state={'path':str(trajectory),'present':trajectory.exists()}
 if trajectory.exists():
  need(trajectory.is_file() and not trajectory.is_symlink(),'trajectory type differs');raw=trajectory.read_bytes();digest=hashlib.sha256(raw).hexdigest()
  need(digest=='c21ba6a9a05db5cd3d6459e55c2b18fbd7f577f4320910e4e8392a09f4582e03','trajectory digest differs')
  actions=json.loads(raw);need(set(actions)==set(cases),'trajectory/template names differ');input_state.update(sha256=digest,cases=len(actions),actions=sum(len(v['trajectory']) for v in actions.values()))
 procs=[]
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   exe=os.readlink(p/'exe')
   if Path(exe).name in ('server','uvm-ublk-daemon','firecracker'):procs.append({'pid':int(p.name),'exe':exe})
  except OSError:continue
 result={'status':'BENCH55_MEASUREMENT_ADMISSION_RECORDED','node':host,'time':time.time(),'healthStatus':health,'mode':'ub_shared','templates':55,'sandboxes':0,'trajectoryInput':input_state,'providerPhase':journal['phase'],'pools':list(journal['pools']),'bindingsCount':len(journal['bindings']),'processes':procs,'ublksMax':Path('/sys/module/ublk_drv/parameters/ublks_max').read_text().strip(),'measurementStarted':False}
 (out/'admission.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
if __name__=='__main__':main()
