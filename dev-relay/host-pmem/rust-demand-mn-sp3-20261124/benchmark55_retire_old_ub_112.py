"""Native retirement of the reconciled d768 run; local servers continue serving."""
import json,os,subprocess,time
from pathlib import Path
RUN='87440b003898e0d55e39c49bb459d768'
PROVIDER='/opt/aenv-origin-fix-bc408d/bin/agentenv-ub-provider'
CFG=Path('/home/jwk/root/shared-lower-87440b/device-root-r4.json')
POOLS={'01a22ab6-cd17-7533-9bd0-986d0d383575','01a22b2b-64e3-76a0-92a3-eb168969bdd8','01a22b3f-1d81-78a1-936b-6da82810e080','01a22b41-ce52-7e10-9c3f-8cbc9b6ea129'}
def need(v,m):
 if not v:raise RuntimeError(m)
def invoke(action):
 r=subprocess.run([PROVIDER,action,str(CFG)],capture_output=True,text=True,timeout=50)
 return r.returncode,r.stderr[-4000:]
def wait_action(action,allowed,seconds=600):
 end=time.monotonic()+seconds
 while True:
  code,error=invoke(action)
  if code==0:return
  need(any(x in error for x in allowed),'native '+action+' failed: '+error)
  need(time.monotonic()<end,'waiting for peer '+action+' timed out; retain journals: '+error)
  time.sleep(5)
def main():
 host=os.uname().nodename.split('.')[0];need(os.geteuid()==0 and host in ('agent1','agent2'),'identity differs')
 cfg=json.loads(CFG.read_bytes());root=Path(cfg['device']['stateDir'])/'root.json';state=json.loads(root.read_bytes())
 need(cfg['run']==state['run']==RUN and cfg['node']==host,'run/node differs')
 expected={'agent1':'01a22ab2-c69e-7351-83b9-154a27fe047c','agent2':'01a22ab2-d5d4-7d60-a15e-42869bcf7208'}
 need(state['volume']==expected[host] and set(state['pools'])==POOLS,'exact objects changed; preserve')
 servercfg=Path('/home/jwk/root/shared-lower-87440b/server-r4/config.toml')
 need('rootfs_backing_mode = "local"' in servercfg.read_text(),'server is not local; preserve consumers')
 need(Path('/sys/module/ublk_drv/parameters/ublks_max').read_text().strip()=='2048','capacity differs')
 out=Path('/home/jwk/root/benchmark55-retire-112');need(not out.exists(),'prior retirement evidence exists; reconcile')
 out.mkdir(mode=0o700);(out/'root-before.json').write_bytes(root.read_bytes())
 if host=='agent1':
  code,error=invoke('close');need(code==0,'native close failed: '+error)
  print(json.dumps({'event':'OLD_UB_ADMISSION_CLOSED','run':RUN}),flush=True)
 wait_action('drain',['close coordinator admission after stopping both nodes'],600)
 drained=json.loads(root.read_bytes());need(drained['run']==RUN and drained['phase']=='drained','drain journal differs')
 (out/'root-drained.json').write_bytes(root.read_bytes())
 print(json.dumps({'event':'OLD_UB_LOCAL_DRAINED','node':host,'run':RUN}),flush=True)
 if host=='agent1':
  wait_action('finish',['both nodes must drain before global release'],600)
  print(json.dumps({'event':'OLD_UB_OWNER_FINISHED','run':RUN}),flush=True)
 print(json.dumps({'status':'OLD_UB_NATIVE_RETIREMENT_COMPLETED','node':host,'localDrained':True,'ownerFinished':host=='agent1','localServerMode':'local','ublksMax':2048}),flush=True)
if __name__=='__main__':main()
