import json,os,subprocess
from pathlib import Path
RUN='87440b003898e0d55e39c49bb459d768'
def need(v,m):
 if not v:raise RuntimeError(m)
def main():
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent1','M identity differs')
 cfg=Path('/home/jwk/root/shared-lower-87440b/device-root-r4.json');c=json.loads(cfg.read_bytes())
 root=json.loads((Path(c['device']['stateDir'])/'root.json').read_bytes())
 need(c['run']==root['run']==RUN and root['phase']=='drained','old local drain not confirmed')
 r=subprocess.run(['/opt/aenv-origin-fix-bc408d/bin/agentenv-ub-provider','finish',str(cfg)],capture_output=True,text=True,timeout=90)
 need(r.returncode==0,'native owner finish failed; preserve: '+r.stderr[-4000:])
 directory=Path('/var/lib/aenv-ub-sdk/shared-lower-87440b')/('directory-'+RUN+'.json')
 d=json.loads(directory.read_bytes());need(d['run']==RUN and d['released'] is True and not d['faulted'],'global release journal differs')
 print(json.dumps({'status':'OLD_UB_GLOBAL_RELEASE_CONFIRMED','run':RUN,'released':d['released'],'drainedNodes':list(d['drained']),'ublksMax':Path('/sys/module/ublk_drv/parameters/ublks_max').read_text().strip()}),flush=True)
if __name__=='__main__':main()
