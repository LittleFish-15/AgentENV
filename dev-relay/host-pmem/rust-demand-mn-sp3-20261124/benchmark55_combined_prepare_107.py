import hashlib,json,os,subprocess
from pathlib import Path

def need(v,m):
    if not v:raise RuntimeError(m)

def main():
    host=os.uname().nodename.split('.')[0]
    need(os.geteuid()==0 and host in ('agent1','agent2'),'identity differs')
    out=Path('/home/jwk/root/benchmark55-combined-107')
    need(not out.exists(),'prior preparation exists; preserve')
    old=Path('/home/jwk/root/shared-lower-87440b/device-root-r4.json')
    cfg=json.loads(old.read_bytes())
    journal=json.loads((Path(cfg['device']['stateDir'])/'root.json').read_bytes())
    need(cfg['run']==journal['run']=='87440b003898e0d55e39c49bb459d768','old run differs')
    expected={'agent1':'01a22ab2-c69e-7351-83b9-154a27fe047c','agent2':'01a22ab2-d5d4-7d60-a15e-42869bcf7208'}
    need(journal['volume']==expected[host],'old volume differs')
    store=Path('/home/jwk/root/benchmark55' if host=='agent1' else '/home/jwk/root/benchmark55-import-093')
    cases=json.loads((store/'build-state.json').read_bytes())['cases']
    need(len(cases)==55 and len({r['build_id'] for r in cases.values()})==55,'55 template identities differ')
    provider='/opt/aenv-origin-fix-bc408d/bin/agentenv-ub-provider'
    checks=[]
    for p in [Path('/home/jwk/root/benchmark55-provider-100/device-root.json'),Path('/var/lib/aenv-ub-sdk/benchmark55-100/device-sdk.json')]:
        d=json.loads(p.read_bytes())
        need(d['run']=='d53fc66d7a6e56baa53ef33303e3caf6' and d['sdk']['logicalBudgetBytes']==64*1024**3,'new config identity/budget differs')
        cmd=[provider,'validate',str(p)]
        if p.name=='device-sdk.json':cmd=['/usr/sbin/runuser','-u','jwk','--']+cmd
        r=subprocess.run(cmd,capture_output=True,text=True,timeout=40)
        checks.append({'config':str(p),'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'exit':r.returncode,'stderr':r.stderr[-2000:]})
        need(r.returncode==0,'new config validation failed')
    help_result=subprocess.run([provider,'--help'],capture_output=True,text=True,timeout=15)
    need(help_result.returncode==0 and all(s in help_result.stdout for s in ('close','drain','finish')),'native lifecycle commands unavailable')
    param=Path('/sys/module/ublk_drv/parameters/ublks_max')
    out.mkdir(mode=0o700)
    plan={'status':'COMBINED_INPUTS_LOCKED_NOT_EXECUTED','node':host,'oldRun':cfg['run'],'oldVolume':journal['volume'],'oldPools':journal['pools'],'targetUblksMax':2048,'currentUblksMax':param.read_text().strip(),'parameterMode':oct(param.stat().st_mode & 0o777),'templateIDs':sorted(r['build_id'] for r in cases.values()),'validation':checks,'nativeLifecycleHelp':help_result.stdout,'formalExperimentStarted':False}
    (out/'inputs-locked.json').write_text(json.dumps(plan,indent=2))
    print(json.dumps(plan),flush=True)

if __name__=='__main__':main()
