import os,json,subprocess,uuid
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b')
RUN='55c001202612014a008e10241201000100'
OUT=Path('/home/jwk/root/benchmark55-provider-100')
SDK=Path('/var/lib/aenv-ub-sdk/benchmark55-100')
def need(v,m):
    if not v:raise RuntimeError(m)
def main():
    host=os.uname().nodename.split('.')[0];need(os.geteuid()==0 and host in ('agent1','agent2'),'identity differs')
    need(not OUT.exists() and not SDK.exists(),'candidate directories exist; preserve')
    OUT.mkdir(mode=0o755);OUT.chmod(0o755);SDK.mkdir(mode=0o700);os.chown(SDK,1204,1205)
    sources=[BASE/'device-root-r4.json',Path('/var/lib/aenv-ub-sdk/shared-lower-87440b/device-sdk-r4.json')]
    proofs=[]
    for i,source in enumerate(sources):
        d=json.loads(source.read_bytes());d['run']=RUN;d['rootSocket']='/run/aenv-benchmark55-100/rootctl/root.sock';d['sdkSocket']=str(SDK/'sdk.sock')
        d['sdk']['stateDir']=str(SDK/'state');d['device']['stateDir']='/run/aenv-benchmark55-100/state';d['device']['brokerSocket']='/run/aenv-benchmark55-100/broker/broker.sock'
        if host=='agent1':d['device']['sourceRepository']='/home/jwk/root/benchmark55/snapshot-store/repository/managed-layers'
        else:d['device'].pop('sourceRepository',None)
        target=(SDK/'device-sdk.json') if i else (OUT/'device-root.json')
        target.write_text(json.dumps(d,indent=2));target.chmod(0o600)
        if i:os.chown(target,1204,1205)
        argv=['/opt/aenv-origin-fix-bc408d/bin/agentenv-ub-provider','validate',str(target)]
        if i:argv=['/usr/sbin/runuser','-u','jwk','--']+argv
        r=subprocess.run(argv,capture_output=True,text=True,timeout=30)
        proofs.append({'role':'sdk' if i else 'root','exit':r.returncode,'stdout':r.stdout[:3000],'stderr':r.stderr[:3000]})
    r=subprocess.run(['/usr/bin/ubsectl','check','memory'],capture_output=True,text=True,timeout=45)
    server=Path('/home/jwk/root/benchmark55-preparation-099/server-ub-candidate.toml')
    text=server.read_text().replace('/run/aenv-benchmark55-ub/root/broker.sock','/run/aenv-benchmark55-100/broker/broker.sock');server.write_text(text)
    print(json.dumps({'status':'BENCH55_FRESH_PROVIDER_CONFIGS_PREPARED','run':RUN,'node':host,'validation':proofs,'memoryCheck':{'exit':r.returncode,'stdout':r.stdout[:12000],'stderr':r.stderr[:2000]},'budgetBytes':4294967296,'budgetSizingPending':True,'measurementStarted':False}),flush=True)
    need(all(p['exit']==0 for p in proofs),'candidate validation failed')
if __name__=='__main__':main()
