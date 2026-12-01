import os,json,subprocess
from pathlib import Path
OLD='55c001202612014a008e10241201000100'
NEW='d53fc66d7a6e56baa53ef33303e3caf6'
def main():
    need=os.geteuid()==0 and os.uname().nodename.split('.')[0] in ('agent1','agent2')
    if not need:raise RuntimeError('identity differs')
    results=[]
    paths=[Path('/home/jwk/root/benchmark55-provider-100/device-root.json'),Path('/var/lib/aenv-ub-sdk/benchmark55-100/device-sdk.json')]
    for i,p in enumerate(paths):
        raw=p.read_bytes();d=json.loads(raw)
        if d['run'] not in (OLD,NEW):raise RuntimeError('candidate run changed')
        backup=p.with_suffix('.json.before-run-fix')
        if not backup.exists():
            backup.write_bytes(raw);backup.chmod(0o600)
            if i:os.chown(backup,1204,1205)
        d['run']=NEW;p.write_text(json.dumps(d,indent=2))
        argv=['/opt/aenv-origin-fix-bc408d/bin/agentenv-ub-provider','validate',str(p)]
        if i:argv=['/usr/sbin/runuser','-u','jwk','--']+argv
        r=subprocess.run(argv,capture_output=True,text=True,timeout=30);results.append({'role':'sdk' if i else 'root','exit':r.returncode,'stdout':r.stdout[:4000],'stderr':r.stderr[:4000]})
    r=subprocess.run(['/usr/bin/ubsectl','--help'],capture_output=True,text=True,timeout=15)
    print(json.dumps({'run':NEW,'node':os.uname().nodename,'validation':results,'ubsectlHelp':r.stdout[:12000],'measurementStarted':False}),flush=True)
    if any(x['exit'] for x in results):raise RuntimeError('candidate validation failed')
if __name__=='__main__':main()
