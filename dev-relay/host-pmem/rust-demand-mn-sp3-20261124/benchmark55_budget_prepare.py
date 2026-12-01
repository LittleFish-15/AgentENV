import os,json,subprocess
from pathlib import Path
BUDGET=64*1024**3
RUN='d53fc66d7a6e56baa53ef33303e3caf6'
def main():
    if os.geteuid()!=0 or os.uname().nodename.split('.')[0] not in ('agent1','agent2'):raise RuntimeError('identity differs')
    results=[]
    for i,p in enumerate([Path('/home/jwk/root/benchmark55-provider-100/device-root.json'),Path('/var/lib/aenv-ub-sdk/benchmark55-100/device-sdk.json')]):
        d=json.loads(p.read_bytes())
        if d['run']!=RUN:raise RuntimeError('candidate run differs')
        d['sdk']['logicalBudgetBytes']=BUDGET;d['sdk']['coverageLimitBytes']=BUDGET;p.write_text(json.dumps(d,indent=2))
        argv=['/opt/aenv-origin-fix-bc408d/bin/agentenv-ub-provider','validate',str(p)]
        if i:argv=['/usr/sbin/runuser','-u','jwk','--']+argv
        r=subprocess.run(argv,capture_output=True,text=True,timeout=30);results.append({'role':'sdk' if i else 'root','exit':r.returncode,'stdout':r.stdout[:2000],'stderr':r.stderr[:2000]})
    params={str(p):p.read_text().strip() for p in Path('/sys/module/ublk_drv/parameters').glob('*') if p.is_file()}
    r=subprocess.run(['/opt/aenv-origin-fix-bc408d/bin/aenv','exec','--help'],capture_output=True,text=True,timeout=15)
    fds=[]
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():continue
        try:
            exe=os.readlink(proc/'exe')
            if exe!='/opt/aenv-shared-lower-87440b/bin/server':continue
            limits=(proc/'limits').read_text();fds.append({'pid':int(proc.name),'limits':[l for l in limits.splitlines() if any(x in l for x in ('open files','locked memory','processes'))]})
        except OSError:continue
    print(json.dumps({'status':'BENCH55_BUDGET_CONFIGURED','node':os.uname().nodename,'budgetBytes':BUDGET,'validation':results,'ublkParameters':params,'serverLimits':fds,'cliExecHelp':r.stdout[:6000],'measurementStarted':False}),flush=True)
    if any(x['exit'] for x in results):raise RuntimeError('budget candidate validation failed')
if __name__=='__main__':main()
