import json, os
from pathlib import Path

def main():
    result={'readOnly':True,'node':os.uname().nodename,'configs':[],'journals':[],'references':[]}
    configs=[Path('/home/jwk/root/shared-lower-87440b/device-root-r4.json'),Path('/var/lib/aenv-ub-sdk/shared-lower-87440b/device-sdk-r4.json')]
    roots=set()
    for path in configs:
        d=json.loads(path.read_bytes())
        result['configs'].append({'path':str(path),'run':d['run'],'deviceState':d['device']['stateDir'],'sdkState':d['sdk']['stateDir']})
        roots.update([Path(d['device']['stateDir']),Path(d['sdk']['stateDir'])])
    for root in roots:
        for p in sorted(root.glob('*.json')):
            if p.stat().st_size<=262144:
                result['journals'].append({'path':str(p),'value':json.loads(p.read_bytes())})
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():continue
        try:
            exe=os.readlink(proc/'exe')
            if Path(exe).name not in ('server','uvm-ublk-daemon','firecracker','agentenv-ub-provider'):continue
            refs=[]
            for fd in (proc/'fd').iterdir():
                try:target=os.readlink(fd)
                except OSError:continue
                if any(s in target for s in ('ublk','obmm','shm','upper.')):refs.append({'fd':fd.name,'target':target})
            result['references'].append({'pid':int(proc.name),'exe':exe,'refs':refs})
        except OSError:continue
    result['ublkMax']=Path('/sys/module/ublk_drv/parameters/ublks_max').read_text().strip()
    print(json.dumps(result),flush=True)

if __name__=='__main__':main()
