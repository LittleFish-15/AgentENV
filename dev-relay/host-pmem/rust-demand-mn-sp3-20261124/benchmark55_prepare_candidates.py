import os,json,subprocess,hashlib
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b')
OUT=Path('/home/jwk/root/benchmark55-preparation-099')
def need(v,m):
    if not v:raise RuntimeError(m)
def main():
    host=os.uname().nodename.split('.')[0];need(os.geteuid()==0 and host in ('agent1','agent2'),'identity differs')
    need(not OUT.exists(),'preparation directory exists; preserve')
    store=Path('/home/jwk/root/benchmark55/snapshot-store') if host=='agent1' else Path('/home/jwk/root/benchmark55-import-093/snapshot-store')
    cases=json.loads((store.parent/'build-state.json').read_bytes())['cases'];need(len(cases)==55,'55 templates missing')
    OUT.mkdir(mode=0o700)
    current=BASE/'server-r4/config.toml';original=current.read_text();need('rootfs_backing_mode = "local"' in original,'unexpected Server mode')
    candidate=original.replace('rootfs_backing_mode = "local"','rootfs_backing_mode = "ub_shared"')
    candidate=candidate.replace('[snapshot]','[snapshot]'+chr(10)+'shared_broker = "/run/aenv-benchmark55-ub/root/broker.sock"')
    (OUT/'server-local.toml').write_text(original);(OUT/'server-ub-candidate.toml').write_text(candidate)
    configs=[]
    for source in [BASE/'device-root-r4.json',Path('/var/lib/aenv-ub-sdk/shared-lower-87440b/device-sdk-r4.json')]:
        doc=json.loads(source.read_bytes());configs.append({'path':str(source),'run':doc['run'],'logicalBudgetBytes':doc['sdk']['logicalBudgetBytes'],'coverageLimitBytes':doc['sdk']['coverageLimitBytes'],'sourceRepository':doc['device'].get('sourceRepository')})
    journals={}
    for p in [Path('/run/aenv-shared-87440b-r4/state/root.json'),Path('/var/lib/aenv-ub-sdk/shared-lower-87440b/state-r4/journal.json')]:
        if p.is_file():
            d=json.loads(p.read_bytes());journals[str(p)]={'topKeys':list(d),'faulted':d.get('faulted'),'bindings':len(d.get('bindings',{})),'pools':len(d.get('pools',[]))}
    for name,entry in cases.items():
        ident=entry['build_id'];rec=json.loads((store/'repository/catalog/records'/(ident+'.json')).read_bytes());need(rec['resources']['cpu_count']==2 and rec['resources']['memory_mib']==4096,'resources differ')
    memory={l.split(':')[0]:l.split(':')[1].strip() for l in Path('/proc/meminfo').read_text().splitlines() if l.startswith(('MemTotal:','MemAvailable:','Cached:','Buffers:'))}
    r=subprocess.run(['/usr/bin/ubsectl','display','mem'],capture_output=True,text=True,timeout=30)
    print(json.dumps({'status':'BENCH55_CANDIDATE_CONFIGS_STAGED','node':host,'directory':str(OUT),'templates':55,'existingProviderConfigs':configs,'journals':journals,'memory':memory,'ubMemoryQuery':{'exit':r.returncode,'stdout':r.stdout[:12000],'stderr':r.stderr[:2000]},'measurementStarted':False}),flush=True)
if __name__=='__main__':main()
