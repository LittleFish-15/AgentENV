import os,json,subprocess,math
from pathlib import Path

def main():
    host=os.uname().nodename.split('.')[0]
    if os.geteuid()!=0 or host not in ('agent1','agent2'):raise RuntimeError('identity differs')
    store=Path('/home/jwk/root/benchmark55/snapshot-store') if host=='agent1' else Path('/home/jwk/root/benchmark55-import-093/snapshot-store')
    state=json.loads((store.parent/'build-state.json').read_bytes())['cases'];layers={}
    for entry in state.values():
        record=json.loads((store/'repository/catalog/records'/(entry['build_id']+'.json')).read_bytes())
        for row in record['committed']['rootfs_layers']:
            layer=row['Managed'];layers[layer['digest']]=layer['size']
    queries=[]
    for args in [['display','memory','-t','config'],['display','memory','-t','node_lend'],['display','memory','-t','node_borrow'],['display','memory','-t','numa_status'],['display','process-mem','-t','config']]:
        try:
            r=subprocess.run(['/usr/bin/ubsectl']+args,capture_output=True,text=True,timeout=30)
            queries.append({'argv':args,'exit':r.returncode,'stdout':r.stdout[:18000],'stderr':r.stderr[:2000]})
        except subprocess.TimeoutExpired:queries.append({'argv':args,'timeout':True})
    print(json.dumps({'status':'BENCH55_CAPACITY_INVENTORY','node':host,'rootfsUniqueLayers':len(layers),'rootfsFileBytes':sum(layers.values()),'rootfsAlignedUpperBytes':sum(((n+262143)//262144)*262144 for n in layers.values()),'queries':queries,'measurementStarted':False}),flush=True)
if __name__=='__main__':main()
