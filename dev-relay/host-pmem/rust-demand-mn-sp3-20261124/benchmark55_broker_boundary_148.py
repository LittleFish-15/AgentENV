import json,os,re
from pathlib import Path
def main():
 host=os.uname().nodename.split('.')[0];key=Path('/home/jwk/root/shared-lower-87440b/server-r4/api-key').read_text().strip()
 p=Path('/home/jwk/root/benchmark55-provider-145/root.log');raw=p.read_bytes();assert len(raw)<=512*1024
 text=raw.decode('utf-8','replace').replace(key,'[REDACTED]');lines=text.splitlines()
 interesting=[x for x in lines if not x.startswith('UB_SHARED_')]
 store=Path('/home/jwk/root/benchmark55' if host=='agent1' else '/home/jwk/root/benchmark55-import-093');cases=json.loads((store/'build-state.json').read_bytes())['cases'];counts=[]
 for name,entry in sorted(cases.items()):
  record=json.loads((store/'snapshot-store/repository/catalog/records'/(entry['build_id']+'.json')).read_bytes())
  counts.append({'case':name,'template':entry['build_id'],'rootfsLayers':len(record['committed']['rootfs_layers'])})
 print(json.dumps({'readOnly':True,'node':host,'rootLogBytes':len(raw),'rootLogOtherLines':interesting,'rootfsLayerReferences':sum(x['rootfsLayers'] for x in counts),'maxTemplateRootfsLayers':max(x['rootfsLayers'] for x in counts),'cases':counts}),flush=True)
if __name__=='__main__':main()
