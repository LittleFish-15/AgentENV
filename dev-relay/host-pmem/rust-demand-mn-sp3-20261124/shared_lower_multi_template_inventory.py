import argparse,json,os
from pathlib import Path
def main():
 p=argparse.ArgumentParser();p.add_argument('--boot-id',required=True);a=p.parse_args()
 if os.geteuid()!=0 or Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=a.boot_id:raise RuntimeError('identity differs')
 stores=['/opt/aenv-datree-import-001/snapshot-store','/home/jwk/agent/sp3-mn/aenv-tit-d01/h/snapshot-store','/home/jwk/agent/sp3-mn/t0005-exp/v4/h/snapshot-store']
 for name in stores:
  root=Path(name);catalog=root/'repository/catalog/records'
  if not catalog.is_dir():continue
  for record in sorted(catalog.glob('*.json'))[:30]:
   if record.stat().st_size>262144:continue
   doc=json.loads(record.read_bytes());template=record.stem
   print(json.dumps({'store':name,'record':template,'recordKeys':list(doc),'metadata':{k:doc[k] for k in ('id','template_id','templateId','name','alias','snapshot_id','snapshotId','created_at') if k in doc}}))
   snapshot=root/'repository/snapshots'/template
   if snapshot.is_dir():
    for q in sorted(snapshot.rglob('*')):
     if not q.is_file() or q.is_symlink() or len(q.relative_to(snapshot).parts)>3:continue
     row={'snapshotFile':str(q),'bytes':q.stat().st_size}
     if q.name=='image.json' and q.stat().st_size<131072:
      data=json.loads(q.read_bytes());row['imageKeys']=list(data);row['lowers']=data.get('lowers')
     print(json.dumps(row))
 print(json.dumps({'status':'MULTI_TEMPLATE_INPUT_INVENTORY','node':os.uname().nodename}))
if __name__=='__main__':main()