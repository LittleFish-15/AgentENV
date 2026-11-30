import argparse,json,os,re
from pathlib import Path
def safe(text):return '\n'.join(x[:2000] for x in text.splitlines() if not re.search(r'(?i)token|password|authorization|api.key|private.key',x))
def main():
 p=argparse.ArgumentParser();p.add_argument('--boot-id',required=True);a=p.parse_args()
 if os.geteuid()!=0 or Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=a.boot_id:raise RuntimeError('identity differs')
 base=Path('/home/jwk/root/shared-lower-87440b');stage=base/'real-replay-054'
 for work in stage.iterdir():
  q=work/'result.json'
  if not q.is_file():continue
  doc=json.loads(q.read_bytes())
  for row in doc['rows']:
   if row['commandExit']==0:continue
   details={}
   for suffix in ('stdout','stderr'):
    log=work/('%03d.%s'%(row['index'],suffix))
    with log.open('rb') as f:f.seek(max(0,log.stat().st_size-5000));details[suffix]=safe(f.read(5000).decode('utf8','replace'))
   print(json.dumps({'trajectory':work.name,'step':row['index'],'commandExit':row['commandExit'],**details}))
 log=base/'launch-evidence-r4/root.log'
 with log.open('rb') as f:f.seek(max(0,log.stat().st_size-30000));raw=f.read(30000).decode('utf8','replace')
 print(json.dumps({'rootLogTail':safe(raw).splitlines()[-80:]}))
 root=json.loads(Path('/run/aenv-shared-87440b-r4/state/root.json').read_bytes())
 print(json.dumps({'rootState':root}))
 directory=Path('/var/lib/aenv-ub-sdk/shared-lower-87440b/directory-87440b003898e0d55e39c49bb459d768.json')
 if directory.exists():
  doc=json.loads(directory.read_bytes());print(json.dumps({'directorySummary':{k:doc.get(k) for k in ('run','pools','node_pools','pending','closed','faulted','released')},'unitCount':len(doc.get('units',{}))}))
 print(json.dumps({'status':'REAL_REPLAY_RESULT_AUDIT'}))
if __name__=='__main__':main()