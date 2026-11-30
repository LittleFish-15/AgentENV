import argparse,json,os,stat
from pathlib import Path
def main():
 p=argparse.ArgumentParser();p.add_argument('--boot-id',required=True);a=p.parse_args()
 if os.geteuid()!=0 or Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=a.boot_id:raise RuntimeError('identity differs')
 rows=[]
 paths=['/dev/obmm_pmem','/sys/module/obmm/parameters/pmem_ro_enable','/sys/module/obmm/parameters/pmem_demand_write_enable','/home/jwk/root/shared-lower-87440b/device-root.json','/var/lib/aenv-ub-sdk/shared-lower-87440b/device-sdk.json']
 for base in ['/run/aenv-shared-87440b','/var/lib/aenv-ub-sdk/shared-lower-87440b']:
  for parent,dirs,files in os.walk(base):
   if len(Path(parent).relative_to(base).parts)>2:dirs[:]=[];continue
   paths.append(parent);paths.extend(str(Path(parent,f)) for f in files)
 for name in paths:
  q=Path(name)
  try:s=q.lstat()
  except FileNotFoundError:rows.append({'path':name,'present':False});continue
  row={'path':name,'uid':s.st_uid,'gid':s.st_gid,'mode':oct(stat.S_IMODE(s.st_mode)),'bytes':s.st_size,'char':stat.S_ISCHR(s.st_mode)}
  if row['char']:row['rdev']=[os.major(s.st_rdev),os.minor(s.st_rdev)]
  if q.suffix=='.json' and stat.S_ISREG(s.st_mode) and s.st_size<131072:
   doc=json.loads(q.read_bytes())
   row['keys']=list(doc)
   row['identity']={k:doc.get(k) for k in ('run','node','phase','pools')}
   if 'device' in doc:row['device']=doc['device'];row['sdkStateDir']=doc['sdk']['stateDir'];row['sdkSocket']=doc['sdkSocket']
  rows.append(row)
 processes=[]
 for q in Path('/proc').iterdir():
  if not q.name.isdecimal():continue
  try:exe=os.readlink(q/'exe');cmd=(q/'cmdline').read_bytes().decode().split('\0')
  except OSError:continue
  if 'agentenv-ub-provider' in exe:processes.append({'pid':int(q.name),'exe':exe,'argv':cmd})
 print(json.dumps({'status':'SHARED_LOWER_STARTUP_DIAGNOSTICS','files':rows,'processes':processes}))
if __name__=='__main__':main()
