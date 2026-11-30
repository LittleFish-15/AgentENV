import argparse,json,os,stat
from pathlib import Path
def main():
 p=argparse.ArgumentParser();p.add_argument('--boot-id',required=True);a=p.parse_args()
 if os.geteuid()!=0 or Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=a.boot_id:raise RuntimeError('identity differs')
 rows=[]
 paths=['/dev/obmm_pmem','/sys/module/obmm/parameters/pmem_ro_enable','/sys/module/obmm/parameters/pmem_demand_write_enable','/home/jwk/root/shared-lower-87440b/device-root-r3.json','/var/lib/aenv-ub-sdk/shared-lower-87440b/device-sdk-r3.json']
 for base in ['/run/aenv-shared-87440b-r3','/var/lib/aenv-ub-sdk/shared-lower-87440b']:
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
  if Path(exe).name in ('agentenv-ub-provider','server','uvm-ublk-daemon','firecracker'):
   refs=[]
   try:
    for fd in (q/'fd').iterdir():
     try:target=os.readlink(fd)
     except OSError:continue
     if any(x in target for x in ('obmm','ublk','upper.data','upper.index','broker.sock')):refs.append(target)
   except OSError:pass
   processes.append({'pid':int(q.name),'exe':exe,'argv':cmd,'deviceReferences':refs[:200]})
 print(json.dumps({'status':'SHARED_LOWER_STARTUP_DIAGNOSTICS','files':rows,'processes':processes}))
if __name__=='__main__':main()


