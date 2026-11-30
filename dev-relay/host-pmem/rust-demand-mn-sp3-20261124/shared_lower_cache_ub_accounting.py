import argparse,ctypes,json,os,stat
from pathlib import Path
def main():
 p=argparse.ArgumentParser();p.add_argument('--boot-id',required=True);a=p.parse_args()
 if os.geteuid()!=0 or Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=a.boot_id:raise RuntimeError('identity differs')
 host=os.uname().nodename.split('.')[0];repo=Path('/opt/aenv-datree-import-001/snapshot-store/repository') if host=='agent1' else Path('/home/jwk/agent/sp3-mn/aenv-tit-d01/h/snapshot-store/repository')
 libc=ctypes.CDLL(None,use_errno=True);libc.mmap.restype=ctypes.c_void_p;libc.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long];libc.mincore.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p];libc.munmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t]
 page=os.sysconf('SC_PAGE_SIZE');seen=set();total=resident=0
 for tid in ['01a21c5a-b2bf-7400-94a3-f860187d7df7','01a21c5c-0417-75b0-8471-71c24a0b55ee']:
  doc=json.loads((repo/'catalog/records'/(tid+'.json')).read_bytes())
  for item in doc['committed']['rootfs_layers']:
   row=item['Managed'];q=repo/'managed-layers'/(row['digest'].replace(':','_')+'.overlaybd.commit');st=q.stat();key=(st.st_dev,st.st_ino)
   if key in seen:continue
   seen.add(key)
   if not stat.S_ISREG(st.st_mode) or st.st_size!=row['size']:raise RuntimeError('lower differs')
   fd=os.open(q,os.O_RDONLY|os.O_NOFOLLOW)
   try:
    addr=libc.mmap(None,st.st_size,0,1,fd,0)
    if addr==ctypes.c_void_p(-1).value:raise OSError(ctypes.get_errno(),'mmap')
    try:
     vec=(ctypes.c_ubyte*((st.st_size+page-1)//page))()
     if libc.mincore(addr,st.st_size,vec):raise OSError(ctypes.get_errno(),'mincore')
     count=sum(bool(x&1) for x in vec);valid=sum(min(page,st.st_size-i*page) for i,x in enumerate(vec) if x&1)
    finally:libc.munmap(addr,st.st_size)
   finally:os.close(fd)
   total+=st.st_size;resident+=valid
   print(json.dumps({'lowerDigest':row['digest'],'bytes':st.st_size,'residentBytes':valid,'residentPages':count,'inode':st.st_ino}))
 root=json.loads(Path('/run/aenv-shared-87440b-r4/state/root.json').read_bytes());print(json.dumps({'bindings':root['bindings'],'written':root['written'],'pools':root['pools']}))
 directory=Path('/var/lib/aenv-ub-sdk/shared-lower-87440b/directory-87440b003898e0d55e39c49bb459d768.json')
 if directory.exists():
  doc=json.loads(directory.read_bytes());ready=[x['unit'] for x in doc['units'].values() if x['ready']]
  print(json.dumps({'readyUnits':len(ready),'readyLengthBytes':sum(x['length'] for x in ready),'poolAllocatedBytes':sum(x['descriptor']['bytes'] for x in doc['pools']),'faulted':doc['faulted'],'pendingCount':len(doc['pending'])}))
 print(json.dumps({'status':'LOWER_CACHE_UB_ACCOUNTING','node':host,'pageSize':page,'uniqueLowerFiles':len(seen),'lowerFileBytes':total,'lowerResidentBytes':resident,'meminfo':Path('/proc/meminfo').read_text()}))
if __name__=='__main__':main()