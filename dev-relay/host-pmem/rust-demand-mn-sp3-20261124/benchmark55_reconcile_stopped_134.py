import json,os,subprocess,fcntl,struct,uuid,errno
from pathlib import Path
def main():
 out={'readOnly':True,'node':os.uname().nodename,'processes':[],'journals':[]}
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   exe=os.readlink(p/'exe')
   if Path(exe).name in ('server','uvm-ublk-daemon','agentenv-ub-provider','firecracker'):
    out['processes'].append({'pid':int(p.name),'exe':exe,'args':(p/'cmdline').read_bytes().replace(b'\0',b' ').decode(errors='replace')})
  except OSError:continue
 for base in ('/run/aenv-benchmark55-100/state','/var/lib/aenv-ub-sdk/benchmark55-100/state','/var/lib/aenv-ub-sdk/benchmark55-100'):
  for p in Path(base).glob('*.json'):
   if 'device-sdk' in p.name or p.stat().st_size>262144:continue
   d=json.loads(p.read_bytes());out['journals'].append({'path':str(p),'value':d})
 root=next(x['value'] for x in out['journals'] if x['path'].endswith('/state/root.json'))
 ident=uuid.UUID(root['volume']);layout=struct.Struct('<II16sIIII7Q');wire=bytearray(layout.size);struct.pack_into('<II16s',wire,0,1,0,ident.bytes)
 fd=os.open('/dev/obmm_pmem',os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
 try:
  try:
   fcntl.ioctl(fd,0xc060b801,wire,True);values=layout.unpack(wire)
   if values[2]!=ident.bytes:raise RuntimeError('query identity differs')
   out['volumeQuery']={'uuid':str(ident),'status':'present','id':values[3],'state':values[4],'openers':values[8],'activeIo':values[9]}
  except OSError as e:
   if e.errno!=errno.ENOENT:raise
   out['volumeQuery']={'uuid':str(ident),'status':'absent'}
 finally:os.close(fd)
 out['mounts']=[line for line in Path('/proc/self/mountinfo').read_text().splitlines() if any(x in line for x in ('obmm','benchmark55','aenv-shared'))]
 r=subprocess.run(['/usr/sbin/ss','-lntp'],capture_output=True,text=True,timeout=15);out['listeners']=r.stdout
 for q in ('/sys/module/ublk_drv/parameters/ublks_max','/sys/module/obmm/srcversion'):
  p=Path(q);out[q]=p.read_text().strip() if p.exists() else None
 out['obmmDevices']=[str(p) for p in Path('/dev').glob('obmm*')]
 print(json.dumps(out),flush=True)
if __name__=='__main__':main()
