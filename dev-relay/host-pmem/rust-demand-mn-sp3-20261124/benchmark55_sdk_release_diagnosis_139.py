import json,os,re,subprocess
from pathlib import Path

def main():
 out={'readOnly':True,'node':os.uname().nodename,'headers':[],'processes':[],'sysfs':[],'receipt':None}
 p=Path('/home/jwk/root/benchmark55-release-object-137/segment-receipt.json')
 if p.exists():out['receipt']=json.loads(p.read_bytes())
 headers=[]
 for root in ('/usr/include','/usr/local/include','/opt/ubsmem/include'):
  base=Path(root)
  if not base.exists():continue
  for p in base.rglob('*.h'):
   if any(x in str(p).lower() for x in ('ubsm','ubs_mem','ub_shmem','smem','error_code')):headers.append(p)
   if len(headers)>200:break
 for p in headers[:200]:
  if p.stat().st_size>262144:continue
  lines=p.read_text(errors='replace').splitlines();selected=set()
  for i,line in enumerate(lines):
   if re.search(r'6017|6020|deallocate|UBSM.*ERR|shmem.*(info|query|lookup)|NOT_EXIST|NOT_FOUND|BUSY',line,re.I):
    selected.update(range(max(0,i-4),min(len(lines),i+5)))
  if selected:out['headers'].append({'path':str(p),'lines':[str(i+1)+': '+lines[i] for i in sorted(selected)][:400]})
 for proc in Path('/proc').iterdir():
  if not proc.name.isdecimal():continue
  try:
   exe=os.readlink(proc/'exe');maps=[x for x in (proc/'maps').read_text().splitlines() if any(t in x for t in ('obmm','aenv_01a230e8','ubsm'))]
   fds=[]
   for fd in (proc/'fd').iterdir():
    try:v=os.readlink(fd)
    except FileNotFoundError:continue
    if any(t in v for t in ('obmm','aenv_01a230e8')):fds.append(v)
   if maps or fds or Path(exe).name in ('server','uvm-ublk-daemon','firecracker','agentenv-ub-provider'):out['processes'].append({'pid':int(proc.name),'exe':exe,'maps':maps[:30],'fds':fds[:30]})
  except (FileNotFoundError,ProcessLookupError):continue
 for p in sorted(Path('/sys/devices/obmm').glob('obmm_shmdev*'))[:128]:
  row={'path':str(p)}
  for name in ('type','priv_len','priv'):
   q=p/name
   if q.exists():row[name]=q.read_bytes()[:512].hex() if name=='priv' else q.read_text()[:256]
  out['sysfs'].append(row)
 for p in (Path('/var/lib/aenv-ub-sdk/benchmark55-100/state/sdk.json'),Path('/run/aenv-benchmark55-100/state/root.json')):
  if p.exists():out[str(p)]=json.loads(p.read_bytes())
 for root in ('/var/log/ubsmem','/var/log/ubsm','/var/log/ubs_mem'):
  base=Path(root)
  if base.exists():out[root]=[str(p) for p in base.rglob('*') if p.is_file()][:40]
 print(json.dumps(out),flush=True)
if __name__=='__main__':main()
