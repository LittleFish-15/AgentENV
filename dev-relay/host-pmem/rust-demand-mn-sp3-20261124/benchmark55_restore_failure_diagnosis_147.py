import http.client,json,os,re,time
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
def main():
 host=os.uname().nodename.split('.')[0];key=(BASE/'api-key').read_text().strip()
 def clean(text):
  text=text.replace(key,'[REDACTED_API_KEY]')
  return re.sub(r'github_pat_[A-Za-z0-9_]+','[REDACTED_TOKEN]',text)
 def tail(path,limit=24000):
  if not path.exists():return {'absent':True}
  with path.open('rb') as f:f.seek(max(0,path.stat().st_size-limit));data=f.read(limit)
  return {'bytes':path.stat().st_size,'tail':clean(data.decode('utf-8','replace'))}
 out={'readOnly':True,'node':host,'timeUnix':time.time(),'logs':{},'journals':{},'processes':[],'api':{}}
 for name in ('server.log','root.log','sdk.log'):
  p=Path('/home/jwk/root/benchmark55-provider-145')/name;out['logs'][str(p)]=tail(p,48000 if name=='server.log' else 18000)
 for p in (Path('/run/aenv-benchmark55-145/state/root.json'),Path('/var/lib/aenv-ub-sdk/benchmark55-145/state/sdk.json')):
  if p.exists():
   d=json.loads(p.read_bytes())
   out['journals'][str(p)]={k:v for k,v in d.items() if k not in ('bindings','written')}
   for k in ('bindings','written'):
    if k in d:out['journals'][str(p)][k+'Count']=len(d[k])
 for path in ('/health','/sandboxes'):
  c=http.client.HTTPConnection('127.0.0.1',8000,timeout=20)
  try:
   c.request('GET',path,headers={'X-API-Key':key});r=c.getresponse();raw=r.read(65537);out['api'][path]={'status':r.status,'body':clean(raw[:65536].decode('utf-8','replace')),'truncated':len(raw)>65536}
  except OSError as e:out['api'][path]={'error':type(e).__name__}
  finally:c.close()
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   exe=os.readlink(p/'exe')
   if Path(exe).name not in ('server','uvm-ublk-daemon','firecracker','agentenv-ub-provider'):continue
   out['processes'].append({'pid':int(p.name),'exe':exe,'fdCount':len(list((p/'fd').iterdir())),'limits':[x for x in (p/'limits').read_text().splitlines() if any(t in x for t in ('open files','locked memory','processes'))]})
  except (FileNotFoundError,ProcessLookupError):continue
 for base in (Path('/run/aenv-shared-87440b-r4/serial'),Path('/run/aenv-shared-87440b-r4/firecracker')):
  if not base.exists():continue
  files=[]
  for p in base.rglob('*'):
   try:
    if p.is_file() and not p.is_symlink() and p.stat().st_mtime>=1796125800:files.append(p)
   except FileNotFoundError:continue
  for p in sorted(files,key=lambda p:p.stat().st_mtime,reverse=True)[:8]:
   if p.suffix in ('.log','.txt') or 'serial' in str(p):out['logs'][str(p)]=tail(p,8000)
 print(json.dumps(out),flush=True)
if __name__=='__main__':main()
