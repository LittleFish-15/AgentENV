"""Read public UBSE help, headers and dynamic symbols; no allocation/init commands."""
import hashlib,json,os,re,subprocess
from pathlib import Path

def run(args,limit=30000):
 try:
  p=subprocess.run(args,capture_output=True,timeout=15,stdin=subprocess.DEVNULL,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
  return {'exit':p.returncode,'stdout':p.stdout[:limit].decode('utf-8','replace'),'stderr':p.stderr[:2000].decode('utf-8','replace')}
 except Exception as e:return {'error':type(e).__name__}
r={'schema':1,'help':{},'headers':{},'symbols':{},'packages':{}}
for name in ('ubse','ubsectl'):
 r['help'][name]=run(['/usr/bin/'+name,'--help'])
 names=run(['rpm','-qf','--qf','%{NAME}\n','/usr/bin/'+name])
 for pkg in names.get('stdout','').splitlines():
  if not re.fullmatch('[a-zA-Z0-9_.+-]+',pkg):continue
  r['packages'][pkg]=run(['rpm','-ql',pkg])
for name in ('/usr/include/ubs_mem.h','/usr/include/ubs_mem_def.h'):
 p=Path(name)
 if p.is_file():
  raw=p.read_bytes()
  if len(raw)<=65536:r['headers'][name]={'sha256':hashlib.sha256(raw).hexdigest(),'text':raw.decode('utf-8','replace')}
for name in ('/usr/lib64/libubse-client.so','/usr/lib64/libubsm_sdk.so'):
 p=Path(name)
 if p.is_file():r['symbols'][name]=run(['nm','-D','--defined-only',name],64000)
paths=set()
for pkg,v in r['packages'].items():
 for s in v.get('stdout','').splitlines():
  if s.startswith('/usr/include/') and s.endswith(('.h','.hpp')):paths.add(s)
for name in sorted(paths)[:24]:
 try:
  raw=Path(name).read_bytes()
  if len(raw)<=32768:r['headers'][name]={'sha256':hashlib.sha256(raw).hexdigest(),'text':raw.decode('utf-8','replace')}
 except OSError:pass
r['obmm']={field:run(['modinfo','-F',field,'obmm'],2000) for field in ('filename','srcversion','vermagic')}
print('MEMFILE_UBSE_API_AUDIT='+json.dumps(r,sort_keys=True),flush=True)
