"""Read UB client package interfaces and process names, never execute engine."""
import json,re,subprocess,hashlib
from pathlib import Path

def run(args,limit=20000):
 try:
  p=subprocess.run(args,capture_output=True,timeout=15,stdin=subprocess.DEVNULL,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
  return {'exit':p.returncode,'stdout':p.stdout[:limit].decode('utf-8','replace'),'stderr':p.stderr[:1000].decode('utf-8','replace')}
 except Exception as e:return {'error':type(e).__name__}
r={'packages':{},'headers':{},'symbols':{},'processes':{},'service':{}}
for name in ('/usr/lib64/libubse-client.so','/usr/lib64/libubsm_sdk.so','/usr/include/ubs_mem.h'):
 q=run(['rpm','-qf','--qf','%{NAME}\n',name])
 for pkg in q.get('stdout','').splitlines():
  if re.fullmatch('[a-zA-Z0-9_.+-]+',pkg) and pkg not in r['packages']:r['packages'][pkg]=run(['rpm','-ql',pkg],40000)
for name in ('/usr/lib64/libubse-client.so','/usr/lib64/libubsm_sdk.so'):
 v=run(['nm','-D','--defined-only','--demangle',name],512000)
 v['stdout']='\n'.join(x for x in v.get('stdout','').splitlines() if re.search(r'decode|mami|hpa|uba|export|import|ubsmem_',x,re.I))[:45000]
 r['symbols'][name]=v
paths=set()
for v in r['packages'].values():
 for name in v.get('stdout','').splitlines():
  if name.startswith(('/usr/include/','/opt/','/usr/local/include/')) and name.endswith(('.h','.hpp')):paths.add(name)
for name in sorted(paths)[:35]:
 try:
  p=Path(name);raw=p.read_bytes()
  if len(raw)<=64000:r['headers'][name]={'sha256':hashlib.sha256(raw).hexdigest(),'text':raw.decode('utf-8','replace')}
 except OSError:pass
v=run(['ps','-eo','pid,ppid,uid,comm'],60000);v['stdout']='\n'.join(x for x in v.get('stdout','').splitlines() if re.search('ubse|ubsm|casm',x,re.I));r['processes']=v
r['service']=run(['systemctl','show','ubse.service','--property=ActiveState,SubState,MainPID,ExecMainStartTimestamp,ExecMainExitTimestamp'],4000)
print('MEMFILE_UB_CLIENT_CONTRACT='+json.dumps(r,sort_keys=True),flush=True)
