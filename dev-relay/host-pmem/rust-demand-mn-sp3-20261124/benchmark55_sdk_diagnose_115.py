import json,os,stat
from pathlib import Path
def main():
 result={'readOnly':True,'node':os.uname().nodename,'logs':{},'paths':[]}
 for name in ('sdk.log','root.log'):
  p=Path('/home/jwk/root/benchmark55-provider-100/launch-114')/name
  if p.exists():
   with p.open('rb') as f:f.seek(max(0,p.stat().st_size-16000));result['logs'][name]=f.read().decode(errors='replace')
 for p in [Path('/home/jwk/root/benchmark55-provider-100/device-root.json'),Path('/var/lib/aenv-ub-sdk/benchmark55-100/device-sdk.json')]:
  d=json.loads(p.read_bytes());paths=[p,Path(d['sdkSocket']),Path(d['rootSocket']),Path(d['sdk']['stateDir']),Path(d['device']['stateDir'])]
  paths += [Path(v) for k,v in d['tlsClient']['files'].items()]
  if 'tlsServer' in d:paths += [Path(v) for v in d['tlsServer']['files'].values()]
  seen=set()
  for path in paths:
   for q in [path]+list(path.parents):
    if str(q) in seen:continue
    seen.add(str(q))
    try:
     s=q.lstat();result['paths'].append({'path':str(q),'uid':s.st_uid,'gid':s.st_gid,'mode':oct(stat.S_IMODE(s.st_mode)),'symlink':q.is_symlink()})
    except FileNotFoundError:result['paths'].append({'path':str(q),'absent':True})
 print(json.dumps(result),flush=True)
if __name__=='__main__':main()
