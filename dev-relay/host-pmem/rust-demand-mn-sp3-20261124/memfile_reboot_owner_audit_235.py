"""Identify the exact Provider blocking M reboot, without signaling or changing services."""
import hashlib,json,os,stat,subprocess
from pathlib import Path
def main():
 if os.geteuid()!=0 or os.uname().nodename.split('.')[0]!='agent1':raise RuntimeError('M root required')
 p=Path('/proc/205296');r={'hostname':'agent1','boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'pid':205296,'exists':p.exists()}
 if p.exists():
  r['exe']=os.readlink(p/'exe');r['cwd']=os.readlink(p/'cwd');r['stat']=(p/'stat').read_text();r['cgroup']=(p/'cgroup').read_text()
  args=[x.decode(errors='replace') for x in (p/'cmdline').read_bytes().split(b'\0') if x];r['argv']=args[:8]
  r['status']=[x for x in (p/'status').read_text().splitlines() if x.startswith(('Name:','State:','PPid:','Uid:','Gid:','Threads:','CapEff:'))]
  r['exeSha256']=hashlib.sha256((p/'exe').read_bytes()).hexdigest();r['fds']=[]
  for f in (p/'fd').iterdir():
   try:r['fds'].append({'fd':f.name,'target':os.readlink(f)})
   except OSError:pass
   if len(r['fds'])>=160:break
  if len(args)>=3 and args[1] in ('root','sdk') and args[2].startswith('/'):
   path=Path(args[2]);info=path.lstat();r['configPath']=str(path);r['configMode']=oct(stat.S_IMODE(info.st_mode))
   if stat.S_ISREG(info.st_mode) and info.st_size<=1024*1024:
    raw=path.read_bytes();c=json.loads(raw);r['configSha256']=hashlib.sha256(raw).hexdigest();r['config']={k:c.get(k) for k in ('run','node','ownerNode','peerNode','rootSocket','sdkSocket')}
    r['config']['device']={k:c.get('device',{}).get(k) for k in ('stateDir','brokerSocket','sharedBlocks','sourceRepository','bootId')}
    r['config']['sdk']={k:c.get('sdk',{}).get(k) for k in ('stateDir','region','uid','gid')}
  r['units']={}
  for line in r['cgroup'].splitlines():
   name=line.rsplit('/',1)[-1]
   if name.endswith('.service'):
    q=subprocess.run(['systemctl','show',name,'--property=Id,ActiveState,SubState,MainPID,ControlGroup,Restart,FragmentPath'],capture_output=True,stdin=subprocess.DEVNULL,timeout=15)
    r['units'][name]={'exit':q.returncode,'stdout':q.stdout.decode(errors='replace')[:6000]}
 print('MEMFILE_REBOOT_OWNER_AUDIT='+json.dumps(r),flush=True)
if __name__=='__main__':main()
