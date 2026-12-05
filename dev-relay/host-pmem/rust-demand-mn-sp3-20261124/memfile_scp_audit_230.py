"""Read-only diagnosis of the timed-out SCP preflight. No SSH, authentication or cleanup."""
import hashlib,json,os,stat,subprocess
from pathlib import Path
def query(args,limit=22000):
 try:
  p=subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,timeout=20,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
  return {'exit':p.returncode,'stdout':p.stdout[:limit].decode(errors='replace'),'stderr':p.stderr[:1500].decode(errors='replace')}
 except (OSError,subprocess.TimeoutExpired) as e:return {'error':type(e).__name__}
def main():
 host=os.uname().nodename.split('.')[0]
 if os.geteuid()!=0 or host not in ('agent1','agent2'):raise RuntimeError('M/N root required')
 report={'host':host,'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'processes':[],'paths':[]}
 for p in Path('/proc').iterdir():
  if not p.name.isdigit():continue
  try:
   comm=(p/'comm').read_text().strip()
   if comm not in ('ssh','sshd','runuser','scp'):continue
   args=(p/'cmdline').read_bytes().replace(b'\0',b' ').decode(errors='replace')
   if host=='agent1' and '90.96.12.112' not in args:continue
   row={'pid':int(p.name),'comm':comm,'args':args[:1000],'status':[x for x in (p/'status').read_text().splitlines() if x.startswith(('PPid:','Uid:','State:'))],'fds':{}}
   for n in ('0','1','2'):
    try:row['fds'][n]=os.readlink(p/'fd'/n)
    except OSError:pass
   report['processes'].append(row)
  except OSError:pass
 for text in (('/home/jwk/memfile-transfer-228','/home/jwk/memfile-transfer-228/memfile-platform-227.tar','/home/jwk/root/memfile-install-prepare-227/initramfs-6.6.0-aenv-memfile+.img') if host=='agent1' else ('/home/jwk/agent/sp3-mn','/home/jwk/agent/sp3-mn/memfile-platform-227.tar')):
  p=Path(text)
  try:
   s=p.lstat();row={'path':text,'uid':s.st_uid,'gid':s.st_gid,'mode':oct(stat.S_IMODE(s.st_mode)),'bytes':s.st_size,'symlink':p.is_symlink()}
   if stat.S_ISREG(s.st_mode):
    h=hashlib.sha256()
    with p.open('rb') as f:
     for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    row['sha256']=h.hexdigest()
   report['paths'].append(row)
  except OSError as e:report['paths'].append({'path':text,'error':type(e).__name__})
 if host=='agent2':
  report['sshd']=query(['systemctl','show','sshd','--property=ActiveState,SubState,MainPID'])
  report['auth']=query(['journalctl','-u','sshd','--since','-20min','-n','160','--no-pager','-o','short-iso'])
  report['listen']=query(['ss','-lntp','sport = :22'])
 print('MEMFILE_SCP_AUDIT='+json.dumps(report),flush=True)
if __name__=='__main__':main()
