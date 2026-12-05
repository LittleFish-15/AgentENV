"""Resume227 SCP from a separately accessible scoped directory; do not modify old parents."""
import base64,hashlib,json,os,pwd,shutil,stat,subprocess
from pathlib import Path
RELEASE='6.6.0-aenv-memfile+'
PIN='SHA256:OWbB11cJjmHBjk27fV7+OP7/ksWj/AxB7g7iuh5bYzM'
REMOTE='jwk@90.96.12.112'
DEST='/home/jwk/agent/sp3-mn/memfile-platform-227.tar'
def need(ok,message):
 if not ok:raise RuntimeError(message)
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
def main():
 os.umask(0o077)
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent1','M root required')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()=='26f2a8a9-769f-418a-85e9-a27c88553106','boot changed')
 stage=Path('/home/jwk/root/memfile-install-prepare-231');need(not stage.exists() and stage.parent.resolve()==stage.parent,'stage exists or redirected');stage.mkdir(mode=0o700)
 env=dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin',HOME='/root',LC_ALL='C')
 user=pwd.getpwnam('jwk');previous=Path('/home/jwk/root/memfile-install-prepare-227')
 initrd=previous/('initramfs-'+RELEASE+'.img')
 need(initrd.is_file() and (previous/'initramfs-inspect.log').is_file(),'previous initramfs unavailable')
 need(not Path('/boot/vmlinuz-'+RELEASE).exists(),'live new kernel unexpectedly present')
 boot=Path('/home/jwk/root/memfile-deploy-prepare-226/payload/boot')
 required=sum(p.stat().st_size for p in boot.iterdir() if p.is_file())+initrd.stat().st_size
 free=shutil.disk_usage('/boot').free;need(free>=required+100*1024**2,'boot reserve unavailable')
 original=Path('/home/jwk/agent/sp3-mn/memfile-transfer-227/memfile-platform-227.tar')
 need(original.is_file() and not original.is_symlink() and original.stat().st_uid==0,'previous transfer bundle unavailable')
 facts=[]
 for p in list(reversed(original.parents))+[original]:
  st=p.lstat();facts.append({'path':str(p),'uid':st.st_uid,'gid':st.st_gid,'mode':oct(stat.S_IMODE(st.st_mode))})
 print('MEMFILE_TRANSFER_PATH_PERMISSIONS='+json.dumps(facts),flush=True)
 home=Path(user.pw_dir);need(home==Path('/home/jwk') and home.resolve()==home and home.stat().st_uid==user.pw_uid,'jwk home differs')
 transfer=home/'memfile-transfer-228'
 st=transfer.lstat();need(stat.S_ISDIR(st.st_mode) and not transfer.is_symlink() and st.st_uid==0 and st.st_gid==user.pw_gid and stat.S_IMODE(st.st_mode)==0o750,'previous scoped directory differs')
 bundle=transfer/'memfile-platform-227.tar'
 need(bundle.is_file() and not bundle.is_symlink() and os.path.samefile(original,bundle),'previous scoped bundle differs')
 # Existing scoped directory was corrected and authenticated by230; retain its permissions.
 need(stat.S_IMODE(transfer.stat().st_mode)==0o750,'scoped directory chmod not effective')
 need(stat.S_IMODE(bundle.stat().st_mode)==0o640 and bundle.stat().st_gid==user.pw_gid,'prior bundle permissions differ')
 check=subprocess.run(['runuser','-u','jwk','--','test','-r',str(bundle)],env=env);need(check.returncode==0,'new scoped transfer path not readable; preserve')
 known=home/'.ssh/known_hosts';st=known.lstat();need(stat.S_ISREG(st.st_mode) and st.st_uid==user.pw_uid and not st.st_mode&0o022,'untrusted known_hosts')
 def fp(key):return 'SHA256:'+base64.b64encode(hashlib.sha256(base64.b64decode(key,validate=True)).digest()).decode().rstrip('=')
 entries=subprocess.check_output(['ssh-keygen','-F','90.96.12.112','-f',str(known)],env=env,text=True).splitlines()
 need(any(len(x.split())>=3 and x.split()[1]=='ssh-ed25519' and fp(x.split()[2])==PIN for x in entries),'pinned host key absent')
 scan=subprocess.check_output(['ssh-keyscan','-T','12','-t','ed25519','90.96.12.112'],env=env,text=True,timeout=20).splitlines()
 keys=[fp(x.split()[2]) for x in scan if len(x.split())>=3 and x.split()[0]=='90.96.12.112' and x.split()[1]=='ssh-ed25519']
 need(keys and set(keys)=={PIN},'network host key differs')
 need(bundle.stat().st_size==1214658560 and sha(bundle)=='e76f48777e5f5b453024beb5a539f0239e9c82a2a07698df4422b2f201d73f69','230 verified bundle differs')
 need(sha(initrd)=='c79b2d4b8293617753f550e4045bae6a32e5b040cf70661ccc39999bde1ac340','verified initramfs differs')
 identity={'path':str(bundle),'bytes':bundle.stat().st_size,'sha256':sha(bundle),'destination':REMOTE+':'+DEST,'hostKey':PIN}
 (stage/'transfer.json').write_text(json.dumps(identity,indent=2));print('MEMFILE_TRANSFER_PIN='+json.dumps(identity),flush=True)
 with open('/dev/tty','r+b',buffering=0) as tty:
  tty.write(b'Preparing SCP to N using the existing pinned host key. Enter jwk password when SSH asks.\n')
  opts=['-o','StrictHostKeyChecking=yes','-o','HostKeyAlgorithms=ssh-ed25519','-o','ConnectTimeout=15']
  p=subprocess.run(['runuser','-u','jwk','--','ssh']+opts+[REMOTE,'test','!','-e',DEST],stdin=tty,stdout=tty,stderr=tty,timeout=120,env=env);need(p.returncode==0,'N destination exists or unavailable; preserve')
  p=subprocess.run(['runuser','-u','jwk','--','scp']+opts+['--',str(bundle),REMOTE+':'+DEST],stdin=tty,stdout=tty,stderr=tty,timeout=1800,env=env);need(p.returncode==0,'SCP failed; preserve partial destination')
 result={'status':'MEMFILE_INITRAMFS_PREPARED_SCP_SENT_NOT_INSTALLED','transfer':identity,'mInitramfs':{'path':str(initrd),'sha256':sha(initrd),'bytes':initrd.stat().st_size},'mBootRequiredBytes':required,'mBootFreeBytes':free,'nChecksumVerified':False,'liveBootChanged':False}
 (stage/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
if __name__=='__main__':main()
