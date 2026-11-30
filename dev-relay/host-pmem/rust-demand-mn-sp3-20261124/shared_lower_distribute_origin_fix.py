import argparse,hashlib,json,os,shutil,stat,pwd,subprocess
from pathlib import Path
HASHES={'server':'a53f02b3c0af7385b518a15289182f66b23ec95da8ffa76cca3939fb2a9afe9c','uvm-ublk-daemon':'f999382ff063db5b13c23e14f1b54d99de70e3982b1ece15493a1e0f7ae0aa1d','agentenv-ub-provider':'c5fee730a28980e1844c79d8f771534b5c31e2b0dba3fc4fd843b4a2a762a2ac'}
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
HASHES={'agentenv-ub-provider':'7692537659ef6092a927f211cac840ed2daee374089174501af12392c2581d62'}
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--boot-id',required=True);a=ap.parse_args()
 if os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent1' and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==a.boot_id:
  src=Path('/root/agentenv-sp3/shared-lower-build-015-h9592gm_/target/release/agentenv-ub-provider')
  if sha(src)!=HASHES['agentenv-ub-provider']:raise RuntimeError('fix binary differs')
  dst=Path('/opt/aenv-origin-fix-bc408d/bin')
  for p in (dst.parent,dst):
   if not p.exists():p.mkdir(mode=0o755)
   st=p.lstat()
   if p.is_symlink() or not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:raise RuntimeError('staging differs')
   p.chmod(0o755)
  q=dst/'agentenv-ub-provider'
  if not q.exists():
   with src.open('rb') as i,q.open('xb') as o:shutil.copyfileobj(i,o)
  if q.is_symlink() or sha(q)!=HASHES['agentenv-ub-provider']:raise RuntimeError('staged fix differs')
  q.chmod(0o755)
  print(json.dumps({'status':'ORIGIN_FIX_STAGED_M','sha256':HASHES}));return
 if os.geteuid()!=0 or os.uname().nodename.split('.')[0]!='agent2' or Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=a.boot_id:raise RuntimeError('identity differs')
 user=pwd.getpwnam('jwk')
 if (user.pw_uid,user.pw_gid)!=(1204,1205):raise RuntimeError('SCP account differs')
 intake=Path(user.pw_dir)/'origin-fix-bc408d-incoming'
 if not intake.exists():
  intake.mkdir(mode=0o700);os.chown(intake,user.pw_uid,user.pw_gid)
 st=intake.lstat()
 if not stat.S_ISDIR(st.st_mode) or intake.is_symlink() or st.st_uid!=user.pw_uid or st.st_mode&0o077:raise RuntimeError('intake differs')
 scan=subprocess.run(['/usr/bin/ssh-keyscan','-T','12','-t','ed25519','90.96.12.111'],capture_output=True,text=True,timeout=20)
 keys=set()
 for line in scan.stdout.splitlines():
  if not line or line.startswith('#'):continue
  row=line.split()
  if len(row)!=3 or row[0]!='90.96.12.111' or row[1]!='ssh-ed25519':raise RuntimeError('host key record differs')
  import base64
  fp='SHA256:'+base64.b64encode(hashlib.sha256(base64.b64decode(row[2],validate=True)).digest()).decode().rstrip('=')
  if fp!='SHA256:SoXSXuJzrSp4AQfsnbNgYpoL/78qnQwGVP/V0DzcICQ':raise RuntimeError('M host fingerprint changed')
  keys.add(row[2])
 if scan.returncode or len(keys)!=1:raise RuntimeError('M host key unavailable')
 known=intake/'verified-m-known-hosts'
 trusted=('90.96.12.111 ssh-ed25519 '+next(iter(keys))+'\n').encode()
 if known.exists():
  if known.is_symlink() or known.read_bytes()!=trusted:raise RuntimeError('existing trust file differs')
 else:
  with known.open('xb') as f:f.write(trusted)
  os.chown(known,user.pw_uid,user.pw_gid);known.chmod(0o600)
 dst=Path('/opt/aenv-origin-fix-bc408d/bin')
 for p in (dst.parent,dst):
  if not p.exists():p.mkdir(mode=0o755)
  st=p.lstat()
  if not stat.S_ISDIR(st.st_mode) or p.is_symlink() or st.st_uid!=0 or st.st_mode&0o022:raise RuntimeError('destination differs')
 for p in (dst.parent,dst):p.chmod(0o755)
 for name,digest in HASHES.items():
  q=dst/name
  if q.exists():
   if q.is_symlink() or not q.is_file() or sha(q)!=digest:raise RuntimeError('existing release differs')
   continue
  incoming=intake/name
  if not incoming.exists():
   with open('/dev/tty','r+b',buffering=0) as tty:
    tty.write(b'Pulling verified release from M as jwk. Enter M SSH password if prompted.\n')
    subprocess.run(['/usr/sbin/runuser','-u','jwk','--','/usr/bin/scp','-o','UserKnownHostsFile='+str(known),'-o','HostKeyAlgorithms=ssh-ed25519','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=15','--','jwk@90.96.12.111:/opt/aenv-origin-fix-bc408d/bin/'+name,str(incoming)],stdin=tty,stdout=tty,stderr=tty,check=True,timeout=600)
  if incoming.is_symlink() or not incoming.is_file() or sha(incoming)!=digest:raise RuntimeError('received artifact differs; preserved')
  with incoming.open('rb') as i,q.open('xb') as o:shutil.copyfileobj(i,o)
  q.chmod(0o755)
  if sha(q)!=digest:raise RuntimeError('installed artifact differs')
 print(json.dumps({'status':'SHARED_LOWER_N_RELEASE_SCP_VERIFIED','directory':str(dst),'sha256':HASHES}))
if __name__=='__main__':main()


