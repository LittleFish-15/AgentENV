import argparse,hashlib,json,os,shutil,stat,pwd,subprocess
from pathlib import Path
HASHES={'server':'a53f02b3c0af7385b518a15289182f66b23ec95da8ffa76cca3939fb2a9afe9c','uvm-ublk-daemon':'f999382ff063db5b13c23e14f1b54d99de70e3982b1ece15493a1e0f7ae0aa1d','agentenv-ub-provider':'c5fee730a28980e1844c79d8f771534b5c31e2b0dba3fc4fd843b4a2a762a2ac'}
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--boot-id',required=True);a=ap.parse_args()
 if os.geteuid()!=0 or os.uname().nodename.split('.')[0]!='agent2' or Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=a.boot_id:raise RuntimeError('identity differs')
 user=pwd.getpwnam('jwk')
 if (user.pw_uid,user.pw_gid)!=(1204,1205):raise RuntimeError('SCP account differs')
 intake=Path(user.pw_dir)/'shared-lower-87440b-incoming'
 if not intake.exists():
  intake.mkdir(mode=0o700);os.chown(intake,user.pw_uid,user.pw_gid)
 st=intake.lstat()
 if not stat.S_ISDIR(st.st_mode) or intake.is_symlink() or st.st_uid!=user.pw_uid or st.st_mode&0o077:raise RuntimeError('intake differs')
 dst=Path('/opt/aenv-shared-lower-87440b/bin')
 for p in (dst.parent,dst):
  if not p.exists():p.mkdir(mode=0o755)
  st=p.lstat()
  if not stat.S_ISDIR(st.st_mode) or p.is_symlink() or st.st_uid!=0 or st.st_mode&0o022:raise RuntimeError('destination differs')
 for name,digest in HASHES.items():
  q=dst/name
  if q.exists():
   if q.is_symlink() or not q.is_file() or sha(q)!=digest:raise RuntimeError('existing release differs')
   continue
  incoming=intake/name
  if not incoming.exists():
   with open('/dev/tty','r+b',buffering=0) as tty:
    tty.write(b'Pulling verified release from M as jwk. Enter M SSH password if prompted.\n')
    subprocess.run(['/usr/sbin/runuser','-u','jwk','--','/usr/bin/scp','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=15','--','jwk@90.96.12.111:/opt/aenv-shared-lower-87440b/bin/'+name,str(incoming)],stdin=tty,stdout=tty,stderr=tty,check=True,timeout=600)
  if incoming.is_symlink() or not incoming.is_file() or sha(incoming)!=digest:raise RuntimeError('received artifact differs; preserved')
  with incoming.open('rb') as i,q.open('xb') as o:shutil.copyfileobj(i,o)
  q.chmod(0o755)
  if sha(q)!=digest:raise RuntimeError('installed artifact differs')
 print(json.dumps({'status':'SHARED_LOWER_N_RELEASE_SCP_VERIFIED','directory':str(dst),'sha256':HASHES}))
if __name__=='__main__':main()
