import argparse,hashlib,json,os,shutil,stat
from pathlib import Path
HASHES={'server':'a53f02b3c0af7385b518a15289182f66b23ec95da8ffa76cca3939fb2a9afe9c','uvm-ublk-daemon':'f999382ff063db5b13c23e14f1b54d99de70e3982b1ece15493a1e0f7ae0aa1d','agentenv-ub-provider':'c5fee730a28980e1844c79d8f771534b5c31e2b0dba3fc4fd843b4a2a762a2ac'}
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--boot-id',required=True);a=ap.parse_args()
 if os.geteuid()!=0 or os.uname().nodename.split('.')[0]!='agent1' or Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=a.boot_id:raise RuntimeError('identity differs')
 src=Path('/root/agentenv-sp3/shared-lower-build-015-h9592gm_/target/release')
 dst=Path('/opt/aenv-shared-lower-87440b/bin')
 for parent in [dst.parent,dst]:
  if not parent.exists():parent.mkdir(mode=0o755)
  st=parent.lstat()
  if not stat.S_ISDIR(st.st_mode) or parent.is_symlink() or st.st_uid!=0 or st.st_mode&0o022:raise RuntimeError('staging directory differs')
  parent.chmod(0o755)
 for name,digest in HASHES.items():
  p=src/name;q=dst/name
  if not p.is_file() or p.is_symlink() or sha(p)!=digest:raise RuntimeError('source artifact differs')
  if q.exists():
   if q.is_symlink() or not q.is_file() or sha(q)!=digest:raise RuntimeError('existing destination differs')
  else:
   with p.open('rb') as i,q.open('xb') as o:shutil.copyfileobj(i,o)
  q.chmod(0o755)
  if sha(q)!=digest:raise RuntimeError('staged artifact differs')
 print(json.dumps({'status':'SHARED_LOWER_RELEASE_STAGED_FOR_SCP','directory':str(dst),'sha256':HASHES}))
if __name__=='__main__':main()

