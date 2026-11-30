import argparse,hashlib,json,os,stat,subprocess
from pathlib import Path
def main():
 p=argparse.ArgumentParser();p.add_argument('--boot-id',required=True);a=p.parse_args()
 if os.geteuid()!=0 or os.uname().nodename.split('.')[0]!='agent2' or Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=a.boot_id:raise RuntimeError('identity differs')
 base=Path('/opt/aenv-shared-lower-87440b');binary=base/'bin/agentenv-ub-provider'
 if binary.is_symlink() or hashlib.sha256(binary.read_bytes()).hexdigest()!='c5fee730a28980e1844c79d8f771534b5c31e2b0dba3fc4fd843b4a2a762a2ac':raise RuntimeError('binary differs')
 modes=[]
 for path in (base,base/'bin'):
  st=path.lstat()
  if not stat.S_ISDIR(st.st_mode) or path.is_symlink() or st.st_uid!=0 or st.st_mode&0o022:raise RuntimeError('directory differs')
  modes.append({'path':str(path),'before':oct(stat.S_IMODE(st.st_mode))})
  path.chmod(0o755)
 root=Path('/home/jwk/root/shared-lower-87440b/device-root.json');sdk=Path('/var/lib/aenv-ub-sdk/shared-lower-87440b/device-sdk.json')
 for cfg in (root,sdk):
  doc=json.loads(cfg.read_bytes())
  if doc['run']!='87440b003898e0d55e39c49bb459d766' or doc['node']!='agent2' or doc['device']['bootId']!=a.boot_id or not doc['device']['sharedBlocks']:raise RuntimeError('config differs')
 subprocess.run([str(binary),'validate',str(root)],check=True,timeout=20)
 subprocess.run(['/usr/sbin/runuser','-u','jwk','--',str(binary),'validate',str(sdk)],check=True,timeout=20)
 print(json.dumps({'status':'SHARED_LOWER_FRESH_CONFIG_VALIDATED','node':'agent2','directoryModes':modes,'rootConfig':str(root),'sdkConfig':str(sdk)}))
if __name__=='__main__':main()
