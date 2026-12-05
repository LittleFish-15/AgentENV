"""Staged only: invoke the exact reviewed kernel installer after explicit approval."""
import hashlib,json,os,subprocess
from pathlib import Path
PINS={'agent1':('26f2a8a9-769f-418a-85e9-a27c88553106','5ee609c3ddfe161df383cee9498ac4a6d5a503cbd4edb5e336e8bedf655d4e5e'),'agent2':('93e5e021-0327-49d4-94f5-82070e012f16','a4b9eff2dfca76fe8d42812b7fff8a6f8ce96cee4d953b48460fb5faba6da819')}
def need(ok,message):
 if not ok:raise RuntimeError(message)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
 os.umask(0o077);host=os.uname().nodename.split('.')[0]
 need(os.geteuid()==0 and host in PINS,'M/N root required')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==PINS[host][0],'boot changed')
 base=Path('/home/jwk/root/memfile-kernel-ready-232')
 need(base.resolve()==base and base.stat().st_uid==0 and not base.stat().st_mode&0o022,'readiness directory untrusted')
 script=base/'install-reviewed.py';plan=base/'install-plan.json'
 for p in (script,plan):need(p.is_file() and not p.is_symlink() and p.stat().st_uid==0 and not p.stat().st_mode&0o022,'reviewed file untrusted')
 need(sha(script)=='5e3cf148e8b4b9f51ddc6f18a89005e45dd34a753704de7676286043cd1ff1e8' and sha(plan)==PINS[host][1],'reviewed script or plan differs')
 stage=Path('/home/jwk/root/memfile-kernel-install-233');need(not stage.exists(),'installation wrapper already attempted; preserve');stage.mkdir(mode=0o700)
 env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C'}
 before=subprocess.check_output(['grubby','--info=ALL'],env=env)
 (stage/'boot-entries-before.txt').write_bytes(before)
 with (stage/'install.log').open('xb') as log:
  p=subprocess.run(['/usr/bin/python3','-I','-B',str(script),'install'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=1200,env=env)
 print((stage/'install.log').read_text(errors='replace')[-24000:],flush=True)
 need(p.returncode==0,'installation failed; retain partial state and reviewed rollback; do not retry or reboot')
 result={'status':'MEMFILE_KERNEL_INSTALLED_DEFAULT_SELECTED_NOT_REBOOTED','host':host,'currentKernel':os.uname().release,'defaultKernel':subprocess.check_output(['grubby','--default-kernel'],env=env,text=True).strip(),'oldKernelRetained':True,'rollbackScript':str(script),'rollbackArgument':'rollback','rebootRequested':False}
 need(result['defaultKernel']=='/boot/vmlinuz-6.6.0-aenv-memfile+','default kernel differs')
 (stage/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
if __name__=='__main__':main()
