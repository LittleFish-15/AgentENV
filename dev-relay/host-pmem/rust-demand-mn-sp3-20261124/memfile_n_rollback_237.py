"""Restore N old kernel default after M lost NICs on the new kernel. No reboot."""
import hashlib,json,os,subprocess
from pathlib import Path
def need(ok,message):
 if not ok:raise RuntimeError(message)
def main():
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent2','N root required')
 need(os.uname().release=='6.6.0-145.3.34.165.oe2403sp3.aarch64','N already rebooted; preserve')
 script=Path('/home/jwk/root/memfile-kernel-ready-232/install-reviewed.py')
 need(not script.is_symlink() and hashlib.sha256(script.read_bytes()).hexdigest()=='5e3cf148e8b4b9f51ddc6f18a89005e45dd34a753704de7676286043cd1ff1e8','reviewed rollback script differs')
 env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C'}
 subprocess.run(['/usr/bin/python3','-I','-B',str(script),'rollback'],env=env,stdin=subprocess.DEVNULL,check=True)
 default=subprocess.check_output(['grubby','--default-kernel'],env=env,text=True).strip()
 need(default=='/boot/vmlinuz-6.6.0-145.3.34.165.oe2403sp3.aarch64','old default not restored')
 print(json.dumps({'status':'N_OLD_KERNEL_DEFAULT_RESTORED_NOT_REBOOTED','defaultKernel':default,'currentKernel':os.uname().release}),flush=True)
if __name__=='__main__':main()
