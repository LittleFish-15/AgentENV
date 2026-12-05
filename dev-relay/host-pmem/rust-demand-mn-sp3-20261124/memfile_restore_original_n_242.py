"""Restore and verify N's original kernel default. Do not reboot an already-original node."""
import json,os,subprocess
from pathlib import Path
OLD='6.6.0-145.3.34.165.oe2403sp3.aarch64'
def need(ok,message):
 if not ok:raise RuntimeError(message)
def main():
 os.umask(0o077)
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent2','N root required')
 need(Path('/etc/machine-id').read_text().strip()=='7579df430de64560b8d09b83baf1e2b0','N machine differs')
 need(os.uname().release==OLD,'N not running original kernel; preserve for controlled rollback')
 cfg=Path('/etc/grub2-efi.cfg').resolve();envpath=cfg.parent/'grubenv'
 need(cfg==Path('/boot/efi/EFI/openEuler/grub.cfg') and cfg.is_file() and envpath.is_file(),'EFI boot files unavailable; no guesses')
 env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C'}
 def out(args):return subprocess.check_output([str(x) for x in args],env=env,stdin=subprocess.DEVNULL,text=True,timeout=30).strip()
 values=dict(x.split('=',1) for x in out(['grub2-editenv',envpath,'list']).splitlines() if '=' in x)
 need(values.get('next_entry','') in ('','AgentENV memfile 6.6.0-aenv-memfile+'),'unrelated next boot entry; preserve')
 subprocess.run(['grubby','--config-file='+str(cfg),'--set-default=/boot/vmlinuz-'+OLD],env=env,stdin=subprocess.DEVNULL,check=True)
 if values.get('next_entry'):subprocess.run(['grub2-editenv',str(envpath),'unset','next_entry'],env=env,stdin=subprocess.DEVNULL,check=True)
 default=out(['grubby','--config-file='+str(cfg),'--default-kernel'])
 after=out(['grub2-editenv',envpath,'list'])
 need(default=='/boot/vmlinuz-'+OLD,'original default verification failed')
 print(json.dumps({'status':'N_ORIGINAL_KERNEL_RUNNING_AND_DEFAULT','currentKernel':os.uname().release,'defaultKernel':default,'grubEnvironment':after,'rebootRequested':False}),flush=True)
if __name__=='__main__':main()
