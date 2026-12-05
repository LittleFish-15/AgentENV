"""Staged for explicit approval: verify installed M kernel, refuse active sandboxes, schedule reboot."""
import json,os,subprocess
from pathlib import Path
def need(ok,message):
 if not ok:raise RuntimeError(message)
def main():
 os.umask(0o077)
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent1','M root required')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()=='26f2a8a9-769f-418a-85e9-a27c88553106','M boot changed')
 env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C'}
 installed=json.loads(Path('/home/jwk/root/memfile-kernel-install-233/result.json').read_text())
 need(installed['status']=='MEMFILE_KERNEL_INSTALLED_DEFAULT_SELECTED_NOT_REBOOTED','installation incomplete')
 need(subprocess.check_output(['grubby','--default-kernel'],env=env,text=True).strip()=='/boot/vmlinuz-6.6.0-aenv-memfile+','new default changed')
 busy=[]
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   name=Path(os.readlink(p/'exe')).name
   if name in ('server','firecracker','uvm-ublk-daemon','agentenv-ub-provider'):busy.append({'pid':int(p.name),'exe':name})
  except OSError:pass
 devices=[str(p) for pattern in ('ubpmem_ro*','ublkb*') for p in Path('/dev').glob(pattern)]
 need(not busy and not devices,'active runtime or retained block devices; do not reboot: '+json.dumps({'processes':busy,'devices':devices}))
 need(not Path('/run/systemd/shutdown/scheduled').exists(),'another shutdown is already scheduled')
 stage=Path('/home/jwk/root/memfile-m-reboot-234');need(not stage.exists(),'reboot already attempted; preserve');stage.mkdir(mode=0o700)
 record={'status':'MEMFILE_M_REBOOT_SCHEDULED','oldBoot':'26f2a8a9-769f-418a-85e9-a27c88553106','expectedKernel':'6.6.0-aenv-memfile+','delayMinutes':2,'cancelCommand':'shutdown -c','nRebootRequested':False}
 (stage/'intent.json').write_text(json.dumps(record,indent=2));os.sync()
 subprocess.run(['shutdown','-r','+2','AgentENV memfile M kernel validation'],env=env,check=True,stdin=subprocess.DEVNULL)
 print(json.dumps(record),flush=True)
if __name__=='__main__':main()
