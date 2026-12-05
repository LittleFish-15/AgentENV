"""Staged for explicit approval: one-time M experimental boot, retain old saved default."""
import hashlib,json,os,re,shutil,subprocess
from pathlib import Path
TITLE='AgentENV memfile 6.6.0-aenv-memfile+'
OLD='/boot/vmlinuz-6.6.0-145.3.34.165.oe2403sp3.aarch64'
def need(ok,message):
 if not ok:raise RuntimeError(message)
def main():
 os.umask(0o077)
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent1','M root required')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()=='782506e1-e051-4c47-aa3e-ebb6b9259e22','M recovery boot changed')
 env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C'}
 def out(args):return subprocess.check_output([str(x) for x in args],env=env,stdin=subprocess.DEVNULL,text=True,timeout=30).strip()
 need(out(['grubby','--default-kernel'])==OLD,'old default changed')
 need(out(['getenforce'])=='Enforcing','SELinux enforcement changed')
 cfg=Path('/boot/efi/EFI/openEuler/grub.cfg');grubenv=cfg.parent/'grubenv'
 need(Path('/etc/grub2-efi.cfg').resolve()==cfg and cfg.is_file() and grubenv.is_file(),'EFI GRUB paths differ')
 text=cfg.read_text()
 need(text.count("menuentry '"+TITLE+"'")==1 and '${config_directory}/grubenv' in text and 'set default="${next_entry}"' in text and re.search(r'save_env[^\n]*\bnext_entry\b',text),'one-time boot logic not verified; no changes made')
 values=out(['grub2-editenv',grubenv,'list']);before=dict(x.split('=',1) for x in values.splitlines() if '=' in x)
 need('next_entry' not in before or not before['next_entry'],'another one-time boot already pending')
 need(before.get('saved_entry')=='openEuler (6.6.0-145.3.34.165.oe2403sp3.aarch64) 24.03 (LTS-SP3)','old saved entry differs')
 need(not Path('/run/systemd/shutdown/scheduled').exists(),'another shutdown already scheduled')
 image=Path('/boot/vmlinuz-6.6.0-aenv-memfile+')
 need(hashlib.sha256(image.read_bytes()).hexdigest()=='4b435a3dfd0824fcc244da8b787b41575ecbb687dd6c95f4d3db535c883f4e20','Image differs')
 samples=[Path('/usr/lib/modules/6.6.0-aenv-memfile+')/x for x in ('kernel/drivers/net/ethernet/mellanox/mlx5/core/mlx5_core.ko','kernel/drivers/net/ethernet/mellanox/mlxfw/mlxfw.ko','kernel/fs/fat/fat.ko')]+[image,Path('/boot/initramfs-6.6.0-aenv-memfile+.img')]
 out(['matchpathcon','-V']+samples)
 stage=Path('/home/jwk/root/memfile-m-once-boot-241');need(not stage.exists(),'one-time boot already attempted');stage.mkdir(mode=0o700)
 shutil.copy2(grubenv,stage/'grubenv-before');(stage/'selection-before.txt').write_text(values)
 subprocess.run(['grub2-editenv',str(grubenv),'set','next_entry='+TITLE],env=env,check=True,stdin=subprocess.DEVNULL)
 try:
  after=dict(x.split('=',1) for x in out(['grub2-editenv',grubenv,'list']).splitlines() if '=' in x)
  need(after.get('saved_entry')==before['saved_entry'] and after.get('next_entry')==TITLE,'one-time selection differs')
  record={'status':'M_EXPERIMENTAL_ONE_TIME_BOOT_SCHEDULED','nextEntry':TITLE,'savedEntry':after['saved_entry'],'delayMinutes':2,'nChanged':False,'fallback':'old saved default remains; this is not automatic failure detection'}
  (stage/'intent.json').write_text(json.dumps(record,indent=2));os.sync()
  subprocess.run(['shutdown','-r','+2','AgentENV M one-time kernel validation'],env=env,check=True,stdin=subprocess.DEVNULL)
 except BaseException:
  subprocess.run(['grub2-editenv',str(grubenv),'unset','next_entry'],env=env,stdin=subprocess.DEVNULL,check=False)
  raise
 print(json.dumps(record),flush=True)
if __name__=='__main__':main()
