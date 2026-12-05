"""Repair only installed experimental kernel file labels/modes. Keep old default, no reboot/load."""
import hashlib,json,os,stat,subprocess
from pathlib import Path
OLD='6.6.0-145.3.34.165.oe2403sp3.aarch64'
NEW='6.6.0-aenv-memfile+'
def need(ok,message):
 if not ok:raise RuntimeError(message)
def query(args):
 p=subprocess.run([str(x) for x in args],capture_output=True,stdin=subprocess.DEVNULL,timeout=120,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
 return {'exit':p.returncode,'stdout':p.stdout[:14000].decode(errors='replace'),'stderr':p.stderr[:3000].decode(errors='replace')}
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
 os.umask(0o077);host=os.uname().nodename.split('.')[0]
 need(os.geteuid()==0 and host in ('agent1','agent2') and os.uname().release==OLD,'recovered M/N old kernel required')
 default=query(['grubby','--default-kernel']);need(default['exit']==0 and default['stdout'].strip()=='/boot/vmlinuz-'+OLD,'old default not selected; preserve')
 stage=Path('/home/jwk/root/memfile-kernel-labels-240');need(not stage.exists(),'label repair already attempted; preserve');stage.mkdir(mode=0o700)
 modules=Path('/lib/modules')/NEW;root=modules.resolve()
 need(root==Path('/usr/lib/modules')/NEW or root==modules,'installed modules redirected outside expected tree')
 need(modules.is_dir() and modules.stat().st_uid==0,'experimental modules missing/untrusted')
 boot=[Path('/boot')/(x+NEW+('.img' if x=='initramfs-' else '')) for x in ('vmlinuz-','config-','System.map-','initramfs-')]
 for p in boot:need(p.is_file() and not p.is_symlink() and p.stat().st_uid==0,'untrusted boot file')
 need(sha(boot[0])=='4b435a3dfd0824fcc244da8b787b41575ecbb687dd6c95f4d3db535c883f4e20','experimental Image differs')
 samples=[root/'kernel/drivers/net/ethernet/mellanox/mlx5/core/mlx5_core.ko',root/'kernel/drivers/net/ethernet/mellanox/mlxfw/mlxfw.ko',root/'kernel/fs/fat/fat.ko']+boot
 def facts():
  rows={}
  for p in samples:
   need(p.is_file() and not p.is_symlink(),'required sample missing/redirected: '+str(p))
   try:label=os.getxattr(p,'security.selinux').decode(errors='replace')
   except OSError:label=None
   rows[str(p)]={'mode':oct(p.stat().st_mode&0o7777),'label':label,'sha256':sha(p),'expected':query(['matchpathcon','-n',p])}
  return rows
 before=facts();(stage/'before.json').write_text(json.dumps(before,indent=2))
 count=0
 for parent,dirs,files in os.walk(root,followlinks=False):
  p=Path(parent);need(not p.is_symlink() and p.stat().st_uid==0,'unexpected module directory owner/link')
  for name in dirs+files:need(not (p/name).is_symlink() and (p/name).stat().st_uid==0,'unexpected module entry owner/link')
  p.chmod(0o755)
  for name in files:
   f=p/name;need(stat.S_ISREG(f.stat().st_mode),'nonregular module entry');f.chmod(0o644);count+=1
 for p in boot:p.chmod(0o644)
 repair=query(['restorecon','-RF',root]+boot);(stage/'restorecon.json').write_text(json.dumps(repair,indent=2));need(repair['exit']==0,'restorecon failed; do not reboot')
 checks=query(['matchpathcon','-V',root]+samples);need(checks['exit']==0,'sample policy labels still differ')
 dry=query(['restorecon','-nRFv',root]+boot);need(dry['exit']==0 and not dry['stdout'].strip() and not dry['stderr'].strip(),'remaining policy label differences; do not reboot')
 after=facts();need(all(after[k]['sha256']==v['sha256'] for k,v in before.items()),'sample file bytes unexpectedly changed')
 need(query(['getenforce'])['stdout'].strip()=='Enforcing','SELinux enforcement changed')
 result={'status':'EXPERIMENTAL_KERNEL_FILE_LABELS_REPAIRED_OLD_KERNEL_RETAINED','host':host,'currentKernel':os.uname().release,'oldDefault':default['stdout'].strip(),'filesNormalized':count,'before':before,'after':after,'policyCheck':checks,'recursiveDryRun':dry,'modulesLoaded':False,'rebootRequested':False,'bootSelection':{'defaultIndex':query(['grubby','--default-index']),'efiEnvironment':query(['grub2-editenv','/boot/efi/EFI/openEuler/grubenv','list'])}}
 (stage/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
if __name__=='__main__':main()
