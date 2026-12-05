"""Restore M old default, then read archived NIC/module/boot evidence; never load modules."""
import hashlib,json,os,re,subprocess
from pathlib import Path
OLD='6.6.0-145.3.34.165.oe2403sp3.aarch64'
NEW='6.6.0-aenv-memfile+'
def need(ok,message):
 if not ok:raise RuntimeError(message)
def query(args,limit=10000):
 try:
  p=subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,timeout=30,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C'})
  return {'exit':p.returncode,'stdout':p.stdout[:limit].decode(errors='replace'),'stderr':p.stderr[:1500].decode(errors='replace')}
 except (OSError,subprocess.TimeoutExpired) as e:return {'error':type(e).__name__}
def main():
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent1' and os.uname().release==OLD,'M recovered old kernel required')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()=='782506e1-e051-4c47-aa3e-ebb6b9259e22','recovered boot differs')
 script=Path('/home/jwk/root/memfile-kernel-ready-232/install-reviewed.py')
 need(hashlib.sha256(script.read_bytes()).hexdigest()=='5e3cf148e8b4b9f51ddc6f18a89005e45dd34a753704de7676286043cd1ff1e8','rollback script differs')
 rollback=query(['/usr/bin/python3','-I','-B',str(script),'rollback'])
 default=query(['grubby','--default-kernel']);print('MEMFILE_M_OLD_DEFAULT_RESTORE='+json.dumps({'rollback':rollback,'default':default}),flush=True)
 need(rollback.get('exit')==0 and default.get('stdout','').strip()=='/boot/vmlinuz-'+OLD,'old default not restored; do not reboot')
 r={'kernel':OLD,'default':default,'selinux':query(['getenforce']),'labels':{},'config':{},'dependencies':{},'logs':[]}
 for release in (OLD,NEW):
  config=Path('/boot/config-'+release)
  if config.is_file():r['config'][release]=[x for x in config.read_text().splitlines() if re.match(r'(CONFIG_(MODULE_SIG|SECURITY_LOCKDOWN|LOCK_DOWN|EFI|ACPI|PCI|MLX5)|# CONFIG_MODULE_SIG)',x)]
  for name in ('mlx5_core','mlxfw'):
   q=query(['modinfo','-k',release,'-F','filename',name],2000);r['dependencies'][release+'/'+name]=q
   if q.get('exit')==0:
    p=Path(q['stdout'].strip())
    try:r['labels'][str(p)]={'mode':oct(p.stat().st_mode&0o7777),'label':os.getxattr(p,'security.selinux').decode(errors='replace')}
    except OSError as e:r['labels'][str(p)]={'error':type(e).__name__}
  dep=Path('/lib/modules')/release/'modules.dep'
  if dep.is_file():r['dependencies'][release+'/modules.dep']=[x for x in dep.read_text().splitlines() if '/mlx5_core.ko' in x or '/mlxfw.ko' in x][:12]
 pattern=re.compile(r'Linux version|6\.6\.0-aenv-memfile|mlx5|mlxfw|module_load|module verification|unknown symbol|invalid module|disagrees about|Key was rejected|Required key|ACPI.*(disabled|not found|fail)|EFI.*(not|disabled|fail)|pci.*(fail|error)|avc:.*(module|grubby|efi)',re.I)
 paths=[Path('/var/log/messages')]+sorted(Path('/var/log').glob('messages-*'),reverse=True)[:3]+[Path('/var/log/audit/audit.log')]
 for p in paths:
  if not p.is_file() or p.suffix=='.gz':continue
  try:
   with p.open('rb') as f:
    start=max(0,p.stat().st_size-64*1024**2);f.seek(start)
    if start:f.readline()
    lines=[];hits=0
    for raw in f:
     text=raw.decode(errors='replace').rstrip()
     if pattern.search(text):
      hits+=1;lines.append(text[:2000])
      if len(lines)>180:lines.pop(0)
   r['logs'].append({'path':str(p),'scannedTailBytes':min(p.stat().st_size,64*1024**2),'matches':hits,'lastMatches':lines})
  except OSError as e:r['logs'].append({'path':str(p),'error':type(e).__name__})
 cfg=Path('/etc/grub2-efi.cfg')
 if cfg.exists():
  raw=cfg.read_text(errors='replace');r['grub']={'resolved':str(cfg.resolve()),'sha256':hashlib.sha256(raw.encode()).hexdigest(),'bootLines':[x for x in raw.splitlines() if re.match(r'\s*(menuentry|linux|linuxefi|initrd|initrdefi|set default|load_env)',x)][:100]}
 r['efiRuntime']=Path('/sys/firmware/efi').exists()
 print('MEMFILE_NIC_LOGS='+json.dumps(r),flush=True)
if __name__=='__main__':main()
