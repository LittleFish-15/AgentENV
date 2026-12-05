"""Prepare reviewed kernel install/rollback plans; never invoke installation."""
import base64,hashlib,json,os,shutil,stat,subprocess,tarfile
from pathlib import Path
RELEASE='6.6.0-aenv-memfile+'
OLD='6.6.0-145.3.34.165.oe2403sp3.aarch64'
INSTALLER='IiIiUHJlcGFyZWQgZm9yIGV4cGxpY2l0IGtlcm5lbC1tYWludGVuYW5jZSBhcHByb3ZhbDsgbm90IGludm9rZWQgYnkgcHJlcGFyYXRpb24gdGFza3MuIiIiCmltcG9ydCBoYXNobGliLGpzb24sb3Msc2h1dGlsLHN1YnByb2Nlc3Msc3lzCmZyb20gcGF0aGxpYiBpbXBvcnQgUGF0aApSRUxFQVNFPSc2LjYuMC1hZW52LW1lbWZpbGUrJwpPTEQ9JzYuNi4wLTE0NS4zLjM0LjE2NS5vZTI0MDNzcDMuYWFyY2g2NCcKZGVmIG5lZWQob2ssbWVzc2FnZSk6CiBpZiBub3Qgb2s6cmFpc2UgUnVudGltZUVycm9yKG1lc3NhZ2UpCmRlZiBzaGEocCk6CiBoPWhhc2hsaWIuc2hhMjU2KCkKIHdpdGggcC5vcGVuKCdyYicpIGFzIGY6CiAgZm9yIGIgaW4gaXRlcihsYW1iZGE6Zi5yZWFkKDEwMjQqMTAyNCksYicnKTpoLnVwZGF0ZShiKQogcmV0dXJuIGguaGV4ZGlnZXN0KCkKZGVmIG1haW4oKToKIG5lZWQob3MuZ2V0ZXVpZCgpPT0wIGFuZCBsZW4oc3lzLmFyZ3YpPT0yIGFuZCBzeXMuYXJndlsxXSBpbiAoJ2luc3RhbGwnLCdyb2xsYmFjaycpLCdyb290IGluc3RhbGx8cm9sbGJhY2sgcmVxdWlyZWQnKQogYmFzZT1QYXRoKF9fZmlsZV9fKS5yZXNvbHZlKCkucGFyZW50O3BsYW49anNvbi5sb2FkcygoYmFzZS8naW5zdGFsbC1wbGFuLmpzb24nKS5yZWFkX3RleHQoKSkKIG5lZWQoUGF0aCgnL2V0Yy9tYWNoaW5lLWlkJykucmVhZF90ZXh0KCkuc3RyaXAoKT09cGxhblsnbWFjaGluZUlkJ10sJ21hY2hpbmUgZGlmZmVycycpCiBlbnY9eydQQVRIJzonL3Vzci9zYmluOi91c3IvYmluOi9zYmluOi9iaW4nLCdIT01FJzonL3Jvb3QnLCdMQ19BTEwnOidDJ30KIGRlZiBydW4oYXJncyk6c3VicHJvY2Vzcy5ydW4oW3N0cih4KSBmb3IgeCBpbiBhcmdzXSxjaGVjaz1UcnVlLHN0ZGluPXN1YnByb2Nlc3MuREVWTlVMTCxlbnY9ZW52KQogb2xkPVBhdGgoJy9ib290L3ZtbGludXotJytPTEQpCiBuZWVkKG9sZC5pc19maWxlKCkgYW5kIHNoYShvbGQpPT1wbGFuWydvbGRJbWFnZVNoYTI1NiddLCdvbGQgZmFsbGJhY2sgaW1hZ2UgZGlmZmVycycpCiBpZiBzeXMuYXJndlsxXT09J3JvbGxiYWNrJzoKICBydW4oWydncnViYnknLCctLXNldC1kZWZhdWx0JyxvbGRdKTtwcmludCgnT0xEX0tFUk5FTF9ERUZBVUxUX1JFU1RPUkVEX1JFQk9PVF9OT1RfUkVRVUVTVEVEJyk7cmV0dXJuCiBuZWVkKFBhdGgoJy9wcm9jL3N5cy9rZXJuZWwvcmFuZG9tL2Jvb3RfaWQnKS5yZWFkX3RleHQoKS5zdHJpcCgpPT1wbGFuWydib290SWQnXSBhbmQgb3MudW5hbWUoKS5yZWxlYXNlPT1PTEQsJ3ByZS1pbnN0YWxsIGJvb3QgZGlmZmVycycpCiBuZWVkKHN1YnByb2Nlc3MuY2hlY2tfb3V0cHV0KFsnZ3J1YmJ5JywnLS1kZWZhdWx0LWtlcm5lbCddLGVudj1lbnYsdGV4dD1UcnVlKS5zdHJpcCgpPT1zdHIob2xkKSwnb2xkIGRlZmF1bHQgY2hhbmdlZCcpCiBuZWVkKCdTZWN1cmVCb290IGRpc2FibGVkJyBpbiBzdWJwcm9jZXNzLmNoZWNrX291dHB1dChbJ21va3V0aWwnLCctLXNiLXN0YXRlJ10sZW52PWVudix0ZXh0PVRydWUpLCdTZWN1cmUgQm9vdCBzdGF0ZSBkaWZmZXJzJykKIHRhcmdldD1QYXRoKCcvbGliL21vZHVsZXMnKS9SRUxFQVNFCiBuYW1lcz0oJ3ZtbGludXotJywnY29uZmlnLScsJ1N5c3RlbS5tYXAtJywnaW5pdHJhbWZzLScpCiBkZXN0aW5hdGlvbnM9W1BhdGgoJy9ib290JykvKG4rUkVMRUFTRSsoJy5pbWcnIGlmIG49PSdpbml0cmFtZnMtJyBlbHNlICcnKSkgZm9yIG4gaW4gbmFtZXNdCiBuZWVkKG5vdCBvcy5wYXRoLmxleGlzdHModGFyZ2V0KSBhbmQgYWxsKG5vdCBvcy5wYXRoLmxleGlzdHMocCkgZm9yIHAgaW4gZGVzdGluYXRpb25zKSwnbmV3IHJlbGVhc2UgYWxyZWFkeSBwcmVzZW50OyByZWNvbmNpbGUgd2l0aG91dCByZXRyeScpCiBuZWVkKHNodXRpbC5kaXNrX3VzYWdlKCcvYm9vdCcpLmZyZWU+PXBsYW5bJ2Jvb3RSZXF1aXJlZEJ5dGVzJ10rMTAwKjEwMjQqKjIsJ2Jvb3QgcmVzZXJ2ZSBubyBsb25nZXIgYXZhaWxhYmxlJykKIHBheWxvYWQ9UGF0aChwbGFuWydwYXlsb2FkJ10pO2luaXRyZD1QYXRoKHBsYW5bJ2luaXRyYW1mcyddWydwYXRoJ10pCiBmb3IgbmFtZSxkaWdlc3QgaW4gcGxhblsnYm9vdEZpbGVzJ10uaXRlbXMoKTpuZWVkKHNoYShwYXlsb2FkLydib290Jy9uYW1lKT09ZGlnZXN0LCdib290IGlucHV0IGRpZmZlcnM6ICcrbmFtZSkKIG5lZWQoc2hhKGluaXRyZCk9PXBsYW5bJ2luaXRyYW1mcyddWydzaGEyNTYnXSwnaW5pdHJhbWZzIGRpZmZlcnMnKQogam91cm5hbD1iYXNlLydpbnN0YWxsYXRpb24uanNvbic7bmVlZChub3Qgam91cm5hbC5leGlzdHMoKSwnaW5zdGFsbGF0aW9uIGFscmVhZHkgYXR0ZW1wdGVkOyByZWNvbmNpbGUgZmlyc3QnKQogam91cm5hbC53cml0ZV90ZXh0KGpzb24uZHVtcHMoeydwaGFzZSc6J0lOU1RBTExfSU5URU5UJywncmVsZWFzZSc6UkVMRUFTRSwnb2xkRGVmYXVsdCc6c3RyKG9sZCl9KSk7am91cm5hbC5jaG1vZCgwbzYwMCkKICMgQWRkaXRpdmUgcGF0aHMgb25seS4gRXhpc3RpbmcgaW5zdGFsbGVkIGtlcm5lbHMvbW9kdWxlcyBhbmQgcnVubmluZyBzZXJ2aWNlcyBhcmUgcmV0YWluZWQuCiBzaHV0aWwuY29weXRyZWUocGF5bG9hZC8nbGliL21vZHVsZXMnL1JFTEVBU0UsdGFyZ2V0LGlnbm9yZT1zaHV0aWwuaWdub3JlX3BhdHRlcm5zKCdidWlsZCcsJ3NvdXJjZScpKQogcnVuKFsnZGVwbW9kJywnLWEnLFJFTEVBU0VdKQogZm9yIG5hbWUgaW4gcGxhblsnYm9vdEZpbGVzJ106c2h1dGlsLmNvcHkyKHBheWxvYWQvJ2Jvb3QnL25hbWUsUGF0aCgnL2Jvb3QnKS9uYW1lKQogc2h1dGlsLmNvcHkyKGluaXRyZCxkZXN0aW5hdGlvbnNbLTFdKQogb3Muc3luYygpCiBydW4oWydncnViYnknLCctLWFkZC1rZXJuZWwnLGRlc3RpbmF0aW9uc1swXSwnLS1pbml0cmQnLGRlc3RpbmF0aW9uc1stMV0sJy0tdGl0bGUnLCdBZ2VudEVOViBtZW1maWxlICcrUkVMRUFTRSwnLS1jb3B5LWRlZmF1bHQnXSkKIHJ1bihbJ2dydWJieScsJy0taW5mbz0nK3N0cihkZXN0aW5hdGlvbnNbMF0pXSkKIHJ1bihbJ2dydWJieScsJy0tc2V0LWRlZmF1bHQnLGRlc3RpbmF0aW9uc1swXV0pCiBuZWVkKHN1YnByb2Nlc3MuY2hlY2tfb3V0cHV0KFsnZ3J1YmJ5JywnLS1kZWZhdWx0LWtlcm5lbCddLGVudj1lbnYsdGV4dD1UcnVlKS5zdHJpcCgpPT1zdHIoZGVzdGluYXRpb25zWzBdKSwnbmV3IGRlZmF1bHQgdmVyaWZpY2F0aW9uIGZhaWxlZDsgcm9sbGJhY2sgY29tbWFuZCBwcmVwYXJlZCcpCiBqb3VybmFsLndyaXRlX3RleHQoanNvbi5kdW1wcyh7J3BoYXNlJzonSU5TVEFMTEVEX1JFQk9PVF9SRVFVSVJFRCcsJ3JlbGVhc2UnOlJFTEVBU0UsJ29sZERlZmF1bHQnOnN0cihvbGQpfSkpO29zLnN5bmMoKQogcHJpbnQoJ01FTUZJTEVfS0VSTkVMX0lOU1RBTExFRF9OT1RfUkVCT09URUQnKQppZiBfX25hbWVfXz09J19fbWFpbl9fJzptYWluKCkK'
FILES={'kernel-6.6.0-aenv-memfile+.tar.gz':'0d2c5055b814882728b4a2dfec1bb55b3cc3a04a4f4ff690a511e250671931a4','agentenv-ub-provider':'f5ea321802d890ca498ac69a75d989320fc5c88b951bd3d24a3c8f14e5309fe9','server':'cce7a8c67b047f8c915c118c1cd9f733e022b681ec90b58e9d73866815abbb6e','aenv-export-memory':'4db51aca941012950918bf6a77d4e164327179bbdb001d5084ac4b69e3aaa766','firecracker':'def3f5b722da1647f80f958674e5355a91669470a22d4b45bfa7263fac86f2b4','obmm_demand_test':'4a2efc3b892fe9d36855fb5340a70e88e43e8fce9a8dd5438eb654adb2611b3d'}
def need(ok,message):
 if not ok:raise RuntimeError(message)
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
def extract(archive,destination,outer=False):
 destination.mkdir(mode=0o700)
 seen=set();total=0
 with tarfile.open(archive,'r:*') as t:
  for member in t:
   parts=Path(member.name).parts
   need(parts and not member.name.startswith('/') and '..' not in parts and member.name not in seen,'unsafe/duplicate archive member')
   seen.add(member.name);need(member.isdir() or member.isfile(),'nonregular archive member rejected')
   if outer:need(member.isfile() and member.name in set(FILES)|{'manifest.json'},'unexpected transfer member')
   else:need(parts[0] in ('boot','lib'),'unexpected kernel payload path')
   target=destination.joinpath(*parts);target.parent.mkdir(parents=True,exist_ok=True)
   if member.isdir():target.mkdir(exist_ok=True)
   else:
    total+=member.size;need(total<=20*1024**3,'archive expansion exceeds bound')
    with t.extractfile(member) as src,target.open('xb') as out:shutil.copyfileobj(src,out,1024*1024)
   target.chmod(member.mode&0o755)
 if outer:need(seen==set(FILES)|{'manifest.json'},'incomplete transfer archive')
def main():
 os.umask(0o077);host=os.uname().nodename.split('.')[0]
 boots={'agent1':'26f2a8a9-769f-418a-85e9-a27c88553106','agent2':'93e5e021-0327-49d4-94f5-82070e012f16'}
 need(os.geteuid()==0 and host in boots,'M/N root required')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==boots[host] and os.uname().release==OLD,'boot/kernel changed')
 stage=Path('/home/jwk/root/memfile-kernel-ready-232');need(not stage.exists() and stage.parent.resolve()==stage.parent,'stage exists or redirected');stage.mkdir(mode=0o700)
 env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C'}
 def run(label,args,timeout=300):
  print('MEMFILE_KERNEL_READY_PHASE='+label,flush=True)
  with (stage/(label+'.log')).open('xb') as log:p=subprocess.run([str(x) for x in args],env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=timeout)
  if p.returncode:print((stage/(label+'.log')).read_text(errors='replace')[-14000:],flush=True)
  need(p.returncode==0,'readiness phase failed: '+label)
 if host=='agent2':
  need(shutil.disk_usage(stage).free>=12*1024**3,'insufficient staging space')
  incoming=Path('/home/jwk/agent/sp3-mn/memfile-platform-227.tar');info=incoming.lstat()
  need(stat.S_ISREG(info.st_mode) and info.st_size==1214658560,'received bundle absent/short/nonregular')
  frozen=stage/'received.tar'
  fd=os.open(incoming,os.O_RDONLY|os.O_NOFOLLOW)
  with os.fdopen(fd,'rb') as src,frozen.open('xb') as out:shutil.copyfileobj(src,out,1024*1024)
  need(sha(frozen)=='e76f48777e5f5b453024beb5a539f0239e9c82a2a07698df4422b2f201d73f69','received bundle SHA differs')
  files=stage/'files';extract(frozen,files,True)
  manifest=json.loads((files/'manifest.json').read_text());need(manifest['files']==FILES and manifest['release']==RELEASE,'transfer manifest differs')
  for name,digest in FILES.items():need(sha(files/name)==digest,'received artifact differs: '+name)
  payload=stage/'payload';extract(files/('kernel-'+RELEASE+'.tar.gz'),payload)
  initrd=stage/('initramfs-'+RELEASE+'.img')
  run('initramfs',['dracut','--force','--hostonly','--kver',RELEASE,'--kmoddir',payload/'lib/modules'/RELEASE,initrd],1200)
 else:
  payload=Path('/home/jwk/root/memfile-deploy-prepare-226/payload')
  initrd=Path('/home/jwk/root/memfile-install-prepare-227')/('initramfs-'+RELEASE+'.img')
  need(sha(initrd)=='c79b2d4b8293617753f550e4045bae6a32e5b040cf70661ccc39999bde1ac340','M initramfs differs')
 run('initramfs-check',['lsinitrd',initrd])
 image=payload/'boot'/('vmlinuz-'+RELEASE);need(sha(image)=='4b435a3dfd0824fcc244da8b787b41575ecbb687dd6c95f4d3db535c883f4e20','prepared Image differs')
 bootfiles={p.name:sha(p) for p in (payload/'boot').iterdir() if p.is_file()}
 need(set(bootfiles)=={'vmlinuz-'+RELEASE,'config-'+RELEASE,'System.map-'+RELEASE},'unexpected boot files')
 required=sum((payload/'boot'/name).stat().st_size for name in bootfiles)+initrd.stat().st_size
 free=shutil.disk_usage('/boot').free;need(free>=required+100*1024**2,'insufficient boot reserve')
 old=Path('/boot/vmlinuz-'+OLD);need(subprocess.check_output(['grubby','--default-kernel'],env=env,text=True).strip()==str(old),'default changed')
 need('SecureBoot disabled' in subprocess.check_output(['mokutil','--sb-state'],env=env,text=True),'Secure Boot changed')
 plan={'release':RELEASE,'host':host,'machineId':Path('/etc/machine-id').read_text().strip(),'bootId':boots[host],'payload':str(payload),'bootFiles':bootfiles,'initramfs':{'path':str(initrd),'bytes':initrd.stat().st_size,'sha256':sha(initrd)},'bootRequiredBytes':required,'bootFreeBytes':free,'oldImageSha256':sha(old),'oldDefault':str(old),'installEffect':'add new modules and boot files; add boot entry; select new default; no reboot; retain old kernel','rollbackEffect':'select old kernel default; no reboot; retain files'}
 (stage/'install-plan.json').write_text(json.dumps(plan,indent=2));code=base64.b64decode(INSTALLER);(stage/'install-reviewed.py').write_bytes(code)
 result={'status':'MEMFILE_KERNEL_READY_FOR_EXPLICIT_INSTALL_APPROVAL_NOT_INSTALLED','host':host,'plan':plan,'installerSha256':hashlib.sha256(code).hexdigest(),'planSha256':sha(stage/'install-plan.json')}
 (stage/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
if __name__=='__main__':main()
