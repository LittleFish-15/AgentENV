"""Read boot/deployment conditions; on M stage built artifacts only. No live installation."""
import hashlib,json,os,shutil,stat,subprocess,time
from pathlib import Path

def need(ok,message):
 if not ok:raise RuntimeError(message)
def sha(path):
 h=hashlib.sha256()
 with path.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
def query(args,limit=18000):
 try:
  p=subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,timeout=30,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
  return {'exit':p.returncode,'stdout':p.stdout[:limit].decode(errors='replace'),'stderr':p.stderr[:1500].decode(errors='replace')}
 except (OSError,subprocess.TimeoutExpired) as e:return {'error':type(e).__name__}
def main():
 os.umask(0o077);host=os.uname().nodename.split('.')[0]
 boots={'agent1':'26f2a8a9-769f-418a-85e9-a27c88553106','agent2':'93e5e021-0327-49d4-94f5-82070e012f16'}
 need(os.geteuid()==0 and host in boots,'M/N root required')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==boots[host],'boot changed; preserve')
 stage=Path('/home/jwk/root/memfile-deploy-prepare-225');need(stage.parent.resolve()==stage.parent and not stage.exists(),'stage redirected or already attempted')
 stage.mkdir(mode=0o700)
 info={'hostname':host,'kernel':os.uname().release,'boot':boots[host],'commands':{}}
 for label,args in [('boot-space',['df','-B1','/boot','/boot/efi','/home/jwk/root']),('mounts',['findmnt','-no','TARGET,SOURCE,FSTYPE,OPTIONS','/boot']),('boot-entries',['grubby','--info=ALL']),('default-kernel',['grubby','--default-kernel']),('secureboot',['mokutil','--sb-state']),('loaded-modules',['lsmod']),('kernel-packages',['rpm','-q','kernel','kernel-core','kernel-modules','dracut','grubby']),('services',['systemctl','list-units','--state=running','--no-legend','--no-pager']),('process-names',['ps','-eo','pid,uid,comm'])]:
  v=query(args)
  if label in ('services','process-names'):
   import re
   v['stdout']='\n'.join(x for x in v.get('stdout','').splitlines() if re.search(r'aenv|agentenv|firecracker|ubse|ubsm|casm|lcne|fje',x,re.I))
  info['commands'][label]=v
 info['efi']=Path('/sys/firmware/efi').exists();info['tools']={x:shutil.which(x) for x in ('dracut','grubby','depmod','tar','gcc','scp')}
 config=Path('/boot/config-'+os.uname().release)
 if config.is_file():info['configSha256']=sha(config)
 (stage/'deployment-inputs.json').write_text(json.dumps(info,indent=2));print('MEMFILE_DEPLOYMENT_INPUTS='+json.dumps(info),flush=True)
 if host=='agent1':
  build=Path('/home/jwk/root/memfile-platform-build-224');manifest=json.loads((build/'result.json').read_text())
  need(manifest['status']=='MEMFILE_PLATFORM_NATIVE_BUILT_NOT_INSTALLED' and manifest['kernel']['commit']=='725ae62b051f4ecd0a285d343bf0d965f12fb279','build manifest differs')
  source=build/'kernel';obj=build/'kernel-out';image=obj/'arch/arm64/boot/Image'
  need(sha(image)==manifest['kernel']['sha256']=='4b435a3dfd0824fcc244da8b787b41575ecbb687dd6c95f4d3db535c883f4e20','Image differs')
  need(sha(obj/'.config')==manifest['kernel']['configSha256'],'built config differs')
  release=(obj/'include/config/kernel.release').read_text().strip();need(release.startswith('6.6.0-aenv-memfile') and '/' not in release,'unexpected build release')
  def run(label,args,timeout=300):
   print('MEMFILE_PREPARE_PHASE='+label,flush=True)
   with (stage/(label+'.log')).open('xb') as f:
    p=subprocess.run([str(x) for x in args],cwd=source,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,timeout=timeout)
   if p.returncode:
    print((stage/(label+'.log')).read_text(errors='replace')[-16000:],flush=True)
   need(p.returncode==0,'prepare phase failed: '+label)
  headers=stage/'headers'
  run('headers',['make','O='+str(obj),'ARCH=arm64','INSTALL_HDR_PATH='+str(headers),'headers_install'])
  run('selftest-build',['gcc','-O2','-Wall','-Wextra','-Werror','-pthread','-I'+str(headers/'include'),source/'tools/testing/selftests/memfd/obmm_demand_test.c','-o',stage/'obmm_demand_test'])
  payload=stage/'payload';payload.mkdir(mode=0o700)
  run('modules-stage',['make','O='+str(obj),'ARCH=arm64','INSTALL_MOD_PATH='+str(payload),'modules_install'],900)
  boot=payload/'boot';boot.mkdir()
  for src,name in [(image,'vmlinuz-'+release),(obj/'.config','config-'+release),(obj/'System.map','System.map-'+release)]:shutil.copy2(src,boot/name)
  package=stage/('kernel-'+release+'.tar.gz')
  run('package',['tar','-C',payload,'--exclude=lib/modules/*/build','--exclude=lib/modules/*/source','-czf',package,'boot','lib'],900)
  result={'status':'MEMFILE_KERNEL_PACKAGE_PREPARED_NOT_INSTALLED','release':release,'kernelCommit':manifest['kernel']['commit'],'package':{'path':str(package),'bytes':package.stat().st_size,'sha256':sha(package)},'imageSha256':sha(image),'selftest':{'path':str(stage/'obmm_demand_test'),'sha256':sha(stage/'obmm_demand_test'),'executed':False},'liveBootChanged':False}
  (stage/'package.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
 print('MEMFILE_DEPLOY_PREPARATION_COMPLETED_NO_LIVE_INSTALL',flush=True)
if __name__=='__main__':main()
