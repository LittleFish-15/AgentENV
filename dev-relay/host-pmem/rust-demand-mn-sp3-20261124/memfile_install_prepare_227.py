"""M-only private initramfs preparation and SCP delivery. Does not install or reboot."""
import base64,hashlib,json,os,pwd,shutil,stat,subprocess
from pathlib import Path
RELEASE='6.6.0-aenv-memfile+'
PIN='SHA256:OWbB11cJjmHBjk27fV7+OP7/ksWj/AxB7g7iuh5bYzM'
REMOTE='jwk@90.96.12.112'
DEST='/home/jwk/agent/sp3-mn/memfile-platform-227.tar'
def need(ok,message):
 if not ok:raise RuntimeError(message)
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
def main():
 os.umask(0o077)
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent1','M root required')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()=='26f2a8a9-769f-418a-85e9-a27c88553106','boot changed')
 stage=Path('/home/jwk/root/memfile-install-prepare-227');need(not stage.exists() and stage.parent.resolve()==stage.parent,'stage exists or redirected');stage.mkdir(mode=0o700)
 env=dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin',HOME='/root',LC_ALL='C')
 def run(label,args,timeout=300):
  print('MEMFILE_INSTALL_PREPARE_PHASE='+label,flush=True)
  with (stage/(label+'.log')).open('xb') as f:p=subprocess.run([str(x) for x in args],stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,timeout=timeout,env=env)
  need(p.returncode==0,'phase failed; retain local log: '+label)
 package=Path('/home/jwk/root/memfile-deploy-prepare-226/kernel-'+RELEASE+'.tar.gz')
 need(sha(package)=='0d2c5055b814882728b4a2dfec1bb55b3cc3a04a4f4ff690a511e250671931a4','kernel package differs')
 modules=Path('/home/jwk/root/memfile-deploy-prepare-226/payload/lib/modules')/RELEASE
 need(modules.is_dir(),'staged modules missing')
 initrd=stage/('initramfs-'+RELEASE+'.img')
 run('initramfs',['dracut','--force','--hostonly','--kver',RELEASE,'--kmoddir',modules,initrd],1200)
 run('initramfs-inspect',['lsinitrd',initrd])
 boot=Path('/home/jwk/root/memfile-deploy-prepare-226/payload/boot')
 required=sum(p.stat().st_size for p in boot.iterdir() if p.is_file())+initrd.stat().st_size
 free=shutil.disk_usage('/boot').free
 need(free>=required+100*1024**2,'boot needs new files plus 100 MiB reserve; no installation made')
 user=pwd.getpwnam('jwk');known=Path(user.pw_dir)/'.ssh/known_hosts';info=known.lstat()
 need(stat.S_ISREG(info.st_mode) and info.st_uid==user.pw_uid and not info.st_mode&0o022,'known_hosts untrusted')
 entries=subprocess.check_output(['ssh-keygen','-F','90.96.12.112','-f',str(known)],env=env,text=True).splitlines()
 def fp(key):return 'SHA256:'+base64.b64encode(hashlib.sha256(base64.b64decode(key,validate=True)).digest()).decode().rstrip('=')
 need(any(len(x.split())>=3 and x.split()[1]=='ssh-ed25519' and fp(x.split()[2])==PIN for x in entries),'pinned N host key absent')
 scan=subprocess.check_output(['ssh-keyscan','-T','12','-t','ed25519','90.96.12.112'],env=env,text=True,timeout=20).splitlines()
 network=[fp(x.split()[2]) for x in scan if len(x.split())>=3 and x.split()[0]=='90.96.12.112' and x.split()[1]=='ssh-ed25519']
 need(network and set(network)=={PIN},'N network host key differs; preserve trust records')
 outgoing=stage/'files';outgoing.mkdir(mode=0o700)
 os.link(package,outgoing/package.name)
 files={package.name:sha(package)}
 for name,digest,path in [('agentenv-ub-provider','f5ea321802d890ca498ac69a75d989320fc5c88b951bd3d24a3c8f14e5309fe9','/home/jwk/root/memfile-native-build-222/artifacts/agentenv-ub-provider'),('server','cce7a8c67b047f8c915c118c1cd9f733e022b681ec90b58e9d73866815abbb6e','/home/jwk/root/memfile-native-build-222/artifacts/server'),('aenv-export-memory','4db51aca941012950918bf6a77d4e164327179bbdb001d5084ac4b69e3aaa766','/home/jwk/root/memfile-native-build-222/artifacts/aenv-export-memory'),('firecracker','def3f5b722da1647f80f958674e5355a91669470a22d4b45bfa7263fac86f2b4','/home/jwk/root/memfile-platform-build-223/target/aarch64-unknown-linux-gnu/release/firecracker'),('obmm_demand_test','4a2efc3b892fe9d36855fb5340a70e88e43e8fce9a8dd5438eb654adb2611b3d','/home/jwk/root/memfile-deploy-prepare-226/obmm_demand_test')]:
  p=Path(path);need(sha(p)==digest,'artifact differs: '+name);shutil.copy2(p,outgoing/name);files[name]=digest
 (outgoing/'manifest.json').write_text(json.dumps({'release':RELEASE,'files':files,'binaryCommit':'25eef42052fd53a602a79fc5903467d8105ab243','kernelCommit':'725ae62b051f4ecd0a285d343bf0d965f12fb279','firecrackerCommit':'17176d2889f543c7900e404d367516c77002f447'},indent=2))
 transfer=Path('/home/jwk/agent/sp3-mn/memfile-transfer-227');need(not transfer.exists() and transfer.parent.resolve()==transfer.parent,'transfer stage exists or redirected');transfer.mkdir(mode=0o750);os.chown(transfer,0,user.pw_gid)
 bundle=transfer/'memfile-platform-227.tar'
 run('bundle',['tar','-C',outgoing,'-cf',bundle]+sorted(p.name for p in outgoing.iterdir()),600)
 os.chown(bundle,0,user.pw_gid);bundle.chmod(0o640)
 check=subprocess.run(['runuser','-u','jwk','--','test','-r',str(bundle)],env=env);need(check.returncode==0,'jwk cannot read scoped transfer bundle')
 identity={'path':str(bundle),'bytes':bundle.stat().st_size,'sha256':sha(bundle),'destination':REMOTE+':'+DEST,'hostKey':PIN}
 (stage/'transfer.json').write_text(json.dumps(identity,indent=2));print('MEMFILE_TRANSFER_PIN='+json.dumps(identity),flush=True)
 with open('/dev/tty','r+b',buffering=0) as tty:
  tty.write(b'Preparing SCP to N using the existing pinned host key. Enter jwk password when SSH asks.\n')
  opts=['-o','StrictHostKeyChecking=yes','-o','HostKeyAlgorithms=ssh-ed25519','-o','ConnectTimeout=15']
  p=subprocess.run(['runuser','-u','jwk','--','ssh']+opts+[REMOTE,'test','!','-e',DEST],stdin=tty,stdout=tty,stderr=tty,timeout=120,env=env);need(p.returncode==0,'N destination exists or unavailable; preserve')
  p=subprocess.run(['runuser','-u','jwk','--','scp']+opts+['--',str(bundle),REMOTE+':'+DEST],stdin=tty,stdout=tty,stderr=tty,timeout=1800,env=env);need(p.returncode==0,'SCP failed; preserve partial destination')
 result={'status':'MEMFILE_INITRAMFS_PREPARED_SCP_SENT_NOT_INSTALLED','transfer':identity,'mInitramfs':{'path':str(initrd),'sha256':sha(initrd),'bytes':initrd.stat().st_size},'mBootRequiredBytes':required,'mBootFreeBytes':free,'nChecksumVerified':False,'liveBootChanged':False}
 (stage/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
if __name__=='__main__':main()
