"""Build fixed Firecracker and inventory kernel build inputs. No installation or runtime changes."""
import hashlib,json,os,re,shutil,signal,stat,subprocess,time
from pathlib import Path

COMMIT='a8d4a6cd831787f92652d2cf33f163ca5f6baa5d'
TREE='8727f77a853ca5ad4cb41e5ffae0c6312d842331'
STAGE=Path('/home/jwk/root/memfile-platform-build-224')
OLD=Path('/root/agentenv-sp3/shared-lower-build-015-h9592gm_')
def need(ok,message):
 if not ok:raise RuntimeError(message)
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
def main():
 os.umask(0o077)
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent1' and os.uname().machine=='aarch64','M root ARM64 required')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()=='26f2a8a9-769f-418a-85e9-a27c88553106','boot changed; preserve')
 need(STAGE.parent.resolve()==STAGE.parent and STAGE.parent.stat().st_uid==0 and not STAGE.parent.stat().st_mode&0o022,'unprotected stage parent')
 need(not os.path.lexists(STAGE),'build already attempted; preserve logs and outputs')
 need((OLD/'AgentENV/.git').exists() and (OLD/'target').resolve()==OLD/'target','existing build cache unavailable or redirected')
 need(shutil.disk_usage(STAGE.parent).free>=8*1024**3,'less than 8 GiB free for build')
 STAGE.mkdir(mode=0o700)
 env={k:v for k,v in os.environ.items() if k.lower() in ('http_proxy','https_proxy','all_proxy','no_proxy') or k in ('SSL_CERT_FILE','SSL_CERT_DIR')}
 env.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',HOME='/root',LC_ALL='C',GIT_TERMINAL_PROMPT='0',CARGO_HOME='/root/.cargo',RUSTUP_HOME='/home/jwk/.rustup',LIBCLANG_PATH='/usr/lib64',CARGO_BUILD_JOBS='4',CMAKE_BUILD_PARALLEL_LEVEL='4',CARGO_INCREMENTAL='0',CARGO_TARGET_DIR=str(OLD/'target'))
 candidates=list(Path('/home/jwk/.rustup/toolchains').glob('1.93.0-aarch64-*/bin'))
 candidates.extend((Path('/home/jwk/.cargo/bin'),Path('/home/jwk/.local/rustup/bin')))
 for parent in (Path('/home/jwk'),Path('/root/agentenv-sp3'),Path('/root/opt')):
  if parent.is_dir():
   candidates.extend(sorted(parent.glob('*rust*/bin')))
   candidates.extend(sorted(parent.glob('*rust*/*/bin')))
 selected=None;probes=[]
 for directory in dict.fromkeys(candidates):
  if not (directory/'cargo').is_file() or not (directory/'rustc').is_file():continue
  actual=dict(env,PATH=str(directory)+':'+env['PATH'],RUSTC=str(directory/'rustc'))
  try:
   p=subprocess.run([str(directory/'rustc'),'-vV'],env=actual,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=15)
   details=p.stdout[:8192].decode('utf-8','replace');probes.append({'directory':str(directory),'exit':p.returncode,'details':details})
   if p.returncode==0 and re.search(r'^release: 1\.93\.0$',details,re.M) and 'host: aarch64-unknown-linux-gnu' in details:
    selected=directory;env=actual;break
  except (OSError,subprocess.TimeoutExpired) as e:probes.append({'directory':str(directory),'error':type(e).__name__})
 (STAGE/'toolchain-probes.json').write_text(json.dumps(probes,indent=2))
 print('MEMFILE_TOOLCHAIN_PROBES='+json.dumps(probes),flush=True)
 need(selected is not None,'verified Rust 1.93 ARM64 toolchain unavailable; see probe records')
 def run(label,args,cwd=STAGE,timeout=300):
  print('MEMFILE_BUILD_PHASE='+label,flush=True)
  log=STAGE/(label+'.log')
  with log.open('xb') as f:
   p=subprocess.Popen([str(x) for x in args],cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
   try:code=p.wait(timeout=timeout)
   except subprocess.TimeoutExpired:
    os.killpg(p.pid,signal.SIGTERM)
    try:p.wait(timeout=15)
    except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait()
    raise RuntimeError('build phase timeout: '+label)
  with log.open('rb') as f:f.seek(max(0,log.stat().st_size-40000));tail=f.read().decode('utf-8','replace')
  print(tail,flush=True)
  need(code==0,'build phase failed: '+label+'; local full log retained')
  return tail
 previous=Path('/home/jwk/root/memfile-platform-build-223')
 source=previous/'firecracker'
 need(source.resolve()==source,'Firecracker source redirected')
 tree=run('fc-tree',['git','write-tree'],source).strip()
 need(tree=='646d96fed18c99bb68c66297f20c873ca2f067ce','prior Firecracker source differs')
 run('fc-clean',['git','diff','--exit-code'],source)
 # Supply only a missing linker name, backed by the trusted installed ARM64 runtime library.
 libs=[]
 for path in (Path('/usr/lib64/libseccomp.so.2'),Path('/lib64/libseccomp.so.2')):
  if path.is_file():
   real=path.resolve();info=real.stat()
   need(real.is_file() and info.st_uid==0 and not info.st_mode&0o022,'untrusted libseccomp')
   raw=real.read_bytes()[:64];need(raw[:4]==b'\x7fELF' and raw[4]==2 and int.from_bytes(raw[18:20],'little')==183,'libseccomp not ARM64 ELF')
   libs.append(real)
 need(libs,'installed libseccomp.so.2 unavailable; no system changes made')
 lib=libs[0];private=STAGE/'native-lib';private.mkdir(mode=0o700);(private/'libseccomp.so').symlink_to(lib)
 env['LIBRARY_PATH']=str(private)
 (STAGE/'libseccomp.json').write_text(json.dumps({'path':str(lib),'sha256':sha(lib),'privateLink':str(private/'libseccomp.so')}))
 env['CARGO_TARGET_DIR']=str(previous/'target');cargo=str(selected/'cargo')
 run('fc-build',[cargo,'build','--release','--locked','--offline','--target','aarch64-unknown-linux-gnu','-p','firecracker','--bin','firecracker'],source,3600)
 out=run('fc-memfd-test',[cargo,'test','--release','--locked','--target','aarch64-unknown-linux-gnu','-p','vmm','--lib','requires_a_sealed_descriptor_of_the_declared_length','--','--test-threads=1'],source,2400)
 counts=list(map(int,re.findall(r'test result: ok\. ([0-9]+) passed;',out)));need(counts and sum(counts)==1,'Firecracker descriptor test missing')
 binary=previous/'target/aarch64-unknown-linux-gnu/release/firecracker'
 fc={'sourceTree':tree,'equivalentGitCodeCommit':'17176d2889f543c7900e404d367516c77002f447','artifact':{'path':str(binary),'bytes':binary.stat().st_size,'sha256':sha(binary),'target':'aarch64-unknown-linux-gnu'},'tests':1}
 (STAGE/'firecracker-result.json').write_text(json.dumps(fc,indent=2));print('MEMFILE_FIRECRACKER_BUILT='+json.dumps(fc),flush=True)
 kernel=STAGE/'kernel';obj=STAGE/'kernel-out';obj.mkdir(mode=0o700)
 run('kernel-init',['git','init',kernel])
 run('kernel-fetch',['git','fetch','--depth=1','--no-tags','https://gitcode.com/Igali/kernel.git','725ae62b051f4ecd0a285d343bf0d965f12fb279'],kernel,1200)
 run('kernel-checkout',['git','checkout','--detach','725ae62b051f4ecd0a285d343bf0d965f12fb279'],kernel,300)
 pins=run('kernel-pins',['git','rev-parse','HEAD','HEAD^{tree}'],kernel).splitlines()
 need(pins==['725ae62b051f4ecd0a285d343bf0d965f12fb279','dbdae153b5ee6d909286ce95823a7b1d4c998aeb'],'kernel commit/tree differs')
 config=previous/'running-kernel.config';need(sha(config)=='979fb358976f8be190a8633710eb5a7d37ea9fc1ab67cc212ea89d8126a6f5fb','running config capture differs')
 shutil.copy2(config,obj/'.config')
 run('kernel-config',[kernel/'scripts/config','--file',obj/'.config','--enable','OBMM_MEMFD','--set-str','LOCALVERSION','-aenv-memfile','--disable','LOCALVERSION_AUTO','--disable','DEBUG_INFO_BTF','--disable','DEBUG_INFO_BTF_MODULES','--set-str','SYSTEM_TRUSTED_KEYS','','--set-str','SYSTEM_REVOCATION_KEYS',''],kernel)
 make=['make','O='+str(obj),'ARCH=arm64']
 run('kernel-olddefconfig',make+['olddefconfig'],kernel,300)
 cfg=(obj/'.config').read_text()
 need('CONFIG_OBMM_MEMFD=y' in cfg and 'CONFIG_NUMA_REMOTE=y' in cfg and 'CONFIG_OBMM=m' in cfg,'required memfile/OBMM config disabled')
 run('kernel-build',make+['-j8','Image','modules'],kernel,7200)
 image=obj/'arch/arm64/boot/Image';need(image.is_file(),'kernel Image missing')
 result={'status':'MEMFILE_PLATFORM_NATIVE_BUILT_NOT_INSTALLED','firecracker':fc,'kernel':{'commit':pins[0],'tree':pins[1],'image':str(image),'sha256':sha(image),'configSha256':sha(obj/'.config'),'output':str(obj)},'hardwareValidated':False}
 (STAGE/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
if __name__=='__main__':main()
