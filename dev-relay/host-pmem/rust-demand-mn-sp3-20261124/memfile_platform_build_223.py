"""Build fixed Firecracker and inventory kernel build inputs. No installation or runtime changes."""
import hashlib,json,os,re,shutil,signal,stat,subprocess,time
from pathlib import Path

COMMIT='a8d4a6cd831787f92652d2cf33f163ca5f6baa5d'
TREE='8727f77a853ca5ad4cb41e5ffae0c6312d842331'
STAGE=Path('/home/jwk/root/memfile-platform-build-223')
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
 # Inventory only candidate build directories; never execute an existing service binary.
 roots=[];seen=set();visited=0
 for base in (Path('/root'),Path('/home/jwk'),Path('/usr/src')):
  for parent,dirs,files in os.walk(base,followlinks=False):
   visited+=1
   dirs[:]=[x for x in dirs if not x.startswith('.') and x not in ('target','node_modules','proc','sys','dev','oci-blobs','lowers','snapshots') and not Path(parent,x).is_symlink()]
   if len(Path(parent).relative_to(base).parts)>=3 or visited>3000:dirs[:]=[]
   p=Path(parent)
   if (p/'Makefile').is_file() and ((p/'Kconfig').is_file() or (p/'include/linux').is_dir()):
    item={'path':str(p),'config':(p/'.config').is_file(),'obmm':(p/'mm/obmm.c').is_file(),'ubusHeaders':(p/'include/ub/ubus').is_dir(),'git':(p/'.git').exists()}
    if item['config']:
     raw=(p/'.config').read_bytes();item['configSha256']=hashlib.sha256(raw).hexdigest();item['configOptions']=[x for x in raw.decode(errors='replace').splitlines() if re.match(r'(CONFIG_(OBMM|NUMA_REMOTE|MEMFD|MEMCG|SHMEM|HUGETLB|UBUS|UBCORE|LOCALVERSION)|# CONFIG_OBMM)',x)]
    if item['git']:
     for label,args in [('head',['git','rev-parse','HEAD']),('changes',['git','status','--porcelain','--untracked-files=no'])]:
      q=subprocess.run(args,cwd=p,env=env,capture_output=True,timeout=30);item[label]=q.stdout[:12000].decode(errors='replace')
    roots.append(item)
 inventory={'kernel':os.uname().release,'sources':roots,'tools':{x:shutil.which(x,path=env['PATH']) for x in ('gcc','make','ld','bison','flex','bc','openssl','pahole','clang')},'freeBytes':shutil.disk_usage(STAGE).free}
 for p in (Path('/boot/config-'+os.uname().release),):
  if p.is_file():
   inventory['runningConfigSha256']=sha(p);shutil.copy2(p,STAGE/'running-kernel.config')
 (STAGE/'kernel-build-inputs.json').write_text(json.dumps(inventory,indent=2));print('MEMFILE_KERNEL_BUILD_INPUTS='+json.dumps(inventory),flush=True)
 source=STAGE/'firecracker'
 run('fc-init',['git','init',source])
 run('fc-fetch',['git','fetch','--depth=1','--no-tags','https://github.com/YXalix/firecracker-aenv.git','b469e84565ffb4e87c74e21a1204839b6cda4657'],source,600)
 run('fc-checkout',['git','checkout','--detach','b469e84565ffb4e87c74e21a1204839b6cda4657'],source)
 patch=Path('/home/jwk/root/memfile-native-build-218/AgentENV/docs/patches/firecracker-memfd/0001-memfd-memory-backend.patch')
 need(sha(patch)=='cc73b9cb1c77f7bfa2b2ea3c3844dc57f4eac40d6e3b041f7023eed1e1e75bc5','archived Firecracker patch differs')
 run('fc-patch-check',['git','apply','--check',patch],source)
 run('fc-patch',['git','apply','--index',patch],source)
 tree=run('fc-tree',['git','write-tree'],source).strip();need(tree=='646d96fed18c99bb68c66297f20c873ca2f067ce','Firecracker tree differs from GitCode17176d2')
 env['CARGO_TARGET_DIR']=str(STAGE/'target')
 cargo=str(selected/'cargo')
 run('fc-build',[cargo,'build','--release','--locked','--target','aarch64-unknown-linux-gnu','-p','firecracker','--bin','firecracker'],source,5400)
 out=run('fc-memfd-test',[cargo,'test','--release','--locked','--target','aarch64-unknown-linux-gnu','-p','vmm','--lib','requires_a_sealed_descriptor_of_the_declared_length','--','--test-threads=1'],source,2400)
 counts=list(map(int,re.findall(r'test result: ok\. ([0-9]+) passed;',out)));need(counts and sum(counts)==1,'Firecracker descriptor test missing')
 binary=STAGE/'target/aarch64-unknown-linux-gnu/release/firecracker'
 result={'status':'MEMFILE_FIRECRACKER_BUILT_KERNEL_INPUTS_COLLECTED_NOT_DEPLOYED','sourceTree':tree,'equivalentGitCodeCommit':'17176d2889f543c7900e404d367516c77002f447','artifact':{'path':str(binary),'bytes':binary.stat().st_size,'sha256':sha(binary),'target':'aarch64-unknown-linux-gnu'},'tests':1,'kernelBuilt':False,'hardwareValidated':False}
 (STAGE/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
if __name__=='__main__':main()
