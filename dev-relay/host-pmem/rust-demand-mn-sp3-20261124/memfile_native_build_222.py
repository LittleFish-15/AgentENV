"""Compile-only fixed memfile candidate; no services, kernel, SDK or UB operations."""
import hashlib,json,os,re,shutil,signal,stat,subprocess,time
from pathlib import Path

COMMIT='a8d4a6cd831787f92652d2cf33f163ca5f6baa5d'
TREE='8727f77a853ca5ad4cb41e5ffae0c6312d842331'
STAGE=Path('/home/jwk/root/memfile-native-build-222')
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
 source=Path('/home/jwk/root/memfile-native-build-218/AgentENV')
 need(source.resolve()==source and (source/'.git').is_dir(),'prior verified source missing or redirected')
 prior=run('prior-pins',['git','rev-parse','HEAD','HEAD^{tree}'],source).splitlines()
 need(prior==['25eef42052fd53a602a79fc5903467d8105ab243','b9938d679ab7b260537cd366f276e047d96fa3d5'],'prior source differs')
 clean=run('source-status',['git','status','--porcelain','--untracked-files=no'],source)
 need(not clean.strip(),'prior source has tracked changes; preserve')
 run('fetch',['git','fetch','--no-tags','https://gitcode.com/Igali/AgentENV.git','feat/memfile-cow'],source,300)
 pins=run('pins',['git','rev-parse',COMMIT,COMMIT+'^{tree}'],source).splitlines()
 need(pins==[COMMIT,TREE],'fixed source commit/tree differs')
 run('checkout',['git','checkout','--detach',COMMIT],source)
 # Reuse221 binaries and passed tests only after checking their full local completion logs.
 previous=Path('/home/jwk/root/memfile-native-build-221')
 for label in ('provider','server','exporter'):
  need('Finished `release` profile' in (previous/(label+'.log')).read_text(),'221 build not complete: '+label)
 tests={}
 for label,minimum in [('protocol',1),('source-ownership',3),('uapi',4),('http',3),('broker',3)]:
  raw=(previous/('test-'+label+'.log')).read_text()
  counts=list(map(int,re.findall(r'test result: ok\. ([0-9]+) passed;',raw)))
  need(counts and sum(counts)>=minimum,'221 test evidence differs: '+label);tests[label]=sum(counts)
 # Production binaries use25eef42. The new commit changes only a cfg(test) fixture.
 old_cfg=subprocess.check_output(['git','show','25eef42052fd53a602a79fc5903467d8105ab243:storage/overlaybd/src/config.rs'],cwd=source,env=env).decode()
 new_cfg=(source/'storage/overlaybd/src/config.rs').read_text()
 marker='#[cfg(test)]'
 need(marker in old_cfg and old_cfg.split(marker,1)[0]==new_cfg.split(marker,1)[0],'production config changed; rebuild required')
 changed=subprocess.check_output(['git','diff','--name-only','25eef42052fd53a602a79fc5903467d8105ab243',COMMIT],cwd=source,env=env,text=True).splitlines()
 need(changed==['storage/overlaybd/src/config.rs'],'unexpected production changes; rebuild required')
 cargo=str(selected/'cargo')
 for label,query,minimum in [('generation','memory_generation::',1),('runtime-config','config::tests::test_image_config_resolves_relative_local_paths_against_config_dir',1)]:
  out=run('test-'+label,[cargo,'test','--release','--locked','--offline','--features','overlaybd/io-uring','-p','overlaybd','--lib',query,'--','--test-threads=1'],source,1800)
  count=sum(map(int,re.findall(r'test result: ok\. ([0-9]+) passed;',out)));need(count>=minimum,'missing tests: '+label);tests[label]=count
 artifacts={};outdir=STAGE/'artifacts';outdir.mkdir(mode=0o700)
 for name in ('agentenv-ub-provider','server','aenv-export-memory'):
  p=OLD/'target/release'/name;shutil.copy2(p,outdir/name)
  artifacts[name]={'path':str(outdir/name),'bytes':p.stat().st_size,'sha256':sha(outdir/name)}
 result={'status':'MEMFILE_NATIVE_BUILD_TESTS_COMPLETED_NOT_DEPLOYED','commit':COMMIT,'tree':TREE,'binaryCommit':'25eef42052fd53a602a79fc5903467d8105ab243','reusedBuildRound':221,'artifacts':artifacts,'tests':tests,'kernelBuilt':False,'firecrackerBuilt':False,'hardwareValidated':False}
 (STAGE/'result.json').write_text(json.dumps(result,sort_keys=True,indent=2));print(json.dumps(result),flush=True)
if __name__=='__main__':main()
