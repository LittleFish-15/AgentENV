"""Compile-only fixed memfile candidate; no services, kernel, SDK or UB operations."""
import hashlib,json,os,re,shutil,signal,stat,subprocess,time
from pathlib import Path

COMMIT='25eef42052fd53a602a79fc5903467d8105ab243'
TREE='b9938d679ab7b260537cd366f276e047d96fa3d5'
STAGE=Path('/home/jwk/root/memfile-native-build-221')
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
 need(prior==['37c2495a55595516c6b1104de119e25e2791507b','3b4874a813d1c610bd5d18a7f1e5baac9006fd4c'],'prior source differs')
 clean=run('source-status',['git','status','--porcelain','--untracked-files=no'],source)
 need(not clean.strip(),'prior source has tracked changes; preserve')
 run('fetch',['git','fetch','--no-tags','https://gitcode.com/Igali/AgentENV.git','feat/memfile-cow'],source,300)
 pins=run('pins',['git','rev-parse',COMMIT,COMMIT+'^{tree}'],source).splitlines()
 need(pins==[COMMIT,TREE],'fixed source commit/tree differs')
 run('checkout',['git','checkout','--detach',COMMIT],source)
 # Preserve old named outputs before reusing dependency artifacts. Installed /opt binaries are untouched.
 backup=STAGE/'previous-artifacts';backup.mkdir(mode=0o700)
 previous={}
 for name in ('agentenv-ub-provider','server','aenv-export-memory'):
  p=OLD/'target/release'/name
  if p.is_file():
   need(not p.is_symlink(),'redirected old build output')
   shutil.copy2(p,backup/name);previous[name]=sha(backup/name)
 (STAGE/'previous-artifacts.json').write_text(json.dumps(previous,sort_keys=True))
 cargo=str(selected/'cargo')
 common=[cargo,'build','--release','--locked','--offline','--features','overlaybd/io-uring']
 run('provider',common+['-p','agentenv-ub-provider','--bin','agentenv-ub-provider'],source,3600)
 run('server',common+['-p','agentenv','--bin','server'],source,3600)
 run('exporter',common+['-p','overlaybd','--bin','aenv-export-memory'],source,1800)
 tests={}
 for label,package,query,minimum in [('protocol','agentenv-ub-provider','memory_protocol::',1),('source-ownership','agentenv-ub-provider','memory_source_service::',3),('uapi','agentenv-ub-provider','memfd_uapi::',1),('http','agentenv-ub-provider','lcne_http::',3),('broker','agentenv-ub-provider','memfd::tests::',3),('generation','overlaybd','memory_generation::',1)]:
  out=run('test-'+label,[cargo,'test','--release','--locked','--offline','--features','overlaybd/io-uring','-p',package,'--lib' if package=='overlaybd' else '--bin']+([] if package=='overlaybd' else ['agentenv-ub-provider'])+[query,'--','--include-ignored','--test-threads=1'],source,1800)
  count=sum(map(int,re.findall(r'test result: ok\. ([0-9]+) passed;',out)));need(count>=minimum,'test results missing: '+label);tests[label]=count
 artifacts={};outdir=STAGE/'artifacts';outdir.mkdir(mode=0o700)
 for name in ('agentenv-ub-provider','server','aenv-export-memory'):
  p=OLD/'target/release'/name;shutil.copy2(p,outdir/name)
  artifacts[name]={'path':str(outdir/name),'bytes':p.stat().st_size,'sha256':sha(outdir/name)}
 result={'status':'MEMFILE_NATIVE_BUILD_TESTS_COMPLETED_NOT_DEPLOYED','commit':COMMIT,'tree':TREE,'artifacts':artifacts,'tests':tests,'kernelBuilt':False,'firecrackerBuilt':False,'hardwareValidated':False}
 (STAGE/'result.json').write_text(json.dumps(result,sort_keys=True,indent=2));print(json.dumps(result),flush=True)
if __name__=='__main__':main()
