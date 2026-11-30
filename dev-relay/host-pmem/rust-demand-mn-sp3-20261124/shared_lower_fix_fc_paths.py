import argparse,hashlib,json,os,signal,stat,subprocess,time
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
def need(x,m):
 if not x:raise RuntimeError(m)
def main():
 p=argparse.ArgumentParser();p.add_argument('--boot-id',required=True);a=p.parse_args()
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent1' and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==a.boot_id,'identity differs')
 src=Path('/home/jwk/agent/sp3-mn/artifacts/deps/firecracker/firecracker');digest='a64b8f068d47bd6ec85aa755b8f8863e16d0ae14be551376218fed401ee0bdf8'
 need(hashlib.sha256(src.read_bytes()).hexdigest()==digest,'Firecracker digest differs')
 dst=Path('/opt/aenv-origin-fix-bc408d/bin/firecracker')
 if not dst.exists():
  with dst.open('xb') as f:f.write(src.read_bytes())
 need(not dst.is_symlink() and hashlib.sha256(dst.read_bytes()).hexdigest()==digest,'staged Firecracker differs');dst.chmod(0o755)
 work=Path('/run/aenv-shared-87440b-r4/firecracker');work.mkdir(mode=0o700,exist_ok=True)
 need(work.stat().st_uid==0 and not work.is_symlink(),'work directory differs')
 targets=[]
 for proc in Path('/proc').iterdir():
  if not proc.name.isdecimal():continue
  try:exe=os.readlink(proc/'exe');argv=(proc/'cmdline').read_bytes().split(b'\0')
  except OSError:continue
  need(Path(exe).name!='firecracker','live guest; preserve')
  if Path(exe).name in ('server','uvm-ublk-daemon'):
   need(b'/home/jwk/root/shared-lower-87440b/server-r4/config.toml' in argv,'unrelated consumer; preserve')
   targets.append((0 if Path(exe).name=='server' else 1,int(proc.name),exe))
 for _,pid,exe in sorted(targets):
  proc=Path('/proc')/str(pid)
  if not (proc/'exe').exists():continue
  need(os.readlink(proc/'exe')==exe,'PID changed');os.kill(pid,signal.SIGTERM)
  end=time.monotonic()+25
  while (proc/'exe').exists() and time.monotonic()<end:time.sleep(.2)
  need(not (proc/'exe').exists(),'consumer did not stop')
 cfg=BASE/'config.toml';text=cfg.read_text();backup=BASE/'config.toml.before-fc-path'
 if not backup.exists():backup.write_text(text);backup.chmod(0o600)
 text=text.replace(str(src),str(dst)).replace('[firecracker]','[firecracker]\nwork_dir = "'+str(work)+'"')
 cfg.write_text(text)
 env=dict(os.environ,TMPDIR=str(work))
 with (BASE/'server-fc-path.log').open('xb') as log:
  child=subprocess.Popen(['/usr/bin/unshare','--net','--','/usr/bin/python3','-I','-B',str(BASE/'launch.py'),'--boot-id',a.boot_id,'--inside'],env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
 end=time.monotonic()+100
 while time.monotonic()<end:
  need(child.poll() is None,'Server exited; see server-fc-path.log')
  r=subprocess.run(['/usr/bin/nsenter','-t',str(child.pid),'-n','--','/usr/bin/curl','-fsS','--max-time','2','http://127.0.0.1:19385/health'],capture_output=True,timeout=5)
  if r.returncode==0:
   (BASE/'pid').write_text(str(child.pid));print(json.dumps({'status':'SERVER_FIRECRACKER_PATH_FIXED','pid':child.pid,'binary':str(dst),'workDir':str(work)}),flush=True);return
  time.sleep(1)
 raise RuntimeError('Server health timeout')
if __name__=='__main__':main()