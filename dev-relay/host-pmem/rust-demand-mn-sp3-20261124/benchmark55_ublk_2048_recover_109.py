import json,os,subprocess,time,http.client
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4');OUT=Path('/home/jwk/root/benchmark55-ublk-2048-108');BIN=Path('/opt/aenv-shared-lower-87440b/bin')
def need(x,m):
 if not x:raise RuntimeError(m)
def main():
 host=os.uname().nodename.split('.')[0];need(os.geteuid()==0 and host in ('agent1','agent2'),'identity differs')
 need(Path('/sys/module/ublk_drv/parameters/ublks_max').read_text().strip()=='2048','ublk capacity differs')
 server=BIN/'server';daemon=BIN/'uvm-ublk-daemon';cfg=BASE/'config.toml';key=(BASE/'api-key').read_text().strip();live=[]
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   exe=os.readlink(p/'exe');args=(p/'cmdline').read_bytes().split(b'\0')
   if Path(exe).name in ('server','uvm-ublk-daemon','firecracker'):live.append((p,exe,args))
  except OSError:continue
 need(not any(Path(e).name=='firecracker' for _,e,_ in live),'sandbox active; recovery stops')
 for _,e,args in live:need(e in (str(server),str(daemon)) and str(cfg).encode() in args,'unrelated service; preserve')
 if not any(e==str(server) for _,e,_ in live):
  need(OUT.exists(),'recovery directory missing; preserve')
  env={k:v for k,v in os.environ.items() if k.lower() not in ('http_proxy','https_proxy','all_proxy','no_proxy')};env.update(API_ADDR='127.0.0.1:8000',AENV_API_KEY=key,AENV_UBLK_DAEMON_BINARY_PATH=str(daemon),NO_PROXY='*',no_proxy='*',TMPDIR='/run/aenv-shared-87440b-r4/firecracker',RUST_LOG='info')
  with (OUT/'server-recovery.log').open('ab') as log:child=subprocess.Popen([str(server),'--config',str(cfg)],env=env,extra_groups=[0,1205],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
  health=False
  for _ in range(120):
   if child.poll() is not None:break
   try:
    c=http.client.HTTPConnection('127.0.0.1',8000,timeout=2);c.request('GET','/health');r=c.getresponse();r.read();health=r.status==200;c.close()
    if health:break
   except OSError:pass
   time.sleep(1)
  need(health,'server health failed; retain recovery log');(BASE/'pid').write_text(str(child.pid));pid=child.pid
 else:pid=int(next(p.name for p,e,_ in live if e==str(server)))
 print(json.dumps({'status':'UBLK_2048_SERVER_RECOVERED','node':host,'ublksMax':'2048','serverPid':pid,'health':'ok','mode':'local'}),flush=True)
if __name__=='__main__':main()
