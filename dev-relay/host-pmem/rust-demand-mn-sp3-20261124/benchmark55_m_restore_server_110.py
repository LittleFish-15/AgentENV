import json,os,subprocess,time,http.client
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4');OUT=Path('/home/jwk/root/benchmark55-ublk-2048-108');BIN=Path('/opt/aenv-shared-lower-87440b/bin')
def need(x,m):
 if not x:raise RuntimeError(m)
def main():
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent1','M identity differs')
 need(Path('/sys/module/ublk_drv/parameters/ublks_max').read_text().strip()=='2048','ublk capacity differs')
 server=BIN/'server';daemon=BIN/'uvm-ublk-daemon';cfg=BASE/'config.toml';key=(BASE/'api-key').read_text().strip();fc=[];others=[];has_server=False
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   exe=os.readlink(p/'exe');args=(p/'cmdline').read_bytes().split(b'\0')
   if Path(exe).name=='firecracker':fc.append({'pid':int(p.name),'exe':exe,'args':[x.decode(errors='replace') for x in args if x]});continue
   if Path(exe).name in ('server','uvm-ublk-daemon'):
    need(exe in (str(server),str(daemon)) and str(cfg).encode() in args,'unrelated service running; preserve')
    has_server=has_server or exe==str(server)
  except OSError:continue
 need(not has_server,'scoped server already active')
 need(OUT.exists(),'maintenance evidence directory missing')
 (OUT/'firecracker-processes.json').write_text(json.dumps(fc,indent=2))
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
 need(health,'M server health failed; preserve log')
 need(Path('/sys/module/ublk_drv/parameters/ublks_max').read_text().strip()=='2048','capacity changed during recovery')
 (BASE/'pid').write_text(str(child.pid));print(json.dumps({'status':'M_UBLK_2048_SERVER_RECOVERED','pid':child.pid,'health':'ok','ublksMax':'2048','firecrackerObserved':len(fc)}),flush=True)
if __name__=='__main__':main()
