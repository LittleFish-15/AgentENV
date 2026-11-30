import argparse,hashlib,json,os,secrets,stat,subprocess,time,urllib.request
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
BIN=Path('/opt/aenv-shared-lower-87440b/bin')
TEMPLATE='01a21c5a-b2bf-7400-94a3-f860187d7df7'
def need(x,m):
 if not x:raise RuntimeError(m)
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--boot-id',required=True);ap.add_argument('--inside',action='store_true');a=ap.parse_args()
 need(os.geteuid()==0 and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==a.boot_id,'boot/root differs')
 host=os.uname().nodename.split('.')[0];need(host in ('agent1','agent2'),'node differs')
 if a.inside:
  subprocess.run(['/usr/sbin/ip','link','set','lo','up'],check=True)
  Path('/proc/sys/net/ipv4/ip_forward').write_text('1\n')
  env=dict(os.environ,API_ADDR='127.0.0.1:19385',AENV_API_KEY=(BASE/'api-key').read_text().strip(),AENV_UBLK_DAEMON_BINARY_PATH=str(BIN/'uvm-ublk-daemon'),RUST_LOG='info')
  os.execve(str(BIN/'server'),[str(BIN/'server'),'--config',str(BASE/'config.toml')],env)
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:exe=Path(os.readlink(p/'exe')).name
  except OSError:continue
  need(exe not in ('server','uvm-ublk-daemon','firecracker'),'runtime already exists; preserve')
 provider=json.loads(Path('/run/aenv-shared-87440b-r4/state/root.json').read_bytes())
 need(provider['phase']=='serving' and provider['run']=='87440b003898e0d55e39c49bb459d768','Provider not serving')
 hashes={'server':'a53f02b3c0af7385b518a15289182f66b23ec95da8ffa76cca3939fb2a9afe9c','uvm-ublk-daemon':'f999382ff063db5b13c23e14f1b54d99de70e3982b1ece15493a1e0f7ae0aa1d'}
 for name,digest in hashes.items():need(hashlib.sha256((BIN/name).read_bytes()).hexdigest()==digest,'binary differs')
 candidates=['/opt/aenv-datree-import-001/snapshot-store','/home/jwk/agent/sp3-mn/aenv-tit-d01/h/snapshot-store','/home/jwk/agent/sp3-mn/t0005-exp/v4/h/snapshot-store']
 store=next((Path(p) for p in candidates if (Path(p)/'repository/catalog/records'/f'{TEMPLATE}.json').is_file()),None)
 need(store is not None,'Datree catalog unavailable in retained stores')
 assets=Path('/home/jwk/agent/sp3-mn/relay-guest-assets-001/deps');inputs=Path('/home/jwk/agent/sp3-mn/artifacts/deps')
 need(assets.is_dir() and (inputs/'firecracker/firecracker').is_file() and (inputs/'vmlinux-6.1.175-aarch64').is_file(),'runtime dependencies unavailable')
 need(not BASE.exists(),'server staging exists; preserve')
 BASE.mkdir(mode=0o700)
 key=BASE/'api-key';key.write_text('e2b_'+secrets.token_hex(32));key.chmod(0o600)
 cfg=f'''home_path = "{BASE}/h"
runtime_path = "{BASE}/r"
deps_path = "{assets}"
virtualization_mode = "kvm"
[firecracker]
binary_path = "{inputs}/firecracker/firecracker"
cgroup_pool_size = 1
[kernel]
image_path = "{inputs}/vmlinux-6.1.175-aarch64"
[snapshot]
repository_backend = "posix_fs"
p2p_enabled = false
rootfs_backing_mode = "ub_shared"
shared_broker = "/run/aenv-shared-87440b-r4/broker/broker.sock"
[backend.posix_fs]
snapshot_store = "{store}"
[ublk]
daemon_binary_path = "{BIN}/uvm-ublk-daemon"
daemon_metrics_listen_addr = ""
[pool.block]
enabled = false
[pool.network]
maintenance_enabled = false
[pool.firecracker]
enabled = false
'''
 (BASE/'config.toml').write_text(cfg)
 script=BASE/'launch.py';script.write_bytes(Path(__file__).read_bytes());script.chmod(0o700)
 with (BASE/'server.log').open('xb') as log:
  child=subprocess.Popen(['/usr/bin/unshare','--net','--','/usr/bin/python3','-I','-B',str(script),'--boot-id',a.boot_id,'--inside'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
 deadline=time.monotonic()+100
 while time.monotonic()<deadline:
  if child.poll() is not None:
   print(json.dumps({'event':'SERVER_START_FAILED','logTail':(BASE/'server.log').read_text(errors='replace')[-5000:]}));raise RuntimeError('Server exited')
  check=subprocess.run(['/usr/bin/nsenter','-t',str(child.pid),'-n','--','/usr/bin/curl','-fsS','--max-time','2','http://127.0.0.1:19385/health'],capture_output=True,timeout=5)
  if check.returncode==0 and (BASE/'r/ublk-daemon.sock').is_socket():
   (BASE/'pid').write_text(str(child.pid))
   print(json.dumps({'status':'SHARED_LOWER_SERVER_HEALTHY','node':host,'pid':child.pid,'config':str(BASE/'config.toml'),'snapshotStore':str(store),'template':TEMPLATE,'api':'private-netns:127.0.0.1:19385'}));return
  time.sleep(1)
 raise RuntimeError('Server health deadline exceeded; process/logs preserved')
if __name__=='__main__':main()
