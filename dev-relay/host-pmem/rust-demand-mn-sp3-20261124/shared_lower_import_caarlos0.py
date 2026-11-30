import argparse,base64,hashlib,json,os,pwd,stat,subprocess,tarfile,shutil
from pathlib import Path
B=json.loads(base64.b64decode('eyJieXRlcyI6MTUwOTM3NjAwLCJtZW1iZXJzIjp7ImNhdGFsb2cvYWxpYXNlcy9jYWFybG9zMC1tbi1uIjp7ImJ5dGVzIjozOCwic2hhMjU2IjoiYTUyZTJmOWJmNjk3NThhNWZkMDNhMDFiNTE2MDc4YTNmZTg2YjVmZjQ5ODRiNmY5MjQ3NDAzYzBlOWMwOGQyNCJ9LCJjYXRhbG9nL3JlY29yZHMvMDFhMjFjNWMtMDQxNy03NWIwLTg0NzEtNzFjMjRhMGI1NWVlLmpzb24iOnsiYnl0ZXMiOjM1NzgsInNoYTI1NiI6ImZjNWE4YzA0ZDIyODZlYTFmZTVmMDVhOGZjZjQ1YWU2MzdjNDJkNDE2MzU1OTUwM2VlYjdhMWRjMWVmMGE4NmMifSwibWFuYWdlZC1sYXllcnMvc2hhMjU2XzEwMmQ4NjgwZmE3YzkwZWY1MGYxNWJkMzM0MDg0NDY2ZmJkMTM3NDIzY2E1NzE3YjcxZTQ5NGRlZTM3YmZiMWIub3ZlcmxheWJkLmNvbW1pdCI6eyJieXRlcyI6Nzg1NTMwODgsInNoYTI1NiI6IjEwMmQ4NjgwZmE3YzkwZWY1MGYxNWJkMzM0MDg0NDY2ZmJkMTM3NDIzY2E1NzE3YjcxZTQ5NGRlZTM3YmZiMWIifSwibWFuYWdlZC1sYXllcnMvc2hhMjU2XzNiY2YzYTAxODIzNWE2M2IzNDA4MDBmN2VmODMzNDdhNzlhNmRmNmEwMTg5Zjc5ZmRiMjhkMWE1ZDJlNWE5ZTIub3ZlcmxheWJkLmNvbW1pdCI6eyJieXRlcyI6NDYwODAsInNoYTI1NiI6IjNiY2YzYTAxODIzNWE2M2IzNDA4MDBmN2VmODMzNDdhNzlhNmRmNmEwMTg5Zjc5ZmRiMjhkMWE1ZDJlNWE5ZTIifSwibWFuYWdlZC1sYXllcnMvc2hhMjU2X2EyNzc5MmIyZDMzYjI5YTZmYmY4ZGQwMTAwYjEyMGFiMmZkM2FlNmI5YjI0OWQ4NDhhYmJmMWQ0OGNlY2U2MzEub3ZlcmxheWJkLmNvbW1pdCI6eyJieXRlcyI6NzIyNzQ5NDQsInNoYTI1NiI6ImEyNzc5MmIyZDMzYjI5YTZmYmY4ZGQwMTAwYjEyMGFiMmZkM2FlNmI5YjI0OWQ4NDhhYmJmMWQ0OGNlY2U2MzEifSwibWFuYWdlZC1sYXllcnMvc2hhMjU2X2E0MzQxZjExZWQwN2I2OGRkNjM2ZmQ2NDRhYTdjMjczMzQ0MjU1NzRmZDBmYWM1MWUzNzY1ODRiMjQ1YzVlMmEub3ZlcmxheWJkLmNvbW1pdCI6eyJieXRlcyI6Mjg2NzIsInNoYTI1NiI6ImE0MzQxZjExZWQwN2I2OGRkNjM2ZmQ2NDRhYTdjMjczMzQ0MjU1NzRmZDBmYWM1MWUzNzY1ODRiMjQ1YzVlMmEifSwic25hcHNob3RzLzAxYTIxYzVjLTA0MTctNzViMC04NDcxLTcxYzI0YTBiNTVlZS9jb21taXQiOnsiYnl0ZXMiOjksInNoYTI1NiI6ImNjOTYyMjg5YWYyODczZGQ2ZGFkMzI5MzE1NTQzNzJhN2QyZDJkZTViZDU4NTljODI2NWViNThiNTE5N2E4OGUifSwic25hcHNob3RzLzAxYTIxYzVjLTA0MTctNzViMC04NDcxLTcxYzI0YTBiNTVlZS9maXJlY3JhY2tlci1tYW5pZmVzdC5qc29uIjp7ImJ5dGVzIjoyNDMsInNoYTI1NiI6ImU3MjU2Zjc4OGYwZjZhNzAxMTVmYWMyNjY0Njg1OWMxNWE0OTczODhiYWI0NmE0NGQ3ODFlMjQ0NzEzYzZmY2MifSwic25hcHNob3RzLzAxYTIxYzVjLTA0MTctNzViMC04NDcxLTcxYzI0YTBiNTVlZS92bV9zdGF0ZS5iaW4iOnsiYnl0ZXMiOjEyMDI0LCJzaGEyNTYiOiJmMmZjN2IyNDkzNzA0YTQ0NmE3OGI4YzhiNWQxM2Q3NWQyZjliNmMxMWJhYjAxZDE1NDYxMzA2MGRkZTZkYTk0In19LCJwYXRoIjoiL29wdC9hZW52LWNhYXJsb3MwLXJlbGF5LTA0NS9kYXRyZWUtcGVlci50YXIiLCJzaGEyNTYiOiIxZTY5Yjc1MTk1ZWM4YzNjNTZlZmYyNzI3ZTM1NDYyZmI5ZDQ4ZDhiNjhlMzQ1OGUwMDkyNzc1NzAwMDRiMmNhIiwic3RhdHVzIjoiTU5fREFUUkVFX1BFRVJfQlVORExFX1JFQURZIiwidGVtcGxhdGVJZCI6IjAxYTIxYzVjLTA0MTctNzViMC04NDcxLTcxYzI0YTBiNTVlZSJ9'))
def need(x,m):
 if not x:raise RuntimeError(m)
def sha(q):
 h=hashlib.sha256()
 with q.open('rb') as f:
  for block in iter(lambda:f.read(1048576),b''):h.update(block)
 return h.hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('--boot-id',required=True);a=p.parse_args()
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent1' and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==a.boot_id,'identity differs')
 user=pwd.getpwnam('jwk');need((user.pw_uid,user.pw_gid)==(1204,1205),'account differs')
 intake=Path('/home/jwk/caarlos0-047-incoming')
 if not intake.exists():intake.mkdir(mode=0o700);os.chown(intake,1204,1205)
 need(not intake.is_symlink() and intake.stat().st_uid==1204,'intake differs')
 scan=subprocess.run(['/usr/bin/ssh-keyscan','-T','12','-t','ed25519','90.96.12.112'],capture_output=True,text=True,timeout=20)
 keys=set()
 for line in scan.stdout.splitlines():
  if not line or line.startswith('#'):continue
  row=line.split();need(len(row)==3 and row[:2]==['90.96.12.112','ssh-ed25519'],'host key record differs')
  fp='SHA256:'+base64.b64encode(hashlib.sha256(base64.b64decode(row[2])).digest()).decode().rstrip('=')
  need(fp=='SHA256:OWbB11cJjmHBjk27nVf7+OP7/ksWj/AxB7g7iuh5bYzM','N fingerprint changed');keys.add(row[2])
 need(scan.returncode==0 and len(keys)==1,'host key unavailable')
 known=intake/'known_hosts';trusted=('90.96.12.112 ssh-ed25519 '+next(iter(keys))+'\n').encode()
 if known.exists():need(not known.is_symlink() and known.read_bytes()==trusted,'existing trust differs')
 else:
  with known.open('xb') as f:f.write(trusted)
  known.chmod(0o600);os.chown(known,1204,1205)
 bundle=intake/'template.tar'
 if not bundle.exists():
  with open('/dev/tty','r+b',buffering=0) as tty:
   tty.write(b'Pulling caarlos0 template from N. Enter N SSH password if prompted.\n')
   subprocess.run(['/usr/sbin/runuser','-u','jwk','--','/usr/bin/scp','-o','UserKnownHostsFile='+str(known),'-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=15','--','jwk@90.96.12.112:'+B['path'],str(bundle)],stdin=tty,stdout=tty,stderr=tty,check=True,timeout=600)
 need(not bundle.is_symlink() and bundle.stat().st_size==B['bytes'] and sha(bundle)==B['sha256'],'bundle differs; preserve')
 stage=Path('/opt/aenv-caarlos0-import-047');stage.mkdir(mode=0o700,exist_ok=True)
 protected=stage/'template.tar'
 if not protected.exists():
  with bundle.open('rb') as src,protected.open('xb') as dst:shutil.copyfileobj(src,dst)
 need(sha(protected)==B['sha256'],'protected bundle differs')
 repo=Path('/opt/aenv-datree-import-001/snapshot-store/repository');seen=set()
 with tarfile.open(protected,'r:') as archive:
  members=archive.getmembers();need({x.name for x in members}==set(B['members']) and len(members)==len(B['members']),'member set differs')
  members.sort(key=lambda x:(x.name.startswith('catalog/'),x.name))
  for item in members:
   need(item.isfile() and not Path(item.name).is_absolute() and '..' not in Path(item.name).parts,'unsafe member')
   facts=B['members'][item.name];need(item.size==facts['bytes'],'member size differs')
   dest=repo/item.name;dest.parent.mkdir(parents=True,exist_ok=True)
   if dest.exists():need(not dest.is_symlink() and dest.stat().st_size==facts['bytes'] and sha(dest)==facts['sha256'],'existing file differs');continue
   temp=stage/(hashlib.sha256(item.name.encode()).hexdigest()+'.partial')
   with archive.extractfile(item) as src,temp.open('xb') as dst:shutil.copyfileobj(src,dst)
   need(sha(temp)==facts['sha256'],'member digest differs');temp.chmod(0o644);os.chown(temp,1204,1205);os.link(temp,dest)
 record=json.loads((repo/'catalog/records'/(B['templateId']+'.json')).read_bytes())
 for key in ('rootfs_layers','memory_layers'):
  for row in record['committed'][key]:
   row=row.get('Managed',row);q=repo/'managed-layers'/(row['digest'].replace(':','_')+'.overlaybd.commit')
   need(q.stat().st_size==row['size'] and 'sha256:'+sha(q)==row['digest'],'layer closure differs')
 print(json.dumps({'status':'CAARLOS0_TEMPLATE_IMPORTED','template':B['templateId'],'store':str(repo.parent),'bundleSha256':B['sha256']}),flush=True)
if __name__=='__main__':main()