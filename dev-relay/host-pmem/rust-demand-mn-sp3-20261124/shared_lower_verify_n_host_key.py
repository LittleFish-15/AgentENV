import argparse,base64,hashlib,json,os,subprocess
from pathlib import Path
def main():
 p=argparse.ArgumentParser();p.add_argument('--boot-id',required=True);a=p.parse_args()
 if os.geteuid()!=0 or Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=a.boot_id:raise RuntimeError('identity differs')
 host=os.uname().nodename.split('.')[0]
 if host=='agent2':lines=[Path('/etc/ssh/ssh_host_ed25519_key.pub').read_text().strip()]
 elif host=='agent1':
  r=subprocess.run(['/usr/bin/ssh-keyscan','-T','12','-t','ed25519','90.96.12.112'],capture_output=True,text=True,timeout=20)
  if r.returncode:raise RuntimeError('network keyscan failed')
  lines=[x for x in r.stdout.splitlines() if x and not x.startswith('#')]
 else:raise RuntimeError('hostname differs')
 rows=[]
 for line in lines:
  parts=line.split();i=parts.index('ssh-ed25519');key=parts[i+1]
  rows.append({'publicKey':'ssh-ed25519 '+key,'fingerprint':'SHA256:'+base64.b64encode(hashlib.sha256(base64.b64decode(key,validate=True)).digest()).decode().rstrip('=')})
 print(json.dumps({'status':'N_SSH_HOST_KEY_COMPARISON','node':host,'keys':rows}))
if __name__=='__main__':main()