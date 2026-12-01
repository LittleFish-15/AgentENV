import os,json,subprocess,re
from pathlib import Path

def main():
    result={'node':os.uname().nodename,'logs':{},'processes':[]}
    for p in [Path('/home/jwk/root/benchmark55-host-096/server.log'),Path('/home/jwk/root/benchmark55-host-096/setup-host.log')]:
        if p.is_file():
            with p.open('rb') as f:f.seek(max(0,p.stat().st_size-16000));text=f.read().decode(errors='replace')
            result['logs'][str(p)]='\n'.join(l for l in text.splitlines() if not re.search('api.key|password|token|secret',l,re.I))
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():continue
        try:
            exe=os.readlink(proc/'exe')
            if Path(exe).name not in ('server','uvm-ublk-daemon','firecracker'):continue
            env=(proc/'environ').read_bytes().split(bytes([0]))
            result['processes'].append({'pid':int(proc.name),'exe':exe,'netns':os.readlink(proc/'ns/net'),'apiAddr':[x.decode() for x in env if x.startswith(b'API_ADDR=')]})
        except OSError:continue
    r=subprocess.run(['/usr/sbin/ss','-lntp'],capture_output=True,text=True,timeout=15)
    result['listeners']=r.stdout[:12000];result['hostNetns']=os.readlink('/proc/1/ns/net')
    print(json.dumps(result),flush=True)
if __name__=='__main__':main()
