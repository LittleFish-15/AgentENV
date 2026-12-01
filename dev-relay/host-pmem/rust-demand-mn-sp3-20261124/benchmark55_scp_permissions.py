import os,json,subprocess,pwd
from pathlib import Path

def main():
    node=os.uname().nodename.split('.')[0]
    paths=([Path('/home/jwk/agent/sp3-mn/benchmark55-transfer-084/benchmark55-snapshot-store.tar')] if node=='agent1' else [Path('/home/jwk/agent/sp3-mn'),Path('/home/jwk/agent/sp3-mn/benchmark55-snapshot-store-086.tar')])
    facts=[]
    for target in paths:
        for p in list(reversed(target.parents))+[target]:
            try:
                st=p.lstat()
                facts.append({'path':str(p),'uid':st.st_uid,'gid':st.st_gid,'mode':oct(st.st_mode & 0o7777),'bytes':st.st_size})
            except FileNotFoundError:
                facts.append({'path':str(p),'exists':False})
    checks=[]
    tests=([['test','-r',str(paths[0])]] if node=='agent1' else [['test','-w',str(paths[0])],['test','-x',str(paths[0])]])
    for test in tests:
        r=subprocess.run(['/usr/sbin/runuser','-u','jwk','--']+test,capture_output=True,text=True)
        checks.append({'argv':test,'exit':r.returncode,'stderr':r.stderr})
    print(json.dumps({'node':node,'paths':facts,'jwkChecks':checks}),flush=True)
if __name__=='__main__':main()
