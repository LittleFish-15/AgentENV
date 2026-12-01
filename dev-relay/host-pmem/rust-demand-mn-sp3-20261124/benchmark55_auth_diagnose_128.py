import ast,json,os,hashlib,urllib.request,urllib.error,time
from pathlib import Path
def main():
 out={'readOnly':True,'node':os.uname().nodename,'entries':[],'credentials':[]}
 roots=[Path('/root/agentenv-mn-sp3/relay-sp3-20261124'),Path('/home/jwk/root/relay-sp3-20261124')]
 for root in roots:
  entry=root/'entry.py'
  if entry.is_file():
   tree=ast.parse(entry.read_bytes());constants=[]
   for n in tree.body:
    if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id in ('ROOT','STATE','CREDENTIALS','OLD_STATE') for t in n.targets):constants.append(ast.unparse(n))
   out['entries'].append({'path':str(entry),'resolved':str(entry.resolve()),'sha256':hashlib.sha256(entry.read_bytes()).hexdigest(),'pathAssignments':constants})
  p=root/'credentials.json'
  if not p.is_file():continue
  st=p.stat();row={'path':str(p),'resolved':str(p.resolve()),'uid':st.st_uid,'mode':oct(st.st_mode&0o777),'tests':[]};out['credentials'].append(row)
  if st.st_uid!=0 or st.st_mode&0o077:continue
  creds=json.loads(p.read_bytes())
  for name in ('controlToken','resultToken'):
   if name not in creds:continue
   req=urllib.request.Request('https://api.github.com/repos/LittleFish-15/AgentENV-relay-control?verify='+str(time.time_ns()),headers={'Authorization':'Bearer '+creds[name],'Accept':'application/vnd.github+json','Cache-Control':'no-cache','User-Agent':'AgentENV-auth-diagnosis'})
   try:
    with urllib.request.urlopen(req,timeout=20) as r:code=r.status;doc=json.loads(r.read(65536));valid=doc.get('id')==1438089258 and doc.get('private') is True
    row['tests'].append({'field':name,'http':code,'expectedPrivateRepository':valid})
   except urllib.error.HTTPError as e:row['tests'].append({'field':name,'http':e.code})
   except Exception as e:row['tests'].append({'field':name,'errorType':type(e).__name__})
 print(json.dumps(out),flush=True)
if __name__=='__main__':main()
