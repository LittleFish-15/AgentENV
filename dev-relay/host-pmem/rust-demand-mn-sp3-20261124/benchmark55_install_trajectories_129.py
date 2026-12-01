import base64,hashlib,json,os,urllib.request,zlib,types,urllib.parse
from pathlib import Path
URL='https://api.github.com/repos/LittleFish-15/AgentENV-relay-control/contents/benchmark55-inputs-v1/c21ba6a9a05db5cd3d6459e55c2b18fbd7f577f4320910e4e8392a09f4582e03.json?ref=3951415a7fde66196ad8422ce6f9ead26748c505'
PAYLOAD_SHA='6c95a54f9cda3c2aad93b37371460ad30af3a43b255dc406656ce6e8782b0987'
def need(v,m):
 if not v:raise RuntimeError(m)
def main():
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0] in ('agent1','agent2'),'identity differs')
 p=Path('/root/agentenv-mn-sp3/relay-sp3-20261124/credentials.json')
 need(not p.is_symlink() and p.stat().st_uid==0 and p.stat().st_mode&0o077==0,'credential protection differs')
 entry=p.parent/'entry.py';raw_entry=entry.read_bytes()
 need(hashlib.sha256(raw_entry).hexdigest()=='588e88fed385f33f9bea60ac2ead82aa495a187dfdada6f4571726af24ddf22d','existing entry differs')
 relay=types.ModuleType('existing_approved_relay');relay.__file__=str(entry)
 exec(compile(raw_entry,str(entry),'exec'),relay.__dict__)
 relay.STATE=p.parent;relay.CREDENTIALS=p
 client,_=relay.verified_clients(relay.credentials())
 url=urllib.parse.urlsplit(URL)
 code,doc,_=client.request('GET',url.path+'?'+url.query)
 need(code==200,'existing relay payload request failed')
 need(doc.get('type')=='file' and doc.get('encoding')=='base64','payload response differs')
 payload=base64.b64decode(doc['content']);need(hashlib.sha256(payload).hexdigest()==PAYLOAD_SHA,'payload digest differs')
 envelope=json.loads(payload);dec=zlib.decompressobj();raw=dec.decompress(base64.b64decode(envelope['zlibBase64']),2*1024**2)
 need(dec.eof and not dec.unconsumed_tail and len(raw)==envelope['rawBytes'],'input bounds differ')
 need(hashlib.sha256(raw).hexdigest()=='c21ba6a9a05db5cd3d6459e55c2b18fbd7f577f4320910e4e8392a09f4582e03','trajectory digest differs')
 actions=json.loads(raw);need(len(actions)==55,'case count differs')
 store=Path('/home/jwk/root/benchmark55' if os.uname().nodename.split('.')[0]=='agent1' else '/home/jwk/root/benchmark55-import-093')
 need(set(actions)==set(json.loads((store/'build-state.json').read_bytes())['cases']),'template names differ')
 target=Path('/home/jwk/agent/sp3-mn/benchmark55-replay-actions.json')
 if target.exists():need(not target.is_symlink() and target.read_bytes()==raw,'existing input differs')
 else:
  with target.open('xb') as f:f.write(raw)
  os.chown(target,1204,1205);target.chmod(0o600)
 print(json.dumps({'status':'BENCH55_TRAJECTORIES_INSTALLED','node':os.uname().nodename,'cases':55,'actions':sum(len(v['trajectory']) for v in actions.values()),'sha256':envelope['sha256'],'measurementStarted':False}),flush=True)
if __name__=='__main__':main()
