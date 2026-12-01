import os,json,hashlib,tarfile,stat,shutil
from pathlib import Path,PurePosixPath
BUNDLE=Path('/home/jwk/agent/sp3-mn/benchmark55-snapshot-store-086.tar')
DEST=Path('/home/jwk/root/benchmark55-import-093')
SHA='67044355823e2c1f14b454068e9d577784253254670ebabc4fc0d1e90d88d4a3'
def need(v,m):
    if not v: raise RuntimeError(m)
def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for x in iter(lambda:f.read(1048576),b''): h.update(x)
    return h.hexdigest()
def main():
    need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent2','identity differs')
    need(BUNDLE.is_file() and not BUNDLE.is_symlink() and BUNDLE.stat().st_size==79191388160,'bundle metadata differs')
    need(sha(BUNDLE)==SHA,'bundle SHA256 differs')
    need(not os.path.lexists(DEST),'destination exists; preserve incomplete import')
    need(shutil.disk_usage(DEST.parent).free>82*1024**3,'insufficient space')
    DEST.mkdir(mode=0o700)
    seen=set()
    with tarfile.open(BUNDLE,'r:') as archive:
        for member in archive:
            rel=PurePosixPath(member.name)
            need(not rel.is_absolute() and '..' not in rel.parts and rel.parts[0] in ('build-state.json','manifest.json','snapshot-store'),'invalid member path')
            need(member.name not in seen and (member.isdir() or member.isfile()),'duplicate or unsupported member')
            seen.add(member.name)
            target=DEST.joinpath(*rel.parts)
            if member.isdir(): target.mkdir(mode=0o700,parents=True,exist_ok=True)
            else:
                need(rel.name!='lowers.ext4','compatibility lower found')
                target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                with archive.extractfile(member) as src,target.open('xb') as dst: shutil.copyfileobj(src,dst,1048576)
                need(target.stat().st_size==member.size,'extracted size differs')
    repo=DEST/'snapshot-store/repository'
    cases=json.loads((DEST/'build-state.json').read_bytes())['cases']
    need(len(cases)==55,'case count differs')
    layers={}
    for name,entry in cases.items():
        ident=entry['build_id'];record=json.loads((repo/'catalog/records'/(ident+'.json')).read_bytes())
        need(record['id']==ident and record['committed'] and record['resources']['cpu_count']==2 and record['resources']['memory_mib']==4096,'record differs')
        need((repo/'snapshots'/ident/'commit').read_bytes()==b'committed','commit marker differs')
        need((repo/'snapshots'/ident/'vm_state.bin').is_file(),'vm state missing')
        committed=record['committed']
        for row in committed['rootfs_layers']+committed.get('memory_layers',[]):
            layer=row['Managed'];digest=layer['digest'];size=layer['size']
            path=repo/'managed-layers'/(digest.replace(':','_')+'.overlaybd.commit')
            need(path.is_file() and path.stat().st_size==size,'layer missing or wrong size')
            if digest not in layers:
                need('sha256:'+sha(path)==digest,'layer digest differs')
                layers[digest]=size
    print(json.dumps({'status':'BENCH55_N_IMPORTED_VERIFIED','templates':55,'uniqueLayers':len(layers),'layerBytes':sum(layers.values()),'store':str(DEST/'snapshot-store'),'bundleSha256':SHA}),flush=True)
if __name__=='__main__':main()
