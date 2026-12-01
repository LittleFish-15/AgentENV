import ast,json,os,re
from pathlib import Path
def main():
 out={'readOnly':True,'node':os.uname().nodename,'launchers':[],'pythonFiles':[],'ancestry':[]}
 roots=[Path('/root/agentenv-mn-sp3'),Path('/home/jwk/root')]
 for root in roots:
  p=root/'root-start.sh'
  if p.exists():
   raw=p.read_text();paths=re.findall(r'/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?:py|sh|json)',raw)
   out['launchers'].append({'path':str(p),'resolved':str(p.resolve()),'referencedPaths':sorted(set(paths))})
  for p in root.glob('*.py'):
   try:
    if p.stat().st_size>300000:continue
    tree=ast.parse(p.read_bytes());items=[]
    for n in ast.walk(tree):
     if isinstance(n,ast.Constant) and isinstance(n.value,str) and len(n.value)<300 and (n.value.startswith('/') or n.value.endswith(('.json','.py'))):
      if re.fullmatch(r'[/A-Za-z0-9_. -]+',n.value) and not any(x in n.value.lower() for x in ('github_pat','ghp_')):items.append(n.value)
    out['pythonFiles'].append({'path':str(p),'pathConstants':sorted(set(items))})
   except (OSError,SyntaxError):pass
 pid=os.getppid()
 for _ in range(5):
  p=Path('/proc')/str(pid)
  try:
   exe=os.readlink(p/'exe');args=(p/'cmdline').read_bytes().split(b'\0');env=(p/'environ').read_bytes().split(b'\0')
   out['ancestry'].append({'pid':pid,'exe':exe,'scriptPaths':[x.decode(errors='replace') for x in args if x.startswith(b'/') and x.endswith((b'.py',b'.sh'))],'environmentKeys':[x.split(b'=',1)[0].decode(errors='replace') for x in env if x and any(k in x.split(b'=',1)[0].lower() for k in (b'token',b'credential',b'proxy',b'github'))]})
   pid=int(next(l.split()[1] for l in (p/'status').read_text().splitlines() if l.startswith('PPid:')))
   if pid==0:break
  except OSError:break
 print(json.dumps(out),flush=True)
if __name__=='__main__':main()
