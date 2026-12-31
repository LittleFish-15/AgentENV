"""Bounded read-only aggregate for a pinned replay results directory.
Only metadata, numeric observations, anonymous IDs and fixed diagnostic tags leave the host.
"""
import collections as C
import csv
import hashlib
import io
import json
import os
import re
import stat
import sys
import time
import gzip
import math

PIN='425e56621e7f1fb3e1f138569785eea51fc72e7a10b1c42b2657deec9bdb854a'
def h(s):
    return hashlib.sha256(str(s).encode('utf8','replace')).hexdigest()[:14]
def wire(d):
    return json.dumps(d,separators=(',',':'),ensure_ascii=True,allow_nan=False)
def norm(s):
    return re.sub(r'[^a-zA-Z0-9]+','_',re.sub('([a-z])([A-Z])',r'\1_\2',str(s))).lower().strip('_')
def squeeze(s):
    s=str(s)
    if len(s)>16384:s=s[:8192]+' '+s[-8192:]
    return s
secret=re.compile(r'(?i)(?:\.env\b|auth[_-]?key|access[_-]?key|password|token\b|cookie|credentials?|\.ssh|secret|private[_-]?key|kubeconfig|\.pem\b|\.p12\b|\.key\b)')
def group(path):
    p=path.lower()
    for x in reversed(p.split('/')):
        u=bool(re.search(r'(?:^|[^a-z])ub(?:[_-]?share[d]?)?(?=$|[^a-z0-9]|[0-9])|ubshare|ub_only',x))
        l=bool(re.search(r'(?:^|[^a-z])local(?=$|[^a-z]|[0-9])',x))
        if u!=l:return 'ub' if u else 'local'
    return '?'
def stamp(s):
    m=re.search(r'\b(?:20\d\d-\d\d-\d\d[T ])?\d\d:\d\d:\d\d(?:[.,]\d{1,6})?(?:Z|[+-]\d\d:\d\d)?\b',str(s)[:80])
    if m:return m[0]
    return number(s) if re.fullmatch(r'\d{10,13}(?:\.\d+)?',str(s)) else None
def number(x):
    if x is None or isinstance(x,bool):return None
    try:
        f=float(x)
        return f if math.isfinite(f) and abs(f)<1e17 else None
    except (TypeError,ValueError,OverflowError):return None
def state(x):
    a=str(x).strip().lower()
    if a in ('ok','passed','pass','success','successful','succeeded','true','1','1.0','ready','completed','yes','done','finished'):return 1
    if a in ('fail','failure','failed','false','0','0.0','error','timeout','timed_out','skipped','cancelled','aborted','no','incomplete','unsuccessful'):return 0
def first(d,keys):
    return next((d[k] for k in keys.split() if k in d and d[k] is not None and str(d[k])!=''),None)
codes={
'prep':r'prepare\.sh|\bprepare[_ -](script|failed|timeout|exit|error|timed|command)|准备脚本',
'desktop':r'osworld[-_ ]desktop|desktop[ _-](api|service)|desktop\.service',
'x11':r'\bx11\b|xvfb|xorg|xset:|xdpyinfo|display.*?not found|cannot open display|can.t open display|no display|x server|wayland|xauth',
'api':r'api.*?(not ready|unavailable|failed|timeout)|/screenshot|desktop.*?ready|/health|/probe|/setup/|/execute|:5000\b',
'refused':r'connection refused|errno 111|econnrefused|failed to (establish|connect)|拒绝连接',
'not_ready':r'not[ _-]?ready|not[ _-]?available|wait.*?(ready|health|desktop).*?(failed|timeout|timed out)|unhealthy|未就绪|未启动',
'restart':r'scheduled restart|restart counter|restart(ing|ed) .*(desktop|x11)|nrestarts|start request repeated too quickly|自动重启',
'service_fail':r'failed to start|failed with result|main process exited|start operation timed out|control process exited|dependency failed|watchdog timeout|start-limit-hit',
'ready':r'started .*desktop|desktop (is )?ready|x11 ready|api (is )?ready|health.*?(200 ok|passed)',
'timeout':r'timeout(error|exception)?\b|time[ _-]*out|timed out|deadline (exceeded|expired)|超时|did not return within',
'cmd_timeout':r'command.*?(did not return within|timed out|timeout|deadline)|命令超时',
'connect_timeout':r'connect(timeouterror|timeout| timed out)|readtimeout|read timed out|requesttimeout|rpc.*?timeout|context deadline exceeded',
'create':r'create_sandbox|sandbox.create|sandbox.*?creat|failed to create|create.*?(failed|timeout)|load snapshot|failed to resume|恢复失败|创建失败',
'envd':r'\benvd\b|:49983\b',
'net':r'unreachable|connection (reset|closed|aborted)|broken pipe|name resolution|no route to|peer closed|disconnect|502 bad|503 service|504 gateway|eoferror',
'oom':r'out of memory|oom[-_ ]?(kill|killed|killer)|killed process|cannot allocate memory|memoryerror|memory pressure|memory exhausted|\bsigkill\b',
'quota':r'budget exhausted|exceed.*?(budget|capacity)|too many open files|no space left|resource temporarily unavailable|cannot fork|quota exceeded',
'ub_fault':r'(?:obmm|memfd|shared lower|shared_lower|ub_shared|import|decoder|resolve_pack|demand).{0,75}(?:fail|error|timeout|faulted.{0,4}true|timed out|unavailable)|input/output error|\bsigbus\b',
'dep':r'command not found|no such file or directory|modulenotfounderror|no module named|permission denied|not installed',
'cleanup':r'delete.*?(failed|timeout)|cleanup.*?(failed|timeout)',
'biz':r'assertionerror|evaluation failed|traceback \(most recent|exception|exit status [1-9]|exit code [1-9]',
'error':r'\bfailed\b|\bfailure\b|\berror\b|失败',
}
rx=[(k,re.compile(v,re.I)) for k,v in codes.items()]
def tags(x):
    return [k for k,r in rx if r.search(x)]
def reason(s):
    return '+'.join(tags(squeeze(s))) or '-'
def open_under(root,rel,file):
    cur=os.dup(root)
    try:
        parts=rel.split('/')
        for i,name in enumerate(parts):
            if name in ('','.','..'):raise ValueError()
            opts=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK
            if i<len(parts)-1 or not file:opts|=os.O_DIRECTORY
            n=os.open(name,opts,dir_fd=cur)
            os.close(cur);cur=n
        return os.dup(cur)
    finally:os.close(cur)

import ast,datetime as dt
BASE='8a3837894ee231fd0ad7dc3dd313815dea98115a694e6af5419a8bcd99ee2a77'
cnt=C.Counter();err=C.Counter();names=C.Counter();markers=C.Counter();headers=C.Counter()
buckets={};records=[];roots=set();seen=set()
r=dict(counts=cnt,errors=err,folders=[],refs=[],notes=[],rules=[],tables=[],summary=[],groups=[])
def safe(p):
    def ok(s):
        return re.fullmatch('[A-Za-z0-9._+-]{1,80}',s) and not secret.search(s) and not re.search('[A-Za-z0-9]{23}',s)
    return '/'.join(x if ok(x) or not x else 'hash-'+h(x)[:8] for x in str(p).split('/'))[:320]
def read(f,path,lim=12*1024**2):
    with os.fdopen(open_under(f,path,True),'rb') as src:
        s=os.fstat(src.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_dev!=dev or s.st_nlink!=1 or s.st_size>lim or s.st_size<1:
            cnt['omitted']+=1;return ''
        raw=src.read(lim+1)
    cnt['bytes']+=len(raw)
    if len(raw)>lim or b'\0' in raw[:1024]:return ''
    return raw.decode('utf-8-sig','replace')
def ls(f,rel):
    fd=open_under(f,rel,False) if rel else os.dup(f)
    try:
        with os.scandir(fd) as ds:
            for d in ds:
                if d.name.startswith('.') or secret.search(d.name):continue
                try:s=d.stat(follow_symlinks=False)
                except OSError:continue
                if stat.S_ISLNK(s.st_mode) or s.st_dev!=dev:continue
                if stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode):
                    yield (rel+'/' if rel else '')+d.name,stat.S_ISDIR(s.st_mode)
    finally:os.close(fd)
def note(t):
    for line in t.splitlines():
        if len(r['notes'])>=40:break
        if len(line)>650 or not re.search('失败|成功|口径|超时|desktop|prepare|systemd|就绪|timeout|exit_code|脚本|命令|原始|目录|轨迹',line,re.I):continue
        if line.strip().startswith('|') and line.count('|')>6:continue
        if secret.search(line) or re.search(r'(?i)github_pat_|https?://|ssh |curl |sudo |/etc/|-----|[A-Za-z0-9+/]{33,}|@|\\x|/root/|bash\s',line):continue
        r['notes'].append(re.sub(r'\x60[^\x60]{55,}\x60','<omitted>',line)[:360])
def rules(t):
    for v in ast.walk(ast.parse(t)):
        if not isinstance(v,(ast.Assign,ast.AugAssign,ast.Compare,ast.If,ast.Return,ast.Assert,ast.Call)):continue
        u=v.test if isinstance(v,(ast.If,ast.Assert)) else v
        if not hasattr(ast,'unparse'):return
        x=ast.unparse(u)
        if re.search('exit_code|return_code|timed_out|success|failed_commands|timeout|fail_count|success_count|all\\(|lifecycle|replay-result|\\.glob\\(',x,re.I) and len(x)<224 and not secret.search(x) and not re.search('://|@|/home|/root|[A-Za-z0-9]{24}|\\$|subprocess|os\\.|\\.sh\\b|Popen',x):
            if x not in r['rules'] and len(r['rules'])<78:r['rules'].append(x)
def summary(f,p):
    n=p.split('/')[-1]
    if n in ('commands.csv','host.csv','trajectories.csv'):
        for row in csv.DictReader(io.StringIO(read(f,p))):
            if len(r['tables'])<45:r['tables'].append([n,{k:(number(v) if number(v)!=None else safe(v)) for k,v in row.items() if k and (number(v)!=None or k in ('mode','node','duration_source','ratio'))}])
    if n.endswith('.md'):note(read(f,p))
    if n.endswith('.py'):rules(read(f,p))
    if not re.fullmatch(r'metrics-(?:ub-)?11[12]\.json',n):return
    data=json.loads(read(f,p));q=data.get('root','')
    if isinstance(q,str) and q:
        r['refs'].append([n,safe(q)])
        if q.startswith(root+'/') and '..' not in q.split('/') and not secret.search(q):roots.add(q[len(root)+1:].strip('/'))
    for k,x in data.get('ratios',{}).items():
        fl=x.get('lifecycle_files')
        if isinstance(fl,list):fl=fl[:2]
        if isinstance(fl,dict):fl=list(fl.values())[:2]
        r['refs'].append([n,safe(k),safe(str(fl)[:200]) if not isinstance(fl,list) else [safe(y) for y in fl]])
        def nums(y):
            if not isinstance(y,dict):return number(y)
            return {s:nums(v) for s,v in y.items() if re.fullmatch(r'[a-zA-Z0-9_]{1,43}',s) and (isinstance(v,dict) or number(v)!=None)}
        r['summary'].append([n,safe(k),nums({k:v for k,v in x.items() if k in ('summary','host','commands','trajectories')})])
def stamp_s(x):
    if not x:return 0
    try:return int(dt.datetime.fromisoformat(str(x).replace('Z','+00:00')).timestamp())
    except Exception:return int(number(x) or 0)
def item(d,p):
    if not isinstance(d,dict) or not isinstance(d.get('steps'),list) or not any(k in d for k in ('trajectory_path','started_at','sandbox_id','instance_id','task_id','template','succeeded','failed_commands')):return
    ts=stamp_s(d.get('started_at'))
    if ts and ts>10**12:ts//=1000
    if ts and not 1798596500<ts<1798624100:cnt['outside']+=1;return
    sid=d.get('sandbox_id')
    if sid and (sid,ts) in seen:cnt['duplicate']+=1;return
    if sid:seen.add((sid,ts))
    start=first(d,'trajectory_path trajectory instance_id task_id template')
    m=group(p)
    if ts:m='ub' if ts>=1798615000 else 'local' if ts<1798605000 else m
    key=(m,ts//300 if ts else h('/'.join(p.split('/')[:3]))[:6])
    if len(buckets)>85 and key not in buckets:return
    b=buckets.setdefault(key,dict(stats=C.Counter(),codes=C.Counter(),tags=C.Counter(),steps=C.Counter(),cmd=C.Counter(),times=C.defaultdict(list)))
    z=b['stats'];z['n']+=1;z['steps']+=len(d['steps'])
    for k in ('succeeded','cleanup_succeeded','replay_completed'):z[k]+=int(state(d.get(k))==1)
    create=number(d.get('sandbox_create_sec'))
    if create!=None:b['times']['create'].append(create)
    prep=None;firstbad=None;nbad=nto=0
    for i,s in enumerate(d['steps'][:300]):
        if not isinstance(s,dict):continue
        cmd=str(first(s,'action command cmd execution_action name') or '')
        pre='prepare.sh' in cmd.lower()
        rc=number(first(s,'return_code exit_code rc returncode'))
        to=state(first(s,'timed_out is_timeout'))==1
        sec=number(first(s,'elapsed_sec duration_sec duration elapsed_s'))
        inf=state(s.get('infrastructure_error'))==1
        bad=to or inf or rc not in (0,None) or state(first(s,'succeeded success ok'))==0
        typ='prep' if pre else 'desktop' if re.search('desktop|:5000|screenshot|pyautogui',cmd,re.I) else 'other'
        if i==0 and sec!=None:b['times']['first'].append(sec)
        if pre and prep is None:
            prep=[i,rc,sec];z['prep_seen']+=1;z['prep_bad']+=int(bad)
            if sec!=None:b['times']['prep_bad' if bad else 'prep_ok'].append(sec)
        if not bad:continue
        nbad+=1;nto+=int(to)
        if firstbad is None:
            msg=' '.join(squeeze(s[k]) for k in ('error','stderr','reason','stdout') if s.get(k))
            firstbad=[i,typ,rc,int(to),sec]
            b['codes'][(typ,rc,int(to),int(inf))]+=1;b['steps'][i]+=1;b['cmd'][h(cmd)[:8]]+=1
            b['tags'][reason(msg[:3000])]+=1
            z['first_prep']+=int(pre);z['after_prep']+=int(prep is not None and i>prep[0])
            for field in ('command_start_sec','command_wait_sec','elapsed_sec'):
                val=number(s.get(field))
                if val!=None:b['times'][field].append(val)
    z['failed']+=int(nbad>0);z['multiple']+=int(nbad>1);z['failed_commands']+=nbad;z['timeouts']+=nto;z['has_timeout']+=int(nto>0)
    if len(records)<11000:records.append([ts,h(str(start).split('/')[-1])[:10],len(d['steps']),nbad,nto,round(create or -1,2),prep,firstbad])

def inspect(f,p):
    n=p.rsplit('/',1)[-1]
    names[safe(n) if re.search('lifecycle|replay|result|command|summary|traj|log|step',n,re.I) else n.rsplit('.',1)[-1]]+=1
    txt=read(f,p)
    if not txt:return
    if n.endswith('.json'):
        obj=json.loads(txt);rows=obj if isinstance(obj,list) else [obj]
    elif n.endswith(('.jsonl','.ndjson')):rows=(json.loads(x) for x in txt.splitlines() if x.lstrip().startswith('{'))
    elif n.endswith(('.tsv','.csv')):rows=csv.DictReader(io.StringIO(txt),delimiter='\t' if n.endswith('.tsv') else ',')
    else:
        for line in txt.splitlines()[:8000]:
            if re.search(r'(?i)osworld[-_]desktop|scheduled restart|display.*not found|connection refused|desktop.*not ready|failed to start|xvfb.*fail|prepare\.sh.{0,90}(?:exit|timeout|fail)',line):
                markers[(group(p),reason(line[:540]))]+=1
        return
    for x in rows:
        if not isinstance(x,dict):continue
        item(x,p)
        ks=','.join(sorted(k for k in x if k and re.fullmatch('[a-zA-Z_]{1,44}',k) and not secret.search(k))[:45])
        headers[(group(p),ks[:480])]+=1
        rc=number(first(x,'return_code exit_code rc returncode'))
        if rc!=None:
            cmd=str(first(x,'action command execution_action cmd') or '')
            markers[(group(p),'flat','prep' if 'prepare.sh' in cmd else 'other',rc,state(x.get('timed_out')))]+=1
def main():
    global root,dev
    import resource
    root,rel=sys.argv[1:]
    if hashlib.sha256(root.encode()).hexdigest()!=BASE or hashlib.sha256((root+'/'+rel).encode()).hexdigest()!=PIN:raise ValueError('scope')
    resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,512*1024**2));os.nice(10)
    start=time.monotonic();a=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
    try:f=open_under(a,root[1:],False)
    finally:os.close(a)
    dev=os.fstat(f).st_dev
    for x in (rel,rel+'/local',rel+'/ub-2mode'):
        try:
            for path,isdir in ls(f,x):
                if not isdir:
                    try:summary(f,path)
                    except Exception as e:err[type(e).__name__]+=1
        except Exception as e:err[type(e).__name__]+=1
    candidates=[]
    for path in ('','results','logs','runs','output','outputs','reports','experiments'):
        try:
            for p,isdir in ls(f,path):
                name=p.split('/')[-1]
                if not isdir or not re.search(r'(?i)2026[-_]?12[-_]?(?:29|30)|1230|local|ub|overcommit|osworld|replay|ratio|results|logs|runs|output|reports|experiment',name):continue
                if len(r['folders'])<100:r['folders'].append(safe(p))
                if p==rel or re.search('source|code|sdk|binary|env$|install|vendor|template|image|plugin|build|tool|cache|backup|overlay|venv',name,re.I):continue
                if re.search(r'2026[-_]?12[-_]?(?:0\d|1\d|2[0-8]|31)',name):continue
                if re.search(r'(?i)2026[-_]?12[-_]?(?:29|30)|1230|local|(?:^|[-_])ub(?:$|[-_])|overcommit|osworld|replay|ratio',name):candidates.append(p)
        except FileNotFoundError:pass
        except Exception as e:err[type(e).__name__]+=1
    q=C.deque((p,0) for p in sorted(roots)+sorted(set(candidates)-roots) if p and p!=rel)
    seen_dirs=set();todo=[]
    while q and len(seen_dirs)<64000 and time.monotonic()-start<70 and len(todo)<66000:
        p,depth=q.popleft()
        if p in seen_dirs or secret.search(p):continue
        seen_dirs.add(p)
        try:
            for sub,isdir in ls(f,p):
                n=sub.rsplit('/',1)[-1]
                if isdir and depth<12 and not re.search('(?i)^(?:bin|lib|src|pictures|artifacts|screenshots?|images?|proc|sys|dev|venv|sdk|snapshots?|build|site-packages|vendor|node_modules|templates?|overlaybd|cache|tmp|etc|rootfs|firmware)$',n):
                    if not re.search(r'2026[-_]?12[-_]?(?:0\d|1\d|2[0-8]|31)',n):q.append((sub,depth+1))
                if not isdir and re.search(r'(?i)\.(jsonl?|csv|tsv|ndjson|log|txt|out)$',n) and re.search('replay|lifecycle|traj|command|summary|events?|desktop|prepare|result|fail|task|job|journal|step',n,re.I):
                    k=0 if re.search('replay[-_]result',n,re.I) else 1 if re.search('lifecycle|commands?|traj|summary|desktop|prepare|fail',n,re.I) else 2
                    todo.append((k,sub))
        except Exception as e:err[type(e).__name__]+=1
    cnt.update(visited=len(seen_dirs),dirs_left=len(q),eligible=len(todo))
    for k,p in sorted(todo,key=lambda x:(x[0],h(x[1]))):
        if time.monotonic()-start>204 or cnt['bytes']>2000*1024**2:cnt['limited']=1;break
        try:inspect(f,p)
        except Exception as e:err[type(e).__name__]+=1
    os.close(f)
    for key,b in buckets.items():
        for field,v in b['times'].items():
            v.sort();b['times'][field]=[len(v)]+[round(v[int(x*(len(v)-1))],3) for x in (.5,.95,.99,1)]
        for k in ('codes','tags','cmd','steps'):b[k]=b[k].most_common(10)
        r['groups'].append([key,b])
    r.update(files=names.most_common(28),headers=headers.most_common(20),markers=markers.most_common(60),seconds=round(time.monotonic()-start,2))
if __name__=='__main__':
    try:main()
    except Exception as e:r['error']=[type(e).__name__,getattr(e,'errno',None)]
    try:
        remain=796000-len(wire(r));r['records']=[]
        for row in records:
            remain-=len(wire(row))+1
            if remain<0:r['clipped']=1;break
            r['records'].append(row)
        payload=wire(r)
        if len(payload)>850000:raise ValueError()
        print(payload)
    except Exception:print(wire(dict(counts=cnt,failed='serialization')))
