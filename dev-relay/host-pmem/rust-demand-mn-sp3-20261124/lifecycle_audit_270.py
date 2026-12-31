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

SIG='7a48f11c8021e474ec9d45b58ecf5ddc04f4d3c88113529a980233711415f53c'
def array(xs):
    q=sorted(x for x in xs if x is not None and math.isfinite(x))
    if not q:return []
    def pct(p):
        t=p*(len(q)-1);i=int(t)
        return round(q[i]+(q[min(i+1,len(q)-1)]-q[i])*(t-i),4)
    return [len(q),round(sum(q)/len(q),4),pct(.5),pct(.95),pct(.99),pct(1)]
def field(v):
    if isinstance(v,str) and re.fullmatch('[a-zA-Z_0-9-]{1,45}',v) and not secret.search(v):return v
    return h(v)[:8]
def ts(x):
    f=number(x)
    if f!=None:return f
    try:return dt.datetime.fromisoformat(str(x).replace('Z','+00:00')).timestamp()
    except (ValueError,OverflowError,OSError):return None
def time_key(s):
    return first(s,'step_index step_idx step_id step_no index step')
def key(s):
    return tuple(str(s.get(k,'')) for k in ('round_id','sandbox_index','trajectory_id'))
def parse_step(d,idx):
    cmd=str(d.get('action') or '')
    prep='prepare.sh' in cmd.lower()
    kind='prep' if prep else 'desktop' if re.search('(?i)desktop|:5000|screenshot|pyautogui|/execute|xdotool',cmd) else 'other'
    rc=d.get('exit_code')
    timeout=bool(d.get('timed_out'));sl=bool(d.get('slice_failed'))
    bad=timeout or sl or rc not in (0,None)
    values={k:number(d[k]) for k in ('exec_sec','command_start_sec','command_wait_sec','capacity_wait_sec','resume_sec','pause_sec','resume_ready_wait_sec','natural_delay_sec','inflight_wait_sec','interaction_total_sec','running_slot_held_sec','retries_in_slice','rate_pacing_wait_sec') if k in d}
    s=ts(d.get('exec_start'));e=ts(d.get('exec_end'));i=number(time_key(d))
    code=int(rc) if number(rc)!=None else None
    msg=' '.join(squeeze(d[k]) for k in ('stderr','stdout','error','error_type','failure_reason','message') if d.get(k))
    return (i if i!=None else idx,idx,prep,bad,timeout,sl,code,values,s,e,h(cmd)[:9],kind,reason(msg[:2400]) if msg and bad else '-',field(d.get('action_type','unknown')))
def analyze(events):
    counts=C.Counter();stepcodes=C.Counter();tr=C.defaultdict(list);cr={};ki={};headers={};by=C.Counter()
    times=C.defaultdict(list);durs=C.defaultdict(list);flags=C.Counter();firsts=C.Counter();firstix=C.Counter()
    refs=C.defaultdict(set);probes=C.Counter()
    for idx,o in enumerate(events):
        if not isinstance(o,dict):continue
        ev=field(o.get('event','unknown'));k=key(o)
        counts[ev]+=1
        if ev not in headers and len(headers)<10:headers[ev]=sorted(field(x) for x in o)[:75]
        if ev in ('trajectory_create','trajectory_kill'):
            db=cr if ev=='trajectory_create' else ki
            if k in db:counts['dupe_'+ev]+=1
            db[k]=(ts(o.get('timestamp')),bool(o.get('success',True)),number(o.get('create_sec',o.get('kill_sec'))))
        if ev!='step':continue
        row=parse_step(o,idx);tr[k].append(row)
        _,_,pr,bad,to,sl,rc,met,st,en,ch,kind,why,act=row
        valid=met.get('exec_sec')!=None and met['exec_sec']>=0
        if valid:counts['valid']+=1;counts['failed']+=int(bad);counts['to']+=int(to)
        stepcodes[(act,kind,rc,int(to),int(sl),int(valid))]+=1
        if pr:
            for s in ['timeout','localhost',':5000','http','sleep','desktop','x11','curl','retry','systemctl','health']:
                if s in str(o.get('action','')).lower():probes[s]+=1
        if bad:by[(kind,why)]+=1
        for name,v in met.items():
            if v!=None:
                times[('prep' if pr else 'other')+'_'+name].append(v)
                if name in ('exec_sec','command_start_sec','command_wait_sec'):
                    times[('prep' if pr else 'other')+('_failed_' if bad else '_ok_')+name].append(v)
    examples=[];bands=C.Counter();chains=C.Counter();classes=C.Counter();rounds=C.Counter();usable=[]
    for k in sorted(set(cr)|set(ki)|set(tr)):
        a=cr.get(k);b=ki.get(k);rows=tr.get(k,[])
        if not (a and b):flags['unmatched']+=1;continue
        if a[0]==None or b[0]==None:flags['unparsed_time']+=1
        elif b[0]<=a[0]:flags['invalid_span']+=1;continue
        flags['valid']+=1
        if not a[1]:flags['create_error']+=1
        if not b[1]:flags['kill_error']+=1
        if not rows:flags['no_steps']+=1
        if any(x[8] is None for x in rows):rows.sort(key=lambda x:(x[0],x[1]))
        else:rows.sort(key=lambda x:(x[8],x[1]))
        bads=[(i,x) for i,x in enumerate(rows) if x[3]];pr=[(i,x) for i,x in enumerate(rows) if x[2]]
        prepbad=sum(int(y[3]) for j,y in pr)
        otherbad=len(bads)-prepbad
        cat=('create_error' if not a[1] else 'no_steps' if not rows else
             'prep_and_other' if prepbad and otherbad else 'prep_only' if prepbad else 'other_only' if otherbad else
             'kill_error' if not b[1] else 'success')
        classes[cat]+=1
        flags['prep_seen']+=int(bool(pr));flags['prep_first']+=int(bool(pr) and pr[0][0]==0)
        flags['prep_failed']+=int(prepbad>0);flags['prep_multiple']+=int(len(pr)>1)
        flags['has_timeout']+=int(any(v[4] for v in rows));flags['has_slice_failed']+=int(any(v[5] for v in rows))
        flags['multi_failed']+=int(len(bads)>1)
        flags['no_timeout_failed']+=int(bool(bads) and all(not x[4] for x in rows))
        if a[2]!=None:durs['create'].append(a[2]);durs['create_'+cat].append(a[2])
        if b[2]!=None:durs['kill'].append(b[2])
        if b[0]!=None and a[0]!=None:durs['span'].append(b[0]-a[0])
        if rows and rows[0][8]!=None and a[0]!=None:durs['first_exec_minus_create_event'].append(rows[0][8]-a[0])
        if bads:
            i,y=bads[0];firsts[(y[11],y[6],int(y[4]),int(y[5]))]+=1;firstix[i]+=1
            chains[(cat,min(10,len(bads)))]+=1
            flags['first_failure_prep']+=int(y[2]);flags['first_failure_timeout']+=int(y[4])
            flags['failed_after_good_prep']+=int(pr and not prepbad and i>pr[0][0]) if pr else 0
            durs['first_failure_sec'].append(y[7].get('exec_sec'))
        pd=pr[0][1][7].get('exec_sec') if pr else None
        band='missing' if pd==None else next((str(j) for j in (10,15,30,45,60,75,90,105,120,150,180,210,240,300) if pd<j),'300+')
        bands[(band,cat)]+=1
        for y in rows:
            if not y[2]:durs[('other_if_prep_failed' if prepbad else 'other_if_prep_ok')+('_bad' if y[3] else '_ok')].append(y[7].get('exec_sec'))
        rounds[(field(k[0]),cat)]+=1
        refs[k[2]].add(cat)
        usable.append([h(k[2])[:10],h(tuple(y[10] for y in rows))[:10],len(rows),round(a[2],3) if a[2]!=None else None, round(pd,3) if pd!=None else None,cat,len(bads),bads[0][0] if bads else None,int(any(y[4] for y in rows)),round(a[0],2) if a[0]!=None else None])
    return dict(counts=counts,headers=headers,types=stepcodes.most_common(40),outcomes=classes,flags=flags,first=firsts.most_common(35),first_index=firstix.most_common(30),diagnostics=by.most_common(25),
        times={k:array(v) for k,v in times.items()},dur={k:array(v) for k,v in durs.items()},bands=bands.most_common(),chains=chains.most_common(),rounds=rounds.most_common(30),unique_trajectories=len(refs),prep_keywords=probes,records=usable)

def stream(f,path,digest):
    with os.fdopen(open_under(f,path,True),'rb') as s:
        before=os.fstat(s.fileno())
        if before.st_dev!=dev or not stat.S_ISREG(before.st_mode) or not 0<before.st_size<=512*1024**2:raise RuntimeError('invalid file')
        while True:
            a=s.readline(4*1024**2+1)
            if not a:break
            if len(a)>4*1024**2:raise RuntimeError('oversized record')
            if digest:digest.update(a)
            if a.strip():yield a
        after=os.fstat(s.fileno())
        if (before.st_size,before.st_mtime_ns,before.st_ino)!=(after.st_size,after.st_mtime_ns,after.st_ino):raise RuntimeError('changed file')
def cpu_rules(f,rel):
    keep=[]
    for path,folder in ls(f,rel):
        if folder or not path.endswith('.py'):continue
        raw=b''.join(stream(f,path,None))
        if len(raw)>512*1024:continue
        for line in raw.decode('utf8','ignore').splitlines():
            if 0<len(line)<200 and re.search('nonidle|iowait|cpu_busy|\\bbusy\\b|bad_by_key|sandbox_index|trajectory_id|slice_failed|^def .*_metrics',line,re.I) and not secret.search(line) and not re.search('https|[/]home|[/]root|[a-zA-Z0-9]{27}|@|[$]',line):
                keep.append(line.strip())
    return keep[:46]
def tags_in_logs(f,pre,started):
    keys=C.Counter();sigs=C.Counter();found=C.Counter();types=C.Counter();bytes_read=0
    q=C.deque([(pre.rstrip('/'),0)]);walked=0
    while q and walked<16000 and time.monotonic()-started<158 and bytes_read<300*1024**2:
        p,level=q.popleft();walked+=1
        for x,folder in ls(f,p):
            n=x.rsplit('/',1)[-1]
            if folder and level<9 and not re.search('screenshot|images|artifacts|video',n,re.I):q.append((x,level+1))
            if folder or not (n=='replay_result.json' or re.search('(?i)replay.*\\.log$|^.*(?:journal|desktop|stderr|prepare|console|guest).*\\.(?:log|txt|out|json|sh)$',n)):continue
            kind='result' if n=='replay_result.json' else 'log'
            try:
                fd=open_under(f,x,True)
                try:st=os.fstat(fd)
                finally:os.close(fd)
                if st.st_size>50*1024**2:continue
                rows=stream(f,x,None);found[kind]+=1
                if kind=='result' and st.st_size<=2*1024**2:
                    blob=b''.join(rows);bytes_read+=len(blob)
                    obj=json.loads(blob)
                    def look(o,l):
                        if l>7:return
                        if isinstance(o,dict):
                            if l<5:types[tuple(sorted(field(z) for z in o)[:40])]+=1
                            for k,v in o.items():
                                if isinstance(v,(list,dict)):look(v,l+1)
                                if isinstance(v,str) and re.search('stderr|error|stdout|reason|message|output',k,re.I) and v:
                                    keys[field(k)]+=1;sigs[('result',field(k),reason(v[:1600]))]+=1
                        elif isinstance(o,list):
                            for x in o[:160]:look(x,l+1)
                    look(obj,0)
                elif kind=='log':
                    for a in rows:
                        bytes_read+=len(a)
                        if not re.search(br'(?i)(?:failed to start|restart counter|osworld.desktop|cannot open display|xvfb|connection refused|not ready|curl: |wait.*timed out|start request repeated|desktop.*unavailable|oom.kill|i/o error|traceback)',a[:1024]):continue
                        line=a[:1024].decode('utf8','replace')
                        if 'prepare.sh' in line and re.search('bash |action=|command=',line):continue
                        sigs[('log','pattern',reason(line))]+=1
            except Exception as e:found[type(e).__name__]+=1
    return dict(counts=found,errors=keys,types=types.most_common(4),signals=sigs.most_common(22),pending=len(q))
def main():
    global dev
    import resource
    root,*spec=sys.argv[1:]
    if hashlib.sha256(root.encode()).hexdigest()!=BASE or hashlib.sha256(wire(spec).encode()).hexdigest()!=SIG:raise ValueError('scope')
    resource.setrlimit(resource.RLIMIT_AS,(768*1024**2,768*1024**2));os.nice(10)
    start=time.monotonic();a=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
    try:f=open_under(a,root[1:],False)
    finally:os.close(a)
    dev=os.fstat(f).st_dev
    out={'runs':[],'signals':[]};headers={}
    for pre in spec[:6]:
        try:
            path=pre+'merged/'+spec[-2];digest=hashlib.sha256()
            d=analyze(json.loads(x) for x in stream(f,path,digest))
            d['digest']=digest.hexdigest()
            headers.update(d.pop('headers'))
            out['runs'].append(d)
        except Exception as e:out['runs'].append(dict(error=type(e).__name__,errno=getattr(e,'errno',None)))
    out['headers']=headers
    try:out['rules']=cpu_rules(f,spec[-1])
    except Exception as e:out['rules_error']=type(e).__name__
    for pre in spec[:6]:
        try:out['signals'].append(tags_in_logs(f,pre,start))
        except Exception as e:out['signals'].append(dict(error=type(e).__name__))
    os.close(f)
    out['seconds']=round(time.monotonic()-start,3)
    if len(wire(out))>774000:
        for d in out['runs']:
            if 'records' in d:d.pop('records')
        out['records_omitted']=True
    print(wire(out))
if __name__=='__main__':main()
