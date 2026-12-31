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
names=re.compile(r'(?i)^(?:[0-9._-]|osworld|agent|replay|benchmark|desktop|envd|vm|host|cold|full|combined|stage|default|cow|fast|baseline|overcommit|local|ub|shared|share|union|packed|v|api|perf|report|test|input|output|all|control|manager|aenv|node|n|m|f|fc|ram|firecracker|event|script|shell|data|result|summary|summaries|overview|error|stderr|stdout|std|out|err|timing|time|stats|status|success|fail|failed|failure|detail|sample|start|create|init|monitor|command|step|s|task|prepare|trace|instance|run|session|sandbox|metrics|csv|tsv|txt|log|json|jsonl|ndjson|md|gz|zip|tar|tgz|sh|journal|systemd|service|provider|table|testbed|count|mode|client|server|count|rank|round|bench|concurrency|pressure|parallel|worker|case|total|profile|evaluation|eval|group|batch|repeat|attempt|trial|phase|pre|post|job|logfile|debug|process|dataset|browser|screen|action|timeline|launch|system|score|config|info|manifest|meta|config|record|main|controller|snapshot|ready|timeout|restore|memfile|rootfs|mem|io|usage|capacity|spec|execution|exec|pass|rate|linux|memory|disk|stop|host|linux|cpu|network|usage|sweep|peak|comparison|per|by|commands|logs|steps|traces|results|tasks|workers|runs|events|timings|instances|details|samples|sandboxes|tables|failures|errors|replays|cases|actions|nodes|logfiles|records|reports|metrics|repeats|ubshared|ubshare)$')
def label(s):
    if secret.search(s):return 'omitted'
    s=re.sub(r'(?i)\b[0-9a-f]{8}-[0-9a-f-]{21,36}\b','id',s)
    s=re.sub('[0-9]{9,}',lambda m:'id'+h(m[0])[:5],s)
    return ''.join(x.lower() if names.fullmatch(x) else 'x'+h(x)[:5] for x in re.findall('[a-zA-Z]+|[0-9]|[_.-]',s[:100]))[:69]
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
def mode(d,path):
    for k in ('mode','rootfs_mode','test_mode','variant','backing_mode','rootfs_backing_mode','memory_mode','run_mode','group','scenario','version','method'):
        if k in d:
            m=group(str(d[k])[:75])
            if m!='?':return m
    return group(path)
def ident(d,p):
    ret={}
    for out,keys in [('t','task_id task_uuid task_name case_id case_name task taskid'),('r','trajectory_id trace_id trajectory_path trace_path trace_name task_file trajectory task_path'),('s','sandbox_id sandbox_uuid vm_id instance_id'),('p','template template_id template_name'),('run','run_id experiment_id batch_id round_id')]:
        v=first(d,keys)
        if v is not None and isinstance(v,(str,int)):
            ret[out]=h(str(v).replace('\\','/').split('/')[-1])
    parts=p.split('/')
    ids=re.findall(r'(?i)[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}',p)
    if ids:ret['id']=h(ids[0])
    if len(parts)>1:ret['dir']=h(parts[-2])
    v=re.search(r'(?:^|/)(?:task|case|trace|run|trial|instance|worker|repeat|round|batch|slot)[_-]?(\d{1,6})(?:[/._-]|$)',p.lower())
    if v:ret['ix']=int(v[1])
    return ret
def fields(d):
    return {norm(k)[:65]:v for k,v in list(d.items())[:220] if isinstance(k,str) and not secret.search(k)}
def safe_key(x):
    if re.fullmatch(r'[a-z][a-z0-9_]{0,49}',x) and not secret.search(x):return x
    return 'f'+h(x)[:5]
cnt=C.Counter(); inv=C.Counter(); schemas=C.Counter(); sig=C.Counter(); byfile=C.Counter()
rows=[]; meta=[]; events=[]; samples={}; errs=C.Counter(); text_stats=C.Counter(); stubs={}
def addrow(d,p,src):
    m=mode(d,p)
    steps=first(d,'steps step_results command_results commands actions')
    if not isinstance(steps,list):steps=None
    ok=state(first(d,'succeeded success passed is_success is_successful ok replay_succeeded task_success success_flag task_status result_status status result'))
    rc=number(first(d,'return_code exit_code returncode rc exit_status retcode'))
    to=state(first(d,'timed_out is_timeout timeout_occurred command_timed_out'))
    err=first(d,'error error_message exception failure_reason failed_reason error_type failure_type reason message stderr cleanup_error detail status')
    score=number(first(d,'reward score eval_score accuracy result'))
    if ok is None and rc is None and to is None and steps is None and score is None and not err:return
    if len(rows)>60000:cnt['rows_clipped']+=1;return
    main=reason(' '.join(squeeze(d[k]) for k in ('error','exception','error_message','message','stderr','failed_reason','reason','failure_reason','cleanup_error','detail','error_type','failure_type','status','result_status') if k in d and d[k]))
    if steps is None and not any(k in d for k in ('task_id','task','trace_id','trajectory_path','sandbox_id','case_id','status','succeeded','success','return_code','exit_code','timed_out','result','reward','score','exit_status','error','failed_reason','rc','success_flag','task_name','task_status')):return
    r={'m':m,'src':src,'file':h(p),'ref':h(p.rsplit('/',1)[0]),**ident(d,p)}
    metrics={'create':'sandbox_create_sec create_sec create_duration_sec create_latency_sec create_time_sec launch_sec create_s','elapsed':'elapsed_sec wall_sec duration_sec runtime_sec total_sec wall_time_sec latency_sec elapsed_s duration','elapsed_ms':'elapsed_ms duration_ms','wait':'command_wait_sec','start':'command_start_sec','budget':'command_timeout_sec timeout_sec timeout_s','count':'failed_commands num_failed_commands','attempt':'attempt attempt_id repeat round iteration','parallel':'concurrency parallelism parallel workers batch_size','step':'step_index step_id index','prepare_s':'prepare_sec prepare_elapsed_sec prepare_s','ready_s':'ready_sec ready_time_sec','prepare_rc':'prepare_rc prepare_exit_code'}
    for k,keys in metrics.items():
        v=number(first(d,keys))
        if v is not None:r[k]=v
    for k,v in [('ok',ok),('rc',rc),('to',to),('score',score),('done',state(d.get('replay_completed'))),('clean',state(d.get('cleanup_succeeded'))),('infra',state(d.get('infrastructure_error'))),('beg',stamp(first(d,'started_at start_time timestamp time ts'))),('end',stamp(first(d,'completed_at end_time finished_at')))]:
        if v is not None:r[k]=v
    if main!='-':r['err']=main
    if 'error' in d and d['error']:r['eh']=h(squeeze(d['error']))
    if steps is None and ('command' in d or 'action' in d or 'cmd' in d):
        cmd=first(d,'command action cmd')
        r['cmd']=h(squeeze(cmd))
        if 'prepare.sh' in str(cmd).lower():r['isprep']=1
    if steps is not None:
        r['n']=len(steps)
        r['seq']=h([h(squeeze(first(fields(x),'command cmd action name script'))) for x in steps[:5000] if isinstance(x,dict)])
        fails=[];timeouts=[];tall=0;dur=0
        for j,s in enumerate(steps[:5000]):
            if not isinstance(s,dict):continue
            q=fields(s)
            rc1=number(first(q,'return_code exit_code rc returncode exit_status'))
            ti=state(first(q,'timed_out timeout_occurred is_timeout'))
            inf=state(q.get('infrastructure_error'))
            cmd=squeeze(first(q,'command cmd action execution_action step name script'))
            bad=ti or inf or rc1 not in (0,None) or state(first(q,'succeeded success ok status'))==0 or q.get('error')
            prep=bool(re.search(r'prepare\.sh',cmd,re.I))
            sec=number(first(q,'elapsed_sec duration_sec command_sec elapsed_s duration')) or 0
            dur=max(dur,sec)
            if not (bad or prep or j==0):continue
            info=[j,rc1,ti,inf,sec,number(q.get('command_start_sec')),number(q.get('command_wait_sec')),reason(cmd+' '+' '.join(squeeze(q[k]) for k in ('stderr','error','stdout','reason','message') if q.get(k))),h(cmd),stamp(q.get('started_at'))]
            if j==0:r['first']=info
            if info[7]!='-':
                extra=reason(' '.join(squeeze(q[k]) for k in ('stderr','error','reason','message') if q.get(k)))
                if extra!='-':info.append(extra)
            if prep and 'prep' not in r:r['prep']=info
            if ti:
                tall+=1
                if not timeouts:timeouts.append(info)
            if bad:fails.append(info)
        r.update(nbad=len(fails),nto=tall,max_s=dur)
        if fails:r['bad']=fails[0]
        if timeouts:r['timeout']=timeouts[0]
    sig[(m,src,ok,main,to)]+=1
    rows.append(r)
def scan(obj,p,fmt,level=0,context=None):
    if level>6 or len(rows)>60000:return
    if isinstance(obj,list):
        for x in obj[:30000]:
            if isinstance(x,(dict,list)):scan(x,p,fmt,level+1,context)
        return
    if not isinstance(obj,dict):return
    d=fields(obj)
    if not d:return
    m=mode(d,p)
    if m=='?' and context:m=context
    if m!='?':d.setdefault('variant',m)
    keys=','.join(sorted(safe_key(k) for k in d)[:66])
    src=fmt+'-'+h(keys)[:7]
    if len(schemas)<400 or src in schemas:
        schemas[src]+=1
        samples.setdefault(src,[label(p.split('/')[-1]),keys[:700]])
    if len(meta)<300 and not any(k in d for k in ('steps','stdout','stderr','action','cmd','command','task_id','trajectory_path')):
        nums={safe_key(k):number(v) for k,v in d.items() if number(v) is not None and re.search('success|num|total|rate|timeout|created|count|pass|fail|oom|kill|exit|restart|mem_available|p50|p95|p99|concurr|parallel|worker|completed|duration|tasks|score|error|^ok$|^n$|runs|^ub$|^local$',k)}
        if nums and (level<=3 or len(nums)>=3) and len(nums)<68:
            meta.append([m,src,h(p),label(p.split('/')[-1]),nums])
    addrow(d,p,src)
    if len(obj)>0 and all(isinstance(k,str) and re.fullmatch(r'[a-fA-F0-9-]{32,36}',k) and number(v) is not None for k,v in list(obj.items())[:4]):
        for k,v in obj.items():
            if number(v) is not None:addrow(dict(variant=m,task_id=k,score=v,result=v),p,fmt+'-score')
        return
    for k,v in d.items():
        if isinstance(v,(dict,list)) and not re.search('steps|commands|actions|stdout|stderr|traces_text|tokens|input|payload|api_timings|^env|^config|^request|^secrets|^args',k):
            scan(v,p,fmt,level+1,group(k) if group(k)!='?' else m)
def textual(t,p):
    m=group(p);f=h(p);g=h(p.rsplit('/',1)[0])
    if len(t)>4000000:t=t[:2000000]+'\n'+t[-2000000:]
    if re.search('prepare|desktop|service',p):
        for s in t.splitlines()[:800]:
            for k,v in re.findall(r'(?i)^\s*(RestartSec|TimeoutStartSec|StartLimitIntervalSec|StartLimitBurst|sleep|timeout|MAX_RETRIES|RETRIES|TIMEOUT|WAIT_SECONDS)[ =]+(\d+(?:\.\d+)?)\b',s):
                if len(events)<850:events.append([m,f,g,None,['config'],{norm(k):v},None])
    for line in t.splitlines()[:45000]:
        line=line[:2400]
        if not re.search('fail|error|warn|ready|refused|oom|timeout|timed out|exit|restart|prepare|osworld-desktop|killed|start-limit|cannot open|cold|deadline|success|rc=|超时|失败|成功|未就绪',line,re.I):continue
        ts=tags(line)
        if not ts and re.search(r'\b(?:success|passed|failed|exit|rc|success_rate)[:= ]+\d',line,re.I):ts=['result']
        if not ts:continue
        tkey=(m,'+'.join(ts));text_stats[tkey]+=1
        if text_stats[tkey]>8 or len(events)>=850:continue
        nums={norm(k):v for k,v in re.findall(r'(?i)\b(exit_code|return_code|rc|exit|status|timeout|count|failures|tasks|success|passed|success_rate|failed|elapsed|wait|restart counter is at|duration)[\s=:]+(-?\d+(?:\.\d+)?)',line)[:9]}
        match=re.search(r'(?i)(?:task_id|task|case_id|sandbox_id|trajectory|trace_id|instance_id)[=: ]+([a-z0-9_./-]+)',line)
        events.append([m,f,g,stamp(line),ts,nums,h(match[1]) if match else None])
def accept(name):
    if secret.search(name) or name.startswith('.'):return False
    return bool(re.search(r'(?i)(\.(?:jsonl?|ndjson|csv|tsv|txt|log|md|out|err|stdout|stderr|service|sh|journal|yaml|yml|log\.\d+)(\.gz)?$|^(stdout|stderr|result|summary|events|status|output|error|results|logs|report|journal)$)',name))
def read(fd,rel,size):
    p=rel.lower()
    lim=(24 if re.search('result|summary|report|metric|task|status|table|record|trial|jsonl|csv|aggregate|overview|error|replay|event',p.rsplit('/',1)[-1]) else 4)*1024*1024
    with os.fdopen(fd,'rb') as src:
        if p.endswith('.gz'):
            with gzip.GzipFile(fileobj=src) as z:raw=z.read(lim+1)
            p=p[:-3]
        elif size>lim:
            cnt['sampled_big']+=1
            raw=src.read(lim//2)+b'\n'
            src.seek(-lim//2,2);raw+=src.read(lim//2)
        else:raw=src.read(lim)
    cnt['read_bytes']+=len(raw)
    if b'\0' in raw[:8192]:cnt['binary']+=1;return
    t=raw.decode('utf-8-sig','replace')
    if not t.strip():return
    if 'result' in p.rsplit('/',1)[-1] and len(t)<80 and number(t.strip()) is not None:
        addrow(dict(result=t.strip()),rel,'scalar')
        return
    if p.endswith(('.json','.ndjson','.jsonl')) or t.lstrip()[:1] in ('{','['):
        if not p.endswith(('ndjson','jsonl')):
            try:
                obj=json.loads(t)
                scan(obj,rel,'json')
                return
            except (ValueError,RecursionError):pass
        hits=0
        for line in t.splitlines()[:60000]:
            if line.strip()[:1]=='{':
                try:ob=json.loads(line)
                except ValueError:continue
                hits+=1;scan(ob,rel,'jsonl')
        if hits:return
        cnt['json_unparsed']+=1
    if p.endswith(('.csv','.tsv')):
        delim='\t' if p.endswith('.tsv') or t.split('\n',1)[0].count('\t')>t.split('\n',1)[0].count(',') else ','
        for j,row in enumerate(csv.DictReader(io.StringIO(t),delimiter=delim)):
            if j>60000:cnt['csv_clipped']+=1;break
            scan(row,rel,'csv')
        return
    textual(t,rel)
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
def prio(name):
    if re.search(r'(?i)(result|summary|table|score|overview|fail|report|task|status|replay|evaluation|error|outcome|prepare|journal|desktop|systemd)',name):return 0
    if re.search(r'(?i)(jsonl?|csv|tsv|ndjson)(?:.gz)?$',name):return 1
    return 2
def run(path):
    import resource
    resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,512*1024**2))
    os.nice(10)
    if not path.startswith('/') or hashlib.sha256(path.encode()).hexdigest()!=PIN:raise ValueError('root mismatch')
    started=time.monotonic()
    root0=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
    try:root=open_under(root0,path[1:],False)
    finally:os.close(root0)
    files=[];folders=C.deque(['']);dev=os.fstat(root).st_dev
    while folders and time.monotonic()-started<70 and cnt['entries']<180000:
        pre=folders.popleft()
        try:fd=open_under(root,pre,False) if pre else os.dup(root)
        except OSError:cnt['unreadable_dir']+=1;continue
        try:
            with os.scandir(fd) as ds:
                for d in ds:
                    cnt['entries']+=1
                    if cnt['entries']>180000:break
                    if d.name.startswith('.') or secret.search(d.name):continue
                    rel=pre+'/'+d.name if pre else d.name
                    try:s=d.stat(follow_symlinks=False)
                    except OSError:continue
                    if s.st_dev!=dev or stat.S_ISLNK(s.st_mode):cnt['skipped_links_mounts']+=1;continue
                    if stat.S_ISDIR(s.st_mode):
                        if rel.count('/')<14:folders.append(rel)
                        if rel.count('/')<2 and len(stubs)<90:stubs[h(rel)]=[label(x) for x in rel.split('/')]
                    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:continue
                    key=(group(rel),label(d.name))
                    inv[key]+=1
                    if s.st_size and accept(d.name):files.append((prio(d.name),rel,s.st_size,s.st_ino,s.st_mtime_ns))
        finally:os.close(fd)
    cnt['dirs_left']=len(folders);cnt['eligible']=len(files)
    files.sort(key=lambda x:(x[0],h(x[1])))
    for _,p,size,ino,mt in files:
        if time.monotonic()-started>165 or cnt['read_bytes']>900*1024**2 or len(rows)>60000:cnt['limited']=1;break
        try:
            fd=open_under(root,p,True)
            st=os.fstat(fd)
            if (st.st_size,st.st_ino,st.st_mtime_ns,st.st_dev,st.st_nlink)!=(size,ino,mt,dev,1) or not stat.S_ISREG(st.st_mode):
                os.close(fd);cnt['changed']+=1;continue
            cnt['read_files']+=1
            read(fd,p,size)
        except Exception as e:errs[type(e).__name__]+=1
    os.close(root)
    def counts(counter,n):return [[k,v] for k,v in counter.most_common(n)]
    report={'schema':1,'counts':cnt,'errors':errs,'folders':stubs,'files':counts(inv,130),'schemas':[[k,v,*samples[k]] for k,v in schemas.most_common(48)],'events':events,'log_counts':counts(text_stats,135),'meta':meta,'by_status':counts(sig,225),'total_rows':len(rows)}
    ordered=sorted(rows,key=lambda r:('n' not in r,r.get('ok',1)!=0 and not r.get('nto'),r['file']))
    while len(wire(report))>205000:
        if len(report['meta'])>20:report['meta']=report['meta'][:len(report['meta'])//2]
        elif len(report['events'])>20:report['events']=report['events'][:len(report['events'])//2]
        else:break
    cap=708000-len(wire(report));out=[]
    for row in ordered:
        cap-=len(wire(row))+1
        if cap<0:break
        out.append(row)
    report['rows']=out
    report['seconds']=round(time.monotonic()-started,2)
    report['truncated']=len(out)<len(rows)
    print(wire(report))
if __name__=='__main__':
    try:run(sys.argv[1])
    except Exception as e:
        print(wire({'collection_error':type(e).__name__,'errno':getattr(e,'errno',None)}))
        sys.exit(1)
