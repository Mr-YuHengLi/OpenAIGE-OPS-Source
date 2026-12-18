"""Local, durable owner inbox. No network calls, messaging providers or service control."""
import json, os, re, subprocess, secrets, time
from pathlib import Path

DAY=86400
SOURCE='外部 HTTPS 探测'
GIB=2**30

def disk_pressure(m):
    total,used,free=(m.get(k) for k in ('disk','diskUsed','diskFree'))
    if any(type(v) is not int for v in (total,used,free)) or total<=0 or used<0 or not 0<=free<=total-used:
        return None
    return free<=2*GIB or free*10<=total

def backup_protection(backups, now):
    good=[b for b in backups if not b.get('invalid') and type(b.get('when')) is int and 0<b['when']<=now]
    verified=[b for b in good if b.get('verification')=='verified' and type(b.get('verifiedAt')) is int
              and b['when']<=b['verifiedAt']<=now]
    latest=max((b['when'] for b in good),default=None)
    point=max((b['when'] for b in verified),default=None)
    missing=len(backups)-len(good)
    damaged=sum(1 for b in backups if b.get('invalid') and b.get('verification')=='damaged')
    state=('missing' if latest is None else 'unverified' if point is None else
           'stale' if now-point>26*3600 else 'issue' if missing else 'ok')
    return dict(state=state,latest=latest,point=point,verified=len(verified),damaged=damaged,review=missing-damaged)

def checks(d,probe):
    """Only positive evidence can resolve a fault. None means no current measurement."""
    now=d['checked']
    result={}
    def put(key,bad,title,evidence,impact,next_step,target):
        result[key]=dict(bad=bad,title=title,evidence=evidence,impact=impact,advice=next_step,target=target)
    for unit,state in d['units'].items():
        bad=True if state in ('failed','inactive') else False if state=='active' else None
        put('unit:'+unit,bad,unit,'本机单元 · '+state,'该单元负责的功能可能暂停，其他服务需独立核实。','查看状态变化和服务日志，先核对是否为计划维护。','system')
    for name,v in d.get('workers',{}).items():
        if not v.get('ran') or not v.get('result'):continue
        put('worker:'+name,v['result']!='success',name,'上次退出 · '+v['result']+' · '+v['ran'],
            '最近一次独立任务可能没有完成。','检查任务或证书记录。计时器运行不代表最近一次执行成功。','system')
    m=d['metrics']
    pressure=disk_pressure(m)
    if pressure is not None:
        free=m['diskFree']
        put('disk',pressure,'磁盘空间',f'普通服务可用 {free/GIB:.2f} GiB · {free/m["disk"]:.1%}',
            '空间不足会影响发布、写入和备份。','核实快照、发布版本与日志占用。清理前先验证可恢复的副本。','system')
    # Per-site quota is logical use (current files plus linked SQLite databases),
    # not an allocation of the host's physical disk.
    for name,q in d.get('siteQuotas',{}).items():
        used,cap=q.get('used'),q.get('cap')
        if type(used) is not int or type(cap) is not int or used<0 or cap<=0:continue
        level='critical' if used*100>=cap*95 else 'warning'
        ratio=100*used//cap
        bad=True if used*100>=cap*80 else False if used*100<cap*75 else None
        key='quota:'+name
        evidence=f'已用 {used/1024**2:.1f} / {cap/1024**2:.0f} MiB · {ratio}%（含归属数据库）'
        put(key,bad,'网站容量 · '+name,evidence,'达到本站配额时会拒绝写入；现有文件和站点服务不会被删除或暂停。',
            '查看文件和归属数据库各占多少；核对备份后整理空间，或在配额上限内调整容量。','sites')
        result[key].update(site=name,severity=level,usagePct=ratio)
    for name,info in d.get('databaseFiles',{}).items():
        put('dbfile:'+name,info['state']!='readable','数据库文件 · '+name,
            info.get('reason','文件头可读，请另行检查完整性'),'可能影响数据访问、备份及配置提交。',
            '在数据库页检查当前版本；文件缺失时优先核对历史版本或已验证的备份。','db')
    protection=backup_protection(d['backups'],now)
    causes={'missing':'暂无可读快照','unverified':'有快照，但暂无有效校验结果',
            'stale':'最近已校验的快照超过 26 小时','issue':'有快照需要检查','ok':'存在近期已校验的快照'}
    point=protection['point']
    stamp=time.strftime('%Y-%m-%d %H:%M',time.gmtime(point+8*3600)) if point is not None else None
    evidence=causes[protection['state']]+((' · 恢复点 '+stamp+'（北京时间）') if stamp else '')
    evidence+=f' · 已校验 {protection["verified"]} 份 · 损坏 {protection["damaged"]} 份 · 需复核 {protection["review"]} 份'
    put('backup',protection['state']!='ok','业务备份可用性',evidence,
        '有效恢复点可能缺失或过旧；独立冷备不计入此处。','在备份页核对最近生成与校验时间，优先校验最新可读快照。','backup')
    auto=any(j['enabled'] and j['kind']=='backup' for j in d['jobs'].values())
    put('schedule',not auto,'自动备份计划','已启用自动备份' if auto else '未启用自动备份','缺少定期恢复点。','核对定时任务中的完整数据备份。','jobs')
    import jobplan
    for key,j in d['jobs'].items():
        if not j['enabled']:continue
        r=d['runs'].get(key) or {}
        window=jobplan.plan(j,r,now)
        late=window['late']
        status=r.get('status','')
        fail=bool(re.search(r'失败|异常|未确认|未完成|已拒绝|超时|(?:^|\s)(?:0|[45]\d\d)(?=\s*·|$)',status))
        result_bad=True if late or fail else (False if status and r.get('time') else None)
        put('job:'+key,result_bad,('备份任务' if j['kind']=='backup' else '定时任务')+' · '+key,
            (('调度延迟 · '+(j.get('cron') or j['at'])+' · ') if late else '')+('上次：'+status[:150] if status else '无结果'),
            '本轮任务未按预期完成。','核对调度和任务日志；巡检只反映本机网关。','jobs')
    for c in d['certs']['items']:
        name=c['domain']
        expires=c.get('expires') or 0
        bad=c['state'] in ('error','dns','retry','external') or bool(expires and expires-now<14*DAY)
        if not bad and (c['state']!='ready' or not expires):bad=None
        evidence=('A 已匹配 · ' if c.get('dnsState')=='matched' else '')+c.get('policy','')[:140]
        if expires and expires-now<14*DAY:evidence+=(' · 已过期' if expires<=now else ' · 不足 14 天')
        put('cert:'+name,bad,name,evidence,'该域名的可信 HTTPS 可能受影响。','检查域名诊断、CA 回执与到期时间。HTTP 403 并不表示未解析。','certs')
    if probe:
        code=probe['http']
        bad=False if code==200 and probe['verified'] else True
        put('public:sites',bad,SOURCE,('HTTP '+str(code) if code else '连接未完成')+
            (' · 登录页已验证' if not bad else ' · 未验证登录页')+(' · '+probe['ray'] if probe['ray'] else ''),
            '只代表这个外部访问路径，不代表所有浏览器或本机停机。','对照同一时间的 TLS 记录与本机服务；原因未证实，不据此改证书或网络。','link')
    return result

def validate_probe(p,now):
    if (not isinstance(p,dict) or set(p)!={'time','http','verified','ray'} or
        type(p['time'])!=int or not now-900<=p['time']<=now or
        type(p['http'])!=int or (p['http']!=0 and not 100<=p['http']<=599) or
        type(p['verified'])!=bool or (p['verified'] and p['http']!=200) or
        not isinstance(p['ray'],str) or not re.fullmatch(r'(?:[a-f0-9]{12,24}-[A-Z]{3})?',p['ray'])):
        raise ValueError('无效的外部探测记录')
    return p

def record(book,at,subject,text):
    book['log'].insert(0,dict(time=at,subject=subject,text=text))
    del book['log'][360:]

def update(book,d,probe=None):
    now=d['checked']
    if now<book.get('checked',0):raise ValueError('检测时间倒退')
    book.setdefault('log',[])
    book.setdefault('items',[])
    book.setdefault('seq',0)
    book['checked']=now
    if probe is None:
        book['observerChecked']=now
    if probe:
        validate_probe(probe,now)
        if probe['time']<=book.get('public',{}).get('time',0):raise ValueError('外部记录已处理')
        book['public']=probe
    active={x['key']:x for x in book['items'] if not x.get('recovered')}
    values=checks(d,probe)
    for name,state in d['units'].items():
        if book.get('units',{}).get(name)!=state:record(book,now,'unit:'+name,'本机状态 · '+state)
    book['units']=d['units']
    for unit,v in d.get('workers',{}).items():
        if v['result']!=book.get('workers',{}).get(unit,{}).get('result') and v['ran']:
            record(book,now,'worker:'+unit,'执行结果 · '+v['result']+' · '+v['ran'])
    if d.get('workers'):book.setdefault('workers',{}).update(d['workers'])
    for key,info in values.items():
        bad=info.pop('bad')
        old=active.get(key)
        if bad is None or (not bad and not old):continue
        at=probe['time'] if key=='public:sites' else now
        if old and bad:
            if key.startswith('quota:'):
                previous=old.get('severity')
                if previous=='critical' and info['usagePct']>=90:
                    info['severity']='critical'
                if previous!=info['severity']:
                    record(book,at,key,('容量告警升级 · ' if info['severity']=='critical' else '容量告警降级 · ')+info['evidence'])
                    if info['severity']=='critical':
                        old.pop('seen',None)
                        book['seq']+=1
                        old['seq']=book['seq']
            elif info['evidence']!=old['evidence'] and key!='disk':
                record(book,at,key,info['evidence'])
            old.update(info,last=at)
            continue
        book['seq']+=1
        if bad:
            obj=dict(info,id=secrets.token_hex(10),key=key,opened=at,last=at,first=info['evidence'],seq=book['seq'])
            book['items'].insert(0,obj)
            record(book,at,key,'告警 · '+info['evidence'])
        else:
            old.update(recovered=at,proof=info['evidence'],seq=book['seq'])
            record(book,at,key,'检测恢复 · '+info['evidence'])
    for key,x in active.items():
        if (key.startswith(('job:','cert:')) or key.startswith('dbfile:') and 'databaseFiles' in d or key.startswith('quota:') and 'siteQuotas' in d and key.split(':',1)[1] not in d['siteQuotas']) and key not in values:
            x.update(recovered=now,removed=True,proof='对象已移出监测，未证明恢复')
            record(book,now,key,x['proof'])
    # Prefer recent unresolved records. Limit confirmed history without dropping active faults.
    live=[x for x in book['items'] if not x.get('recovered')]
    pending=[x for x in book['items'] if x.get('recovered') and not x.get('confirmed')]
    done=[x for x in book['items'] if x.get('confirmed')]
    book['items']=live+pending[:160]+done[:60]
    return book

def acknowledge(book,ident,phase,now):
    item=next((x for x in book['items'] if x['id']==ident),None)
    if not item or phase not in ('seen','confirmed') or bool(item.get('recovered'))!=(phase=='confirmed'):
        raise ValueError('故障状态已变化，请刷新核对')
    if item.get(phase):return False
    item[phase]=now
    record(book,now,item['key'],'所有者 · '+('已知悉' if phase=='seen' else '确认结束监测' if item.get('removed') else '已确认恢复'))
    return True

def _process_sample(root, max_entries=4096):
    with (root/'stat').open('rb') as f:
        cpu=f.readline(1024).split()
    if len(cpu)<5 or cpu[0]!=b'cpu':
        raise ValueError('invalid host CPU sample')
    # Linux guest ticks are already included in user/nice.
    total=sum(int(x) for x in cpu[1:9])
    rows={}
    skipped=0
    limited=False
    with os.scandir(root) as entries:
        for item in entries:
            if not item.name.isascii() or not item.name.isdecimal():
                continue
            if len(rows)+skipped>=max_entries:
                limited=True
                break
            try:
                path=root/item.name/'stat'
                with path.open('rb') as f:
                    line=f.read(1024)
                cut=line.rfind(b')')
                pid, sep, name=line[:cut].partition(b' (')
                fields=line[cut+1:].split()
                if not sep or cut<0 or pid!=item.name.encode() or len(fields)<22:
                    raise ValueError('invalid process sample')
                # comm only, not argv, executable path or environment.
                name=re.sub(r'[^A-Za-z0-9_.:+@/-]', '?', name.decode('ascii','replace'))[:32] or '?'
                ticks=int(fields[11])+int(fields[12])
                born=int(fields[19])
                pages=int(fields[21])
                if ticks<0 or born<0 or pages<0:
                    raise ValueError('invalid process counters')
                rows[int(pid)]=(name,ticks,born,pages)
            except (OSError,ValueError):
                skipped+=1
    return total,rows,skipped,limited

def process_usage(root=Path('/proc'), delay=0.25):
    first,before,_,limit_before=_process_sample(root)
    time.sleep(delay)
    last,after,skipped,limited=_process_sample(root)
    span=last-first
    page=os.sysconf('SC_PAGE_SIZE')
    rows=[]
    for pid,(name,ticks,born,pages) in after.items():
        old=before.get(pid)
        rate=None
        if old and old[2]==born and span>0 and ticks>=old[1]:
            rate=round(min(100,100*(ticks-old[1])/span),1)
        rows.append(dict(pid=pid,name=name,cpu=rate,rss=pages*page))
    ranked_cpu=sorted((x for x in rows if x['cpu'] is not None),key=lambda x:(-x['cpu'],-x['rss'],x['pid']))[:12]
    ranked_rss=sorted(rows,key=lambda x:(-x['rss'],x['pid']))[:12]
    return dict(time=int(time.time()),count=len(rows),skipped=skipped,limited=limited or limit_before,
                cpu=ranked_cpu,memory=ranked_rss)

def listeners():
    # Local kernel table only. No connection attempts, remote addresses or process names.
    result=set()
    try:
        p=subprocess.run(['/usr/bin/ss','-H','-lntu'],capture_output=True,text=True,timeout=2,check=True)
        for line in p.stdout.splitlines():
            net,_,_,_,bind,*_=line.split()
            host,port=bind.rsplit(':',1)
            scope='本机' if host.startswith(('127.','[::1]')) else '所有地址' if host in ('*','0.0.0.0','[::]') else '指定地址'
            if port.isdigit():result.add((int(port),net.upper(),scope))
        return sorted(result)[:128]
    except (OSError,ValueError,subprocess.SubprocessError):return None

def journal(unit):
    # No free-text journal: never copy URLs, command lines, auth material or peer IPs.
    try:
        p=subprocess.run(['/usr/bin/journalctl','--no-pager','--quiet','-u',unit,'-n','24',
            '-o','json','--output-fields=PRIORITY,_SYSTEMD_UNIT,MESSAGE_ID'],capture_output=True,text=True,timeout=2,check=True)
        entries=[]
        ids={'39f53479d3a045ac8e11786248231fbf':'已启动','9d1aaa27d60140bd96365438aad20286':'已停止',
            'be02cf6855d2428ba40df7e9d022f03d':'单元失败'}
        for line in reversed(p.stdout.splitlines()):
            rec=json.loads(line)
            level=int(rec.get('PRIORITY',6))
            entries.append(dict(time=int(rec['__REALTIME_TIMESTAMP'])//1000000,
                text=ids.get(rec.get('MESSAGE_ID'),'错误' if level<=3 else '警告' if level==4 else '系统记录')+' · P'+str(level)))
        return entries
    except (OSError,KeyError,TypeError,ValueError,subprocess.SubprocessError):return []

WORKERS=('oa-vault.service','oa-certs.service','oa-jobs.service')
def workers():
    out={}
    try:
        p=subprocess.run(['/usr/bin/systemctl','show','-p','Id','-p','Result','-p','ActiveState',
            '-p','ExecMainExitTimestamp','--',*WORKERS],timeout=3,capture_output=True,text=True)
        for group in p.stdout.strip().split('\n\n'):
            v=dict(x.split('=',1) for x in group.splitlines() if '=' in x)
            if v.get('Id') in WORKERS and v.get('ActiveState') in ('inactive','failed'):
                out[v['Id']]=dict(result=v.get('Result',''),ran=v.get('ExecMainExitTimestamp',''))
    except (OSError,subprocess.SubprocessError):pass
    return out

def observer_status(book,now):
    last=book.get('observerChecked',0)
    if not last:return dict(state='waiting',time=0)
    if last>now:return dict(state='clock',time=last)
    return dict(state='late' if now-last>150 else 'fresh',time=last)

def recovery_summary(book,now):
    cutoff=now-7*DAY
    times=[]
    opened=0
    removed=0
    for x in book.get('items',[]):
        start,end=x.get('opened'),x.get('recovered')
        if type(start) is not int or not 0<start<=now:
            continue
        if start>=cutoff:opened+=1
        if type(end) is not int or not max(start,cutoff)<=end<=now:
            continue
        if x.get('removed'):
            removed+=1
        elif isinstance(x.get('proof'),str) and x['proof'].strip():
            times.append(end-start)
    times.sort()
    n=len(times)
    typical=(times[(n-1)//2]+times[n//2])//2 if n else None
    return dict(days=7,opened=opened,recovered=n,removed=removed,medianSeconds=typical)

def brief(book,now):
    items=[x for x in book.get('items',[]) if not x.get('confirmed')]
    last=max(items,key=lambda x:x['seq'],default=None)
    return dict(checked=book.get('checked',0),now=now,observer=observer_status(book,now),seq=book.get('seq',0),count=len(items),
                unread=sum(not x.get('seen') or bool(x.get('recovered')) for x in items),
                latest=last if last and last['seq']==book['seq'] else None)

# Firewall reads are deliberately isolated from request handling and container routing.
# The one-shot collector accepts no options, runs no shell, and never changes policy.
FIREWALL_FILE=Path('/run/oa-firewall/snapshot.json')
FIREWALL_LIMIT=192*1024
FIREWALL_INPUT_LIMIT=256*1024
FIREWALL_SHOW_LIMIT=80
FIREWALL_SCAN_LIMIT=500
FIREWALL_STATES={'active','inactive','unavailable'}
FIREWALL_MAX_AGE=150
def parse_ufw_status(raw):
    if not isinstance(raw,bytes) or len(raw)>FIREWALL_INPUT_LIMIT:
        raise ValueError('unexpected UFW output size')
    lines=raw.decode('utf-8','strict').splitlines()
    head=lines[0].strip() if lines else ''
    if head not in ('Status: active','Status: inactive'):
        raise ValueError('unexpected UFW status')
    if head=='Status: inactive':
        if any(line.strip() for line in lines[1:]):raise ValueError('inconsistent UFW status')
        return 'inactive',[],0
    rules=[]
    total=0
    for line in lines[1:]:
        if not line.strip():continue
        if re.fullmatch(r'\s*(?:To\s+Action\s+From|-{2,}\s+-{2,}\s+-{2,})\s*',line):continue
        match=re.fullmatch(r'\[\s*([1-9][0-9]{0,3})\]\s+([^\x00-\x1f\x7f]{1,500})',line)
        if not match or total>=FIREWALL_SCAN_LIMIT or int(match[1])!=total+1:
            raise ValueError('unexpected rule format')
        total+=1
        if len(rules)<FIREWALL_SHOW_LIMIT:
            rules.append(dict(number=total,rule=match[2].strip()))
    return 'active',rules,total

def firewall_snapshot(path=FIREWALL_FILE,at=None):
    import stat
    at=int(time.time()) if at is None else at
    unavailable=dict(state='unavailable',checked=None,rules=[],total=0)
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        with os.fdopen(fd,'rb') as stream:
            info=os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o027 or info.st_size>FIREWALL_LIMIT):
                return unavailable
            raw=stream.read(FIREWALL_LIMIT+1)
        if len(raw)>FIREWALL_LIMIT:return unavailable
        data=json.loads(raw)
        checked=data['checked']
        state=data['state']
        rules=data['rules']
        if type(checked) is not int or not 0<=at-checked<=FIREWALL_MAX_AGE:return unavailable
        if state not in FIREWALL_STATES or type(rules) is not list or len(rules)>FIREWALL_SHOW_LIMIT:return unavailable
        total=data.get('total',len(rules)) # old read-only sampler snapshots remain valid
        if type(total) is not int or not 0<=total<=FIREWALL_SCAN_LIMIT or len(rules)!=min(total,FIREWALL_SHOW_LIMIT) or (state!='active' and total):return unavailable
        if any(type(r) is not dict or set(r)!= {'number','rule'} or type(r['number']) is not int or r['number']!=i
                or type(r['rule']) is not str or not 1<=len(r['rule'])<=500 or re.search(r'[\x00-\x1f\x7f]',r['rule'])
                for i,r in enumerate(rules,1)):return unavailable
        return dict(state=state,checked=checked,rules=rules,total=total)
    except (OSError,ValueError,TypeError,AttributeError,KeyError,RecursionError):return unavailable

def firewall_collect():
    import selectors, tempfile
    state,rules,total='unavailable',[],0
    directory=FIREWALL_FILE.parent
    try:
        with subprocess.Popen(['/usr/sbin/ufw','status','numbered'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                         stdin=subprocess.DEVNULL,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}) as child:
            data=bytearray()
            until=time.monotonic()+4
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout,selectors.EVENT_READ)
                try:
                    while True:
                        if not selector.select(max(0,until-time.monotonic())):raise TimeoutError()
                        chunk=os.read(child.stdout.fileno(),4096)
                        if not chunk:break
                        data.extend(chunk)
                        if len(data)>FIREWALL_INPUT_LIMIT:raise ValueError('output limit')
                    if child.wait(timeout=max(.01,until-time.monotonic()))==0:
                        state,rules,total=parse_ufw_status(bytes(data))
                finally:
                    if child.poll() is None:child.kill()
    except (OSError,ValueError,subprocess.TimeoutExpired):pass
    encoded=json.dumps(dict(state=state,checked=int(time.time()),rules=rules,total=total),ensure_ascii=False,separators=(',',':')).encode()
    if len(encoded)>FIREWALL_LIMIT:return
    with tempfile.NamedTemporaryFile(dir=directory,prefix='.sample-',delete=False) as tmp:
        name=tmp.name
        try:
            tmp.write(encoded);tmp.flush();os.fchmod(tmp.fileno(),0o640)
            os.replace(name,FIREWALL_FILE)
        finally:
            if os.path.exists(name):os.unlink(name)

if __name__=='__main__':
    import sys
    if sys.argv[1:]!=['firewall-snapshot']:raise SystemExit(2)
    firewall_collect()
