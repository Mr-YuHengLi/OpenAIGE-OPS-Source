"""Owner audit history. Readers pin the files, not the business lock."""
import contextlib, fcntl, hashlib, json, os, re, stat

MAX_BYTES = 2 * 1024**2
ARCHIVES = 8
SOURCES = {'owner':'所有者','scheduler':'自动任务','agent':'智能体','legacy':'未标注'}
LABELS = {'cert':'检查证书','backup':'创建备份','download':'下载备份','exportdb':'导出数据库','job':'运行任务'}
WARNING = re.compile(r'失败|异常|未确认|未完成|已拒绝|超时|(?:^|\s)(?:0|[45]\d\d)(?=\s*·|$)')

class InvalidPage(ValueError):
    pass

@contextlib.contextmanager
def locked(folder, mode):
    fd=os.open(folder/'audit.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,mode)
        yield
    finally:os.close(fd)

def append(folder,line):
    path=folder/'audit.log'
    with locked(folder,fcntl.LOCK_EX):
        if path.exists() and path.lstat().st_size>MAX_BYTES:
            for i in range(ARCHIVES-1,0,-1):
                prev=folder/f'audit.{i}'
                if prev.exists():os.replace(prev,folder/f'audit.{i+1}')
            os.replace(path,folder/'audit.1')
        fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_APPEND|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):raise OSError('invalid audit file')
            # Preserve a torn last line as evidence without losing the next event.
            if st.st_size and os.pread(fd,1,st.st_size-1)!=b'\n':line=b'\n'+line
            if os.write(fd,line)!=len(line):raise OSError('short audit write')
            os.fsync(fd)
        finally:os.close(fd)
        if not st.st_size:
            fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)

def decode(raw):
    if not raw or len(raw)>8192:return None
    try:
        row=json.loads(raw)
        if not isinstance(row,dict) or type(row.get('time')) is not int or not 0<=row['time']<253402300800:return None
        if not all(isinstance(row.get(k),str) for k in ('action','target','status')):return None
        source=row.get('source','legacy')
        if source not in SOURCES:return None
        return {k:row[k] for k in ('time','action','target','status')}|{'source':source}
    except (TypeError,ValueError,RecursionError):
        return None

def backwards(fd,end):
    # Usually the dashboard only needs the last 8 events. Never read an
    # entire archive to display a small page; keep carry bounded on a torn line.
    tail=b''
    while end:
        start=max(0,end-65536)
        part=os.pread(fd,end-start,start)
        if len(part)!=end-start:raise InvalidPage('日志已变化，请刷新')
        data=part+tail
        stop=len(data)
        while stop:
            last=stop-1 if data[stop-1]==10 else stop
            pos=data.rfind(b'\n',0,last)+1
            if not pos and start:break
            yield start+pos,data[pos:last]
            stop=pos
        tail=data[:stop]
        if len(tail)>8192:tail=b'!'*8193
        end=start

def page(folder,q,limit=50):
    term,source,issues,cursor=(q.get(k,d) for k,d in [('term',''),('source',''),('issues',False),('cursor','')])
    if (not isinstance(term,str) or len(term)>80 or not isinstance(source,str) or
        (source and source not in SOURCES) or type(issues) is not bool or not isinstance(cursor,str) or
        (cursor and not re.fullmatch(r'[0-9a-f]{1,7}-[0-9a-f]{32}',cursor))):
        raise InvalidPage('日志筛选条件无效')
    term=term.strip().casefold()
    filters=json.dumps([term,source,issues]).encode()
    def marker(inode,pos,raw):
        digest=hashlib.sha256(filters+f':{inode}:{pos}:'.encode()+raw).hexdigest()
        return f'{pos:x}-{digest[:32]}'
    result={'rows':[],'next':'','skipped':0}
    with contextlib.ExitStack() as opened:
        files=[]
        with locked(folder,fcntl.LOCK_SH):
            for suffix in ['log',*range(1,ARCHIVES+1)]:
                try:fd=os.open(folder/f'audit.{suffix}',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                except FileNotFoundError:continue
                opened.callback(os.close,fd)
                st=os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size>MAX_BYTES+8192:
                    raise InvalidPage('日志文件异常，请检查存储')
                files.append((fd,st.st_ino,st.st_size))
        # Stable across concurrent appends and renames. Never derive a path from the cursor.
        for fd,inode,end in files:
            if cursor:
                pos=int(cursor.split('-')[0],16)
                if pos>=end:continue
                line=os.pread(fd,8193,pos).split(b'\n',1)[0]
                if marker(inode,pos,line)!=cursor:continue
                cursor=''
                end=pos
            for pos,raw in backwards(fd,end):
                row=decode(raw)
                if row is None:
                    result['skipped']+=1
                    continue
                if source and row['source']!=source:continue
                if issues and not (row['action']=='操作失败' or WARNING.search(row['status'])):continue
                if term and term not in ' '.join((row['action'],LABELS.get(row['action'],''),row['target'],row['status'],SOURCES[row['source']])).casefold():continue
                if len(result['rows'])==limit:
                    result['next']=last
                    return result
                result['rows'].append(row)
                last=marker(inode,pos,raw)
    if cursor:raise InvalidPage('该页记录已轮换或筛选已变化，请刷新日志')
    return result
