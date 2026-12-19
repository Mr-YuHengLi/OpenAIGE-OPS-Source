"""Openaige OPS: serialized, copy-on-write changes. No shell or user-provided paths outside a release."""
import base64, binascii, contextlib, datetime, fcntl, hashlib, http.client, io, json
import os, re, secrets, shutil, socket, sqlite3, stat, subprocess, sys, tarfile
import tempfile, time, zipfile, zlib
from pathlib import Path
from contextvars import ContextVar

sys.path.insert(0,str(Path(__file__).resolve().parent))
import health, auditlog, jobplan, deployment

ROOT = Path('/var/lib/oa-ops')
WEB, DATA = ROOT/'web', ROOT/'data'
REL, LIVE = WEB/'releases', WEB/'live.json'
DB, HIST, BAK = DATA/'db', DATA/'history', DATA/'backups'
TLS = Path('/var/lib/oa-tls/status.json')
CONF = Path('/etc/oa-ops/upstreams.json')
PANEL = deployment.configured_host()
MB = 1024**2
DISK_RESERVE = 2*1024*MB
ZIP_BUNDLE_MAX = 64*MB
FIRST_ZIP_BUNDLE_MAX = 128_000_000
FIRST_ZIP_EXPANDED_MAX = 256*MB
ZIP_EXPANDED_MAX = 128*MB
ZIP_ENTRY_MAX = 32*MB
SITE_FILE_MAX = 256_000_000
SITE_BATCH_MAX = SITE_FILE_MAX
BLOCK_CACHE_MAX = 768*MB
# Transport/cache budget, not a limit on any retained database. Leave cache
# room for concurrent browser staging; each HTTP body remains bounded.
DB_IMPORT_TRANSFER_MAX = BLOCK_CACHE_MAX - 32*MB
ID = r'[a-f0-9]{24}'
NAME = r'[a-z][a-z0-9-]{0,31}'
DOMAIN = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+'
UNITS = ['oa-console.service','oa-sites.service','oa-certs.timer','oa-jobs.timer','oa-vault.timer','oa-apps.timer','oa-apps.path','oa-certs.path','oa-proof.service','ssh.service','openaige-acme-renew.timer']
KINDS = ('backup','health','checkdb')
os.umask(0o027)

class Problem(Exception):
    pass

def require(condition, message='参数无效'):
    if not condition:
        raise Problem(message)

def valid(s, pattern=NAME):
    require(isinstance(s,str) and re.fullmatch(pattern,s),'名称或版本号无效')
    return s

def uid():
    return secrets.token_hex(12)

def now():
    return int(time.time())

def pack(obj):
    return json.dumps(obj,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode()

def load(p,default=None):
    try:
        return json.loads(p.read_bytes())
    except FileNotFoundError:
        if default is None:
            raise
        return default

def extract_member(path, incoming, expected):
    """Restore a bounded tar member without holding it in memory."""
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.restore-')
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(fd,0o640)
            left=expected
            while left:
                chunk=incoming.read(min(left,MB))
                require(bool(chunk),'备份文件不完整')
                f.write(chunk)
                left-=len(chunk)
            require(not incoming.read(1),'备份文件超出声明大小')
            f.flush()
            os.fsync(fd)
        os.replace(tmp,path)
        syncdir(path.parent)
    finally:Path(tmp).unlink(missing_ok=True)

def syncdir(p):
    fd=os.open(p,os.O_DIRECTORY|os.O_RDONLY)
    try: os.fsync(fd)
    finally: os.close(fd)

def atomic(p,content,mode=0o640):
    fd,t=tempfile.mkstemp(dir=p.parent,prefix='.pending-')
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(fd,mode)
            f.write(content)
            f.flush()
            os.fsync(fd)
        os.replace(t,p)
        syncdir(p.parent)
    finally:
        Path(t).unlink(missing_ok=True)

def event(action,obj='',status='成功',*,source='owner'):
    line=pack(dict(time=now(),action=action,target=str(obj)[:120],status=str(status)[:180],source=source))+b'\n'
    auditlog.append(DATA,line)
    print(line.decode().strip(),file=sys.stderr,flush=True)

def new_state():
    return dict(v=uid(),when=now(),why='初始化',sites={},db={},jobs={
        'daily':dict(kind='backup',at='12:00',enabled=False),
        'health':dict(kind='health',at='07:00',enabled=False)})

def usable_space(path):
    return max(0,shutil.disk_usage(path).free-DISK_RESERVE)

def capacity_hint(path):
    try:return usable_space(path)
    except OSError:return None

def require_space(path,amount=0,message='磁盘空间不足，已保留系统空间'):
    require(type(amount) is int and amount>=0 and usable_space(path)>amount,message)

def room():
    require_space(ROOT)

def path_parts(value,empty=False):
    require(isinstance(value,str) and len(value.encode())<512,'路径过长')
    if not value and empty: return []
    parts=value.split('/')
    require(0<len(parts)<=16 and all(re.fullmatch(r'[^.\\/\x00-\x1f][^\\/\x00-\x1f]*',p) and len(p.encode())<=180 for p in parts),
            '仅限站点目录内的普通文件；不接受隐藏路径、空路径或上级目录')
    return parts

def decoded(raw):
    require(isinstance(raw,str) and len(raw)<15*MB,'单次最多上传 10 MiB')
    try: b=base64.b64decode(raw,validate=True)
    except (ValueError,binascii.Error): raise Problem('文件内容无效')
    require(len(b)<=10*MB,'单次最多上传 10 MiB')
    return b

def asfile(name,raw):
    require(len(raw)<=12*MB,'此文件超过在线下载上限 12 MiB，请通过 SSH 导出')
    return dict(name=name,content=base64.b64encode(raw).decode())

def db_allocations(s,databases=None):
    databases=DB if databases is None else databases
    owners=s.get('dbSites',{})
    require(isinstance(owners,dict) and set(owners)<=set(s['db']),'数据库归属记录异常')
    result={}
    for name,site in owners.items():
        require(type(site) is str and site in s['sites'],'数据库归属站点不存在')
        file=databases/valid(s['db'][name],ID)
        require(file.is_file() and not file.is_symlink(),'数据库文件不存在')
        result[site]=result.get(site,0)+file.stat().st_size
    return result

def tree_check(root):
    require(root.is_dir() and not root.is_symlink(),'站点目录无效')
    size=count=0
    for p in root.rglob('*'):
        count+=1
        require(count<=3000 and not p.is_symlink(),'单站点最多 3000 项，不允许链接')
        if p.is_file(): size+=p.stat().st_size
    return size

def database_file_size(path):
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_size>=512,'数据库文件异常')
    return st.st_size

def validate_release_changes(previous,new):
    # Verify changed release bytes under the existing atomic state lock.
    for name,target in new['sites'].items():
        prior=previous['sites'].get(name)
        if prior and prior['release']==target['release']:continue
        after=tree_check(REL/valid(target['release'],ID))
        require(after==target['size'],'网站文件大小不一致')

ENTRY={'static':'index.html','php':'index.php','node':'server.js','python':'app.py'}
REVROOT=Path('/opt/oa-ops/engines/24-83-v1')
def unpack_kind(q):
    mode=q.get('runtime','static')
    require(isinstance(mode,str) and mode in ENTRY,'未知应用类型')
    return mode

def unzip(raw,dest,mode='static',*,expanded=48*MB,per_file=12*MB):
    try:
        with zipfile.ZipFile(io.BytesIO(raw) if isinstance(raw,bytes) else raw) as z:
            entries=z.infolist()
            require(0<len(entries)<=2400 and sum(e.file_size for e in entries)<=expanded,'超过单次 ZIP 的解包大小或条目限制')
            for item in entries:
                require(not item.flag_bits&1 and stat.S_IFMT(item.external_attr>>16) in (0,stat.S_IFREG,stat.S_IFDIR),'不支持加密文件及链接')
                require(not item.is_dir() or item.file_size==0,'ZIP 目录定义异常')
                clean=item.filename[:-1] if item.is_dir() else item.filename
                target=dest.joinpath(*path_parts(clean))
                if item.is_dir():
                    target.mkdir(parents=True,exist_ok=True)
                else:
                    require(not target.exists() and item.file_size<=per_file,'文件重复或解包后的单个文件过大')
                    target.parent.mkdir(parents=True,exist_ok=True)
                    with z.open(item) as incoming:extract_member(target,incoming,item.file_size)
    except (zipfile.BadZipFile,NotImplementedError,EOFError,zlib.error,FileExistsError,NotADirectoryError):
        raise Problem('ZIP 损坏或路径冲突')
    require((dest/ENTRY[mode]).is_file(),'请将 '+ENTRY[mode]+' 放在 ZIP 根目录')
    if mode=='static':
        require(not any((dest/entry).exists() for entry in ('index.php','app.py','server.js')),'检测到后端入口，请选择匹配的运行环境')

def catalog(root):
    # The release is immutable. Return its metadata, never machine paths or file contents.
    result=[]
    for item in root.rglob('*'):
        info=item.lstat()
        directory=stat.S_ISDIR(info.st_mode)
        require(directory or stat.S_ISREG(info.st_mode),'版本包含异常文件')
        require(len(result)<3000,'单站点最多 3000 项')
        result.append(dict(path=item.relative_to(root).as_posix(),dir=directory,
            size=0 if directory else info.st_size,modified=None if directory else int(info.st_mtime)))
    return result

def export_files(site,root,q):
    entries=catalog(root)
    if 'paths' in q:
        paths=q['paths']
        require(isinstance(paths,list) and 1<=len(paths)<=100,'每次选择 1 至 100 项')
        names={f['path'] for f in entries}
        for path in paths:
            path_parts(path)
            require(path in names,'所选文件不存在，请刷新')
        targets=set(paths)
        prefixes=tuple(p+'/' for p in targets)
        entries=[f for f in entries if f['path'] in targets or f['path'].startswith(prefixes)]
    require(entries,'目录为空')
    require(sum(f['size'] for f in entries)<=12*MB,'所选文件超过 12 MiB，请减少选择或使用备份')
    data=io.BytesIO()
    with zipfile.ZipFile(data,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=2) as z:
        for f in sorted(entries,key=lambda x:x['path']):
            z.write(root/f['path'],f['path'])
    return asfile(q['name']+('-selected-' if 'paths' in q else '-')+site['release'][:8]+'.zip',data.getvalue())

# Content-addressed upload blocks stay private, outside all published trees.
BLOCK=2*MB
HASH=r'[0-9a-f]{64}'
BLOCK_TTL=86400

@contextlib.contextmanager
def block_store(write=False):
    folder=DATA/'.blocks'
    folder.mkdir(mode=0o700,exist_ok=True)
    fd=os.open(folder,os.O_NOFOLLOW|os.O_DIRECTORY|os.O_RDONLY)
    try:
        info=os.fstat(fd)
        require(info.st_uid==os.geteuid() and not info.st_mode&0o077,'分块目录权限异常')
        fcntl.flock(fd,fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        yield folder
    finally:os.close(fd)

def block_space(folder,extra=0):
    present=[]
    for p in folder.iterdir():
        if not re.fullmatch(HASH,p.name) and not p.name.startswith('.pending-'):continue
        st=p.lstat()
        require(stat.S_ISREG(st.st_mode),'分块目录异常')
        if st.st_mtime<time.time()-BLOCK_TTL or p.name.startswith('.pending-'):
            p.unlink()
        else:present.append((st.st_mtime_ns,p,st.st_size))
    used=sum(n for _,_,n in present)
    if not extra:return
    for i,(_,p,n) in enumerate(sorted(present)):
        if used+extra<=BLOCK_CACHE_MAX and len(present)-i<512:break
        p.unlink()
        used-=n
    require(shutil.disk_usage(folder).free>2*1024*MB+extra,'分块暂存空间不足')

def block_valid(p):
    if not p.exists() or p.is_symlink() or not p.is_file():return False
    st=p.stat()
    return 0<st.st_size<=BLOCK and st.st_mtime>=time.time()-BLOCK_TTL and digest(p)==p.name

def save_block(data):
    require(0<len(data)<=BLOCK,'分块大小无效')
    key=hashlib.sha256(data).hexdigest()
    with block_store(True) as folder:
        target=folder/key
        if block_valid(target):os.utime(target,None)
        else:
            block_space(folder,len(data))
            atomic(target,data,0o600)
    return dict(hash=key,size=len(data))

def check_blocks(q):
    keys=q['hashes']
    require(isinstance(keys,list) and len(keys)<=56,'分块清单过长')
    with block_store(True) as folder:
        hits=[]
        for key in set(valid(k,HASH) for k in keys):
            if block_valid(folder/key):
                os.utime(folder/key,None)
                hits.append(key)
        return dict(present=hits)

def block_plan(item,cap=SITE_FILE_MAX):
    n=item.get('size')
    keys=item.get('blocks')
    require('content' not in item and type(n) is int and 0<=n<=cap and isinstance(keys,list) and len(keys)==(n+BLOCK-1)//BLOCK,'文件大小或分块数不匹配')
    return n,[valid(k,HASH) for k in keys]

def assemble(target,plan):
    # Replace the directory entry, never write through a hard link to an old release.
    remaining,keys=plan
    fd,tmp=tempfile.mkstemp(dir=target.parent,prefix='.pending-')
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(fd,0o640)
            for key in keys:
                p=DATA/'.blocks'/key
                require(not p.is_symlink() and p.is_file() and p.stat().st_mtime>=time.time()-BLOCK_TTL,'分块缺失或过期，请继续上传')
                expected=min(remaining,BLOCK)
                with p.open('rb') as b:data=b.read(expected+1)
                require(len(data)==expected and hashlib.sha256(data).hexdigest()==key,'分块校验失败，请继续上传')
                f.write(data)
                remaining-=expected
            require(remaining==0,'分块不完整')
            f.flush()
            os.fsync(fd)
        os.replace(tmp,target)
        syncdir(target.parent)
    finally:Path(tmp).unlink(missing_ok=True)

# These are exact draft inodes made by the current serialized owner request.
# Never sweep arbitrary files, change retention, or infer that an exception
# before the API receipt means live.json was not already replaced.
_drafts=ContextVar('oa_revision_drafts',default=None)

def record_draft(path):
    active=_drafts.get()
    if active is None or path.parent not in (REL,DB) or not re.fullmatch(ID,path.name):return
    st=path.lstat()
    if (path.parent==REL and stat.S_ISDIR(st.st_mode)) or (path.parent==DB and stat.S_ISREG(st.st_mode)):
        active[path]=(st.st_dev,st.st_ino)

def make_release(path):
    path.mkdir() # Existing paths are never enrolled in the cleanup set.
    record_draft(path)

def discard_unused_drafts(drafts):
    if not drafts:return
    try:
        current=load(LIVE)
        web,db=filesets(current)
        if all(path.name in (web if path.parent==REL else db) for path in drafts):return
        # Keep known history too. If authoritative state is unreadable, skip
        # all removal instead of guessing whether an object is unreferenced.
        book=recovery_catalog()
        for name in book:
            web.update(row['site']['release'] for row in recorded_recovery_points(book,name))
        for item in list_ids(HIST):
            releases,databases=filesets(load(item))
            web.update(releases);db.update(databases)
    except (OSError,Problem,AttributeError,ValueError,TypeError,KeyError,RecursionError):
        print('draft cleanup postponed: references unavailable',file=sys.stderr)
        return
    for path,identity in drafts.items():
        if path.name in (web if path.parent==REL else db):continue
        try:
            st=path.lstat()
            if (st.st_dev,st.st_ino)!=identity:continue
            if path.parent==REL and stat.S_ISDIR(st.st_mode):shutil.rmtree(path)
            if path.parent==DB and stat.S_ISREG(st.st_mode):path.unlink()
        except FileNotFoundError:pass
        except OSError:print('draft cleanup postponed: '+path.name,file=sys.stderr)

def file_op(s,op,q,*,first_publish=False):
    site=s['sites'].get(valid(q['name']))
    require(site,'站点不存在')
    src=REL/valid(site['release'],ID)
    require(q.get('release',site['release'])==site['release'],'站点版本已更新，请刷新后操作')
    batch=op=='put' and 'items' in q
    parts=path_parts(q.get('path',''),batch or op in ('files','deploy','relaunch','exportsite'))
    p=src
    require(not p.is_symlink() and p.is_dir(),'站点目录无效')
    for key in parts:
        p=p/key
        require(not p.is_symlink(),'不允许访问链接')
    if op=='exportsite': return export_files(site,src,q)
    if op=='files':
        require(p.is_dir(),'目录不存在')
        if q.get('tree') is True: return catalog(p)
        return [dict(name=f.name,dir=f.is_dir(),size=f.stat().st_size) for f in sorted(p.iterdir(),key=lambda f:(not f.is_dir(),f.name))]
    if op=='fileticket':
        require(q.get('release')==site['release'] and p.is_file(),'当前文件已变化，请刷新')
        event('申请文件下载',q['name'])
        return dict(path=q['path'],release=site['release'],size=p.stat().st_size)
    if op=='read':
        require(p.is_file() and p.stat().st_size<=12*MB,'文件不存在或超过上限')
        return asfile(p.name,p.read_bytes())
    tree_check(src)
    if batch:
        items=q['items']
        require(p.is_dir() and isinstance(items,list) and 1<=len(items)<=32,'请选择有效目录和 1 至 32 个文件')
        staged=q.get('transfer')=='blocks'
        if staged:require(q.get('release')==site['release'],'缺少当前站点版本')
        # Validate the entire batch before cloning a release. A path cannot be both a file and a directory.
        known={f['path']:f for f in catalog(src)}
        uploads={}
        total=replaced=0
        for item in items:
            require(isinstance(item,dict) and len(path_parts(item.get('name')))==1,'文件名无效')
            path='/'.join([*parts,*path_parts(item.get('dir',''),True),item['name']])
            segments=path_parts(path)
            require(path not in uploads,'重复文件：'+path)
            for i in range(1,len(segments)):
                folder='/'.join(segments[:i])
                require(known.setdefault(folder,{'dir':True})['dir'],'目录位置存在同名文件：'+folder)
            old=known.get(path)
            require(not old or not old['dir'],'不能替换目录：'+path)
            if old:
                require(item.get('replace') is True and q.get('confirmReplace') is True and q.get('release')==site['release'],
                        '未确认替换：'+path+'，本批次未写入')
                replaced+=1
            else:
                require(item.get('replace',False) is False,'替换目标不存在，请刷新')
            if staged:
                uploads[path]=block_plan(item)
                total+=uploads[path][0]
                require(total<=SITE_BATCH_MAX,'批量上传最多 256 MB')
            else:
                uploads[path]=decoded(item.get('content'))
                total+=len(uploads[path])
                require(total<=10*MB,'旧版批量上传合计最多 10 MiB')
            known[path]={'dir':False}
        require(len(known)<=3000,'单站点最多 3000 项，含目录')
        require_space(REL,total,'发布空间不足，已保留系统空间')
    v=uid()
    dst=REL/v
    if op=='deploy':
        make_release(dst)
        mode=unpack_kind(q)
        try:
            nodeVersion=node80_select(site,q,mode)
            if q.get('transfer')=='blocks':
                plan=block_plan(q,FIRST_ZIP_BUNDLE_MAX if first_publish else ZIP_BUNDLE_MAX)
                expanded=FIRST_ZIP_EXPANDED_MAX if first_publish else ZIP_EXPANDED_MAX
                require(plan[0]>0,'ZIP 文件为空')
                # Account for scratch/output on the same or separate volumes.
                shared=DATA.stat().st_dev==REL.stat().st_dev
                require_space(DATA,plan[0]+(expanded if shared else 0),'ZIP 暂存空间不足')
                if not shared:require_space(REL,expanded,'ZIP 解包空间不足')
                with tempfile.TemporaryDirectory(prefix='.zip-',dir=DATA) as scratch:
                    archive=Path(scratch)/'application.zip'
                    with block_store():assemble(archive,plan)
                    unzip(archive,dst,mode,expanded=expanded,per_file=ZIP_ENTRY_MAX)
            else:
                require_space(REL,48*MB,'ZIP 解包空间不足')
                unzip(decoded(q['content']),dst,mode,expanded=48*MB)
            site.update(upstream='',runtime=mode,health=health_path(q.get('health','/')))
            node80_write(site,nodeVersion)
        except Exception:
            shutil.rmtree(dst,ignore_errors=True)
            raise
    else:
        # Hard-linked files remain immutable; changes replace directory entries, never write through links.
        # Directories inherit their group from the release root. Never chmod inherited SGID.
        make_release(dst)
        for parent,dirs,files in src.walk():
            out=dst/parent.relative_to(src)
            for key in dirs:
                (out/key).mkdir()
            for key in files:
                old=parent/key
                require(not old.is_symlink() and old.is_file(),'版本包含异常文件')
                os.link(old,out/key,follow_symlinks=False)
        t=dst.joinpath(*parts)
        if batch:
            try:
                with block_store() if staged else contextlib.nullcontext():
                    for path,content in uploads.items():
                        target=dst/path
                        target.parent.mkdir(parents=True,exist_ok=True)
                        if staged:assemble(target,content)
                        else:atomic(target,content)
            except Exception:
                shutil.rmtree(dst,ignore_errors=True)
                raise
        elif op=='put':
            require(not t.is_dir(),'目标是目录')
            require(q.get('replace') is True or not t.exists(),'文件已存在，请从列表选择编辑')
            t.parent.mkdir(exist_ok=True,parents=True)
            content=decoded(q['content'])
            require_space(REL,len(content),'保存文件空间不足')
            atomic(t,content)
        elif op=='mkdir':
            require(not t.exists(),'同名文件已存在')
            t.mkdir(parents=True)
        elif op in ('move','copy'):
            dest=dst.joinpath(*path_parts(q['target']))
            require(t.exists() and dest.parent.is_dir() and not dest.exists(),'原路径不存在、目标目录不存在或名称冲突')
            require(not dest.is_relative_to(t),'目标不能位于源目录内')
            if t.is_dir():
                for child in t.rglob('*'):
                    path_parts((dest/child.relative_to(t)).relative_to(dst).as_posix())
            if op=='move': os.rename(t,dest)
            else:
                # A copy inside one release must have its own inode: restore rejects archive links.
                amount=sum(f.stat().st_size for f in t.rglob('*') if f.is_file()) if t.is_dir() else t.stat().st_size
                require_space(REL,amount,'复制空间不足，已保留系统空间')
                if t.is_dir(): shutil.copytree(t,dest,symlinks=True)
                else: shutil.copy2(t,dest,follow_symlinks=False)
            syncdir(dest.parent)
            syncdir(t.parent)
        elif op=='remove':
            require(t.exists(),'文件不存在')
            if t.is_dir():
                require(not any(t.iterdir()),'仅可移除空目录')
                t.rmdir()
            else: t.unlink()
    if op in ('remove','move') and site['enabled'] and not site['upstream']:
        entry=ENTRY[unpack_kind(site)]
        require(not (src/entry).is_file() or (dst/entry).is_file(),'启用中的入口文件需要通过发布新版本替换')
    try:size=tree_check(dst)
    except Problem:
        shutil.rmtree(dst,ignore_errors=True)
        raise
    site.update(release=v,size=size,changed=now())
    syncdir(dst)
    syncdir(REL)
    if batch:return dict(release=v,count=len(uploads),replaced=replaced)

# New branches are exact, locally attested builds. This contains no installer.
NODE80_DEFAULT='24.24.0'
NODE80_EXTRA=('22.24.0','26.15.0')
NODE80_HOME=REVROOT/'engine'/'node-versions'
NODE80_UNITS=Path('/etc/systemd/system')

def node80_version(site):
    value=site.get('nodeVersion',NODE80_DEFAULT) if site else NODE80_DEFAULT
    require(isinstance(value,str) and value in (NODE80_DEFAULT,*NODE80_EXTRA),'Node.js 版本无效')
    return value

def node80_root_file(path, *, executable=False):
    try:
        if path.resolve(strict=True)!=path:return False
        for parent in path.parents:
            st=parent.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:return False
        st=path.lstat()
        return stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and (not executable or st.st_mode&0o111 != 0)
    except OSError:return False

def node80_choices():
    choices=[]
    if engine_versions().get('node')==NODE80_DEFAULT:
        choices.append(dict(version=NODE80_DEFAULT,default=True))
    ready=NODE80_HOME/'ready.json'
    if not node80_root_file(ready):return choices
    try:
        with ready.open('rb') as stream:raw=stream.read(2049)
        if len(raw)>2048:return choices
        metadata=json.loads(raw)
        if not isinstance(metadata,dict) or metadata.get('schema')!=1 or not isinstance(metadata.get('versions'),dict):return choices
        for version in NODE80_EXTRA:
            digest=metadata['versions'].get(version)
            unit=NODE80_UNITS/f'oa-node{version}@.service'
            binary=NODE80_HOME/version/'node'
            if not isinstance(digest,str) or not re.fullmatch('[0-9a-f]{64}',digest):continue
            if not node80_root_file(binary,executable=True) or not node80_root_file(unit):continue
            with unit.open('rb') as stream:contents=stream.read(12001)
            required=f'ExecStart=/usr/bin/python3 -I -B /runner.py node %i {version}'.encode('ascii')
            if len(contents)<=12000 and required in contents.splitlines():
                choices.append(dict(version=version,default=False))
    except (OSError,ValueError):pass
    return sorted(choices,key=lambda item:int(item['version'].split('.',1)[0]))

def node80_select(old,q,kind):
    if kind!='node':
        require('nodeVersion' not in q,'仅 Node.js 网站可选 Node.js 版本')
        return None
    previous=node80_version(old) if old and unpack_kind(old)=='node' else NODE80_DEFAULT
    selected=node80_version(q) if 'nodeVersion' in q else previous
    if selected!=previous or 'nodeVersion' in q:
        require(any(x['version']==selected for x in node80_choices()),'该 Node.js 版本尚未就绪，未切换网站')
    return selected

def node80_write(site,version):
    if version and version!=NODE80_DEFAULT:site['nodeVersion']=version
    else:site.pop('nodeVersion',None)

def node80_label(site):
    kind=unpack_kind(site)
    return 'node '+node80_version(site) if kind=='node' else kind

def engine_versions():
    versions={'static':'内置'}
    try:
        lines=(REVROOT/'versions').read_text().splitlines()
    except OSError: return versions
    for line in lines:
        key,_,version=line.partition(' ')
        name={'nodejs':'node','php8.3-fpm':'php','python3-gunicorn':'python'}.get(key)
        if name: versions[name]='.'.join(map(str,sys.version_info[:3])) if name=='python' else version.split('-')[0]
    return versions

def health_path(value):
    require(isinstance(value,str) and
            len(value)<=120 and re.fullmatch(r'/[a-zA-Z0-9_/~.-]*',value) and '//' not in value and '..' not in value,'探测路径应以 / 开头，仅填写路径')
    return value

def active_app(t):
    return t['enabled'] and not t['upstream'] and t.get('runtime','static')!='static' and t.get('size',0)>0

def app_ping(t,timeout=1.5):
    root=Path('/run')/('oa-'+valid(t['release'],ID))
    h=http.client.HTTPConnection('localhost',timeout=timeout)
    start=time.monotonic()
    try:
        path=root/'http.sock'
        if not stat.S_ISSOCK(path.lstat().st_mode):return 0,0
        h.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        h.sock.settimeout(timeout)
        h.sock.connect(str(path))
        h.request('GET',health_path(t.get('health','/')),headers={'Host':valid(t['domains'][0],DOMAIN),'Connection':'close'})
        return h.getresponse().status,round((time.monotonic()-start)*1000)
    except (OSError,http.client.HTTPException):return 0,0
    finally:h.close()

def inspect_app(t):
    primary=probe(t['domains'][0])
    dynamic=active_app(t)
    code,ms=app_ping(t) if dynamic else (primary['code'],primary['ms'])
    empty=not t['upstream'] and not t['size']
    gateway_ok=200<=primary['code']<400
    app_ok=200<=code<400
    if not t['enabled']: stage='paused'
    elif empty: stage='empty'
    elif dynamic and not app_ok: stage='application'
    elif not gateway_ok: stage='gateway'
    else: stage='ready'
    return dict(gateway=primary,appCode=code,appMs=ms,kind='proxy' if t['upstream'] else t.get('runtime','static'),
                health=t.get('health','/') if dynamic else '/',ready=stage=='ready',
                stage=stage,checked=now(),appChecked=dynamic,enabled=t['enabled'],empty=empty)

def warmup(prior,s):
    apps={k:t for k,t in s['sites'].items() if active_app(t)}
    require(len(apps)<=4,'当前主机限制同时启用 4 个动态应用')
    todo={k:t for k,t in apps.items() if prior.get('sites',{}).get(k)!=t}
    if not todo:return
    require(all(t['runtime'] in engine_versions() for t in todo.values()),'运行组件未安装，保留原版本')
    ready={x['version'] for x in node80_choices()} if any(t['runtime']=='node' for t in todo.values()) else set()
    require(all(t['runtime']!='node' or node80_version(t) in ready for t in todo.values()),'Node.js 版本尚未就绪，保留原版本')
    req=WEB/'starting.json'
    atomic(req,pack(dict(until=now()+55,sites=list(todo.values()))))
    try:
        for key,t in todo.items():
            deadline=time.monotonic()+17
            code=0
            while time.monotonic()<deadline:
                code,_=app_ping(t)
                if 200<=code<400:break
                if 400<=code<500:break
                time.sleep(.35)
            if not 200<=code<400:
                note='HTTP '+str(code) if code else '未启动或超时'
                event('发布前检测',key,note)
                raise Problem('应用检测失败（'+note+'），流量未切换。检查入口、依赖、端口及探测路径。')
    except BaseException:
        req.unlink(missing_ok=True)
        raise

def presets():
    return {k:v for k,v in load(CONF,{}).items() if re.fullmatch(NAME,k) and type(v)==int and 10000<=v<=59999}

def check_upstream(port):
    try:
        with socket.create_connection(('127.0.0.1',port),timeout=2): pass
    except OSError: raise Problem('目标服务未监听，已保留原路由')

def starter(kind):
    return (Path(__file__).resolve().parent/'starters'/ENTRY[kind]).read_bytes()

def runtime_plan(site):
    # Never reclassify arbitrary backend code as a public directory.
    root=REL/valid(site['release'],ID)
    require(root.is_dir() and not root.is_symlink(),'站点目录无效')
    files={f['path']:f['size'] for f in catalog(root) if not f['dir']}
    old=unpack_kind(site)
    entry=ENTRY[old]
    managed=False
    if old!='static' and files.get(entry):
        template=starter(old)
        managed=files[entry]==len(template) and (root/entry).read_bytes()==template
    public=(old=='static' or managed) and files.get('index.html',0)>0 and all(
        (managed and p==entry) or (Path(p).name.lower()!='server.js' and
        re.search(r'\.(?:css|js|png|jpe?g|webp|gif|svg|ico|woff2?|avif|html?)$',p,re.I))
        for p in files)
    plan={}
    for mode,target in ENTRY.items():
        if mode==old:
            plan[mode]='current'
        elif public and mode!='static' and not (root/target).exists():
            plan[mode]='generate'
        elif public and mode=='static':
            plan[mode]='current'
        elif old=='static' and files.get(target) and (mode!='php' or
                not any(Path(p).name.lower()=='server.js' for p in files)):
            plan[mode]='current'
        else:
            plan[mode]='zip'
    return plan

def switch_files(s,site,q,mode):
    method=runtime_plan(site)[mode]
    require(method!='zip','当前目录不适合直接切换，请发布含 '+ENTRY[mode]+' 的 ZIP 或恢复历史版本')
    require(q.get('method')==method,'请核对切换方式并重新提交')
    previous=unpack_kind(site)
    # A socket belongs to a release, not a site. Never reuse it for a different engine.
    file_op(s,'relaunch',{'name':q['name'],'release':q['release']})
    dst=REL/site['release']
    if previous!='static':
        # Only an unmodified generated entry may be omitted, only in the new copy.
        old=dst/ENTRY[previous]
        require(old.read_bytes()==starter(previous),'原入口已修改，请发布完整 ZIP')
        old.unlink()
    if method=='generate':
        entry=dst/ENTRY[mode]
        require(not entry.exists(),'目标入口已存在')
        content=starter(mode)
        require_space(REL,len(content),'生成入口空间不足')
        atomic(entry,content)
    site.update(runtime=mode,size=tree_check(dst))
    syncdir(dst)

def edit_site(s,q,*,source='owner'):
    key=valid(q['name'])
    old=s['sites'].get(key)
    first_publish=old is None
    require(bool(old)==bool(q.get('edit')),'站点已存在或被移除，请刷新')
    approval=q.get('approveCurrentAutoTLS',False)
    require(type(approval) is bool,'自动 HTTPS 授权无效')
    if approval:
        require(source=='owner' and old is not None and q.get('release')==old['release'],'仅管理员可为当前网站授权自动 HTTPS')
        require(deployment.issuance().auto_sites,'此安装未启用自动 HTTPS')
    domains=q['domains']
    require(isinstance(domains,list) and 1<=len(domains)<=16,'每个站点绑定 1 至 16 个域名')
    other={d for k,t in s['sites'].items() if k!=key for d in t['domains']}
    seen=set()
    for d in domains:
        valid(d,DOMAIN)
        require(len(d)<=244 and not d.rsplit('.',1)[1].isdigit() and d.lower()!=PANEL,'需完整域名（最多 244 字符），管理域名保留')
        require(d not in other|seen,'域名重复或已绑定至其他站点')
        seen.add(d)
    proxy=q.get('upstream','')
    package='content' in q or q.get('transfer')=='blocks'
    require(type(q['enabled'])==bool and isinstance(proxy,str),'无效的站点设置')
    if proxy:
        require(not package and not q.get('method'),'反向代理与发布包不能同时使用')
        ports=presets()
        require(proxy in ports,'选择 SSH 已核准的本机服务')
        if q['enabled']: check_upstream(ports[proxy])
    if old:
        require(q.get('release',old['release'])==old['release'],'站点版本已更新，请刷新后操作')
    else:
        require(len(s['sites'])<24,'最多 24 个站点')
        old=dict(release=uid(),size=0)
        make_release(REL/old['release'])
        syncdir(REL)
        s['sites'][key]=old
    previous=unpack_kind(old)
    mode=unpack_kind(q) if not proxy and 'runtime' in q else previous
    if proxy:require('nodeVersion' not in q,'反向代理不运行本机 Node.js')
    nodeVersion=node80_select(old,q,mode) if not proxy else None
    swap_node=not proxy and previous==mode=='node' and nodeVersion!=node80_version(old)
    health=health_path(q.get('health','/' if previous!=mode else old.get('health','/')))
    if old.get('upstream') and not proxy and old['size'] and not package:
        require(q.get('release')==old['release'] and q.get('method'),'请确认恢复本地目录的版本')
    if not proxy and (mode!=previous or package or swap_node):
        require(mode in engine_versions(),'运行组件未安装，保留原版本')
        if q.get('edit'):
            require(q.get('release')==old['release'],'请选择当前版本再切换')
        if package:
            require(q.get('method','zip')=='zip','请核对发布方式')
            file_op(s,'deploy',dict(q,runtime=mode,health=health),first_publish=first_publish)
        elif old['size']:
            if swap_node:
                require(q.get('method') in (None,'current'),'请选择现有 Node.js 目录')
                file_op(s,'relaunch',{'name':key,'release':q.get('release')})
            else:
                switch_files(s,old,q,mode)
        else:
            old.update(runtime=mode)
    elif not proxy and q.get('method'):
        require(old.get('upstream') and q['method']=='current','未收到发布包，请重新选择 ZIP')
    if q['enabled'] and not proxy and mode!='static':
        require(old['size'] and (REL/old['release']/ENTRY[mode]).is_file(),'启用前请发布包含 '+ENTRY[mode]+' 的应用包，或取消启用稍后发布')
    if not proxy:node80_write(old,nodeVersion)
    previous_names=set(old.get('domains',[]))
    enrollments={d:token for d,token in deployment.site_grants(old).items() if d in domains}
    if source=='owner':
        policy=deployment.issuance()
        if policy.auto_sites:
            for d in domains:
                if d not in enrollments and (d not in previous_names or approval) and d not in policy.domains and not deployment.private_name(d):
                    enrollments[d]=uid()
    if enrollments:old['autoTLS']=enrollments
    else:old.pop('autoTLS',None)
    old.update(domains=domains,upstream=proxy,enabled=q['enabled'],changed=now(),health=health)

def sqlite_header(p):
    n=database_file_size(p)
    with p.open('rb') as f:head=f.read(100)
    require(len(head)==100 and head[:16]==b'SQLite format 3\0','SQLite 文件头无效')
    require(head[18:20]==b'\x01\x01','需要不依赖 WAL 的独立 SQLite 文件')
    page=int.from_bytes(head[16:18],'big')
    if page==1:page=65536
    require(512<=page<=65536 and page&(page-1)==0 and n%page==0,'SQLite 文件不完整或页尺寸异常')
    return n

def sqlite_info(version):
    try:return dict(size=sqlite_header(DB/valid(version,ID)),state='readable')
    except FileNotFoundError:return dict(state='missing',reason='数据库文件缺失')
    except Problem as e:return dict(state='invalid',reason=str(e))
    except OSError:return dict(state='unavailable',reason='无法读取数据库文件')

def database_inventory(s):
    # For read views only. Never substitute an unknown size for a zero-byte allocation.
    details={k:sqlite_info(v) for k,v in s['db'].items()}
    used={}
    for name,site in s.get('dbSites',{}).items():
        n=details.get(name,{}).get('size')
        subtotal=used.get(site,0)
        used[site]=None if n is None or subtotal is None else subtotal+n
    return details,used

def inspect_database(version):
    p=DB/valid(version,ID)
    info=sqlite_info(version)
    require(info['state']=='readable',info.get('reason','数据库不可用'))
    try:
        with contextlib.closing(connect(p,True,seconds=max(3,min(25,info['size']//(48*MB)+3)))) as c:
            require(c.execute('PRAGMA integrity_check(1)').fetchone()==('ok',),'数据库完整性检查未通过，请检查其他版本')
            tables=c.execute("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*'").fetchone()[0]
            reusable=c.execute('PRAGMA freelist_count').fetchone()[0]*c.execute('PRAGMA page_size').fetchone()[0]
    except sqlite3.DatabaseError as e:
        if getattr(e,'sqlite_errorcode',None)==sqlite3.SQLITE_INTERRUPT:raise Problem('检查超时，未确认完整性') from e
        raise Problem('数据库检查失败，请检查文件和其他版本') from e
    return dict(release=version,tables=tables,reusable=reusable,size=info['size'],checked=now(),sha256=digest(p))

def database_restore_plan(s,key,q):
    require(key in s['db'] and s['v']==q.get('v'),'数据库已变更，请刷新后重新预览')
    rev=valid(q.get('from'),ID)
    p=HIST/rev
    require(p.is_file() and not p.is_symlink(),'配置历史已失效')
    snap=load(p)
    require(snap['v']==rev and key in snap['db'],'历史版本不匹配')
    target=valid(snap['db'][key],ID)
    require(target!=s['db'][key],'已经是当前版本')
    result=inspect_database(target)
    owner=s.get('dbSites',{}).get(key,'')
    for other,file in s['db'].items():
        if other!=key:require(sqlite_info(file)['state']=='readable','还有其他数据库文件异常，请先核对全部异常库和完整备份')
    result.update(used=result['size'])
    return dict(result,current=s['db'][key],site=owner,when=snap['when'])

def standalone_sqlite_file(p):
    try:integrity(p)
    except sqlite3.DatabaseError:raise Problem('SQLite 文件损坏，未导入')

def database(s,op,q):
    k=valid(q['name'])
    version=s['db'].get(k)
    if op in ('newdb','importdb'):
        owner=q.get('site','')
        require(isinstance(owner,str) and (not owner or owner in s['sites']),'请选择有效的数据库归属')
        require(not version and len(s['db'])<20,'数据库已存在或超过 20 个；不会覆盖已有库')
        v=uid()
        dest=DB/v
        try:
            if op=='importdb' and q.get('transfer')=='blocks':
                plan=block_plan(q,DB_IMPORT_TRANSFER_MAX)
                require(plan[0]>=512,'SQLite 文件为空或不完整')
                require_space(DB,plan[0],'数据库导入空间不足，已保留系统空间')
                with block_store():assemble(dest,plan)
                standalone_sqlite_file(dest)
            elif op=='importdb':
                b=decoded(q['content'])
                require(b[:16]==b'SQLite format 3\0','需要完整 SQLite 文件')
                require_space(DB,len(b),'数据库导入空间不足')
                atomic(dest,b)
                integrity(dest)
            else:
                with contextlib.closing(sqlite3.connect(dest)) as c:
                    c.execute('VACUUM')
                integrity(dest)
            database_file_size(dest)
        except Exception:
            dest.unlink(missing_ok=True)
            raise
        record_draft(dest)
        s['db'][k]=v
        if owner:s.setdefault('dbSites',{})[k]=owner
        syncdir(DB)
        return
    require(version,'数据库不存在')
    src=DB/valid(version,ID)
    sqlite_header(src)
    if op=='dbticket':
        require(q.get('release')==version,'数据库版本已变化，请刷新后再下载')
        require(src.is_file() and not src.is_symlink(),'数据库文件异常')
        event('申请数据库下载',k)
        return dict(path=version,release=version,filename=k+'.sqlite3',size=src.stat().st_size)
    if op=='exportdb':
        require(src.stat().st_size<=32*MB,'大数据库请使用流式下载入口')
        return asfile(k+'.sqlite3',src.read_bytes())
    if op=='tables':
        with contextlib.closing(connect(src,True)) as c:
            return dict(tables=[r[0] for r in c.execute("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY 1 LIMIT 200")],size=src.stat().st_size)
    sql=q['sql'].strip()
    require(0<len(sql)<=16000,'SQL 长度应为 1 至 16000 字符')
    write=op=='execute'
    require(re.match(r'^(INSERT|UPDATE|DELETE|CREATE|ALTER|REPLACE)\b' if write else r'^(SELECT|WITH|EXPLAIN)\b',sql,re.I),'使用查询或写入模式提交单条 SQL，不支持 DROP / ATTACH / PRAGMA')
    dest=src
    if write:
        v=uid()
        dest=DB/v
        require_space(DB,src.stat().st_size,'保存数据库版本的空间不足')
        try:shutil.copyfile(src,dest)
        except Exception:
            dest.unlink(missing_ok=True)
            raise
    try:
        with contextlib.closing(connect(dest,not write)) as c:
            denied={sqlite3.SQLITE_ATTACH,sqlite3.SQLITE_DETACH,sqlite3.SQLITE_PRAGMA,sqlite3.SQLITE_CREATE_VTABLE,
                    sqlite3.SQLITE_DROP_VTABLE,sqlite3.SQLITE_CREATE_TRIGGER,sqlite3.SQLITE_CREATE_VIEW,
                    sqlite3.SQLITE_DROP_TABLE,sqlite3.SQLITE_DROP_INDEX,sqlite3.SQLITE_DROP_TRIGGER}
            def guard(action,a,b,*_):
                if action in denied or (action==sqlite3.SQLITE_FUNCTION and (b or '').lower() in ('load_extension','writefile','readfile','fts3_tokenizer')):
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK
            c.set_authorizer(guard)
            cur=c.execute(sql)
            rows=[]
            total=0
            for row in cur.fetchmany(101):
                clean=[('[二进制 %s B]'%len(x) if isinstance(x,bytes) else str(x)[:2048] if x is not None else None) for x in row]
                total+=len(pack(clean))
                require(total<MB,'结果过大，请缩小查询范围')
                rows.append(clean)
            cur.close()
            c.commit()
            result=dict(columns=[x[0][:160] for x in (cur.description or [])],rows=rows[:100],more=len(rows)>100,changes=c.total_changes)
    except Exception:
        if write:dest.unlink(missing_ok=True)
        raise
    if write:
        try:
            integrity(dest)
            require_space(DB,0,'保存数据库版本的空间不足')
        except Exception:
            dest.unlink(missing_ok=True)
            raise
        record_draft(dest)
        s['db'][k]=v
        syncdir(DB)
    return result

def connect(p,ro,*,seconds=3):
    c=sqlite3.connect(p.as_uri()+('?mode=ro&immutable=1' if ro else '?mode=rw'),uri=True,timeout=2)
    c.execute('PRAGMA trusted_schema=OFF')
    c.execute('PRAGMA temp_store=MEMORY')
    c.execute('PRAGMA cache_size=-2048')
    if not ro:
        # Statement budget follows available disk, not the stored database size.
        # Leave room for rollback journals and other writes beyond the system reserve.
        available=usable_space(p.parent)
        page=c.execute('PRAGMA page_size').fetchone()[0]
        pages=min(4294967294,(database_file_size(p)+available//2)//page)
        c.execute('PRAGMA max_page_count=%d'%pages)
    c.setlimit(sqlite3.SQLITE_LIMIT_LENGTH,256*1024)
    c.setlimit(sqlite3.SQLITE_LIMIT_COLUMN,128)
    c.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED,0)
    c.setlimit(sqlite3.SQLITE_LIMIT_LIKE_PATTERN_LENGTH,512)
    end=time.monotonic()+seconds
    c.set_progress_handler(lambda: time.monotonic()>end,2000)
    return c

def integrity(p):
    n=sqlite_header(p)
    with contextlib.closing(connect(p,True,seconds=max(3,min(25,n//(48*MB)+3)))) as c:
        require(c.execute('PRAGMA quick_check(1)').fetchone()==('ok',),'SQLite 校验失败')

def filesets(s):
    return {valid(t['release'],ID) for t in s['sites'].values()},{valid(v,ID) for v in s['db'].values()}

def validate_schedule(j):
    require(isinstance(j.get('kind'),str) and j['kind'] in KINDS and type(j.get('enabled')) is bool,'任务配置无效')
    try:return jobplan.preview(j,now())
    except ValueError as e:raise Problem(str(e)) from e

def check_state(s,*,releases=None,databases=None,prior=None):
    releases=REL if releases is None else releases
    databases=DB if databases is None else databases
    require(isinstance(s,dict) and all(isinstance(s[k],dict) for k in ('sites','db','jobs')),'备份结构异常')
    for j in s['jobs'].values():validate_schedule(j)
    db_allocations(s,databases)  # validate bindings only, not a pooled allocation
    deployment.site_bindings(s['sites'])
    seen=set()
    for k,t in s['sites'].items():
        valid(k)
        require(type(t.get('size')) is int and t['size']>=0,'网站文件容量记录异常')
        for d in t['domains']:
            valid(d,DOMAIN)
            require(d not in seen and d!=PANEL,'域名冲突')
            seen.add(d)
        require(not t['upstream'] or t['upstream'] in presets(),'需先恢复上游白名单')
        require((releases/valid(t['release'],ID)).is_dir(),'站点文件不完整')
        kind=unpack_kind(t)
        if kind=='node':node80_version(t)
        else:require('nodeVersion' not in t,'备份的 Node.js 版本与应用类型不匹配')
        health_path(t.get('health','/'))
        if kind!='static' and t.get('size'):
            require((releases/t['release']/ENTRY[kind]).is_file(),'缺少运行入口 '+ENTRY[kind])
    for k,v in s['db'].items():
        valid(k)
        path=databases/valid(v,ID)
        # Unchanged releases still get structural checks. Run expensive full
        # checks only on new revisions or explicit backup/restore operations.
        if prior is not None and prior['db'].get(k)==v:sqlite_header(path)
        else:integrity(path)

def list_ids(directory):
    return sorted((p for p in directory.iterdir() if re.fullmatch(ID,p.name)),key=lambda p:p.lstat().st_mtime_ns,reverse=True)

# The owner and background workers serialize state changes with DATA/lock.
# Display-only metadata is part of live.json and each verified configuration snapshot.
SITE_VERSION_LEDGER = 'siteVersionRegistry'
SITE_VERSION_CODE = re.compile(r'OPS-([0-9]{4})-YH(\1[0-9]{4})-([0-9]{4})')

def site_release_code(site):
    publication=site.get('publication')
    code=publication.get('code') if isinstance(publication,dict) else None
    return code if isinstance(code,str) and SITE_VERSION_CODE.fullmatch(code) else site['release'][:8]

def labeled_site_change(s,prior,op,q):
    name=q.get('name','')
    if op not in ('site','deploy','put','mkdir','remove','copy','move'):return
    old=prior['sites'].get(name,{})
    new=s['sites'].get(name)
    if not new or new['release']==old.get('release') or not (new.get('size') or old.get('size')):return
    if op=='site' and 'content' not in q and q.get('transfer')!='blocks' and old and unpack_kind(old)==unpack_kind(new):
        return
    if op=='site' and not ('content' in q or q.get('transfer')=='blocks' or q.get('method')=='generate'
                           or old and unpack_kind(old)!='static'):
        # A configuration-only environment change can clone the tree but not publish bytes.
        return
    return name

def release_registry(state):
    raw=state.get(SITE_VERSION_LEDGER,{})
    require(isinstance(raw,dict),'站点发布编号记录异常')
    require(all(isinstance(k,str) and re.fullmatch(r'[0-9]{8}',k) and isinstance(v,str)
                and len(v)<=40000 and len(v)%4==0 and re.fullmatch(r'[0-9]*',v)
                for k,v in raw.items()),'站点发布编号记录异常')
    return raw

def publication_bucket(used):
    return {used[i:i+4] for i in range(0,len(used),4)}

def carry_site_versions(s,prior,new_site,when):
    # Rolling back configuration or restoring a backup brings its old label back.
    # The allocation set is forward-only, so later publications cannot reuse it.
    past,after=release_registry(prior),release_registry(s)
    if not past and not after and new_site is None and not any('publication' in t for t in s['sites'].values()):
        return
    book=dict(after)
    for day,used in past.items():
        current=book.get(day,'')
        if used!=current:
            book[day]=''.join(sorted(publication_bucket(used)|publication_bucket(current)))
    for state in (prior,s):
        for site in state['sites'].values():
            match=SITE_VERSION_CODE.fullmatch(site_release_code(site))
            if match:
                day,num=match[2],match[3]
                used=book.get(day,'')
                if num not in publication_bucket(used):
                    book[day]=used+num
    if new_site is not None:
        day=datetime.datetime.fromtimestamp(when,datetime.timezone(datetime.timedelta(hours=8))).strftime('%Y%m%d')
        used=book.get(day,'')
        occupied=publication_bucket(used)
        num=f'{secrets.randbelow(10000):04d}'
        if num in occupied:
            available=[n for i in range(10000) if (n:=f'{i:04d}') not in occupied]
            require(available,'当天的四位站点发布编号已用完，请次日再发布')
            num=available[secrets.randbelow(len(available))]
        book[day]=used+num
        s['sites'][new_site]['publication']={'code':f'OPS-{day[:4]}-YH{day}-{num}','at':when}
    if book:s[SITE_VERSION_LEDGER]=book

def retain_site_tls_enrollment(site,prior_site):
    # Content/config snapshots cannot restore authority to enroll a hostname.
    # Keep only the destination's current matching site/domain grants.
    grants={d:x for d,x in deployment.site_grants(prior_site).items() if d in site['domains']}
    if grants:site['autoTLS']=grants
    else:site.pop('autoTLS',None)


def retain_site_tls_enrollments(restored,prior):
    for key,site in restored['sites'].items():
        retain_site_tls_enrollment(site,prior['sites'].get(key,{}))


def history(s,reason,prior,*,needs_warmup=True,commit_guard=None,new_site=None):
    check_state(s,prior=prior)
    validate_release_changes(prior,s)
    if needs_warmup:warmup(prior,s)
    oldbindings=deployment.site_bindings(prior['sites'])
    newbindings=deployment.site_bindings(s['sites'])
    lock=deployment.site_cert_lock(exclusive=True) if oldbindings!=newbindings and deployment.issuance().auto_sites else contextlib.nullcontext()
    with lock, (commit_guard() if commit_guard is not None else contextlib.nullcontext()):
        when=now()
        carry_site_versions(s,prior,new_site,when)
        atomic(HIST/prior['v'],pack(prior))
        s.update(why=reason,when=when,v=uid())
        atomic(LIVE,pack(s))
    with contextlib.suppress(OSError): (WEB/'starting.json').unlink(missing_ok=True)
    if oldbindings!=newbindings:
        with contextlib.suppress(OSError): atomic(WEB/'request',s['v'].encode())
    try:
        for p in list_ids(HIST)[60:]: p.unlink()
    except OSError:
        print('history pruning deferred',file=sys.stderr)

def collect(s):
    sealed=DATA/'.sealed-backup'
    if sealed.is_dir() and not sealed.is_symlink():
        with contextlib.suppress(OSError,Problem):
            fd=os.open(sealed,os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                if os.fstat(fd).st_uid==os.geteuid():clean_sealed(sealed)
            finally:os.close(fd)
    if (DATA/'.blocks').is_dir():
        try:
            with block_store(True) as folder:block_space(folder)
        except (OSError,Problem):
            print('staging cleanup deferred',file=sys.stderr)
    used,db=filesets(s)
    try:
        book=recovery_catalog()
        for name in book:
            for record in recorded_recovery_points(book,name):
                used.add(valid(record['site']['release'],ID))
    except (OSError,Problem,ValueError,TypeError,KeyError,RecursionError):
        print('release cleanup deferred: site recovery inventory unavailable',file=sys.stderr)
        return
    # Existing configuration history remains valid; do not delete its files.
    for p in list_ids(HIST):
        r,d=filesets(load(p))
        used.update(r);db.update(d)
    for folder,keep in ((REL,used),(DB,db)):
        for p in folder.iterdir():
            # A killed restore can leave a top-level database temp file before rename.
            restore_tmp=folder==DB and re.fullmatch(r'\.restore-[a-z0-9_]{8}',p.name)
            if restore_tmp:
                entry=p.lstat()
                if stat.S_ISREG(entry.st_mode) and entry.st_uid==os.geteuid() and entry.st_mtime<time.time()-3600:
                    p.unlink()
                continue
            if p.name not in keep and (re.fullmatch(ID+r'(?:-journal|-wal|-shm)?',p.name) or p.name.startswith('.pending-')) and p.stat().st_mtime<time.time()-3600:
                if p.is_dir(): shutil.rmtree(p)
                else: p.unlink()

def digest(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

SNAPSHOT_KEEP=3
SITE_RESTORE_KEEP=3

def carry_backup_schedule(prior,target):
    # Restoring content is not permission to move the live backup schedule
    # back to the time embedded in a historical snapshot.
    current=prior.get('jobs',{}).get('daily')
    if isinstance(current,dict) and current.get('kind')=='backup':
        target['jobs']['daily']=json.loads(pack(current))

def snapshot_retention_plan(*,verify_retained=False):
    copies=[(p,snapshot_meta(p)) for p in snapshot_paths()]
    blocked=[dict(id=p.name,reason=m.get('reason','缺少有效清单')) for p,m in copies if m.get('invalid')]
    keep=[]
    if not blocked:
        verified=next((p for p,m in copies if m.get('verification')=='verified'),None)
        newest=[p for p,_ in copies[:SNAPSHOT_KEEP]]
        if verified and verified not in newest and len(newest)==SNAPSHOT_KEEP:
            newest[-1]=verified
        keep=newest
    kept=set(keep)
    retain=[];retire=[]
    anchors=[]
    for p,m in copies:
        if blocked:continue
        anchors.append([p.name,m['sha256'],m['size'],fingerprint(p)])
        row={k:m[k] for k in ('id','sha256','size','when','verification')}
        (retain if p in kept else retire).append(row)
    if verify_retained and not blocked:
        for row in retain:
            p=BAK/row['id']
            try:
                before=fingerprint(p)
                if digest(p)!=row['sha256'] or before!=fingerprint(p):
                    blocked.append(dict(id=p.name,reason='保留快照 SHA-256 或文件指纹未通过'))
            except (OSError,Problem):
                blocked.append(dict(id=p.name,reason='不能读取保留快照'))
    token=None if blocked else hashlib.sha256(pack([SNAPSHOT_KEEP,anchors,retain,retire])).hexdigest()
    return dict(limit=SNAPSHOT_KEEP,count=len(copies),retain=retain,retire=retire,blocked=blocked,token=token,
        retainedHashesVerified=bool(verify_retained and not blocked and retain))

def recover_snapshot_retirements():
    # A hidden, durably renamed manifest distinguishes interrupted retirement
    # from an unexplained missing archive. If its payload survived, undo the
    # retirement; a new plan must revalidate copies before deleting anything.
    for staged in sorted(BAK.glob('.retiring-*.json')):
        m=re.fullmatch(r'\.retiring-('+ID+r')\.json',staged.name)
        if not m:continue
        p=BAK/m[1]
        side=p.with_suffix('.json')
        entry=staged.lstat()
        require(stat.S_ISREG(entry.st_mode) and entry.st_uid==os.geteuid() and entry.st_size<4096
                and not os.path.lexists(side),'快照清理日志异常，已停止清理')
        meta=load(staged)
        require(meta['id']==p.name and type(meta['size']) is int and meta['size']>0,'快照清理日志异常')
        sha=valid(meta['sha256'],HASH)
        try: archivestat=p.lstat()
        except FileNotFoundError:
            # The previous deletion may have happened before its fsync.
            # Persist the absence before dropping the only retirement record.
            syncdir(BAK)
            staged.unlink()
        else:
            require(stat.S_ISREG(archivestat.st_mode) and archivestat.st_size==meta['size']
                    and digest(p)==sha,'中断的快照校验未通过，已保留所有文件')
            os.replace(staged,side)
        syncdir(BAK)

def apply_snapshot_retention(expected=None):
    recover_snapshot_retirements()
    plan=snapshot_retention_plan()
    require(not plan['blocked'],'存在异常快照，已停止清理；可读恢复点和异常资料均保留')
    if expected is not None:require(secrets.compare_digest(plan['token'],valid(expected,HASH)),'计划已过期，请重新预检后再执行')
    if not plan['retire']:return dict(plan,removed=0)
    require(len(plan['retain'])==SNAPSHOT_KEEP,'不足三份有效快照，不会自动清理')
    # Independently check the archive bytes and stable fingerprint of all
    # retained and retired copies before deleting the first managed file.
    for row in plan['retain']+plan['retire']:archive(row['id'],row['sha256'])
    require(snapshot_retention_plan()['token']==plan['token'],'快照清单已变化，已停止清理')
    for row in plan['retire']:
        p=BAK/valid(row['id'],ID)
        # Remove stale check evidence before staging the manifest. Publish
        # each directory transition durably before touching the next name.
        check_path(p).unlink(missing_ok=True)
        syncdir(DATA)
        staged=BAK/('.retiring-'+p.name+'.json')
        require(not os.path.lexists(staged),'快照清理日志已存在')
        os.rename(p.with_suffix('.json'),staged)
        syncdir(BAK)
        p.unlink()
        syncdir(BAK)
        staged.unlink()
        syncdir(BAK)
    return dict(plan,removed=len(plan['retire']))

def recovery_catalog():
    # A small durable index, never a second copy of the site's file tree.
    path=DATA/'site-recovery.json'
    try:st=path.lstat()
    except FileNotFoundError:return {}
    require(stat.S_ISREG(st.st_mode) and st.st_size<=4*MB,'网站恢复点清单异常')
    content=load(path)
    require(isinstance(content,dict) and content.get('format')==1 and isinstance(content.get('sites'),dict),'网站恢复点清单异常')
    return content['sites']

def recorded_recovery_points(book,name):
    rows=book.get(name,[])
    require(isinstance(rows,list) and len(rows)<=SITE_RESTORE_KEEP+1,'网站恢复点清单异常')
    for row in rows:
        require(isinstance(row,dict) and type(row.get('when')) is int and isinstance(row.get('site'),dict),'网站恢复点记录异常')
        valid(row.get('v'),ID)
        valid(row['site'].get('release'),ID)
    return rows

def stage_checkpoint(book,s,name,*,release=None):
    t=s['sites'].get(valid(name))
    require(t and not t.get('upstream') and t.get('size',0)>0,'此站无已发布的本机网站文件')
    if release is not None:require(release==t['release'],'网站版本已更新，请刷新后再保存恢复点')
    require(tree_check(REL/valid(t['release'],ID))==t['size'],'网站文件大小不一致')
    rows=recorded_recovery_points(book,name)
    at=now()
    found=next((r for r in rows if r['site']['release']==t['release']),None)
    ident=found['v'] if found is not None else uid()
    row=dict(v=ident,site=json.loads(pack(t)),when=at,kind='checkpoint')
    book[name]=[row]+[r for r in rows if r['site']['release']!=t['release']][:SITE_RESTORE_KEEP]
    return dict(id=ident,release=t['release'],when=at,changed=found is None or found['site']!=row['site'])

def commit_checkpoints(book):
    raw=pack(dict(format=1,sites=book))
    require(len(raw)<=4*MB,'网站恢复点清单过大，已保留原记录')
    atomic(DATA/'site-recovery.json',raw,0o640)

def checkpoint_site(s,name,*,release=None):
    book=recovery_catalog()
    result=stage_checkpoint(book,s,name,release=release)
    commit_checkpoints(book)
    return result

def checkpoint_sites(s):
    targets=[name for name,t in s['sites'].items() if not t.get('upstream') and t.get('size',0)>0]
    if not targets:return 0
    book=recovery_catalog()
    for name in targets:stage_checkpoint(book,s,name)
    commit_checkpoints(book)
    return len(targets)

def recoverable_site_point(s,name,t):
    current=s['sites'][name]
    if not t or t['release']==current['release']:return False
    if t.get('upstream') or not t.get('size',0):return False
    root=REL/valid(t['release'],ID)
    if root.is_symlink() or not root.is_dir():return False
    other={d for k,site in s['sites'].items() if k!=name for d in site['domains']}
    if any(d in other for d in t['domains']):return False
    return (root/ENTRY[unpack_kind(t)]).is_file() or not t['enabled'] or unpack_kind(t)=='static'

def retained_site_points(s,name):
    valid(name)
    require(name in s['sites'],'站点不存在')
    rows=recorded_recovery_points(recovery_catalog(),name)[:]
    for p in list_ids(HIST):
        snap=load(p)
        t=snap['sites'].get(name)
        if t:
            rows.append(dict(v=snap['v'],when=t.get('changed',snap['when']),why='站点版本 · '+site_release_code(t),site=t,kind='publication'))
    seen=set()
    result=[]
    for row in sorted(rows,key=lambda r:r['when'],reverse=True):
        site=row['site']
        if site['release'] in seen or not recoverable_site_point(s,name,site):continue
        seen.add(site['release'])
        result.append(row)
        if len(result)==SITE_RESTORE_KEEP:break
    return result

def resolve_retained_site_point(s,name,ident):
    ident=valid(ident,ID)
    allowed=retained_site_points(s,name)
    for row in allowed:
        if row['v']==ident:return row['site']
    # Undo after upload can use its historical config ID rather than the
    # checkpoint alias. Accept only the same currently retained physical revision.
    history=HIST/ident
    snap=load(history,{})
    old=snap.get('sites',{}).get(name)
    if old and any(row['site']['release']==old['release'] for row in allowed) and recoverable_site_point(s,name,old):
        return old
    raise Problem('此网站恢复点已失效或不在最近保留的三份中，请刷新')


def add_snapshot_entries(t,parent,leaf,name,*,directory):
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
    def add(folder,key,arcname,want_dir=None):
        expected=os.stat(key,dir_fd=folder,follow_symlinks=False)
        is_dir=stat.S_ISDIR(expected.st_mode)
        require(is_dir or stat.S_ISREG(expected.st_mode),'备份只允许普通文件和目录')
        if want_dir is not None:require(is_dir==want_dir,'备份条目类型已变化')
        fd=os.open(key,flags|(os.O_DIRECTORY if is_dir else 0),dir_fd=folder)
        try:
            before=os.fstat(fd)
            def identity(s):
                return s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns
            require(identity(before)==identity(expected),'备份源已变化')
            # A release may deliberately share an inode with older revisions.
            # Copy regular file bytes from this validated descriptor without
            # emitting any hard-link or symbolic-link entry into the archive.
            item=tarfile.TarInfo(arcname)
            item.mode=stat.S_IMODE(before.st_mode)
            item.uid,item.gid,item.mtime=before.st_uid,before.st_gid,int(before.st_mtime)
            if is_dir:
                item.type=tarfile.DIRTYPE
                t.addfile(item)
                for child in sorted(os.listdir(fd)):
                    add(fd,child,arcname+'/'+child)
            else:
                item.size=before.st_size
                with os.fdopen(os.dup(fd),'rb') as data:t.addfile(item,data)
            require(identity(os.fstat(fd))==identity(before),'备份创建期间源已变化')
        finally:os.close(fd)
    root=os.open(parent,flags|os.O_DIRECTORY)
    try:add(root,leaf,name,directory)
    finally:os.close(root)

def backup(s):
    check_state(s)
    # Both jobs and API backup hold the exclusive application lock. Finish
    # interrupted retirement before checking space, or an old archive can
    # prevent every later scheduled backup from reaching normal cleanup.
    if any(re.fullmatch(r'\.retiring-'+ID+r'\.json',p.name) for p in BAK.glob('.retiring-*.json')):
        try:apply_snapshot_retention()
        except (OSError,Problem,ValueError,TypeError,KeyError,RecursionError):
            # Doubtful copies remain protected. Try creating the requested
            # snapshot if there is still room; report retention separately.
            print('interrupted snapshot retention deferred',file=sys.stderr)
    room()
    r,d=filesets(s)
    sizes={v:tree_check(REL/v) for v in r}
    require(all(sizes[t['release']]==t['size'] for t in s['sites'].values()),'网站文件大小不一致')
    size=sum(sizes.values())+sum(database_file_size(DB/v) for v in d)
    require_space(BAK,size,'空间不足以创建副本')
    v=uid()
    dst=BAK/v
    tmp=BAK/('.pending-'+v)
    require(not dst.exists() and not dst.with_suffix('.json').exists(),'快照编号重复')
    try:
        with tarfile.open(tmp,'x:gz',compresslevel=2,dereference=False) as t:
            add_snapshot_entries(t,LIVE.parent,LIVE.name,'live.json',directory=False)
            for k in sorted(r):add_snapshot_entries(t,REL,k,'web/'+k,directory=True)
            for k in sorted(d):add_snapshot_entries(t,DB,k,'db/'+k,directory=False)
        with tmp.open('rb') as f: os.fsync(f.fileno())
        meta=dict(id=v,when=now(),size=tmp.stat().st_size,sha256=digest(tmp),sites=len(r),db=len(d))
        # The archive name is the commit point. A half-written archive is never selected by vault.
        atomic(dst.with_suffix('.json'),pack(meta))
        try:os.replace(tmp,dst)
        except OSError:
            dst.with_suffix('.json').unlink(missing_ok=True)
            raise
        syncdir(BAK)
    finally:
        tmp.unlink(missing_ok=True)
    warnings=[]
    try:
        meta['siteRecoveryCount']=checkpoint_sites(s)
    except (OSError,Problem,ValueError,TypeError,KeyError,RecursionError):
        warnings.append('整机快照已提交，网站恢复点未能更新，请核对')
    try:
        retention=apply_snapshot_retention()
        meta['retained']=retention['count']-retention['removed']
    except (OSError,Problem,ValueError,TypeError,KeyError,RecursionError):
        warnings.append('快照已提交，历史清理未完成或异常资料仍受保护')
    if warnings:meta['warning']=' · '.join(warnings)
    if meta.get('warning'):print(meta['warning'],file=sys.stderr)
    return meta

def snapshot_paths():
    # Keep a missing payload visible if only its manifest survived.
    copies=list_ids(BAK)
    present=set(copies)
    return copies+sorted(p.with_suffix('') for p in BAK.glob('*.json')
                         if re.fullmatch(ID,p.stem) and p.with_suffix('') not in present)

def check_path(p):
    return DATA/('.backup-check-'+valid(p.name,ID)+'.json')

def fingerprint(p):
    def attrs(f):
        s=f.lstat()
        require(stat.S_ISREG(s.st_mode),'快照或清单不是普通文件')
        return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    return hashlib.sha256(pack([p.name,attrs(p),attrs(p.with_suffix('.json'))])).hexdigest()

def inspect_snapshot(p):
    # A manifest and matching size alone never prove recoverability.
    side=p.with_suffix('.json')
    try:
        token=fingerprint(p)
        require(side.stat().st_size<4096)
        obj=load(side)
        require(obj['id']==p.name and all(type(obj[k]) is int and obj[k]>=0 for k in ('size','when','sites','db')))
        valid(obj['sha256'],HASH)
        require(obj['size']>0 and 0<obj['when']<=now() and token==fingerprint(p))
        meta={k:obj[k] for k in ('id','sha256','when','size','sites','db')}
        if meta['size']!=p.stat().st_size:
            return dict(meta,invalid=True,verification='damaged',reason='文件大小与清单不符'),None
        return dict(meta,verification='pending'),token
    except (OSError,ValueError,KeyError,TypeError,Problem,RecursionError):
        return dict(id=p.name,when=0,invalid=True,verification='review',reason='文件缺失或清单异常'),None

def snapshot_meta(p):
    meta,token=inspect_snapshot(p)
    if not token:return meta
    receipt=check_path(p)
    try:
        try:info=receipt.lstat()
        except FileNotFoundError:return meta
        require(stat.S_ISREG(info.st_mode) and info.st_size<4096 and info.st_uid==os.geteuid() and not info.st_mode&0o077)
        r=load(receipt)
        require(r['format']==1 and type(r['at']) is int and meta['when']<=r['at']<=now())
        if r['token']!=token or r['sha256']!=meta['sha256']:
            return dict(meta,invalid=True,retry=True,verification='review',reason='文件或清单已变化，旧结果失效')
        status=r['status']
        if status=='verified':
            return dict(meta,verification=status,verifiedAt=r['at'],previewVersion=valid(r['version'],ID))
        reason={'hash':'SHA-256 与清单不符','format':'压缩包损坏','review':'上次校验未完成或结构检查未通过'}[status]
        return dict(meta,invalid=True,retry=True,verification='review' if status=='review' else 'damaged',reason=reason)
    except (OSError,ValueError,KeyError,TypeError,Problem,RecursionError):
        return dict(meta,invalid=True,retry=True,verification='review',reason='校验记录异常，请重新校验')

def remember_check(p,token,meta,status,version=None):
    require(token==fingerprint(p),'校验期间快照已变更，请刷新后重试')
    atomic(check_path(p),pack(dict(format=1,token=token,sha256=meta['sha256'],at=now(),
                                   status=status,version=version)),0o600)

def archive(v,expected=None,*,recheck=False):
    f=BAK/valid(v,ID)
    meta,token=inspect_snapshot(f)
    require(token,meta.get('reason','快照异常'))
    if not recheck:require(not snapshot_meta(f).get('invalid'),'请先在备份页重新校验此快照')
    require(expected is None or expected==meta['sha256'],'快照版本已变更，请重新校验')
    if digest(f)!=meta['sha256']:
        remember_check(f,token,meta,'hash')
        raise Problem('SHA-256 校验失败，已停止操作')
    require(token==fingerprint(f),'快照已变化，请重新校验')
    return f

def unpack(f,preview=None,*,guard=None,prior=None):
    # Verification shares the restore parser, but all extracted objects are disposable.
    releases,databases=(REL,DB) if preview is None else (preview/'web',preview/'db')
    if preview is not None:
        releases.mkdir()
        databases.mkdir()
    # The signed, local snapshot is streamed once. No retained-database or
    # website-total cap; available volume space and structural bounds govern writes.
    with contextlib.ExitStack() as cleanup, tarfile.open(f,'r|gz') as t:
        info=t.next()
        require(info is not None and info.name=='live.json' and info.isreg() and 0<info.size<MB,'无效的备份清单')
        with t.extractfile(info) as incoming:s=json.load(incoming)
        r,d=filesets(s)
        require(len(r)<=24 and len(d)<=20 and len(s['jobs'])<=16,'备份超出资源限制')
        for key,j in s['jobs'].items():
            valid(key)
            require(j['kind'] in KINDS and type(j['enabled'])==bool,'无效的任务设置')
            validate_schedule(j)
            if 'generation' in j:valid(j['generation'],ID)
            if 'enabledAt' in j:require(type(j['enabledAt']) is int and j['enabledAt']>=0)
        original=json.loads(pack(s)) if preview is not None else None
        newr={k:uid() for k in r};newd={k:uid() for k in d}
        for nv in newr.values():
            path=releases/nv
            make_release(path)
            cleanup.callback(shutil.rmtree,path,ignore_errors=True)
        names={'live.json'}
        seen_db=set()
        web_files=0
        total=info.size
        entries={k:0 for k in r}
        while (item:=t.next()) is not None:
            require(item.name not in names and len(names)<1+3001*len(r)+len(d),'重复或过多的备份条目')
            names.add(item.name)
            require((item.isdir() or item.isreg()) and not item.sparse,'备份包含链接或稀疏条目')
            require(item.size>=0 and (not item.isdir() or item.size==0),'无效备份条目')
            total+=item.size
            parts=item.name.split('/')
            require(len(parts)>=2,'无效备份条目')
            if parts[0]=='web' and parts[1] in r:
                entries[parts[1]]+=1
                require(entries[parts[1]]<=3001,'单站备份包含过多条目')
                target=releases/newr[parts[1]]
                if len(parts)>2:target=target.joinpath(*path_parts('/'.join(parts[2:])))
                else:require(item.isdir(),'无效的站点根目录')
                if item.isdir():
                    target.mkdir(parents=True,exist_ok=True)
                    continue
                web_files+=1
                target.parent.mkdir(parents=True,exist_ok=True)
            else:
                require(len(parts)==2 and parts[0]=='db' and parts[1] in d and item.isreg(),'无效备份数据库')
                seen_db.add(parts[1])
                target=databases/newd[parts[1]]
            require(not target.exists(),'重复备份条目')
            require_space(target.parent,item.size,'解包磁盘空间不足，已保留系统空间')
            if parts[0]=='db':
                with target.open('xb'):pass
                cleanup.callback(target.unlink,missing_ok=True)
            with t.extractfile(item) as incoming:extract_member(target,incoming,item.size)
            if parts[0]=='db' and preview is None:record_draft(target)
        require(seen_db==d,'备份数据库不完整')
        for item in s['sites'].values():
            item['release']=newr[item['release']]
            require(tree_check(releases/item['release'])==item['size'],'文件大小不一致')
        s['db']={n:newd[k] for n,k in s['db'].items()}
        check_state(s,releases=releases,databases=databases)
        if preview is not None:return original,web_files,total
        if prior is not None:validate_release_changes(prior,s)
        if guard:guard()
        cleanup.pop_all()
        return s


SEALED_EXPORT_MAX=1024*MB
SEAL_HELPER=Path('/opt/oa-ops/current/oa-backup-seal')

def clean_sealed(folder):
    active=[]
    for f in folder.iterdir():
        kind=f.lstat()
        require(stat.S_ISREG(kind.st_mode),'加密导出目录异常')
        require(re.fullmatch(r'(?:[a-f0-9]{24}\.age|\.oa-offsite-[A-Za-z0-9]+)',f.name),'加密导出目录含未知文件')
        if f.name.startswith('.oa-offsite-') or time.time()-kind.st_mtime>3600:
            f.unlink()
        else:active.append(f)
    return active

def seal_snapshot(q):
    key=valid(q['name'],ID)
    recipient=valid(q.get('recipient'),r'age1[a-z0-9]{58}')
    sha=valid(q.get('sha256'),HASH)
    source=archive(key,sha)
    require(source.stat().st_size<=SEALED_EXPORT_MAX,'在线加密导出暂支持 1 GiB 以内的快照')
    folder=DATA/'.sealed-backup'
    folder.mkdir(mode=0o700,exist_ok=True)
    fd=os.open(folder,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        require(info.st_uid==os.geteuid() and not info.st_mode&0o077,'加密导出目录权限异常')
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Problem('已有快照正在加密，请稍后再试')
        require(len(clean_sealed(folder))<4,'已有 4 份临时导出，请等待过期后再试')
        require(shutil.disk_usage(folder).free>2*1024*MB+source.stat().st_size+MB,'可用磁盘不足，已保留系统空间')
        export=uid()
        out=folder/(export+'.age')
        cmd=[str(SEAL_HELPER),'seal','--source',str(source),'--out',str(out),'--recipient',recipient,'--sha256',sha]
        try:
            ret=subprocess.run(cmd,capture_output=True,timeout=45)
            require(ret.returncode==0 and out.is_file() and not out.is_symlink(),'加密失败：请核对公钥和快照')
            size=out.stat().st_size
            require(0<size<=SEALED_EXPORT_MAX+MB,'加密文件大小异常')
        except (OSError,subprocess.TimeoutExpired,Problem):
            out.unlink(missing_ok=True)
            raise Problem('加密备份未生成，请核对公钥、快照和可用空间')
        event('创建加密备份副本',key)
        return dict(path=out.name,release=export,filename='OPS-'+key+'.tar.gz.age',size=size,sourceSHA=sha)
    finally:os.close(fd)

def restore_plan(current,name):
    src=BAK/valid(name,ID)
    # Serialise expensive temporary extractions, not ordinary dashboard reads.
    with (DATA/'.backup-check.lock').open('a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Problem('已有快照正在校验，请稍后重试')
        meta,token=inspect_snapshot(src)
        require(token,meta.get('reason','快照异常'))
        archive(name,meta['sha256'],recheck=True)
        try:plan=snapshot_diff(current,src,meta)
        except (tarfile.ReadError,EOFError,zlib.error) as e:
            remember_check(src,token,meta,'format')
            raise Problem('快照压缩包损坏') from e
        except Exception:
            remember_check(src,token,meta,'review')
            raise
        remember_check(src,token,meta,'verified',current['v'])
        return plan

def snapshot_diff(current,src,meta):
    # The panel uses PrivateTmp: leftover work from an interrupted check dies with the service.
    with tempfile.TemporaryDirectory(prefix='.check-') as folder:
        target,files,total=unpack(src,Path(folder))
    carry_backup_schedule(current,target)
    differences={}
    for group in ('sites','db','jobs'):
        a,b=current[group],target[group]
        differences[group]=dict(add=sorted(b.keys()-a.keys()),remove=sorted(a.keys()-b.keys()),
            change=sorted(k for k in a.keys()&b.keys() if a[k]!=b[k]))
    return dict(id=src.name,v=current['v'],sha256=meta['sha256'],files=files,bytes=total,
                sites=len(target['sites']),db=len(target['db']),jobs=len(target['jobs']),changes=differences)

def probe(domain):
    start=time.monotonic()
    c=http.client.HTTPConnection('127.0.0.1',9080,timeout=3)
    try:
        c.request('GET','/',headers={'Host':valid(domain,DOMAIN),'Connection':'close'})
        response=c.getresponse()
        return dict(code=response.status,ms=round((time.monotonic()-start)*1000))
    except (OSError,http.client.HTTPException):
        return dict(code=0,ms=None)
    finally: c.close()

def job(s,k,j,source='owner'):
    result='成功'
    try:
        if j['kind']=='backup':
            warning=backup(s).get('warning')
            if warning:result='成功 · '+warning
        elif j['kind']=='checkdb':
            for v in s['db'].values(): integrity(DB/valid(v,ID))
            result='校验通过 %d 库'%len(s['db'])
        elif j['kind']=='health':
            checks={n:probe(t['domains'][0])['code'] for n,t in s['sites'].items() if t['enabled']}
            result=' · '.join('%s %d'%(n,v) for n,v in checks.items()) or '无启用站点'
            if any(not 200<=code<400 for code in checks.values()):result='失败：'+result
        else: raise Problem('任务类型未知')
    except Exception as e:
        result='失败：'+str(e)[:120]
    try:event('job',k,result,source=source)
    except OSError:
        print('job audit unavailable',file=sys.stderr)
        result+=' · 审计写入异常'
    return dict(time=now(),status=result)

def job_runs(s,history=False):
    # Old tasks without a generation keep their runs. Never reuse a result after replacing a task.
    runs=load(DATA/'runs.json',{})
    current={k:r for k,r in runs.items() if k in s['jobs'] and r.get('generation')==s['jobs'][k].get('generation')}
    if not history:
        for r in current.values():r.pop('history',None)
    return current

def timer(s,k=None):
    result=job_runs(s,history=True)
    current=datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8)))
    for name,j in s['jobs'].items():
        if k is not None:
            if name!=k: continue
        else:
            window=jobplan.plan(j,result.get(name,{}),int(current.timestamp()))
            if not window.get('ready'):continue
            cutoff=window['scheduledAt']
            attempt=window['attempt']
        # Record the claim under the existing exclusive job lock. If the worker
        # exits after a side effect, do not automatically repeat an unknown result.
        previous=result.get(name,{})
        # A failed manual run must not erase an active automatic retry.
        # A manual success satisfies the work; a crash keeps the unconfirmed
        # claim, avoiding automatic replay of an unknown side effect.
        retry_fields={}
        if k is not None and jobplan.plan(j,previous,int(current.timestamp())).get('retrying'):
            retry_fields={field:previous[field] for field in ('scheduledAt','attempt','retryAt')}
        past=previous.pop('history',[])
        history=([previous]+past[:28]) if previous else []
        started=time.monotonic()
        claim=dict(time=now(),status='执行结果未确认',history=history,trigger='manual' if k is not None else 'auto')
        if k is None:claim.update(attempt=attempt,scheduledAt=cutoff)
        if 'generation' in j:claim['generation']=j['generation']
        result[name]=claim
        atomic(DATA/'runs.json',pack(result))
        claim.update(job(s,name,j,'scheduler' if k is None else 'owner'))
        claim['durationMs']=round((time.monotonic()-started)*1000)
        if k is None:
            retry=result[name]['time']+300*attempt
            if attempt<3 and retry<window['until'] and result[name]['status'].startswith('失败：'):
                result[name]['retryAt']=retry
        elif retry_fields and claim['status'].startswith('失败：'):
            claim.update(retry_fields)
        atomic(DATA/'runs.json',pack(result))
    if k is not None: return result[k]
    if current.minute%30==0: collect(s)

def units():
    p=subprocess.run(['/usr/bin/systemctl','show','-p','Id','-p','ActiveState','--',*UNITS],capture_output=True,text=True,timeout=4)
    states={}
    for block in p.stdout.strip().split('\n\n'):
        values=dict(x.split('=',1) for x in block.splitlines() if '=' in x)
        if 'Id' in values: states[values['Id']]=values.get('ActiveState','unknown')
    return {x:states.get(x,'unknown') for x in UNITS}

def counters():
    cpu=list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
    nic=[line.split(':',1)[1].split() for line in Path('/proc/net/dev').read_text().splitlines()[2:] if line.split(':')[0].strip()!='lo']
    return (sum(cpu),cpu[3]+cpu[4],sum(int(x[0]) for x in nic),sum(int(x[8]) for x in nic))

def disk_counters(path, devices=Path('/sys/dev/block')):
    try:
        device=path.stat().st_dev
        counters=devices/f'{os.major(device)}:{os.minor(device)}'/'stat'
        before=counters.stat()
        with counters.open('rb') as f:
            fields=f.read(1024).split()
        after=counters.stat()
        read,written=int(fields[2]),int(fields[6])
        if (before.st_dev,before.st_ino)!=(after.st_dev,after.st_ino) or min(read,written)<0:
            return None
        # Linux exports 512-byte sectors regardless of hardware sector size.
        return (device,before.st_dev,before.st_ino),read,written,time.monotonic()
    except (OSError,ValueError,IndexError):
        return None

def disk_rates(first,last):
    if first is None or last is None or first[0]!=last[0] or last[3]<=first[3]:
        return None,None
    reads,writes=last[1]-first[1],last[2]-first[2]
    if min(reads,writes)<0:return None,None
    dt=last[3]-first[3]
    return int(reads*512/dt),int(writes*512/dt)


def disk_capacity():
    total,used,free=shutil.disk_usage(ROOT)
    sample=dict(disk=total,diskUsed=used,diskFree=free)
    return dict(sample,diskAlert=health.disk_pressure(sample))

def metrics(*,disk_io=False,owner_capacity=False):
    m={l.split(':')[0]:int(l.split()[1])*1024 for l in Path('/proc/meminfo').read_text().splitlines()}
    capacity=disk_capacity()
    if not owner_capacity:
        capacity={k:capacity[k] for k in ('disk','diskUsed')}
    first_disk=disk_counters(ROOT) if disk_io else None
    x=counters()
    begin=time.monotonic()
    time.sleep(0.22)
    y=counters()
    dt=time.monotonic()-begin
    result=dict(time=now(),cpu=round(max(0,(1-(y[1]-x[1])/max(1,y[0]-x[0]))*100),1),
       cores=os.cpu_count(),load=round(os.getloadavg()[0],2),mem=m['MemTotal'],memUsed=m['MemTotal']-m['MemAvailable'],
       **capacity,rx=max(0,int((y[2]-x[2])/dt)),tx=max(0,int((y[3]-x[3])/dt)),
       uptime=int(float(Path('/proc/uptime').read_text().split()[0])))
    if disk_io:
        result['diskRead'],result['diskWrite']=disk_rates(first_disk,disk_counters(ROOT))
    return result


def access_events(site):
    result=[]
    for name in ('access.jsonl','access.jsonl.old'):
        path=Path('/var/log/oa-sites')/name
        try:
            with path.open('rb') as f:
                f.seek(max(0,os.fstat(f.fileno()).st_size-196608))
                entries=f.read(196608).splitlines()
        except OSError:continue
        for line in reversed(entries):
            with contextlib.suppress(ValueError,KeyError,TypeError):
                item=json.loads(line)
                if item['domain'] in site['domains']:
                    result.append(item)
                    if len(result)>=60:return result
    return result

def issuance_target():
    return deployment.issuance().ipv4 or None


def dns_status(view,target):
    if not view: return 'unknown'
    if not view.get('known'): return 'unavailable'
    if view.get('known',0)<view.get('peers',1): return 'partial'
    if view.get('mixed'): return 'mixed'
    if not view.get('a'): return 'absent'
    if not target: return 'unknown'
    if view['a']!=[target]: return 'mismatch'
    if view.get('aaaa'): return 'ipv6'
    return 'matched'

def inspect_domain(name):
    # No caller-supplied destination: only a domain already attached to this account.
    valid(name,DOMAIN)
    def records(kind):
        try:
            p=subprocess.run(['/usr/bin/dig','+noall','+comments','+answer','+tries=1','+time=2',name+'.',kind],capture_output=True,text=True,timeout=4)
            if not p.returncode and re.search(r'status: (NOERROR|NXDOMAIN),',p.stdout):
                return sorted({f[-1] for row in p.stdout.splitlines() if not row.startswith(';')
                    and len(f:=row.split())>=5 and f[-2]==kind})[:8]
        except (OSError,subprocess.TimeoutExpired):pass
        return None
    v4,v6=records('A'),records('AAAA')
    address=issuance_target()
    return dict(a=v4,aaaa=v6,matches=bool(address and v4==[address] and v6==[]),
                gate=None if name==PANEL else probe(name),
                target=address)

def logs(limit=120):
    # Preserve the old list contract used by dashboard and incident details.
    try:return auditlog.page(DATA,{},limit)['rows']
    except (OSError,auditlog.InvalidPage):
        print('audit history unavailable',file=sys.stderr)
        return []

def log_page(q):
    require(isinstance(q,dict))
    try:return auditlog.page(DATA,q)
    except auditlog.InvalidPage as e:raise Problem(str(e)) from e
    except OSError as e:raise Problem('读取日志失败，请检查存储状态') from e

def certificates(s):
    snap=load(TLS,{})
    known={x['domain']:x for x in snap.get('items',[])}
    hosts=[PANEL]+sorted({d for t in s['sites'].values() for d in t['domains']})
    policy=deployment.issuance()
    target=policy.ipv4 or None
    for d,c in known.items():
        if c.get('method')=='http':
            view=c.get('dns')
            c['dnsState']='stale' if view and now()-view.get('time',0)>1800 else dns_status(view,target)
        attempt=snap.get('attempts',{}).get(d,{})
        if attempt.get('state')==c.get('state'):
            c['attemptedAt']=attempt.get('time')
    bindings=deployment.site_bindings(s['sites'])
    def current(d):
        wanted=policy.method(d,bindings.get(d))
        c=known.get(d)
        binding=bindings.get(d) if policy.automatic(d,bindings.get(d)) else None
        if c:
            c=c.copy()
            recorded=c.pop('binding',None)
            if c.get('method')==wanted and recorded==binding:return c
            if wanted=='disabled':
                return {**c,'method':'disabled','state':'disabled','policy':'当前未授权自动续签，原证书保留'}
        return {'domain':d,'type':'未签发','expires':0,'method':wanted,
                'state':'pending' if wanted!='disabled' else 'disabled',
                'policy':'等待证书任务检查域名与验证入口' if wanted!='disabled' else '未配置证书策略'}
    return dict(asOf=now(),checked=snap.get('checked'),items=[current(d) for d in hosts])

def trend_points(samples,end,mem):
    # sadf timestamps are UTC (-U); input rates are KiB/s. Never expose process or NIC names.
    points={}
    for row in samples:
        try:
            ts=row['timestamp']
            if not ts.get('utc'):continue
            date=datetime.datetime.fromisoformat(ts['date']+'T'+ts['time']).replace(tzinfo=datetime.timezone.utc)
            at=int(date.timestamp())
            if not end-86400<=at<=end or not 0<ts['interval']<=1200:continue
            cpu=next(c for c in row['cpu-load'] if c['cpu']=='all')
            available=int(row['memory']['avail'])*1024
            if not 0<=available<=mem:continue
            devices=[d for d in row['network']['net-dev'] if d['iface']!='lo']
            if not devices:continue
            rx,tx=(round(sum(float(d[key]) for d in devices)*1024) for key in ('rxkB','txkB'))
            busy=round(100-float(cpu['idle'])-float(cpu['iowait']),2)
            if not -0.05<=busy<=100.05 or min(rx,tx)<0:continue
            points[at]=dict(time=at,cpu=min(100,max(0,busy)),mem=mem,memUsed=mem-available,rx=rx,tx=tx)
        except (ValueError,TypeError,KeyError,AttributeError,StopIteration,OverflowError):
            continue
    return [points[k] for k in sorted(points)[-288:]]

def host_trend(m):
    # Optional, existing host measurements only. Never install a daemon or create a history file.
    today=datetime.date.fromtimestamp(m['time'])
    rows=[]
    for day in (today-datetime.timedelta(days=1),today):
        path=Path('/var/log/sysstat')/day.strftime('sa%d')
        try:
            info=path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_size>4*MB:continue
            data=subprocess.run(['/usr/bin/sadf','-j','-U',str(path),'--','-u','-r','-n','DEV'],
                                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=1,check=True)
            items=json.loads(data.stdout)['sysstat']['hosts'][0]['statistics']
            if isinstance(items,list):rows.extend(items[-288:])
        except (OSError,subprocess.SubprocessError,ValueError,KeyError,IndexError,TypeError):
            continue
    return trend_points(rows,m['time'],m['mem'])

def health_data():
    path=DATA/'incidents.json'
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    with os.fdopen(fd,'rb') as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size>4*MB:
            raise ValueError('invalid monitor record')
        raw=f.read(4*MB+1)
    if len(raw)>4*MB:raise ValueError('invalid monitor record')
    book=json.loads(raw)
    if not isinstance(book,dict):raise ValueError('invalid monitor record')
    for key in ('seq','checked','observerChecked'):
        x=book.get(key,0)
        if type(x) is not int or x<0:raise ValueError('invalid monitor counters')
    if any(not isinstance(book.get(key,{}),dict) for key in ('units','workers','public')):
        raise ValueError('invalid monitor sources')
    for key in ('items','log'):
        entries=book.get(key,[])
        if not isinstance(entries,list) or any(not isinstance(x,dict) for x in entries):
            raise ValueError('invalid monitor entries')
    for x in book.get('items',[]):
        if not all(isinstance(x.get(k),str) for k in ('id','key','title','target')) or type(x.get('seq')) is not int:
            raise ValueError('invalid monitor incident')
    return book

def read_health_status(op):
    when=now()
    try:
        data=health_data()
        if op=='alerthead':return health.brief(data,when)
    except (OSError,ValueError,TypeError,RecursionError):
        return dict(now=when,checked=0,seq=0,observer=dict(state='error',time=0),items=[],workers={},units={})
    return dict(data,now=when,observer=health.observer_status(data,when),recoverySummary=health.recovery_summary(data,when))

def sample_health(s,probe=None):
    # Called by the console watchdog or offline by the owner, never from a machine request.
    data=dict(checked=now(),units=units(),workers=health.workers(),jobs=s['jobs'],runs=job_runs(s),
              metrics=disk_capacity(),certs=certificates(s),
              backups=[snapshot_meta(p) for p in snapshot_paths()])
    data['databaseFiles'],db_used=database_inventory(s)
    data['siteQuotas']={}  # Retire incidents for old fixed quotas; host disk alerts remain.
    book=health.update(health_data(),data,probe)
    atomic(DATA/'incidents.json',pack(book),0o600)
    return book

def health_api(op,q):
    if op=='unitlog':
        name=q.get('name')
        require(name in UNITS or name in health.WORKERS)
        return health.journal(name)
    if op in ('alerthead','incidents'):return read_health_status(op)
    if op=='alertack':
        try:data=health_data()
        except (OSError,ValueError,TypeError,RecursionError) as e:raise Problem('监测记录无法读取，原记录已保留') from e
        try:changed=health.acknowledge(data,q.get('id'),q.get('phase'),now())
        except ValueError as e:raise Problem(str(e))
        if changed:
            atomic(DATA/'incidents.json',pack(data),0o600)
            event('故障确认',q['id'],'已知悉' if q['phase']=='seen' else '确认结案')
        return True
    raise Problem('未知监测操作')

def overview(s,section=''):
    # Keep full snapshots for older clients. Directory navigation never needs a CPU sample
    # or a scan of all configuration versions.
    result=dict(**s,engines=engine_versions(),upstreams=presets(),certs=certificates(s))
    result.pop(SITE_VERSION_LEDGER,None)
    result['nodeVersions']=node80_choices()
    details,result['siteDbBytes']=database_inventory(s) # legacy client metadata only
    result['storagePolicy']=dict(siteFiles=None,database=None,databaseImportMax=DB_IMPORT_TRANSFER_MAX,
        encryptedBackupExport=SEALED_EXPORT_MAX,unit='bytes',version='disk-governed-1',
        diskReserve=DISK_RESERVE,siteFreeBytes=capacity_hint(REL),databaseFreeBytes=capacity_hint(DB))
    result['sites']={name:{k:v for k,v in t.items() if k!='quotaMiB'} for name,t in s['sites'].items()}
    result['siteDatabases']={name:[] for name in s['sites']}
    for name,owner in s.get('dbSites',{}).items():
        result['siteDatabases'][owner].append(dict(name=name,used=details[name].get('size'),state=details[name]['state']))
    for name,info in details.items():
        info.update(site=s.get('dbSites',{}).get(name,''))
    result['databaseFiles']=details
    result['backupPolicy']=dict(snapshotRetain=SNAPSHOT_KEEP,siteRetain=SITE_RESTORE_KEEP,
        timezone='Asia/Shanghai',plannedAt='12:00',siteScope='files-config')
    if section=='system':
        result.update(checked=now(),metrics=metrics(),units=units(),ports=health.listeners(),monitor=health_api('incidents',{}))
    if section=='incidents':result['monitor']=health_api('incidents',{})
    if section in ('','home'):
        import platform
        try: system=platform.freedesktop_os_release().get('PRETTY_NAME','Linux')
        except OSError: system='Linux'
        result.update(system=system,metrics=metrics(disk_io=True,owner_capacity=True),events=logs(8))
        if section=='home':
            result['trend']=host_trend(result['metrics'])
            # An unavailable inbox must never block dashboard, terminal or site recovery.
            with contextlib.suppress(OSError,ValueError,TypeError,AttributeError):
                active=[x for x in health_data().get('items',[]) if not x.get('confirmed')]
                result['inbox']=dict(external=next((x for x in active if x['key']=='public:sites' and not x.get('recovered')),None),
                    recoveries=sum(1 for x in active if x.get('recovered')))
    if section in ('','home','certs','security','backup','jobs'):
        try: result['units']=units()
        except (OSError,subprocess.TimeoutExpired): result['units']={k:'unknown' for k in UNITS}
    if section in ('home','jobs','backup'):result['checked']=now()
    if section in ('','home','jobs','backup'):
        result['runs']=job_runs(s,history=section=='jobs')
        ts=result.get('checked') or now()
        result['jobPlans']={k:jobplan.plan(j,result['runs'].get(k,{}),ts) for k,j in s['jobs'].items()}
    if section in ('','home','backup'):
        result['backups']=[snapshot_meta(p) for p in snapshot_paths()]
        result['backupProtection']=health.backup_protection(result['backups'],result.get('checked') or now())
    if section in ('','backup'):
        result['history']=[{k:obj[k] for k in ('when','why','v')} for obj in map(load,list_ids(HIST))]
    return result

CHANGES={'dbbind':'更改数据库归属','site':'更新站点','retire':'移除站点','deploy':'部署应用','put':'写入文件','mkdir':'新建目录','remove':'移除文件',
         'newdb':'新建数据库','importdb':'导入数据库','execute':'执行 SQL','job':'配置任务','unjob':'移除任务',
         'rollback':'回滚配置','restore':'恢复备份','siteback':'回滚站点','relaunch':'重启应用','move':'移动文件','copy':'复制文件','dbback':'回滚数据库'}
# Owner-only, bounded PTY jobs. Never interpret shell syntax or pass client input as argv.
TERMINAL_TOOLS={
    'date':('date','+%Y-%m-%d %H:%M:%S %z'), 'uptime':('uptime',),
    'whoami':('whoami',), 'id -u':('id','-u'), 'uname -sr':('uname','-sr'),
    'free -h':('free','-h'), 'df -h /':('df','-h','/'), 'tty':('tty',), 'stty size':('stty','size')
}

def terminal_tool(cmd,cols):
    import termios
    require(os.geteuid()!=0,'终端需要普通面板账户')
    tool,*args=TERMINAL_TOOLS[cmd]
    require(type(cols) is int and 24<=cols<=220,'窗口宽度无效')
    master,slave=os.openpty()
    try:
        termios.tcsetwinsize(slave,(22,cols))
        import errno,select
        with subprocess.Popen(['/usr/bin/'+tool,*args],stdin=slave,stdout=slave,stderr=slave,
                env={'LC_ALL':'C','TZ':'CST-8','PATH':'/usr/bin'},cwd='/') as p:
            os.close(slave)
            slave=None
            buf=bytearray()
            deadline=time.monotonic()+3
            try:
                while True:
                    left=deadline-time.monotonic()
                    if left<=0 or not select.select([master],[],[],left)[0]: raise subprocess.TimeoutExpired(tool,3)
                    try:chunk=os.read(master,8192)
                    except OSError as exc:
                        if exc.errno==errno.EIO:break
                        raise
                    if not chunk:break
                    buf.extend(chunk)
                    require(len(buf)<=65536,'输出超过 64 KiB，已停止')
                if p.wait(timeout=max(0,deadline-time.monotonic())):raise subprocess.CalledProcessError(p.returncode,tool)
                return buf.decode('utf8','replace').replace('\r','').strip()
            finally:
                if p.poll() is None:p.kill()
    finally:
        os.close(master)
        if slave is not None:os.close(slave)

def terminal(s,q):
    require(q.keys()<=set(('line','site','v','cols')),'终端参数无效')
    cmd=q.get('line','')
    name=q.get('site','')
    require(isinstance(cmd,str) and len(cmd)<=64 and isinstance(name,str) and len(name)<=32,'终端参数无效')
    cmd=cmd.strip()
    sites=s['sites']
    if name not in sites:name=''
    def result(out):
        event('浏览器终端',cmd)
        return dict(out=out if len(out)<=65536 else out[:65536]+'\n[输出已截断]',site=name,time=now())
    if cmd in TERMINAL_TOOLS:
        try:return result(terminal_tool(cmd,q.get('cols',80)))
        except (OSError,subprocess.SubprocessError):
            event('浏览器终端',cmd,'执行失败')
            raise Problem('主机未能完成本次只读命令')
    if cmd=='services':return result('\n'.join(f'{k:<32} {v}' for k,v in units().items()))
    if cmd=='certs':return result('\n'.join(c['domain']+'  '+c['state']+'  '+c.get('policy','') for c in certificates(s)['items']) or '暂无证书')
    if cmd=='backups':return result('备份快照 '+str(len(list_ids(BAK)))+' 份')
    if cmd=='sites':return result('\n'.join(f"{k}   {'proxy' if site.get('upstream') else unpack_kind(site)}   {site['domains'][0]}" for k,site in sites.items()) or '暂无网站')
    if cmd in ('cd ..','cd /','cd'):name=''
    elif cmd.startswith('cd '):
        target=cmd[3:]
        if target not in sites:
            event('浏览器终端','非受管目录','已拒绝')
            raise Problem('仅能进入受管网站，请用 sites 查看站点标识')
        name=target
    if cmd in ('pwd','cd') or cmd.startswith('cd '):return result('/sites/'+name)
    if cmd=='ls':
        if not name:return result('\n'.join(k+'/' for k in sites) or '暂无网站')
        entries=file_op(s,'files',dict(name=name,path=''))
        names=[x['name']+('/' if x['dir'] else '') for x in entries[:120]]
        if len(entries)>120:names.append('… 更多内容请使用文件管理')
        return result('\n'.join(names) or '空目录')
    event('浏览器终端','未允许的命令','已拒绝')
    raise Problem('只支持终端内列出的只读命令，输入 help 查看')

READS={'firewallstatus','dbcheck','dbpreview','jobpreview','logpage','sealbackup','dbticket','fileticket','unitlog','incidents','alerthead','verifybackup','termrun','runtimeplan','overview','certificates','metrics','logs','probe','dns','read','files','apphealth','access','diagnose','tables','dbversions','exportsite','exportdb','query','download','compare','versions'}

DRAFT_OPS={'site','deploy','put','mkdir','remove','move','copy','relaunch','newdb','importdb','execute','restore'}

def dispatch(s,op,q,*,source='owner',commit_guard=None):
    if op not in DRAFT_OPS:return _dispatch(s,op,q,source=source,commit_guard=commit_guard)
    pending={}
    token=_drafts.set(pending)
    try:return _dispatch(s,op,q,source=source,commit_guard=commit_guard)
    finally:
        _drafts.reset(token)
        discard_unused_drafts(pending)

def _dispatch(s,op,q,*,source='owner',commit_guard=None):
    name=q.get('name','')
    if op in ('unitlog','incidents','alerthead','alertack'):return health_api(op,q)
    if op not in READS:
        require(q.get('v')==s['v'],'已有其他变更，请刷新后再提交')
        room()
    if op=='termrun':return terminal(s,q)
    if op=='runtimeplan':
        site=s['sites'].get(valid(name))
        require(site and site['release']==q.get('release') and s['v']==q.get('v'),'网站已变更，请刷新后操作')
        return runtime_plan(site)
    if op=='jobpreview':
        return dict(times=validate_schedule(dict(kind=q.get('kind'),at=q.get('at'),cron=q.get('cron',''),enabled=True)))
    if op=='overview': return overview(s,q.get('section',''))
    if op=='certificates': return certificates(s)
    if op=='firewallstatus': return health.firewall_snapshot()
    if op=='metrics': return metrics(disk_io=True)
    if op=='logs': return logs()
    if op=='logpage':return log_page(q)
    if op=='dns':
        domain=valid(name,DOMAIN)
        require(domain==PANEL or any(domain in t['domains'] for t in s['sites'].values()))
        p=subprocess.run(['/usr/bin/dig','+short','+time=2','+tries=1',domain,'A'],capture_output=True,text=True,timeout=4)
        return p.stdout.strip().splitlines()[:12] if not p.returncode else []
    if op=='probe': return probe(s['sites'][valid(name)]['domains'][0])
    if op=='access':return access_events(s['sites'][valid(name)])
    if op=='diagnose':
        domain=valid(name,DOMAIN)
        require(domain==PANEL or any(domain in t['domains'] for t in s['sites'].values()),'该域名未绑定')
        return inspect_domain(domain)
    if op=='apphealth':return inspect_app(s['sites'][valid(name)])
    if op=='verifybackup':
        valid(name,ID)
        require(q.get('v')==s['v'],'站点状态已变更，请刷新后重新校验')
        try:report=restore_plan(s,name)
        except Exception:
            event('快照校验',name,'失败 · '+snapshot_meta(BAK/name).get('reason','校验未完成'))
            raise
        event('快照校验',name,'通过')
        return report
    if op=='sealbackup':return seal_snapshot(q)
    if op=='backup': return backup(s)
    if op=='sitecheckpoint':
        name=valid(name)
        valid(q.get('release'),ID)
        result=checkpoint_site(s,name,release=q['release'])
        try:event('保存网站恢复点',name,source=source)
        except OSError:
            print('site checkpoint audit unavailable',file=sys.stderr)
            result.update(auditWarning=True,warning='网站恢复点已保存，审计写入异常')
        return result
    if op=='download':
        p=archive(name)
        require(p.stat().st_size<=12*MB,'超过 12 MiB，请使用 SSH 取回 /var/lib/oa-ops/data/backups/'+name)
        return asfile('OPS-'+name+'.tar.gz',p.read_bytes())
    if op=='run': return timer(s,valid(name)) if name in s['jobs'] else require(False)
    if op=='cert':
        policy=deployment.issuance()
        hosts={PANEL}|{host for site in s['sites'].values() for host in site['domains']}
        bindings=deployment.site_bindings(s['sites'])
        require(any(policy.method(h,bindings.get(h))!='disabled' for h in hosts),'未配置任何获授权的证书签发或导入策略')
        atomic(WEB/'request',str(now()).encode())
        return {'queued':True}
    if op=='dbcheck':
        key=valid(name)
        require(key in s['db'] and q.get('release')==s['db'][key],'数据库已更新，请刷新')
        return inspect_database(s['db'][key])
    if op=='dbpreview':return database_restore_plan(s,valid(name),q)
    if op=='dbversions':
        key=valid(name)
        require(key in s['db'],'未找到数据库')
        seen={s['db'][key]}
        result=[]
        for rev in list_ids(HIST):
            try:
                require(rev.is_file() and not rev.is_symlink())
                snap=load(rev)
                require(snap['v']==rev.name and type(snap['when']) is int)
                content=snap['db'].get(key)
                if content is None:continue
                valid(content,ID)
            except (Problem,KeyError,TypeError,ValueError,AttributeError,OSError):
                result.append(dict(state='invalid',reason='配置历史不可读',v=rev.name))
                continue
            if content not in seen:
                seen.add(content)
                result.append(dict(sqlite_info(content),v=rev.name,release=content,when=snap['when']))
        return result
    if op=='versions':return retained_site_points(s,name)
    if op=='compare':
        old=load(HIST/valid(name,ID))
        carry_backup_schedule(s,old)
        return {k:[x for x in sorted(set(old[k])|set(s[k])) if old[k].get(x)!=s[k].get(x)] for k in ['sites','db','jobs']}
    prior=json.loads(pack(s))
    output=None
    if op=='site':
        edit_site(s,q,source=source)
    elif op=='sitequota':
        raise Problem('网站不再设置固定容量，请刷新面板')
    elif op=='retire':
        require(name in s['sites'])
        del s['sites'][name]
        s['dbSites']={db:k for db,k in s.get('dbSites',{}).items() if k!=name}
    elif op=='relaunch':
        t=s['sites'][valid(name)]
        require(active_app(t),'需要已启用的动态应用')
        file_op(s,op,q)
    elif op in ('fileticket','files','read','put','mkdir','remove','deploy','move','copy','exportsite'): output=file_op(s,op,q)
    elif op=='dbbind':
        key=valid(name)
        owner=q.get('site','')
        require(key in s['db'] and q.get('release')==s['db'][key],'数据库版本已变化，请刷新')
        require(isinstance(owner,str) and (not owner or owner in s['sites']),'请选择有效的数据库归属')
        owners=s.setdefault('dbSites',{})
        if owner==owners.get(key,''):return True
        if owner:
            owners[key]=owner
        else:owners.pop(key,None)
    elif op=='dbback':
        key=valid(name)
        plan=database_restore_plan(s,key,q)
        require(q.get('release')==plan['release'] and q.get('sha256')==plan['sha256'],'目标内容已变更，请重新预览')
        s['db'][key]=plan['release']
        output=dict(release=plan['release'])
    elif op in ('newdb','importdb','tables','execute','query','exportdb','dbticket'): output=database(s,op,q)
    elif op=='job':
        valid(name)
        require(len(s['jobs'])<16 or name in s['jobs'],'最多 16 个定时任务')
        require(q['kind'] in KINDS and type(q['enabled'])==bool)
        valid(q['at'],r'(?:[01]\d|2[0-3]):[0-5]\d')
        old=s['jobs'].get(name,{})
        plan=dict(kind=q['kind'],at=q['at'],enabled=q['enabled'])
        require(not old.get('cron') or 'cron' in q,'请刷新面板后编辑新版计划')
        expr=q.get('cron','')
        require(isinstance(expr,str) and len(expr)<=96,'Cron 格式无效')
        if expr.strip():plan['cron']=' '.join(expr.split())
        validate_schedule(plan)
        if old.get('kind')!=plan['kind']:plan['generation']=uid()
        elif 'generation' in old:plan['generation']=old['generation']
        if plan['enabled'] and any(plan.get(k)!=old.get(k) for k in ('kind','enabled','at','cron')):plan['enabledAt']=now()
        elif 'enabledAt' in old:plan['enabledAt']=old['enabledAt']
        s['jobs'][name]=plan
    elif op=='unjob': del s['jobs'][valid(name)]
    elif op=='rollback':
        s=load(HIST/valid(name,ID))
        retain_site_tls_enrollments(s,prior)
        carry_backup_schedule(prior,s)
    elif op=='siteback':
        valid(name)
        require(name in s['sites'],'站点不存在')
        restored=resolve_retained_site_point(s,name,q.get('from'))
        retain_site_tls_enrollment(restored,prior['sites'][name])
        s['sites'][name]=restored
    elif op=='restore':
        require(q.get('confirm')=='恢复','请先核对快照和恢复范围')
        src=BAK/valid(name,ID)
        proof=snapshot_meta(src)
        require(proof.get('previewVersion')==s['v'] and proof['verification']=='verified'
                and now()-proof['verifiedAt']<=1800,'快照或预览已失效，请重新校验')
        token=fingerprint(src)
        def unchanged():
            require(token==fingerprint(src),'恢复期间快照已变更，已停止操作')
        s=unpack(archive(name,valid(q.get('sha256'),HASH)),guard=unchanged,prior=s)
        retain_site_tls_enrollments(s,prior)
        carry_backup_schedule(prior,s)
    else: raise Problem('未知操作')
    if op in CHANGES:
        action='上传 '+str(len(q['items']))+' 个文件' if op=='put' and 'items' in q else CHANGES[op]
        if op=='put' and 'items' in q and output['replaced']:
            action+='（替换 '+str(output['replaced'])+' 个）'
        if op in ('site','deploy') and name in prior['sites']:
            before,after=prior['sites'][name],s['sites'][name]
            src='proxy:'+before['upstream'] if before['upstream'] else node80_label(before)
            dst='proxy:'+after['upstream'] if after['upstream'] else node80_label(after)
            if src!=dst: action='切换运行环境 '+src+' → '+dst
        why=action+' · '+valid(name,ID if op in ('rollback','restore') else NAME)
        history(s,why,prior,needs_warmup=op not in ('dbbind','dbback'),
                commit_guard=commit_guard,new_site=labeled_site_change(s,prior,op,q))
        if op=='dbback':
            status='成功 · '+plan['current'][:8]+' → '+plan['release'][:8]
            try:event(action,name,status,source=source)
            except OSError:
                print('committed change audit unavailable: '+op,file=sys.stderr)
                output['warning']='恢复已提交，审计写入异常'
        elif op=='put' and 'items' in q:
            output['v']=s['v']
            try:event(action,name,source=source)
            except OSError:
                print('upload audit unavailable',file=sys.stderr)
                output['warning']='上传已提交，审计写入异常'
        else:
            try:event(action,name,source=source)
            except OSError:
                # LIVE has already been committed. Reporting failure here can
                # make the owner unknowingly repeat a successful state change.
                print('committed change audit unavailable: '+op,file=sys.stderr)
                if not isinstance(output,dict):output={'changed':True}
                output.update(warning='更改已提交，审计写入异常',auditWarning=True)
    return output if output is not None else True

def scoped_site_identity(t):
    fields=[t['domains'],t['enabled'],t.get('upstream',''),unpack_kind(t),t.get('health','/')]
    if fields[3]=='node' and node80_version(t)!=NODE80_DEFAULT:fields.append(node80_version(t))
    return hashlib.sha256(pack(fields)).hexdigest()

def scoped_static_file(p,body,*,commit_guard,operation="site.file.write"):
    """Private candidate only. Caller must supply an authoritative grant guard."""
    from site_edit_intent import prepare,check_prior,prepare_organize
    require(os.geteuid()!=0 and callable(commit_guard))
    name=valid(p['name'])
    require(operation in ('site.file.write','site.file.organize') and p.get('mode')=='custom' and operation in p.get('grants',[]))
    with (DATA/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        s=load(LIVE)
        site=s['sites'][name]
        require(site['enabled'] and not site.get('upstream') and unpack_kind(site)=='static')
        require(site['release']==p['release'] and p['expires']>now())
        require(secrets.compare_digest(scoped_site_identity(site),valid(p['identity'],HASH)))
        action='put'
        if operation=='site.file.organize':
            action,prepared=prepare_organize(body,bound_name=name,bound_release=site['release'])
        else:
            prepared=prepare(body,bound_name=name,bound_release=site['release'])
        check_prior(REL/site['release'],prepared)
        if action=='move':check_prior(REL/site['release'],dict(path=prepared['target'],expected_sha256=''))
        def final_guard():
            @contextlib.contextmanager
            def check():
                with commit_guard():
                    require(p['expires']>now())
                    yield
            return check()
        dispatch(s,action,{**prepared,'v':s['v']},source='agent',commit_guard=final_guard)
        return load(LIVE)['sites'][name]['release']


def scoped(s,q):
    # Private process entry: never dispatched by /api. No caller-defined command, path, host or payload.
    require(os.geteuid()!=0 and q.keys()=={'slot','ref','policy','action'})
    slot=valid(q['slot'],r'[a-f0-9]{16}')
    ref=valid(q['ref'],r'[a-f0-9]{32}')
    p=q['policy']
    op=q['action']
    name=valid(p['name'])
    site=s['sites'][name]
    require(p['expires']>now() and site['enabled'] and not site['upstream'] and site['size']>0)
    require(site['release']==valid(p['release'],ID))
    mode=p['mode']
    require(mode in ('inspect','restart','publish','operate','custom'))
    grants=p.get('grants',[])
    require(type(grants) is list and len(grants)<=6 and all(type(x) is str and x in ('read','restart','publish','rollback','site.file.write','site.file.organize') for x in grants) and len(set(grants))==len(grants))
    require((mode=='custom' and len(grants)>0 and ('rollback' not in grants or 'publish' in grants)) or (mode!='custom' and not grants))
    can_restart=mode in ('restart','operate') or mode=='custom' and 'restart' in grants
    can_publish=mode in ('publish','operate') or mode=='custom' and 'publish' in grants
    can_rollback=can_publish and (mode!='custom' or 'rollback' in grants)
    identity=scoped_site_identity
    scope=identity(site)
    require(op=='plan' or secrets.compare_digest(scope,p['identity']))
    require(not can_restart or active_app(site))
    result=dict(identity=scope,release=site['release'],back=p['back'])
    def published(version):
        other=resolve_retained_site_point(s,name,version)
        require(other['release']!=site['release'] and identity(other)==scope and other['size']>0)
        directory=REL/valid(other['release'],ID)
        require(not directory.is_symlink() and (directory/ENTRY[unpack_kind(other)]).is_file())
        return other
    if op=='plan':
        require(not {'site.file.write','site.file.organize'}.intersection(grants) or unpack_kind(site)=='static')
        if can_publish:published(p['stage'])
        return result
    if op=='app.logs':
        require(mode!='custom' or 'read' in grants)
        fields=('time','code','ms')
        result['data']=dict(events=[{k:r[k] for k in fields if type(r.get(k)) is int} for r in access_events(site)[:20]])
        return result
    if op=='app.status':
        require(mode!='custom' or 'read' in grants)
        code,ms=app_ping(site) if active_app(site) else (None,None)
        result['data']=dict(runtime=unpack_kind(site),release=site['release'],bytes=site['size'],
            localHTTP=code,ms=ms,entry=(REL/site['release']/ENTRY[unpack_kind(site)]).is_file())
        return result
    data=dict(name=name,release=site['release'],v=s['v'])
    if can_restart and op=='app.restart':
        action='relaunch'
    else:
        require((can_rollback and p['back'] and op=='site.rollback') or (can_publish and not p['back'] and op=='site.publish'))
        action='siteback'
        data['from']=p['back'] or p['stage']
        published(data['from'])
        result['back']='' if p['back'] else s['v']
    require(now()+20<p['expires'])
    event('智能体执行',slot+' · '+name,op+' · '+ref,source='agent')
    dispatch(s,action,data,source='agent')
    live=load(LIVE)['sites'][name]
    require(live==s['sites'][name] and identity(live)==scope)
    result['release']=live['release']
    return result

def main():
    require(os.geteuid()!=0,'站点工作进程必须以专用非 root 账户运行')
    action=sys.argv[1]
    if action=='sample':
        # Fixed read-only entry; no site state, application lock or browser session.
        sys.stdout.buffer.write(pack(metrics()))
        return
    if action in ('scoped-site-file','scoped-site-inspect','scoped-site-organize'):
        from site_edit_intent import authoritative_guard
        q=json.load(sys.stdin)
        slot=valid(q['slot'],r'[a-f0-9]{16}')
        ref=valid(q['ref'],r'[a-f0-9]{32}')
        key=valid(q['key'],HASH)
        ident=valid(q['id'],r'[a-f0-9]{32}')
        guard=authoritative_guard(DATA/('agent-'+slot+'.json'),expected_id=ident,expected_key=key,expected_ref=ref,policy=q['policy'],inspect=action=='scoped-site-inspect',op='site.file.organize' if action=='scoped-site-organize' else 'site.file.write')
        if action=='scoped-site-inspect':
            from site_edit_intent import inspect_public_file,list_public_files
            p=q['policy']
            body=q['body']
            require(os.geteuid()!=0 and type(body) is dict and (body.keys()=={'path'} or body=={'listing':True}))
            with (DATA/'lock').open('a') as lock:
                fcntl.flock(lock,fcntl.LOCK_SH)
                with guard():
                    name=valid(p['name'])
                    site=load(LIVE)['sites'][name]
                    require(site['enabled'] and not site.get('upstream') and unpack_kind(site)=='static')
                    require(site['release']==p['release'] and secrets.compare_digest(scoped_site_identity(site),valid(p['identity'],HASH)))
                    if body=={'listing':True}:out=list_public_files(REL/site['release'],bound_release=site['release'])
                    else:out=inspect_public_file(REL/site['release'],body['path'],bound_name=name,bound_release=site['release'])
            sys.stdout.buffer.write(pack(out))
            return

        sys.stdout.buffer.write(pack(dict(release=scoped_static_file(q['policy'],q['body'],commit_guard=guard,operation='site.file.organize' if action=='scoped-site-organize' else 'site.file.write'))))
        return
    op=sys.argv[2] if action=='api' else action
    if action=='api' and op=='processusage':
        q=json.load(sys.stdin)
        require(type(q) is dict and q.keys()<={'v'},'进程用量只支持本机采样')
        if 'v' in q:valid(q['v'],ID)
        try: sample=health.process_usage()
        except (OSError,ValueError) as e: raise Problem('未取得本机进程采样') from e
        sys.stdout.buffer.write(pack(sample))
        return
    if action=='api' and op=='alerthead':
        # This read must not wait behind a long restore holding the business lock.
        sys.stdout.buffer.write(pack(read_health_status(op)))
        return
    if action=='api' and op=='logpage':
        sys.stdout.buffer.write(pack(log_page(json.load(sys.stdin))))
        return
    if action=='api' and op in ('blockput','blockcheck'):
        # Only staging; do not hold the website/database lock during a transfer.
        result=save_block(sys.stdin.buffer.read(BLOCK+1)) if op=='blockput' else check_blocks(json.load(sys.stdin))
        sys.stdout.buffer.write(pack(result))
        return
    if action=='init':
        for p in (REL,DB,HIST,BAK): p.mkdir(exist_ok=True)
    with (DATA/'lock').open('a') as lock:
        if action in ('observe','observe-public'):
            # Serialize book updates with acknowledgements. A busy deploy skips one sample.
            with (DATA/'monitor.lock').open('a') as monitor:
                try:
                    fcntl.flock(monitor,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    fcntl.flock(lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
                except BlockingIOError:
                    if action=='observe':return
                    raise
                sample_health(load(LIVE),json.load(sys.stdin) if action=='observe-public' else None)
            return
        if action=='scoped':
            q=json.load(sys.stdin)
            shared=q.get('action') in ('plan','app.status','app.logs')
            fcntl.flock(lock,fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
            sys.stdout.buffer.write(pack(scoped(load(LIVE),q)))
            return
        fcntl.flock(lock,fcntl.LOCK_SH if op in READS or action=='backup-retention-plan' else fcntl.LOCK_EX)
        if action=='init':
            if not LIVE.exists():
                require(not any(DB.iterdir()) and not any(HIST.iterdir()) and not any(REL.iterdir()),'检测到已有数据，请从备份恢复')
                atomic(LIVE,pack(new_state()))
            check_state(load(LIVE))
            return
        if action=='jobs': return timer(load(LIVE))
        if action=='backup-retention-plan':
            require(len(sys.argv)==2)
            sys.stdout.buffer.write(pack(snapshot_retention_plan(verify_retained=True)))
            return
        if action=='backup-retention-apply':
            require(len(sys.argv)==3)
            sys.stdout.buffer.write(pack(apply_snapshot_retention(sys.argv[2])))
            return
        if action=='rescue':
            # SSH-only offline restore, original state retained for undo.
            f=Path(sys.argv[2])
            require(f.is_file() and secrets.compare_digest(digest(f),sys.argv[3]),'SHA-256 不匹配')
            try:
                prior=load(LIVE,new_state())
                valid(prior['v'],ID)
                check_state(prior)
            except (KeyError,ValueError,TypeError,Problem,OSError,sqlite3.Error):
                if LIVE.exists(): atomic(DATA/('damaged-'+uid()),LIVE.read_bytes(),0o600)
                prior=new_state()
            restored=unpack(f,prior=prior)
            retain_site_tls_enrollments(restored,prior)
            carry_backup_schedule(prior,restored)
            history(restored,'SSH 灾备恢复',prior)
            return
        require(action=='api')
        q=json.load(sys.stdin)
        require(isinstance(q,dict))
        result=dispatch(load(LIVE),op,q)
        if op=='backup':
            try:event(op,status=result.get('warning','成功'))
            except OSError:
                print('backup audit unavailable',file=sys.stderr)
                result['warning']=(result.get('warning','快照已创建')+' · 审计写入异常')
        elif op in ('download','exportdb','cert'):event(op)
        sys.stdout.buffer.write(pack(result))

if __name__=='__main__':
    try: main()
    except Exception as e:
        if len(sys.argv)<2 or sys.argv[1]!='api': raise
        if isinstance(e,Problem): msg=str(e)
        elif isinstance(e,sqlite3.Error): msg='数据库：'+str(e)[:140]
        elif isinstance(e,(TypeError,ValueError,KeyError,AttributeError,FileNotFoundError)): msg='对象不存在或参数无效，请刷新'
        else:
            msg='操作异常，已保留可回滚版本'
            print('unexpected API worker failure',file=sys.stderr,flush=True)
        if len(sys.argv)>2 and sys.argv[2] not in READS and sys.argv[2] not in ('blockput','blockcheck'):
            with contextlib.suppress(Exception): event('操作失败',sys.argv[2],'SQL 操作失败' if isinstance(e,sqlite3.Error) else msg)
        sys.stdout.buffer.write(pack({'error':msg}))
