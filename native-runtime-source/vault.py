"""Independent cold copies. No write access to the snapshot source."""
import errno, fcntl, hashlib, json, os, re, shutil, stat, sys, tempfile, time
from pathlib import Path

base=Path('/var/lib/oa-vault')
src=Path('/var/lib/oa-ops/data/backups')

def sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def open_regular(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):raise RuntimeError('archive unavailable')
        return os.fdopen(fd,'rb')
    except BaseException:
        os.close(fd)
        raise

def read_small(path,limit,problem):
    with open_regular(path) as stream:
        data=stream.read(limit+1)
    if len(data)>limit:raise RuntimeError(problem)
    return data

def digest(p):
    with open_regular(p) as f:return hashlib.file_digest(f,'sha256').hexdigest()

def checksum(name,sha):
    return (sha+'  '+name.name+'\n').encode('ascii')

def publish(path,source,sha=None):
    with tempfile.NamedTemporaryFile(dir=base,prefix='.writing-',delete=False) as f:
        tmp=Path(f.name)
        try:
            if sha is None:f.write(source)
            else:
                shutil.copyfileobj(source,f)
            f.flush()
            os.fsync(f.fileno())
            if sha and digest(tmp)!=sha:raise RuntimeError('source changed during copy')
            # Publish without replacing a previous recovery point.
            os.link(tmp,path)
        finally:tmp.unlink(missing_ok=True)
    sync(base)

ARCHIVE_NAME=r'[0-9]{8}-[a-f0-9]{24}\.tar\.gz'

def retirement_paths():
    pending=[]
    for marker in base.glob('*.tar.retiring'):
        archive=marker.with_suffix('.gz')
        check=marker.with_suffix('.sha256')
        if not re.fullmatch(ARCHIVE_NAME,archive.name) or check.exists() or check.is_symlink():
            raise RuntimeError('conflicting cold retirement; retention paused')
        record=read_small(marker,256,'invalid cold retirement marker; retention paused')
        if not re.fullmatch(rb'[a-f0-9]{64}  '+re.escape(archive.name.encode('ascii'))+rb'\n',record):
            raise RuntimeError('invalid cold retirement checksum; retention paused')
        pending.append((archive,marker,record))
    return pending

def finish_retirements():
    pending=retirement_paths()
    for archive,_,record in pending:
        if os.path.lexists(archive) and record!=checksum(archive,digest(archive)):
            raise RuntimeError('retiring archive checksum mismatch; retention paused')
    if pending:sync(base)  # An interrupted rename may not yet be durable.
    for archive,marker,_ in pending:
        archive.unlink(missing_ok=True)
        sync(base)  # The archive must be durably gone before dropping its marker.
        marker.unlink()
        sync(base)

def retire(archive):
    # Move the already verified checksum into a durable retirement record.
    # The exclusive update lock covers both this transition and its replay.
    check=archive.with_suffix('.sha256')
    marker=archive.with_suffix('.retiring')
    if os.path.lexists(marker):
        raise RuntimeError('retirement marker already exists')
    check.rename(marker)
    sync(base)
    archive.unlink()
    sync(base)
    marker.unlink()
    sync(base)

def cold_paths():
    retiring={archive.name for archive,_,_ in retirement_paths()}
    files={p.name:p for p in base.iterdir()
           if p.name.endswith(('.tar.gz','.tar.sha256'))}
    archives=[]
    for name,path in files.items():
        if name.endswith('.tar.gz'):
            if name in retiring:continue
            if not re.fullmatch(ARCHIVE_NAME,name):
                raise RuntimeError('unexpected archive name; retention paused')
            archives.append(path)
        elif name.removesuffix('.sha256')+'.gz' not in files:
            raise RuntimeError('cold archive missing for checksum; retention paused')
    return archives

def verify():
    copies=[]
    for f in cold_paths():
        check=f.with_suffix('.sha256')
        if read_small(check,256,'invalid cold archive checksum; retention paused')!=checksum(f,digest(f)):
            raise RuntimeError('archive checksum mismatch; retention paused: '+f.name)
        copies.append(f)
    if not copies:raise RuntimeError('no cold copies')
    return sorted(copies,key=lambda f:f.stat().st_mtime_ns,reverse=True)

def update():
    cold_paths()  # An orphaned checksum is evidence, not permission to recreate it.
    latest=max((p for p in src.iterdir() if re.fullmatch('[a-f0-9]{24}',p.name)),
               key=lambda p:p.lstat().st_mtime_ns,default=None)
    if latest is None:raise RuntimeError('no safe snapshot to archive')
    side=latest.with_suffix('.json')
    with open_regular(latest) as source:
        info=os.fstat(source.fileno())
        size=info.st_size
        if not 0<=time.time()-info.st_mtime<=26*3600:raise RuntimeError('snapshot stale or future dated')
        meta=json.loads(read_small(side,4095,'invalid snapshot metadata'))
        if not size or meta.get('id')!=latest.name or meta.get('size')!=size:raise RuntimeError('snapshot metadata mismatch')
        sha=hashlib.file_digest(source,'sha256').hexdigest()
        if sha!=meta.get('sha256'):raise RuntimeError('source checksum mismatch')
        name=base/(time.strftime('%Y%m%d')+'-'+latest.name+'.tar.gz')
        if not name.exists():
            if size+2*1024**3>shutil.disk_usage(base).free:raise RuntimeError('space reserve')
            source.seek(0)
            publish(name,source,sha)
        elif digest(name)!=sha:raise RuntimeError('archive damaged; retention paused')
    check=name.with_suffix('.sha256')
    if not check.exists():publish(check,checksum(name,sha))
    # Validate even older copies before retiring any; never silently repair a
    # stale digest from unverified cold data.
    copies=verify()
    finish_retirements()
    for f in copies[7:]:
        if f!=name:retire(f)

def run_update():
    # Retry only transient OS failures. Do not retry bad hashes, ENOSPC, or EACCES.
    delays=iter((5,15))
    for attempt in range(3):
        try:
            return update()
        except OSError as err:
            if err.errno not in (errno.EAGAIN,errno.EBUSY,errno.ESTALE,errno.EINTR) or attempt==2:
                raise
            delay=next(delays)
            print(f'cold backup transient storage error ({err.errno}); retry in {delay}s',file=sys.stderr,flush=True)
            time.sleep(delay)

def main():
    os.umask(0o077)
    if sys.argv[1:]==['--verify']:
        with (base/'lock').open('rb') as lock:
            fcntl.flock(lock,fcntl.LOCK_SH)
            print('verified cold copies:',len(verify()))
        return
    if sys.argv[1:]:raise SystemExit('usage: vault.py [--verify]')
    with (base/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        run_update()
if __name__=='__main__':main()
