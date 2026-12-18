"""Validate a narrow static-site file edit. Not exposed to a network endpoint."""
import base64
import hashlib
import json
import os
import re
import stat
from contextlib import ExitStack, contextmanager

_EXT = {'.html', '.css', '.txt'}
_PART = re.compile(r'[A-Za-z0-9_-][A-Za-z0-9_.-]{0,62}\Z')
_HASH = re.compile(r'[a-f0-9]{64}\Z')
_REV = re.compile(r'[a-f0-9]{24}\Z')
MAX_EDIT = 32 * 1024

def prepare(data, *, bound_name, bound_release):
    if type(data) is not dict or set(data) != {'path','text','expected_sha256'}:
        raise ValueError('unexpected fields')
    path, text, sha = (data[k] for k in ('path','text','expected_sha256'))
    if not (type(path) is str and type(text) is str and type(sha) is str):
        raise ValueError('invalid types')
    if len(path) > 192 or not all(_PART.fullmatch(p) for p in path.split('/')):
        raise ValueError('invalid relative path')
    ext = '.'+path.rsplit('.',1)[-1].lower() if '.' in path.rsplit('/',1)[-1] else ''
    if ext not in _EXT or '\x00' in text or (sha != '' and not _HASH.fullmatch(sha)):
        raise ValueError('invalid edit')
    if not _REV.fullmatch(bound_release):
        raise ValueError('invalid bound release')
    raw=text.encode('utf-8')
    if len(raw)>MAX_EDIT:
        raise ValueError('edit exceeds size limit')
    canonical=json.dumps({'name':bound_name,'release':bound_release,'path':path,'expected_sha256':sha,'text':text},
        ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf-8')
    return {'name':bound_name,'release':bound_release,'path':path,'replace':bool(sha),
        'content':base64.b64encode(raw).decode('ascii'),'expected_sha256':sha,
        'intent_sha256':hashlib.sha256(canonical).hexdigest()}

@contextmanager
def _release_text(root, path, *, absent_ok=False):
    parts=path.split('/')
    if not all(_PART.fullmatch(part) for part in parts):raise ValueError('invalid relative path')
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
    with ExitStack() as cleanup:
        folder=os.open(root,flags|os.O_DIRECTORY)
        cleanup.callback(os.close,folder)
        for part in parts[:-1]:
            folder=os.open(part,flags|os.O_DIRECTORY,dir_fd=folder)
            cleanup.callback(os.close,folder)
        try:fd=os.open(parts[-1],flags,dir_fd=folder)
        except FileNotFoundError:
            if not absent_ok:raise
            yield None
            return
        cleanup.callback(os.close,fd)
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size>MAX_EDIT:
            raise ValueError('invalid existing file')
        with os.fdopen(fd,'rb',closefd=False) as f:
            yield f

def check_prior(root, prepared):
    """Call only under authoritative site release lock, before versioned dispatch."""
    sha=prepared['expected_sha256']
    with _release_text(root,prepared['path'],absent_ok=True) as f:
        if f is None:
            if sha:raise ValueError('file disappeared')
            return
        if not sha:raise ValueError('file already exists')
        raw=f.read(MAX_EDIT+1)
    if len(raw)>MAX_EDIT or hashlib.sha256(raw).hexdigest()!=sha:
        raise ValueError('file changed since preview')

def authoritative_guard(state_path, *, expected_id, expected_key, expected_ref, policy, inspect=False, op="site.file.write"):
    """Hold through the live switch. Go serializes all authoritative saves here."""
    import contextlib,fcntl,os,stat,time
    @contextlib.contextmanager
    def take():
        fd=os.open(str(state_path)+'.file-lease',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        try:
            st=os.fstat(fd)
            if st.st_uid!=os.geteuid() or not stat.S_ISREG(st.st_mode) or st.st_mode&0o077 or st.st_nlink!=1:
                raise PermissionError('invalid grant lease')
            fcntl.flock(fd,fcntl.LOCK_EX)
            statefd=os.open(state_path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(statefd,'rb') as f:
                st=os.fstat(f.fileno())
                if st.st_uid!=os.geteuid() or not stat.S_ISREG(st.st_mode) or st.st_mode&0o077 or st.st_size>65536:
                    raise PermissionError('invalid grant state')
                d=json.loads(f.read(65537))
            a=d.get('Policy') or {}
            task=d.get('Task') or {}
            if (d.get('ID')!=expected_id or d.get('Key')!=expected_key or d.get('Revoked')!=0 or d.get('Deleted',0)!=0
                or a!=policy or type(a.get('expires')) is not int or a['expires']<=int(time.time())
                or a.get('mode')!='custom' or op not in a.get('grants',[])
                or not inspect and (task.get('ref')!=expected_ref or task.get('state')!='running'
                    or task.get('action')!=op or task.get('name')!=a.get('name'))):
                raise PermissionError('grant no longer permits this commit')
            # Per-slot lease first, global controls second. Go owner-toggle only
            # holds the global lease and never saves a slot while holding it.
            controls=state_path.parent/'static-controls.json'
            gfd=os.open(str(controls)+'.file-lease',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
            try:
                st=os.fstat(gfd)
                if st.st_uid!=os.geteuid() or not stat.S_ISREG(st.st_mode) or st.st_mode&0o077 or st.st_nlink!=1:
                    raise PermissionError('invalid static controls lease')
                fcntl.flock(gfd,fcntl.LOCK_EX)
                cfd=os.open(controls,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                with os.fdopen(cfd,'rb') as f:
                    st=os.fstat(f.fileno())
                    if st.st_uid!=os.geteuid() or not stat.S_ISREG(st.st_mode) or st.st_mode&0o077 or st.st_nlink!=1 or st.st_size>400:
                        raise PermissionError('invalid static controls state')
                    current=json.loads(f.read(401))
                gen=policy.get('staticGeneration')
                if (type(current) is not dict or set(current)!={'Enabled','Generation'} or current['Enabled'] is not True
                    or type(gen) is not str or not _HASH.fullmatch(gen) or current['Generation']!=gen
                    or a['expires']<=int(time.time())):
                    raise PermissionError('static controls no longer permit this grant')
                yield
            finally:
                os.close(gfd)
        finally:
            os.close(fd)
    return take

def inspect_public_file(root, path, *, bound_name, bound_release):
    # Inspect only that one exact file in the authorized published revision.
    # Hidden paths and non-text types are rejected by the same write checker.
    item=prepare(dict(path=path,text='',expected_sha256=''),bound_name=bound_name,bound_release=bound_release)
    with _release_text(root,item['path']) as f:
        raw=f.read(MAX_EDIT+1)
    if len(raw)>MAX_EDIT or bytes((0,)) in raw:raise ValueError('published text exceeds permitted size or type')
    return dict(release=bound_release,path=item['path'],sha256=hashlib.sha256(raw).hexdigest(),text=raw.decode('utf-8'))


def list_public_files(root, *, bound_release):
    import os,stat
    max_depth,max_files,max_scan,max_hashed=4,48,512,1024*1024
    if not _REV.fullmatch(bound_release) or not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError('invalid active release')
    examined,hashed=0,0
    results=[]
    truncated=False
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
    def walk(folder,parts,depth):
        nonlocal examined,hashed,truncated
        entries=[]
        with os.scandir(folder) as stream:
            for e in stream:
                if examined>=max_scan:
                    truncated=True
                    break
                examined+=1
                if _PART.fullmatch(e.name) and not e.is_symlink():
                    entries.append(e)
        for e in sorted(entries,key=lambda x:x.name):
            if len(results)>=max_files or hashed>=max_hashed:
                truncated=True
                return
            relative='/'.join((*parts,e.name))
            if len(relative)>192:continue
            if e.is_dir(follow_symlinks=False):
                if depth>=max_depth:
                    truncated=True
                    continue
                try:child=os.open(e.name,flags|os.O_DIRECTORY,dir_fd=folder)
                except OSError:continue
                try:walk(child,(*parts,e.name),depth+1)
                finally:os.close(child)
                continue
            if '.'+e.name.rsplit('.',1)[-1].lower() not in _EXT or not e.is_file(follow_symlinks=False):continue
            if e.stat(follow_symlinks=False).st_size>MAX_EDIT:continue
            try:file=os.open(e.name,flags,dir_fd=folder)
            except OSError:continue
            with os.fdopen(file,'rb') as handle:
                st=os.fstat(handle.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_size>MAX_EDIT:continue
                if hashed+st.st_size>max_hashed:
                    truncated=True
                    return
                raw=handle.read(st.st_size)
            hashed+=len(raw)
            if len(raw)!=st.st_size or bytes((0,)) in raw:continue
            try:raw.decode('utf-8')
            except UnicodeError:continue
            results.append(dict(path=relative,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()))
    fd=os.open(root,flags|os.O_DIRECTORY)
    try:walk(fd,(),0)
    finally:os.close(fd)
    return dict(release=bound_release,files=results,truncated=truncated)


def prepare_organize(body, *, bound_name, bound_release):
    if type(body) is not dict:raise ValueError('invalid file operation')
    action=body.get('action')
    if action not in ('move','remove') or set(body)!=( {'action','path','expected_sha256','target'} if action=='move' else {'action','path','expected_sha256'}):
        raise ValueError('invalid file operation')
    source=prepare({'path':body['path'],'text':'','expected_sha256':body['expected_sha256']},
                   bound_name=bound_name,bound_release=bound_release)
    if not source['expected_sha256'] or source['path'].lower()=='index.html':
        raise ValueError('prior hash is required and the site landing file is protected')
    if action=='move':
        target=prepare({'path':body['target'],'text':'','expected_sha256':''},
                       bound_name=bound_name,bound_release=bound_release)
        from pathlib import PurePosixPath
        if (target['path'].casefold()==source['path'].casefold() or target['path'].lower()=='index.html'
            or PurePosixPath(target['path']).suffix.lower()!=PurePosixPath(source['path']).suffix.lower()):
            raise ValueError('move must keep the type and cannot replace the landing file')
        source['target']=target['path']
    return action,source
