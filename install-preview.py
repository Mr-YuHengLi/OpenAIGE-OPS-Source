#!/usr/bin/env python3
"""Install the isolated, local-only OpenAIGE OPS preview; no host provisioning."""
import argparse, fcntl, getpass, hashlib, http.client, os, platform, re, runpy, select, stat, subprocess, sys, tempfile, time
from contextlib import closing
from pathlib import Path
SHA='c717f77d15e01dea99e3a645f64a2352d6552d13c50acf575f79c48126cf1019'
BINARY='open-aige-ops'
RELEASE='v1.0.1'
def require(ok, reason):
    if not ok: raise SystemExit(reason)
def secure(p):
    s=p.lstat()
    require(p.resolve()==p and stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and not s.st_mode&0o022,'unsafe installation directory')
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def guide(domain,ipv4,ipv6):
    if not domain:
        print('Local only. For remote access, forward the printed port through your existing SSH connection.')
        return
    policy=runpy.run_path(str(Path(__file__).resolve().with_name('domain_policy.py')))
    try:
        host=policy['configured_name'](domain)
        v4=policy['configured_ip'](ipv4,4)
        v6=policy['configured_ip'](ipv6,6)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    print(f'Suggested hostname: {host}\nDNS A: {host} -> {v4 or "<your server public IPv4>"}')
    if v6:print(f'DNS AAAA: {host} -> {v6} (only if this address is assigned and reachable)')
    print('No DNS or firewall changes. Public setup is unavailable in this preview; validate DNS and trusted HTTPS before any future public setup.')
def read_startup(pipe, timeout=12):
    # Do not let a partial line block after select says a pipe is readable.
    end=time.monotonic()+timeout
    line=bytearray()
    while len(line)<256:
        left=end-time.monotonic()
        if left<=0 or not select.select([pipe],[],[],left)[0]:
            raise SystemExit('preview startup timed out')
        chunk=os.read(pipe.fileno(),256-len(line))
        if not chunk:
            raise SystemExit('preview exited before reporting its loopback address')
        line+=chunk
        if b'\n' in line:
            m=re.fullmatch(rb'OPS http://(ops-[a-f0-9]{32}\.admin\.localhost):([0-9]{1,5})',bytes(line).split(b'\n',1)[0])
            if not m or not 1<=int(m.group(2))<=65535:
                raise SystemExit('invalid preview loopback address')
            return m.group(1).decode('ascii'),int(m.group(2))
    raise SystemExit('preview startup record too long')

def proc(binary,state,role=None,secret=None):
    env={'PATH':'/usr/bin:/bin','HOME':str(Path.home()),'LANG':'C.UTF-8'}
    args=[str(binary),'-state',str(state)]
    if role is not None:
        try:
            subprocess.run(args+['-initialize','-owner',role],input=secret+'\n',text=True,check=True,timeout=24,env=env)
        except subprocess.TimeoutExpired:
            raise SystemExit('owner initialization timed out') from None
        except subprocess.CalledProcessError as exc:
            raise SystemExit(f'owner initialization failed (exit {exc.returncode})') from None
        return
    with subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env) as child:
        try:
            host,port=read_startup(child.stdout)
            with closing(http.client.HTTPConnection('127.0.0.1',port,timeout=4)) as c:
                try:
                    c.request('GET','/',headers={'Host':f'{host}:{port}'})
                    with c.getresponse() as res:
                        require(res.status==200,f'preview health check returned HTTP {res.status}')
                except (OSError,http.client.HTTPException):
                    raise SystemExit('preview health connection failed') from None
        finally:
            if child.poll() is None:
                child.terminate()
                try:child.wait(timeout=5)
                except subprocess.TimeoutExpired:child.kill();child.wait()
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--version',action='version',version=f'OpenAIGE OPS {RELEASE}')
    parser.add_argument('--owner',default='open')
    parser.add_argument('--domain')
    parser.add_argument('--public-ipv4')
    parser.add_argument('--public-ipv6')
    parser.add_argument('--password-stdin',action='store_true')
    parser.add_argument('--start',action='store_true',help='start in foreground after health check')
    opt=parser.parse_args()
    require(os.getuid()==os.geteuid() and os.getuid()!=0,'run as an ordinary user, not sudo/root')
    conf=platform.freedesktop_os_release()
    require((conf.get('ID'),conf.get('VERSION_ID'),platform.machine())==('ubuntu','24.04','x86_64'),'requires Ubuntu 24.04 amd64')
    require(opt.domain or not (opt.public_ipv4 or opt.public_ipv6),'public address guidance requires a domain')
    guide(opt.domain,opt.public_ipv4,opt.public_ipv6)
    src=Path(__file__).resolve().with_name(BINARY)
    require(not src.is_symlink() and src.is_file() and sha(src)==SHA,'release binary checksum mismatch')
    os.umask(0o077)
    h=Path.home()
    secure(h)
    for base in (h/'.local',h/'.local/share',h/'.local/share/openaige-ops-preview'):
        base.mkdir(exist_ok=True,mode=0o700)
        secure(base)
    require(stat.S_IMODE(base.stat().st_mode)==0o700,'preview directory must be private (0700)')
    flags=os.O_RDWR|os.O_CREAT|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK
    with os.fdopen(os.open(base/'.install.lock',flags,0o600),'r+b') as lock:
        st=os.fstat(lock.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o600,'unsafe lock')
        fcntl.flock(lock,fcntl.LOCK_EX)
        instance=base/'instance'; binary=instance/BINARY; state=instance/'state'
        if os.path.lexists(instance):
            secure(instance)
            require(not binary.is_symlink() and binary.is_file() and sha(binary)==SHA,'different release present; old files kept unchanged')
            secure(state)
        else:
            with tempfile.TemporaryDirectory(prefix='.stage-',dir=base) as d:
                d=Path(d)/'instance'; d.mkdir(mode=0o700); scratch=d/BINARY
                with scratch.open('xb') as f:
                    data=src.read_bytes()
                    require(hashlib.sha256(data).hexdigest()==SHA,'release changed during staging')
                    f.write(data);f.flush();os.fsync(f.fileno())
                scratch.chmod(0o700)
                if opt.password_stdin:
                    password=sys.stdin.readline(514)
                    require(password.endswith('\n'),'provide one password line on stdin')
                    password=password.rstrip('\r\n')
                else:
                    require(sys.stdin.isatty(),'run interactively; use --password-stdin only for secure automation')
                    password=getpass.getpass('New local owner password (at least 14 bytes): ')
                    require(password==getpass.getpass('Repeat password: '),'passwords differ')
                require(14<=len(password.encode())<=512,'invalid password length')
                proc(scratch,d/'state',opt.owner,password);del password
                proc(scratch,d/'state')
                fd=os.open(d,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try:os.fsync(fd)
                finally:os.close(fd)
                os.rename(d,instance)
                fd=os.open(base,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try:os.fsync(fd)
                finally:os.close(fd)
    print('Local-only preview is installed. Start with:',flush=True)
    import shlex
    print('  '+shlex.join([str(binary),'-state',str(state)]),flush=True)
    if opt.start:
        os.execve(binary,[str(binary),'-state',str(state)],{'PATH':'/usr/bin:/bin','HOME':str(h),'LANG':'C.UTF-8'})
if __name__=='__main__':main()
