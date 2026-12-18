#!/usr/bin/env python3
"""OpenAIGE OPS managed native loopback installer; layout version 1.

Requires a trusted, independently obtained SHA-256 for the complete package and
operator-supplied TLS inputs. It does not provision Internet ingress, DNS, ACME,
an SSH broker or a signing authority. It refuses sites owned by another install.
"""
import argparse, contextlib, ctypes, errno, fcntl, getpass, hashlib, hmac, http.client, io, json
import os, platform, pwd, grp, re, secrets, shutil, socket, ssl, stat, subprocess, sys, tempfile, time, zipfile
from pathlib import Path

VERSION='1.1.6'
SCOPE='native-linux-amd64-loopback'
FORMAT=1
HASH=re.compile(r'[a-f0-9]{64}\Z')
LABEL=r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
DOMAIN=re.compile(rf'{LABEL}(?:\.{LABEL})+\Z')
WORKERS={'deployment.py','ops.py','certs.py','health.py','auditlog.py','jobplan.py',
         'site_edit_intent.py','vault.py','engines.py','runner.py'}
FILES=WORKERS|{'native-panel'}
PACKAGE_MAX=40<<20
FILE_MAX=32<<20
PANEL='oa-native-local-panel'
SITES='oa-native-local-sites'
PG='oa-native-local-panel'
SG='oa-native-local-sites'
WG='oa-native-local-web'
APP=Path('/opt/oa-ops')
RELEASES=APP/'releases'
APPROVED=APP/'approved-releases'
VERIFIED_PACKAGE_IDENTITIES={'115a6dbc7c8b87253cb13ef4177ca034a0f8247585a5d2411e84811672b0c4b5': ('1.1.5', 'e317185df0baabc0873e07a6cc30dbdd4c5127ed'), '6d42d7f144e5ed22c17d672f059340b518093acd627bf222cbf06d68870f9800': ('1.1.6', '7e4926a03c8827936c4f79889b38958f185f9574')}
FIRST_QUALIFIED_DEPLOYMENT='115a6dbc7c8b87253cb13ef4177ca034a0f8247585a5d2411e84811672b0c4b5'
SECOND_QUALIFIED_DEPLOYMENT='6d42d7f144e5ed22c17d672f059340b518093acd627bf222cbf06d68870f9800'
CURRENT=APP/'current'
GATEWAY=APP/'gateway'
STATE=Path('/var/lib/oa-ops')
LOGIN=Path('/var/lib/oa-login')
TLS=Path('/var/lib/oa-tls')
ETC=Path('/etc/oa-ops')
ACTIVE=Path('/etc/oa-ops-native-ui')
RUN=Path('/run/oa-console')
SYSTEMD=Path('/etc/systemd/system')
LOCK=Path('/var/lib/.oa-native-local-install.lock')
RECORD=APP/'installation.json'
TRANSACTION=APP/'transaction.json'
AUDIT=APP/'installation-events.jsonl'
DEFERRED_AUDIT=APP/'deferred-commit-audit.json'
BOOT_RECOVERY_AUDIT=APP/'boot-recovery-audit.json'
INITIAL=Path('/var/lib/.oa-native-local-initial.json')
BOOT_GUARD=APP/'boot-guard.py'
PIN=ETC/'local-install-ca.pem'
POLICY=ETC/'issuance.json'
UNITS=[PANEL,SITES]
PORTS=(443,9443,9080)
ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8'}
O_FILE=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
class Refusal(Exception):pass
def require(x,m):
    if not x:raise Refusal(m)
def enc(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def lstat(p):return p.lstat() if os.path.lexists(p) else None
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:os.fsync(fd)
    finally:os.close(fd)
def rootpath(p):
    require(p.is_absolute() and p.resolve()==p, 'Noncanonical or symlink path')
    for q in p.parents:
        s=q.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
                f'Unsafe root-controlled parent of {p.name}')
def file(p,limit,root=False):
    if root:rootpath(p)
    with os.fdopen(os.open(p,O_FILE),'rb') as f:
        s=os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<=s.st_size<=limit and
                (not root or (s.st_uid==0 and not s.st_mode&0o022)),f'Unsafe file: {p.name}')
        b=f.read(limit+1)
        require(len(b)==s.st_size,f'File changed: {p.name}')
        return b
def write(p,data,mode=0o600,uid=0,gid=0):
    fd=os.open(p,os.O_EXCL|os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
    with os.fdopen(fd,'wb') as f:
        os.fchown(f.fileno(),uid,gid);os.fchmod(f.fileno(),mode)
        f.write(data);f.flush();os.fsync(f.fileno())
def atomic(p,data,mode=0o600,uid=0,gid=0):
    tmp=p.parent/('.new-'+secrets.token_hex(16))
    try:
        write(tmp,data,mode,uid,gid);os.replace(tmp,p);syncdir(p.parent)
    finally:tmp.unlink(missing_ok=True)
def record(path,obj):atomic(path,enc(obj)+b'\n')
def status_file(path):
    if not os.path.lexists(path):return None
    return json.loads(file(path,65536,True))
def rm_file(path):
    path.unlink(missing_ok=True);syncdir(path.parent)
def mkdir(p,mode=0o755,uid=0,gid=0):
    p.mkdir(mode=mode)
    os.chown(p,uid,gid);p.chmod(mode);syncdir(p.parent)
def run(cmd,*,allow=False,input=None,timeout=24):
    p=subprocess.run(cmd,input=input,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=ENV,timeout=timeout)
    if not allow:
        require(p.returncode==0,"Local command failed: %s (%s)"%(Path(cmd[0]).name,p.returncode))
    return p
def ctl(*args,allow=False):return run(['/usr/bin/systemctl',*args],allow=allow,timeout=28)
def current_id():
    for p in (APP,RELEASES):
        rootpath(p)
        s=p.lstat();require(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'Unsafe release root')
    require(CURRENT.is_symlink(),'Missing managed release pointer')
    match=re.fullmatch(r'releases/([a-f0-9]{64})',os.readlink(CURRENT))
    require(match is not None,'Unexpected release pointer')
    return match[1]
def link(p,digest):
    require(isinstance(digest,str) and HASH.fullmatch(digest),'Invalid release')
    require((RELEASES/digest).is_dir() and not (RELEASES/digest).is_symlink(),'Unknown release')
    tmp=APP/('.link-'+secrets.token_hex(16))
    try:tmp.symlink_to('releases/'+digest);os.replace(tmp,p);syncdir(APP)
    finally:tmp.unlink(missing_ok=True)
def managed_manifest(m):
    return (type(m) is dict and m.keys()=={'version','scope','source_commit','state_format','entries'} and
            m['scope']==SCOPE and type(m['state_format']) is int and m['state_format']==FORMAT and
            isinstance(m['version'],str) and re.fullmatch(r'1\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})',m['version']) and
            isinstance(m['source_commit'],str) and re.fullmatch(r'[a-f0-9]{40}',m['source_commit']) and
            type(m['entries']) is dict and m['entries'].keys()==FILES and
            all(isinstance(v,str) and HASH.fullmatch(v) for v in m['entries'].values()))

def supported_identity(digest,m):
    return (managed_manifest(m) and
            VERIFIED_PACKAGE_IDENTITIES.get(digest)==(m['version'],m['source_commit']))

def release_receipt_path(digest):
    require(HASH.fullmatch(digest) is not None,'Invalid approved release digest')
    rootpath(APPROVED)
    check=APPROVED.lstat()
    require(stat.S_ISDIR(check.st_mode) and (check.st_uid,check.st_gid,stat.S_IMODE(check.st_mode))==(0,0,0o700),
            'Missing or unsafe managed release approvals directory')
    return APPROVED/(digest+'.json')

def release_receipt(digest,m):
    return enc({'schema':1,'bundle_sha256':digest,'manifest_sha256':sha(enc(m)),
                'version':m['version'],'source_commit':m['source_commit'],'state_format':FORMAT})+b'\n'

def require_approved_release(digest,m):
    p=release_receipt_path(digest)
    b=file(p,4096,True)
    info=p.lstat()
    require((info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode))==(0,0,0o600) and
            hmac.compare_digest(b,release_receipt(digest,m)), 'Installed release lacks its exact admission receipt')

def amd64_elf(b):
    return (len(b)>=64 and b[:7]==b'\x7fELF\x02\x01\x01' and
            int.from_bytes(b[16:18],'little') in (2,3) and b[18:20]==b'\x3e\x00')

def unpack(path,wanted):
    require(HASH.fullmatch(wanted) is not None,'Provide the independently verified package SHA-256')
    raw=file(path,PACKAGE_MAX)
    require(sha(raw)==wanted,'Package SHA-256 verification failed')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        allitems=z.infolist()
        require(len(allitems)==len(FILES)+1 and set(q.filename for q in allitems)==FILES|{'manifest.json'},'Unknown/duplicate package paths')
        for x in allitems:
            require(not x.is_dir() and x.file_size<=(4096 if x.filename=='manifest.json' else FILE_MAX) and
                    not x.flag_bits&1,'Invalid archive member')
            require((x.external_attr>>16)&0o170000 in (0,stat.S_IFREG),'Package entries must be ordinary files')
        m=json.loads(z.read('manifest.json'))
        require(supported_identity(wanted,m),'Unsupported candidate release or native layout')
        require(sum(x.file_size for x in allitems)<=PACKAGE_MAX,'Combined payload exceeds its bounded limit')
        out={n:z.read(n) for n in FILES}
        require(amd64_elf(out['native-panel']) and sum(len(b) for b in out.values())<=PACKAGE_MAX,
                'Package is not a native Linux candidate')
        require(all(m['entries'][n]==sha(out[n]) for n in FILES),'A package member failed integrity verification')
        return wanted,m,out
def stage(package):
    digest,m,contents=package
    # Only a local package rehashed by unpack() is admitted. No network OTA.
    # Make the receipt durable before any executable can become the selected release.
    initial_file(release_receipt_path(digest),release_receipt(digest,m),0o600)
    ready=RELEASES/digest
    if not os.path.lexists(ready):
        with tempfile.TemporaryDirectory(prefix='.bundle-',dir=RELEASES) as d:
            p=Path(d)/'content';mkdir(p,0o755)
            for n,b in contents.items():write(p/n,b,0o755 if n=='native-panel' else 0o644)
            write(p/'manifest.json',enc(m),0o644);syncdir(p)
            os.rename(p,ready);syncdir(RELEASES)
    verify_installed(digest)
    # Re-establish parent durability also on an exact retry after interrupted fsync.
    syncdir(APPROVED);syncdir(RELEASES)
    return digest
def verify_installed(digest):
    require(isinstance(digest,str) and HASH.fullmatch(digest),'Invalid installed build id')
    q=RELEASES/digest;rootpath(q)
    require(q.is_dir(),'Release directory missing')
    m=status_file(q/'manifest.json')
    require(supported_identity(digest,m),'Installed release manifest mismatch')
    require_approved_release(digest,m)
    require(all(m['entries'][name]==sha(file(q/name,FILE_MAX,True)) for name in FILES),'Installed release integrity failure')
    return m
def passphrase(stdin):
    if stdin:
        s=sys.stdin.buffer.readline(514)
        require(s.endswith(b'\n'),'Missing newline-terminated password');s=s[:-1]
    else:
        require(sys.stdin.isatty(),'Use a terminal or protected stdin')
        try:
            s=getpass.getpass('Initial native owner password, 20 bytes minimum: ').encode('utf-8')
            confirm=getpass.getpass('Repeat password: ').encode('utf-8')
        except UnicodeError:
            raise Refusal('Password must be valid UTF-8') from None
        require(s==confirm,'Passwords differ')
    require(20<=len(s)<=512 and not any(x in s for x in (b'\n',b'\r',b'\0')),'Unsafe password length or characters')
    try:s.decode('utf-8','strict')
    except UnicodeError:raise Refusal('Password must be valid UTF-8') from None
    return s
def hostname(s):
    require(isinstance(s,str) and 1<=len(s)<=244 and DOMAIN.fullmatch(s) and not s.rsplit('.',1)[1].isdigit(),
            'A valid explicitly configured panel DNS name is required')
    return s
def cert_input(opt):
    h=hostname(opt.panel_host)
    sources=[Path(p) for p in (opt.cert,opt.key,opt.ca)]
    leaf,key,ca=[file(p,65536) for p in sources]
    require(stat.S_IMODE(sources[1].lstat().st_mode)&0o077==0,'TLS input key must be private (0600)')
    verify_tls_material(h,leaf,key,ca)
    return leaf.rstrip()+b'\n'+key.rstrip()+b'\n', ca
def verify_tls_material(h,leaf,key,ca):
    require(b'PRIVATE KEY' not in leaf and b'PRIVATE KEY' not in ca,'Key material may only be in key file')
    openssl='/usr/bin/openssl'
    with tempfile.TemporaryDirectory(prefix='oa-local-cert-') as d:
        p=Path(d);l,k,c=(p/x for x in ('leaf','key','ca'))
        for q,b in zip((l,k,c),(leaf,key,ca)):write(q,b)
        run([openssl,'x509','-in',str(l),'-noout','-checkend','3600'])
        run([openssl,'verify','-purpose','sslserver','-verify_hostname',h,'-CAfile',str(c),'-untrusted',str(l),str(l)])
        a=run([openssl,'x509','-in',str(l),'-noout','-pubkey']).stdout
        b=run([openssl,'pkey','-in',str(k),'-passin','pass:','-pubout']).stdout
        require(a==b,'TLS leaf/key did not match')
def checked_existing_tls(conf,opt):
    h=hostname(conf['host'])
    supplied=[getattr(opt,n) for n in ('cert','key','ca')]
    if any(v is not None for v in supplied):
        # Only an interrupted initial installation can replay its original
        # inputs; a managed attach/re-attach never rotates TLS.
        require(conf['stage']=='provisioned',
                'Existing installation reuses its TLS. Omit --cert, --key and --ca; this action does not replace them.')
        require(all(supplied),'Interrupted first setup requires all three original TLS inputs or none')
    live=TLS/'panel'/(h+'.pem')
    current=file(live,(128<<10)+2,True)
    ca=file(PIN,65536,True)
    s=live.lstat()
    require(stat.S_IMODE(s.st_mode)==0o640 and s.st_uid==0 and s.st_gid==pwd.getpwnam(PG).pw_uid,
            'Installed TLS permissions are not the expected root/panel-group settings')
    boundaries=list(re.finditer(br'(?m)^-----BEGIN (?:RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----\r?$',current))
    require(len(boundaries)==1 and boundaries[0].start()>0,
            'Installed TLS bundle has no unique private key boundary')
    pos=boundaries[0].start()
    leaf,key=current[:pos],current[pos:]
    verify_tls_material(h,leaf,key,ca)
    if any(supplied):
        same=argparse.Namespace(panel_host=h,cert=supplied[0],key=supplied[1],ca=supplied[2])
        pem,trust=cert_input(same)
        require(hmac.compare_digest(pem,current) and hmac.compare_digest(trust,ca),
                'Interrupted first setup must use exactly the already stored TLS inputs')
def preflight_existing_tls(conf,opt):
    try:
        checked_existing_tls(conf,opt)
    except (OSError,KeyError,Refusal,subprocess.SubprocessError) as e:
        details={
            'Installed TLS permissions are not the expected root/panel-group settings',
            'Installed TLS bundle has no unique private key boundary',
            'TLS leaf/key did not match',
            'Key material may only be in key file',
            'Noncanonical or symlink path',
        }
        original=str(e)
        # These explicit option failures already explain the safe next action.
        if isinstance(e,Refusal) and (original.startswith('Existing installation reuses its TLS.') or
                original.startswith('Interrupted first setup')):
            raise
        if isinstance(e,Refusal) and (original in details or re.fullmatch(r'Local command failed: openssl \(-?[0-9]+\)',original)):
            detail=original
        elif isinstance(e,subprocess.TimeoutExpired):
            detail='OpenSSL verification timed out'
        elif isinstance(e,OSError):
            detail='TLS file could not be opened or read ('+errno.errorcode.get(e.errno,'I/O')+')'
        elif isinstance(e,KeyError):
            detail='Installed panel account is missing'
        else:
            detail='TLS file or certificate validation failed'
        raise Refusal('Existing TLS preflight failed; this re-attach did not start or restart services and does not replace certificates: '+detail) from None
def unit(name):
    return SYSTEMD/(name+'.service')
def ns_args(ns):
    return ['/usr/bin/nsenter','--net='+ns] if ns else []
def lab_ns(marker):
    if not marker:return ''
    require(re.fullmatch(r'oa-native-install-lab-[a-f0-9]{10}',marker) is not None,'Invalid isolated lab marker')
    real=file(Path('/etc/oa-native-install-lab'),1024,True).decode('ascii').strip()
    require(real==marker and not Path('/mnt/c/Windows').exists(),'Lab flags must match the disposable distro precisely')
    path='/run/netns/oa-native-install-qa'
    require(Path(path).is_file(), 'No disposable lab network namespace')
    expected=os.stat(path)
    current=os.stat('/proc/self/ns/net')
    same=(current.st_dev,current.st_ino)==(expected.st_dev,expected.st_ino)
    # The actual native unit deliberately denies AF_NETLINK. When it is
    # already inside this namespace, prove loopback without opening a socket.
    ni=Path('/proc/net/dev').read_bytes() if same else run([*ns_args(path),'/usr/bin/cat','/proc/net/dev']).stdout
    interfaces={line.split(b':',1)[0].strip() for line in ni.splitlines() if b':' in line}
    require(interfaces=={b'lo'},'Lab network is not fully isolated')
    return path
def port_preflight(ns):
    code="import socket; h=[]\nfor p in (443,9443,9080):\n s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n try:s.bind(('127.0.0.1',p));s.listen(1);h.append(s)\n except OSError:raise SystemExit('occupied:'+str(p))\n"
    p=run([*ns_args(ns),'/usr/bin/python3','-I','-B','-c',code],allow=True)
    require(p.returncode==0,'Required loopback port is occupied; no installation changes were made')
def service_config(conf):
    h=hostname(conf['host'])
    ns=conf['netns']
    isolated=('Requires=oa-native-test-network.service\nAfter=oa-native-test-network.service\n' if ns else '')
    nsi=('NetworkNamespacePath='+ns+'\n' if ns else '')
    options="""PrivateTmp=true
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
NoNewPrivileges=true
LockPersonality=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET
IPAddressDeny=any
IPAddressAllow=localhost
Restart=no
"""
    common='[Install]\nWantedBy=multi-user.target\n'
    panel=f"""[Unit]
Description=OpenAIGE OPS native localhost-only panel
{isolated}
[Service]
Type=exec
{nsi}UMask=0027
Environment=OPS_PANEL_HOST={h}
RuntimeDirectory=oa-console
RuntimeDirectoryMode=0700
ReadWritePaths=/var/lib/oa-login /var/lib/oa-ops/data /var/lib/oa-ops/web /run/oa-console /opt/oa-ops /var/lib/.oa-native-local-install.lock
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_SETPCAP CAP_CHOWN CAP_DAC_OVERRIDE
# systemd sets RuntimeDirectory ownership again for each Exec command. Hand
# the directory to the panel UID in the same command chain as the socket.
ExecStart=/bin/sh -eu -c '/usr/bin/python3 -I -B /opt/oa-ops/boot-guard.py boot-check; /usr/bin/install -d -o {PG} -g {PG} -m 0700 /run/oa-console; exec /usr/bin/systemd-socket-activate --listen=127.0.0.1:443 --setenv=OPS_PANEL_HOST={h} /usr/bin/setpriv --reuid={PG} --regid={PG} --init-groups --no-new-privs --inh-caps=-all --ambient-caps=-all --bounding-set=-all /opt/oa-ops/current/native-panel panel'
{options}{common}"""
    sites=f"""[Unit]
Description=OpenAIGE OPS native localhost-only sites gateway
{isolated}
[Service]
Type=exec
{nsi}UMask=0027
User={SG}
Group={SG}
SupplementaryGroups={WG}
Environment=OPS_PANEL_HOST={h}
CapabilityBoundingSet=
InaccessiblePaths=-/var/lib/oa-login -/var/lib/oa-ops/data -/var/lib/oa-ca -/run/oa-console
ExecStart=/opt/oa-ops/gateway/native-panel sites-local
{options}{common}"""
    return {PANEL:panel.encode(),SITES:sites.encode()}
def accounts_exist(name,lookup):
    try:lookup(name);return True
    except KeyError:return False
def pristine(ns):
    for p in (APP,STATE,LOGIN,TLS,ETC,ACTIVE,RUN,*map(unit,UNITS)):
        require(not os.path.lexists(p),f'Existing host layout: {p.name}; refusing to adopt or overwrite')
    for g in (WG,PG,SG):
        require(not accounts_exist(g,grp.getgrnam) and not accounts_exist(g,pwd.getpwnam),
                f'Existing dedicated account/group: {g}')
    for n in UNITS:
        out=ctl('show','-p','LoadState','--value',n+'.service',allow=True).stdout.strip()
        require(out in (b'',b'not-found'),'A service already uses this name')
    port_preflight(ns)
def prepare_ids():
    used={x.pw_uid for x in pwd.getpwall()}|{x.gr_gid for x in grp.getgrall()}
    choices=[x for x in range(700,950) if x not in used]
    require(len(choices)>=3,'No safe dedicated system IDs available')
    return dict(zip((PG,SG,WG),choices[:3]))
def stage_record(conf,package,pem,ca):
    return {'conf':conf,'build':package[0],'pem_sha256':sha(pem),'ca_sha256':sha(ca),
            'guard_sha256':sha(file(Path(__file__).resolve(),256<<10)),
            'ids':prepare_ids(),'token':secrets.token_hex(16)}
def same_initial(j,conf,package,pem,ca):
    require(type(j) is dict and j.keys()=={'conf','build','pem_sha256','ca_sha256','guard_sha256','ids','token'} and
            j['conf']==conf and j['build']==package[0] and j['pem_sha256']==sha(pem) and j['ca_sha256']==sha(ca) and
            j['guard_sha256']==sha(file(Path(__file__).resolve(),256<<10)) and
            isinstance(j['token'],str) and re.fullmatch(r'[a-f0-9]{32}',j['token']) and
            type(j['ids']) is dict and set(j['ids'])=={PG,SG,WG} and
            len(set(j['ids'].values()))==3 and all(type(x) is int and 700<=x<950 for x in j['ids'].values()),
            'Interrupted first install must use its same explicit settings, package and TLS inputs')
def group_members(g):
    return set(g.gr_mem)
def ids_layout(j):
    ids=j['ids']; comment='OpenAIGE Native '+j['token']
    for n,v in ids.items():
        if not accounts_exist(n,grp.getgrnam):
            require(not any(g.gr_gid==v for g in grp.getgrall()),f'Reserved group ID is no longer available: {n}')
            run(['/usr/sbin/groupadd','--system','--gid',str(v),n])
        group=grp.getgrnam(n)
        require(group.gr_gid==v and group_members(group)<=({PG,SG} if n==WG else set()),
                f'Dedicated group no longer matches the initial journal: {n}')
        require(all(u.pw_gid!=v or u.pw_name==n for u in pwd.getpwall()),
                f'Another account uses a reserved primary group: {n}')
    for n in (PG,SG):
        if not accounts_exist(n,pwd.getpwnam):
            require(not any(u.pw_uid==ids[n] for u in pwd.getpwall()),f'Reserved user ID is no longer available: {n}')
            run(['/usr/sbin/useradd','--system','--uid',str(ids[n]),'--gid',n,'--groups',WG,
                 '--home-dir','/nonexistent','--no-create-home','--shell','/usr/sbin/nologin','--comment',comment,n])
        u=pwd.getpwnam(n)
        require((u.pw_uid,u.pw_gid,u.pw_dir,u.pw_shell,u.pw_gecos)==
                (ids[n],ids[n],'/nonexistent','/usr/sbin/nologin',comment) and
                {g.gr_name for g in grp.getgrall() if n in g.gr_mem}=={WG},
                f'Dedicated account no longer matches the initial journal: {n}')
    return ids[PG],ids[WG]
def expected_dir(p,mode=0o755,uid=0,gid=0):
    require(p.parent.resolve()==p.parent,'Unexpected directory ancestor')
    if not os.path.lexists(p):p.mkdir(mode=0o700)
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        st=os.fstat(fd)
        current=(st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))
        if current!=(uid,gid,mode):
            # mkdir may have been interrupted before chmod/chown. Accept
            # only an empty directory still showing our exact staging modes.
            require(not os.listdir(fd) and st.st_uid in (0,uid) and st.st_gid in (0,gid)
                    and stat.S_IMODE(st.st_mode)==0o700,'Unexpected owned directory at '+p.name)
            os.fchown(fd,uid,gid);os.fchmod(fd,mode)
        os.fsync(fd)
    finally:os.close(fd)
    syncdir(p.parent)
def rename_noreplace(src,dst):
    lib=ctypes.CDLL(None,use_errno=True)
    try:call=lib.renameat2
    except AttributeError:raise Refusal('This host lacks no-clobber atomic rename support') from None
    call.argtypes=(ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint)
    call.restype=ctypes.c_int
    if call(-100,os.fsencode(src),-100,os.fsencode(dst),1)!=0:
        code=ctypes.get_errno()
        if code==errno.EEXIST:raise FileExistsError(code,os.strerror(code))
        raise OSError(code,os.strerror(code))
def initial_file(p,data,mode=0o600,uid=0,gid=0):
    def check():
        old=file(p,len(data))
        s=p.lstat()
        require(old==data and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(uid,gid,mode),
                'Refusing to overwrite mismatched initial file '+p.name)
    if os.path.lexists(p):check();return
    tmp=p.parent/('.initial-'+secrets.token_hex(16))
    try:
        write(tmp,data,mode,uid,gid)
        try:rename_noreplace(tmp,p)
        except FileExistsError:check()
        syncdir(p.parent)
    finally:
        tmp.unlink(missing_ok=True)
        syncdir(p.parent)
def initial_pointer(p,build):
    if os.path.lexists(p):
        require(p.is_symlink() and os.readlink(p)=='releases/'+build,'Unexpected existing initial release pointer')
    else:link(p,build)
def fix_boot_guard_pending(conf):
    j=status_file(INITIAL)
    if j is None:return
    core={n:conf[n] for n in ('scope','format','host','netns','marker')}
    require(isinstance(j,dict) and j.get('conf')==core and j.get('build')==conf['current'],
            'Unrelated incomplete first-install record; refusing to clear it')
    rm_file(INITIAL)
def init_layout(conf,pem,ca,password,package,j):
    same_initial(j,conf,package,pem,ca)
    uid,wg=ids_layout(j)
    for d in (APP,RELEASES,STATE,TLS,ETC,ACTIVE):expected_dir(d)
    expected_dir(APPROVED,0o700)
    expected_dir(LOGIN,0o700,uid,uid)
    expected_dir(STATE/'data',0o700,uid,uid)
    expected_dir(STATE/'web',0o2750,uid,wg)
    expected_dir(TLS/'panel',0o750,0,uid)
    expected_dir(TLS/'sites',0o750)
    initial_file(BOOT_GUARD,file(Path(__file__).resolve(),256<<10),0o700)
    h=conf['host']
    initial_file(ETC/'activate-from',b'127.0.0.1\n',0o644)
    initial_file(ETC/'upstreams.json',b'{}\n',0o644)
    initial_file(PIN,ca,0o644)
    initial_file(POLICY,b'{"schema":1,"provider":"disabled","public_ipv4":"","acme_sha256":"","domains":{}}\n',0o644)
    initial_file(TLS/'panel'/(h+'.pem'),pem,0o640,0,uid)
    initial_file(ACTIVE/'active',b'openaige-ops-native-ui-v1\n',0o644)
    build=stage(package)
    initial_pointer(CURRENT,build)
    initial_pointer(GATEWAY,build)
    setpriv=['/usr/bin/setpriv','--reuid='+PG,'--regid='+PG,'--init-groups','--no-new-privs',
             '--inh-caps=-all','--ambient-caps=-all','--bounding-set=-all']
    auth=LOGIN/'account.json'
    if os.path.lexists(auth):
        a=json.loads(file(auth,1024))
        z=auth.lstat()
        require((z.st_uid,z.st_gid,stat.S_IMODE(z.st_mode))==(uid,uid,0o600) and type(a) is dict and
                a.keys()=={'User','Salt','Digest','First'} and a['User']=='open' and a['First'] is True and
                isinstance(a['Salt'],str) and re.fullmatch(r'[a-f0-9]{48}',a['Salt']) and
                isinstance(a['Digest'],str) and HASH.fullmatch(a['Digest']),
                'Existing first-owner record does not belong to initialized scope')
        resumed=hashlib.pbkdf2_hmac('sha256',password,bytes.fromhex(a['Salt']),600000,32).hex()
        require(hmac.compare_digest(resumed,a['Digest']),'Interrupted first install requires its original owner password')
    else:
        run([*setpriv,str(CURRENT/'native-panel'),'init-owner'],input=password+b'\n')
    run([*setpriv,'/usr/bin/env','OPS_PANEL_HOST='+h,'/usr/bin/python3','-I','-B',str(CURRENT/'ops.py'),'init'])
    conf.update(current=build,previous=None,gateway=build,stage='provisioned',guard_sha256=j['guard_sha256'])
    record(RECORD,conf);fix_boot_guard_pending(conf)
    enable(conf)
    conf['stage']='installed'
    record(RECORD,conf);audit('first-install',build)
def audit_destination(f):
    s=os.fstat(f.fileno())
    require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o077,'Unsafe audit destination')
def audit(event,build,*,receipt=None):
    if receipt is None:
        fd=os.open(AUDIT,os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        with os.fdopen(fd,'ab') as f:
            audit_destination(f)
            f.write(enc({'when':int(time.time()),'event':event,'build':build})+b'\n')
            f.flush();os.fsync(f.fileno())
        return
    if event=='boot-rolled-back-uncommitted':
        validate_boot_audit(receipt)
        require(build==receipt['restored'],'Invalid boot recovery audit receipt')
    else:
        validate_update(receipt)
        require(event==commit_event(receipt) and build==receipt['target'] and type(receipt.get('audit_when')) is int,
                'Invalid committed audit receipt')
    line=enc({'when':receipt['audit_when'],'event':event,'build':build,'receipt':receipt['audit_id']})+b'\n'
    fd=os.open(AUDIT,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,'r+b') as f:
        audit_destination(f)
        end=f.seek(0,os.SEEK_END)
        start=max(0,end-2*len(line)-1)
        f.seek(start);tail=f.read(end-start)
        require(len(tail)==end-start,'Audit file changed during commit finalization')
        # All writers of this root-owned log hold the installer lock.
        # The receipt is stable across retries, including after a partial append.
        boundary=tail[:-len(line)]
        recorded=tail.endswith(line) and (boundary.endswith(b'\n') or (not boundary and not start))
        if not recorded:
            fragment=tail.rsplit(b'\n',1)[-1]
            require((not fragment or b'\n' in tail or not start) and line.startswith(fragment),
                    'Audit tail does not match the pending upgrade receipt')
            f.seek(0,os.SEEK_END);f.write(line[len(fragment):])
        f.flush();os.fsync(f.fileno())
    syncdir(AUDIT.parent)
def mode(conf,kind):
    host=conf['host']
    code='''
import http.client,socket,ssl,sys
h,kind,capath=sys.argv[1:]
port=443 if kind=='panel' else 9080
with socket.create_connection(('127.0.0.1',port),timeout=0.65) as raw:
 if kind=='panel':
  context=ssl.create_default_context(cafile=capath)
  sock=context.wrap_socket(raw,server_hostname=h)
 else:sock=raw
 c=http.client.HTTPConnection('127.0.0.1',port,timeout=0.65)
 c.sock=sock
 c.request('GET','/',headers={'Host':h if kind=='panel' else 'unknown.check.invalid'})
 r=c.getresponse();b=r.read(24000)
 if not ((kind=='panel' and r.status==200 and b'native-control.js' in b) or (kind=='sites' and r.status==404)):
  raise SystemExit(3)
'''
    return run([*ns_args(conf['netns']),'/usr/bin/python3','-I','-B','-c',code,host,kind,str(PIN)],allow=True,timeout=4).returncode==0
def panel_worker_ready(conf):
    try:
        p=pwd.getpwnam(PG)
        pid=int(ctl('show','-p','MainPID','--value',PANEL+'.service').stdout)
        require(pid>1,'No active panel process')
        info={k.partition(':')[0]:k.partition(':')[2].strip() for k in Path(f'/proc/{pid}/status').read_text().splitlines() if ':' in k}
        live=current_id()
        directory=RELEASES/live
        actual=os.stat(f'/proc/{pid}/exe')
        target=(directory/'native-panel').stat()
        require((actual.st_dev,actual.st_ino)==(target.st_dev,target.st_ino),'Wrong loaded panel executable')
        require(set(int(x) for x in info['Uid'].split())=={p.pw_uid} and p.pw_uid>0 and
                info.get('NoNewPrivs')=='1' and all(int(info[z],16)==0 for z in ('CapEff','CapAmb','CapBnd')),
                'Panel process did not drop privileges')
        setpriv=['/usr/bin/setpriv','--reuid='+PG,'--regid='+PG,'--init-groups','--no-new-privs',
                 '--inh-caps=-all','--ambient-caps=-all','--bounding-set=-all']
        # Same exact installed worker, UID, panel host and network namespace as
        # the real panel. This fixed read-only probe is NOT an HTTP endpoint.
        result=run([*ns_args(conf['netns']),*setpriv,'/usr/bin/env','OPS_PANEL_HOST='+conf['host'],
                    '/usr/bin/python3','-I','-B',str(directory/'ops.py'),'api','overview'],
                   input=b'{"section":"sites"}\n',allow=True,timeout=8)
        if result.returncode!=0 or len(result.stdout)>1<<20:return False
        data=json.loads(result.stdout)
        return (type(data) is dict and isinstance(data.get('v'),str) and
                re.fullmatch(r'[a-f0-9]{24}',data['v']) is not None and
                type(data.get('sites')) is dict and type(data.get('certs')) is dict)
    except (OSError,TypeError,ValueError,KeyError,Refusal,subprocess.SubprocessError):
        return False
def wait_ready(conf,kind,seconds=10):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if mode(conf,kind):
            if kind=='panel' and not panel_worker_ready(conf):
                raise Refusal('Native HTTPS page opened, but the actual selected non-root worker could not read site overview')
            return
        time.sleep(.19)
    raise Refusal(kind+' did not pass its loopback health check')
def exact_units(conf,allow_missing=False):
    for name,data in service_config(conf).items():
        p=unit(name)
        if not os.path.lexists(p) and allow_missing:continue
        require(file(p,20000,True)==data,'System service changed externally; no takeover')
def enable(conf):
    rootpath(SYSTEMD)
    service_root=SYSTEMD.lstat()
    require(stat.S_ISDIR(service_root.st_mode) and service_root.st_uid==0 and
            not service_root.st_mode&0o022,'Unsafe system service directory')
    exact_units(conf,allow_missing=True)
    for n,b in service_config(conf).items():
        # Use the existing no-clobber, file-fsynced initial-file path. A short
        # write can affect only a disposable sibling, never a final unit.
        initial_file(unit(n),b,0o644)
    exact_units(conf)
    # Retrying with complete files from a previous failed directory sync must
    # establish durability before asking systemd to load or enable either.
    syncdir(SYSTEMD)
    ctl('daemon-reload')
    try:
        ctl('enable','--now',SITES+'.service')
        wait_ready(conf,'sites')
        ctl('enable','--now',PANEL+'.service')
        wait_ready(conf,'panel')
    except BaseException:
        # The installation record and initialized data stay intact; no
        # partially enabled service is left running after startup failure.
        exact_units(conf)
        for n in UNITS:ctl('disable','--now',n+'.service',allow=True)
        raise
def restart_panel(conf):
    ctl('reset-failed',PANEL+'.service',allow=True)
    ctl('start',PANEL+'.service')
    wait_ready(conf,'panel')
def active(name):
    return ctl('is-active','--quiet',name+'.service',allow=True).returncode==0
def load_conf():
    m=status_file(RECORD)
    require(type(m) is dict and m.keys()=={'scope','format','host','netns','marker','current','previous','gateway','stage','guard_sha256'} and
            m['scope']==SCOPE and m['format']==FORMAT,'Native installer does not own this state')
    hostname(m['host'])
    require(m['guard_sha256']==sha(file(BOOT_GUARD,256<<10,True)) and
            m['guard_sha256']==sha(file(Path(__file__).resolve(),256<<10)),
            'Use the exact installer guard owned by this installation; other layouts are not adopted')
    rootpath(APPROVED)
    a=APPROVED.lstat()
    require(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,0,0o700),
            'Missing managed-layout release approvals; refusing migration')
    require((m['marker']=='' and m['netns']=='') or
         (isinstance(m['marker'],str) and re.fullmatch(r'oa-native-install-lab-[a-f0-9]{10}',m['marker']) and
          m['netns']==lab_ns(m['marker'])),'Previously saved lab identity is not valid')
    require(m['stage'] in ('provisioned','installed','retained') and isinstance(m['current'],str) and HASH.fullmatch(m['current']) and
            isinstance(m['gateway'],str) and HASH.fullmatch(m['gateway']) and
            (m['previous'] is None or isinstance(m['previous'],str) and HASH.fullmatch(m['previous'])),'Invalid installation record')
    require(GATEWAY.is_symlink() and os.readlink(GATEWAY)=='releases/'+m['gateway'],'Gateway is not the recorded independent release')
    return m
def validate_update(t):
    require(type(t) is dict and set(t) in (
                {'old','target'}, {'old','target','audit_id','audit_when'},
                {'old','target','audit_id','audit_when','kind'}) and
            all(isinstance(t[k],str) and HASH.fullmatch(t[k]) for k in ('old','target')) and t['old']!=t['target'] and
            t.get('kind','upgrade') in ('upgrade','rollback') and
            ('audit_id' not in t or isinstance(t['audit_id'],str) and re.fullmatch('[a-f0-9]{32}',t['audit_id']) and
             (t['audit_when'] is None or type(t['audit_when']) is int and t['audit_when']>0)),
            'Invalid update journal')
    return t
def commit_event(t):
    return t.get('kind','upgrade')+'-committed'
def pending_commit(conf):
    t=status_file(TRANSACTION)
    return t is not None and validate_update(t)['target']==conf['current']
def unfinished_previous_recovery(conf):
    t=status_file(TRANSACTION)
    return t is not None and validate_update(t)['old']==conf['current']
def observe_panel_health(conf,panel_active):
    try:
        https=bool(panel_active and mode(conf,'panel'))
    except (OSError,Refusal,subprocess.SubprocessError):
        https=False
    try:
        ready=bool(https and panel_worker_ready(conf))
    except (OSError,Refusal,subprocess.SubprocessError):
        ready=False
    return https,ready
def audit_outstanding(conf):
    return (pending_commit(conf) or status_file(DEFERRED_AUDIT) is not None or
            status_file(BOOT_RECOVERY_AUDIT) is not None)
def validate_boot_audit(n):
    require(type(n) is dict and set(n)=={'restored','abandoned','audit_id','audit_when','update_id'} and
            all(isinstance(n[k],str) and HASH.fullmatch(n[k]) for k in ('restored','abandoned')) and
            n['restored']!=n['abandoned'] and type(n['audit_when']) is int and n['audit_when']>0 and
            isinstance(n['audit_id'],str) and re.fullmatch('[a-f0-9]{32}',n['audit_id']) and
            isinstance(n['update_id'],str) and re.fullmatch('(?:[a-f0-9]{32})?',n['update_id']),
            'Invalid pending boot recovery audit receipt')
    return n
def preserve_boot_audit(t):
    validate_update(t)
    n=status_file(BOOT_RECOVERY_AUDIT)
    if n is None:
        n={'restored':t['old'],'abandoned':t['target'],'audit_id':secrets.token_hex(16),
           'audit_when':int(time.time()),'update_id':t.get('audit_id','')}
        record(BOOT_RECOVERY_AUDIT,n)
    validate_boot_audit(n)
    require((n['restored'],n['abandoned'],n['update_id'])==(t['old'],t['target'],t.get('audit_id','')),
            'A different unfinished boot recovery audit is present')
    # Even a previously visible receipt may follow a directory fsync error.
    # Confirm durability before changing the selected panel release.
    syncdir(BOOT_RECOVERY_AUDIT.parent)
    return n
def flush_boot_audit():
    n=status_file(BOOT_RECOVERY_AUDIT)
    if n is None:return
    validate_boot_audit(n)
    require(current_id()==n['restored'],'Boot recovery audit is not yet at the restored release')
    audit('boot-rolled-back-uncommitted',n['restored'],receipt=n)
    rm_file(BOOT_RECOVERY_AUDIT)
def ready_audit_receipt(t):
    validate_update(t)
    require(type(t.get('audit_when')) is int and isinstance(t.get('audit_id'),str),
            'Authoritative commit has no complete audit receipt')
    return t
def ensure_receipt(t):
    if 'audit_id' not in t:  # legacy two-field committed journal
        t={**t,'audit_id':secrets.token_hex(16),'audit_when':int(time.time())}
        record(TRANSACTION,t)
    return ready_audit_receipt(t)
def flush_deferred_audit():
    d=status_file(DEFERRED_AUDIT)
    if d is None:return
    ready_audit_receipt(d)
    audit(commit_event(d),d['target'],receipt=d)
    rm_file(DEFERRED_AUDIT)
def defer_current_commit(conf):
    require(pending_commit(conf),'No current commit receipt to preserve before explicit rollback')
    t=ensure_receipt(status_file(TRANSACTION))
    require(current_id()==conf['current']==t['target'],'Committed upgrade pointer mismatch; refusing to defer')
    # Preserve the prior fact before reusing its main transaction slot.
    syncdir(RECORD.parent)
    d=status_file(DEFERRED_AUDIT)
    require(d is None or d==t,'A different committed receipt is still deferred; repair audit storage before an additional rollback')
    if d is None:record(DEFERRED_AUDIT,t)
def finish_commit(conf,t):
    require(current_id()==t['target']==conf['current'],'Committed upgrade pointer mismatch')
    try:
        # Recording a historical commit is independent of present panel health.
        syncdir(RECORD.parent)
        t=ensure_receipt(t)
        flush_deferred_audit()  # predecessor before successor; may repair a partial line
        flush_boot_audit()
        audit(commit_event(t),t['target'],receipt=t)
        rm_file(TRANSACTION)
    except (OSError,Refusal):
        # This is not a rollback. The durable journal allows later audit replay.
        pass
    return conf
def note_recovered(build):
    try:
        pending_boot=status_file(BOOT_RECOVERY_AUDIT) is not None
        flush_deferred_audit()
        flush_boot_audit()
        if not pending_boot:audit('recovered-previous',build)
    except (OSError,Refusal):
        # The recovery itself has already completed; audit availability is separate.
        pass
def recovery(conf):
    t=status_file(TRANSACTION)
    if t is None:
        require(current_id()==conf['current'],'Release pointer unexpectedly changed')
        with contextlib.suppress(OSError,Refusal):
            flush_deferred_audit()
            flush_boot_audit()
        return conf
    validate_update(t)
    require(conf['current'] in (t['old'],t['target']),'Interrupted upgrade is unrelated to this installation')
    if conf['current']==t['target']:
        require(current_id()==t['target'],'Committed upgrade pointer mismatch')
        return finish_commit(conf,t)
    exact_units(conf)
    # Check the fallback before even an emergency stop; never make a known bad
    # rollback artifact the only remaining option.
    verify_installed(t['old'])
    selected=current_id()
    if selected==t['old']:
        # Once the verified pointer is back, observation must not repeatedly
        # restart it if common TLS, worker state or another dependency is down.
        if observe_panel_health(conf,active(PANEL))[1]:
            rm_file(TRANSACTION);note_recovered(t['old'])
        return conf
    require(selected==t['target'],'Interrupted pointer is not one of the verified transaction releases')
    ctl('stop',PANEL+'.service')
    link(CURRENT,t['old'])
    require(current_id()==t['old'],'Recovery did not select the verified previous release')
    try:
        restart_panel(conf)
    except (OSError,Refusal,subprocess.SubprocessError):
        # The authoritative record and selector both identify the verified A.
        # Leave the journal; the status JSON separately reports current health.
        return conf
    rm_file(TRANSACTION);note_recovered(t['old'])
    return conf
def require_managed_transition(conf,digest,*,rollback=False):
    a,b=FIRST_QUALIFIED_DEPLOYMENT,SECOND_QUALIFIED_DEPLOYMENT
    require(conf['gateway']==a,'Retained gateway release is outside the qualified compatibility pair')
    pair=conf['current'],digest
    allowed={ (a,b),(b,a) } if rollback else { (a,b),(a,a),(b,b) }
    require(pair in allowed,'This release transition is not qualified; use explicit rollback for the previous build')
    # A matching selector alone is not the pinned implementation.
    verify_installed(conf['gateway'])

def upgrade(conf,digest,*,rollback=False):
    require(conf['stage']=='installed','Install the native system before upgrading')
    exact_units(conf)
    previous=conf['current']
    verify_installed(previous);verify_installed(digest)
    require(active(SITES) and mode(conf,'sites'),'The independent site gateway must be ready')
    require(current_id()==previous,'Release pointer does not select the verified previous candidate')
    if rollback:
        require(conf['previous']==digest and digest!=previous,'Explicit rollback must select the recorded previous release')
        require(status_file(BOOT_RECOVERY_AUDIT) is None,
                'The prior cold recovery is still pending audit; finish it before another rollback')
        if pending_commit(conf):defer_current_commit(conf)
    else:
        require(active(PANEL),'The current panel must be active for a new upgrade')
        require(not audit_outstanding(conf),'Current release committed; audit finalization is pending. Use status before another upgrade.')
    if digest==previous:return conf
    t={'old':previous,'target':digest,'audit_id':secrets.token_hex(16),'audit_when':None,
       'kind':'rollback' if rollback else 'upgrade'}
    record(TRANSACTION,t)
    # A rollback has a durable intent even during audit I/O trouble. Do not
    # append an unrelated prepare line over a deferred commit's partial entry.
    if not rollback:audit('upgrade-prepared',digest)
    try:
        ctl('stop',PANEL+'.service')
        link(CURRENT,digest)
        restart_panel(conf)
        require(mode(conf,'sites'),'Site gateway became unhealthy')
        t={**t,'audit_when':int(time.time())};record(TRANSACTION,t)
        new={**conf,'current':digest,'previous':previous}
        record(RECORD,new)
    except BaseException as e:
        observed=None
        try:
            observed=load_conf()
            settled=recovery(observed)
            if settled['current']==digest:
                # An I/O exception may follow replacement of the authoritative file.
                return settled
            require(settled['current']==previous and current_id()==previous and
                    observe_panel_health(settled,active(PANEL))[1],
                    'Previous release is selected but panel health is not yet verified; recovery journal retained')
        except BaseException as r:
            if observed is not None and observed['current']==digest:
                raise Refusal('Target is recorded as committed; verify current panel and audit state: '+str(r)) from None
            raise Refusal('Upgrade failed; current or previous panel recovery needs attention: '+str(r)) from None
        raise Refusal('Upgrade failed; previous panel automatically restored: '+str(e)) from None
    return finish_commit(new,t)
def remove_services(conf):
    exact_units(conf,allow_missing=True)
    for n in UNITS:
        if os.path.lexists(unit(n)):
            ctl('disable','--now',n+'.service')
            rm_file(unit(n))
    ctl('daemon-reload')
    conf['stage']='retained'
    record(RECORD,conf)
    audit('services-removed-state-retained',conf['current'])
def live_panel_matches(digest):
    try:
        args=('show','--property=MainPID','--value',PANEL+'.service')
        pid=ctl(*args).stdout.strip()
        if re.fullmatch(rb'[1-9][0-9]{0,9}',pid) is None:return False
        observed=(Path('/proc')/pid.decode('ascii')/'exe').stat()
        expected=(RELEASES/digest/'native-panel').stat()
        return ((observed.st_dev,observed.st_ino)==(expected.st_dev,expected.st_ino) and
                ctl(*args).stdout.strip()==pid)
    except (OSError,Refusal,subprocess.SubprocessError):
        return False

def result(conf):
    committed=verify_installed(conf['current'])
    r={"version":committed['version'],"installer_version":VERSION,"scope":SCOPE,"stage":conf['stage'],"host":conf['host'],
       "current":conf['current'],"previous":conf['previous'],"gateway":conf['gateway'],
       "panel_active":active(PANEL),"sites_active":active(SITES),
       "installer_deleted_site_or_owner_data":False,"data_availability":"not_verified"}
    r["panel_https_ready"],r["panel_ready"]=observe_panel_health(conf,r["panel_active"])
    selected=current_id()
    if r["panel_ready"] and selected==conf['current'] and not unfinished_previous_recovery(conf) and live_panel_matches(selected):
        r["running_version"]=committed['version']
    if unfinished_previous_recovery(conf) or selected!=conf['current']:
        r["selected_release"]=selected
        r["recovery_state"]="previous_selected_health_pending"
    if audit_outstanding(conf):
        r["upgrade_state"]="committed_audit_finalization_pending"
    return r
def boot_check():
    # A service started inside an active installer transaction can start its
    # verified trial. A fresh systemd start with no installer lock cannot.
    # This process dies before the socket opens and never acquires owner state.
    with lock(nonblocking=True) as owned:
        conf=load_conf()
        selected=conf['current']
        live=current_id()
        t=status_file(TRANSACTION)
        if live!=selected:
            require(t is not None and validate_update(t)['old']==selected and t['target']==live,
                    'Unrecognized uncommitted boot pointer')
            if owned:
                verify_installed(selected)
                preserve_boot_audit(t)
                link(CURRENT,selected)
                require(current_id()==selected,'Boot recovery did not select the verified release')
                live=selected
        verify_installed(live)
        if owned:
            # The verified fallback and durable journal make starting safe.
            # Final audit I/O must not prevent the first ExecStart (Restart=no).
            with contextlib.suppress(OSError,Refusal):
                if status_file(BOOT_RECOVERY_AUDIT) is not None:
                    flush_deferred_audit()
                    flush_boot_audit()

@contextlib.contextmanager
def lock(nonblocking=False):
    fd=os.open(LOCK,os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CREAT|os.O_CLOEXEC,0o600)
    try:
        s=os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'Unsafe install lock')
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB if nonblocking else fcntl.LOCK_EX)
        except BlockingIOError:
            yield False
            return
        yield True
    finally:os.close(fd)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['install','upgrade','rollback','uninstall','status','verify','boot-check'])
    for a in ('bundle','sha256','panel-host','cert','key','ca','fixture-marker'):p.add_argument('--'+a)
    p.add_argument('--password-stdin',action='store_true')
    o=p.parse_args()
    require(os.geteuid()==0 and os.getuid()==0,'System installation needs an explicitly authorized root operator')
    release=platform.freedesktop_os_release()
    require((release.get('ID'),release.get('VERSION_ID'),platform.machine())==('ubuntu','24.04','x86_64'),
            'Candidate is qualified only for Noble on AMD64')
    require(Path('/proc/1/comm').read_text().strip()=='systemd','A running systemd guest is required')
    os.umask(0o077)
    if o.action=='boot-check':
        boot_check();return
    pkg=None
    if o.action in ('install','upgrade','verify'):
        require(o.bundle and o.sha256,'Provide local bundle and verified SHA-256')
        pkg=unpack(Path(o.bundle),o.sha256)
    if o.action=='verify':
        print(enc({'sha256':pkg[0], **pkg[1]}).decode());return
    # Refuse a fresh B before even creating a lock file. The recheck
    # inside the writer lock handles a record that disappeared meanwhile.
    if o.action=='install' and not os.path.lexists(RECORD):
        require(pkg[0]==FIRST_QUALIFIED_DEPLOYMENT,
                'Managed onboarding requires the verified predecessor package A')
    with lock():
        reused_tls=False
        if o.action=='install' and not os.path.lexists(RECORD):
            require(pkg[0]==FIRST_QUALIFIED_DEPLOYMENT,
                    'Managed onboarding requires the verified predecessor package A')
            require(o.panel_host and o.cert and o.key and o.ca,'Provide explicit panel domain, local leaf/key/trust chain files')
            ns=lab_ns(o.fixture_marker)
            pem,ca=cert_input(o)
            Init={'scope':SCOPE,'format':FORMAT,'host':o.panel_host,'netns':ns,'marker':o.fixture_marker or ''}
            j=status_file(INITIAL)
            if j is None:
                pristine(ns)
                # A rejected or cancelled password must not reserve this fresh host.
                password=passphrase(o.password_stdin)
                j=stage_record(Init,pkg,pem,ca)
                record(INITIAL,j)
            else:
                same_initial(j,Init,pkg,pem,ca);port_preflight(ns)
                password=passphrase(o.password_stdin)
            init_layout(Init,pem,ca,password,pkg,j)
            conf=load_conf()
        else:
            conf=load_conf()
            if o.action=='install':
                require(o.panel_host in (None,conf['host']) and o.fixture_marker in (None,conf['marker']) and
                        pkg[0]==conf['current'],'Installed host/build unchanged; use upgrade with a separately verified bundle SHA-256')
                preflight_existing_tls(conf,o);reused_tls=True
            conf=recovery(conf)
            if o.action in ('upgrade','rollback','uninstall'):
                require(not unfinished_previous_recovery(conf),
                        'Previous release is selected, but HTTPS or worker readiness is pending. Fix existing TLS/service health and check status before another change.')
            if o.action in ('upgrade','uninstall'):
                require(not audit_outstanding(conf),'Current release committed; audit finalization is pending. Use status before another change.')
            if o.action in ('upgrade','rollback'):
                # Reject a damaged fallback before staging a different bundle.
                verify_installed(conf['current'])
            fix_boot_guard_pending(conf)
            if o.action=='install':
                verify_installed(conf['current'])
                exact_units(conf,allow_missing=(conf['stage']!='installed'))
                if conf['stage']!='installed':
                    port_preflight(conf['netns'])
                    enable(conf);conf['stage']='installed';record(RECORD,conf);audit('services-enabled-state-retained',conf['current'])
                else:
                    wait_ready(conf,'sites');wait_ready(conf,'panel')
            elif o.action=='upgrade':
                require_managed_transition(conf,pkg[0])
                conf=upgrade(conf,stage(pkg))
            elif o.action=='rollback':
                require(conf['previous'] is not None,'No prior successful build is registered')
                require_managed_transition(conf,conf['previous'],rollback=True)
                conf=upgrade(conf,conf['previous'],rollback=True)
            elif o.action=='uninstall':remove_services(conf)
        out=result(conf)
        if reused_tls:out['tls_state']='existing_material_verified_no_change'
        print(enc(out).decode())
if __name__=='__main__':
    try:main()
    except (OSError,ValueError,Refusal,subprocess.SubprocessError,zipfile.BadZipFile) as e:
        sys.exit('OpenAIGE OPS native local: '+str(e))
