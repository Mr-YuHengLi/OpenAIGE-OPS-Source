"""Independent certificate publisher, run only by oa-certs.service (never by the web server)."""
import errno, fcntl, grp, hashlib, ipaddress, json, os, re, shutil, ssl, stat, subprocess, sys, tempfile, time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import deployment

BASE=Path('/var/lib/oa-tls')
CA=Path('/var/lib/oa-ca')
WEB=Path('/var/lib/oa-ops/web')
CREDS=Path(os.environ.get('CREDENTIALS_DIRECTORY','/etc/oa-ops/import'))/'import'
POLICY=Path('/etc/oa-ops/issuance.json')
PANEL=deployment.configured_host()
SERVER='https://acme-v02.api.letsencrypt.org/directory'
TRUST_PATH=Path('/etc/ssl/certs')
DAY=86400
os.umask(0o077)

def call(*args,timeout=20):
    return subprocess.run(args,check=True,capture_output=True,timeout=timeout).stdout

def public(cmd,*args):
    return call('openssl',cmd,*args).decode().strip()

def publish(path,data,mode,group=None):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        try:
            if group: shutil.chown(f.name,group=group)
            os.fchmod(f.fileno(),mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.replace(f.name,path)
            fd=os.open(path.parent,os.O_DIRECTORY)
            try: os.fsync(fd)
            finally: os.close(fd)
        finally: Path(f.name).unlink(missing_ok=True)

def meta(p,host):
    text=public('x509','-in',p,'-noout','-issuer','-subject','-serial','-dates','-fingerprint','-sha256')
    fields=dict(l.split('=',1) for l in text.splitlines() if '=' in l)
    f=next(v for k,v in fields.items() if 'fingerprint' in k.lower())
    until=int(ssl.cert_time_to_seconds(fields['notAfter']))
    return {'domain':host,'issuer':fields['issuer'],'expires':until,'serial':fields['serial'],'start':int(ssl.cert_time_to_seconds(fields['notBefore'])),
            'fingerprint':f,'type':'本机自签' if fields['issuer']==fields['subject'] else 'CA 签发'}

def install(host,data,local=False,*,before_publish=None):
    dest='panel' if host==PANEL else 'sites'
    group='oa-panel' if host==PANEL else 'oa-gate'
    final=BASE/dest/(host+'.pem')
    with tempfile.TemporaryDirectory(dir=CA) as tmp:
        p=Path(tmp)/'check.pem'
        p.write_bytes(data)
        call('openssl','x509','-in',p,'-noout','-checkend','3600')
        if public('x509','-in',p,'-noout','-pubkey')!=public('pkey','-in',p,'-passin','pass:','-pubout'):
            raise ValueError('key mismatch')
        chain=['-CAfile',str(p)] if local else ['-CApath',str(TRUST_PATH),'-untrusted',str(p)]
        call('openssl','verify','-purpose','sslserver','-verify_hostname',host,*chain,str(p))
        info=meta(p,host)
        def commit():
            if final.exists():
                old=final.read_bytes()
                if old==data: return
                publish(CA/(host+'.previous'),old,0o600)
            publish(final,data,0o640,group)
        if before_publish is None:commit()
        else:before_publish(final,data,commit)
        print('published',host,info['type'],info['serial'],flush=True)

def selfsign(host):
    with tempfile.TemporaryDirectory(dir=CA) as tmp:
        key=Path(tmp)/'private'
        crt=Path(tmp)/'cert'
        call('openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes',
             '-keyout',key,'-out',crt,'-days','120','-sha256','-subj','/CN='+host,
             '-addext','subjectAltName=DNS:'+host,'-addext','basicConstraints=critical,CA:FALSE',
             '-addext','extendedKeyUsage=serverAuth','-addext','keyUsage=critical,digitalSignature')
        install(host,crt.read_bytes()+key.read_bytes(),True)


def valid(host):
    return deployment.hostname(host)

def private_name(host):
    return host.endswith(('.test','.example','.localhost','.local','.internal','.invalid','.home.arpa')) or any(
        host==d or host.endswith('.'+d) for d in ('example.com','example.org','example.net'))

def proof_group(policy):
    configured=os.environ.get("OA_ACME_PROOF_GROUP","")
    if not configured:
        return "oa-gate"  # Preserve historical schema1 and older private layouts.
    if policy.schema!=2 or configured!="oa-proof":
        raise deployment.DeploymentError("invalid managed HTTP-01 proof group")
    return configured


def webroot(host,group="oa-gate"):
    root=BASE/'http'
    if group=="oa-proof":
        # The root edge provisions these directories before its fresh proof
        # ACK; the managed cert worker cannot create or adopt the ancestors.
        gid=grp.getgrnam(group).gr_gid
        base=root if host==PANEL else root/host
        well=base/'.well-known'
        leaf=well/'acme-challenge'
        for p,owner in ((root,0),(base,0),(well,0),(leaf,os.geteuid())):
            st=p.lstat()
            if (not stat.S_ISDIR(st.st_mode) or st.st_uid!=owner or st.st_gid!=gid or stat.S_IMODE(st.st_mode)!=0o750):
                raise deployment.DeploymentError("managed challenge directory not provisioned")
        return base
    if host!=PANEL:
        root=root/host
        for p in (root,root/'.well-known',root/'.well-known/acme-challenge'):
            if not p.exists():
                p.mkdir()
                shutil.chown(p,group='oa-gate')
                p.chmod(0o750)
    return root

def dns_view(host):
    # Check both configured resolvers. One can still cache an empty answer after a DNS change.
    resolvers=[]
    try:
        for line in Path('/run/systemd/resolve/resolv.conf').read_text().splitlines():
            fields=line.split()
            if len(fields)>1 and fields[0]=='nameserver':
                ip=str(ipaddress.ip_address(fields[1]))
                if ip not in resolvers:resolvers.append(ip)
    except (OSError,ValueError): pass
    def ask(server,kind):
        target=['@'+server] if server else []
        try:
            raw=call('/usr/bin/dig',*target,'+noall','+comments','+answer','+tries=1','+time=2',host+'.',kind,timeout=4)
            data=raw.decode()
            if 'status: NOERROR,' not in data and 'status: NXDOMAIN,' not in data:return None
            return sorted({str(ipaddress.ip_address(f[-1])) for row in data.splitlines()
                if len(f:=row.split())>=5 and f[-2]==kind and not row.startswith(';')})
        except (OSError,subprocess.SubprocessError,ValueError): return None
    servers=resolvers[:2] or ['']
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs=[(pool.submit(ask,s,'A'),pool.submit(ask,s,'AAAA')) for s in servers]
        answers=[(a.result(),v.result()) for a,v in jobs]
    return dict(time=int(time.time()),a=sorted({ip for a,_ in answers for ip in (a or [])}),
        aaaa=sorted({ip for _,v in answers for ip in (v or [])}),
        peers=len(answers),known=sum(a is not None and v is not None for a,v in answers),
        withA=sum(bool(a) for a,v in answers),mixed=any(x!=answers[0] for x in answers))

def dns_ready(host,address,view=None):
    try:
        if not ipaddress.IPv4Address(address).is_global: raise ValueError()
    except (ValueError,TypeError):
        return '未配置服务器公网 IPv4'
    view=view or dns_view(host)
    if not view['known']:return 'DNS 查询超时，稍后自动重试'
    if view['known']<view['peers'] or view['mixed']:
        return '不同 DNS 解析结果尚未一致，稍后自动重试'
    # This release only verifies direct HTTP-01 over IPv4. A different A
    # answer is not necessarily a CDN, and an AAAA record is not itself bad.
    if view['aaaa'] and view['a']!=[address]:
        return 'HTTP-01 未满足本版的 IPv4 直连要求（A 不匹配且有 AAAA）；若使用双栈或 CDN，请配置已授权的 DNS-01'
    if view['a']!=[address]:
        return '等待 A 记录直接指向 '+address+'；若使用 CDN，请配置已授权的 DNS-01'
    if view['aaaa']:
        return '检测到 AAAA；本版未验证 IPv6 公网入口，双栈请配置已授权的 DNS-01'
    return ''

def cert_home(binding):
    if binding is None:return CA
    if not deployment.BINDING.fullmatch(binding):raise ValueError('invalid certificate enrollment')
    return CA/'ops-auto-sites'/binding


def ensure_cert_home(binding):
    home=cert_home(binding)
    if binding:
        # Never reuse ACME key/config material from a former binding or from
        # an explicit/manual deployment of the same hostname.
        for directory in (home.parent,home):
            directory.mkdir(mode=0o700,exist_ok=True)
            st=directory.lstat()
            if (not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid()
                    or stat.S_IMODE(st.st_mode)!=0o700):
                raise ValueError('unsafe certificate authority directory')
    return home


def certdir(host,binding=None):
    return cert_home(binding)/(host+'_ecc')

def _saved_challenge(conf):
    # acme.sh --renew reuses its saved challenge. Read only a bounded regular
    # config file as data; do not source it or accept a plugin/path from it.
    try:
        fd=os.open(conf,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):return None
            raw=stream.read(65537)
        if len(raw)>65536:return None
    except OSError:return None
    entries=[line for line in raw.splitlines() if line.startswith(b'Le_Webroot=')]
    if len(entries)!=1:return None
    value=entries[0][len(b'Le_Webroot='):]
    if value[:1] in (b"'",b'"') and value[-1:]==value[:1]:value=value[1:-1]
    if re.fullmatch(rb'dns_[a-zA-Z0-9_]+|/[-a-zA-Z0-9_./]+',value):
        return value.decode('ascii')
    return None

def renew_time(host,item,binding=None):
    # Read acme.sh's persisted CA/ARI schedule as data. Never source shell configuration.
    try:
        conf=bounded_regular_bytes(certdir(host,binding)/(host+'.conf'),65536).decode()
        match=re.search(r"(?m)^Le_NextRenewTime=['\"]?(\d+)['\"]?\s*$",conf)
        if match:
            due=int(match[1])
            if item['start']<due<item['expires']: return due
    except (OSError,UnicodeError,ValueError): pass
    return item['expires']-min(30*DAY,max(3600,(item['expires']-item['start'])//3))

class OrderError(RuntimeError):
    pass


class EdgeProofPending(OrderError):
    pass


EDGE_PROOF_PENDING='等待公网验证入口就绪，保留现有证书'

def diagnosis(log,method):
    # The raw ACME response may contain challenge strings or credentials; publish fixed messages only.
    raw=log.lower()
    if b'rate limit' in raw or b'ratelimited' in raw or b'too many' in raw or b'error 429' in raw:
        return '签发机构限流，暂停重复申请'
    if b'caa' in raw and (b'forbid' in raw or b'caa record' in raw):
        return 'CAA 记录未授权签发机构'
    if b'nxdomain' in raw or b'dns problem' in raw: return '签发机构尚未查询到正确的 DNS 记录'
    if b'non-compliance icp' in raw: return 'HTTP-01 收到备案拦截页，请检查接入状态'
    if b'invalid response' in raw:
        if b'403' in raw:return 'HTTP-01 返回 403：验证路径被拒绝，检查备案接入与访问规则'
        if b'404' in raw:return 'HTTP-01 返回 404：验证文件未送达，检查解析和代理转发'
        return 'HTTP-01 响应内容不符，检查代理与域名接入'
    if b'timeout' in raw or b'timed out' in raw or b'connection refused' in raw:
        return '验证连接超时或被拒绝，检查网络与 80 端口'
    return '签发机构未完成验证，稍后自动重试'

def permit_http_tokens(folder,group_id):
    dfd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        for name in os.listdir(dfd):
            if not re.fullmatch(r'[A-Za-z0-9_-]{16,180}',name): continue
            try:
                fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dfd)
            except OSError as e:
                if e.errno in (errno.ENOENT,errno.ELOOP): continue
                raise
            try:
                st=os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1: continue
                if st.st_gid!=group_id: os.fchown(fd,-1,group_id)
                if stat.S_IMODE(st.st_mode)!=0o640: os.fchmod(fd,0o640)
            finally: os.close(fd)
    finally: os.close(dfd)

def exact_material(host,final):
    # Root approval for a hostname is NOT ownership of an existing keypair.
    # Never infer it from an issuer, a filename or a stale ACME order.
    if os.path.lexists(CREDS/(host+'.pem')):return False,None
    try:raw=bounded_regular_bytes(final,65536)
    except FileNotFoundError:return True,None
    except (OSError,ValueError):return False,None
    actual=hashlib.sha256(raw).hexdigest()
    try:
        receipt=json.loads(bounded_regular_bytes(CA/(host+'.ops-exact.json'),4096),
                           object_pairs_hook=deployment.pairs)
        if (type(receipt) is dict and set(receipt)=={'host','current','previous'}
                and receipt['host']==host and actual in (receipt['current'],receipt['previous'])):
            return True,actual
    except (ValueError,OSError,deployment.DeploymentError):pass
    return False,None


def exact_owner(host,final):
    ok,digest=exact_material(host,final)
    if not ok:raise OrderError('检测到外部证书，保留原文件')
    return digest


def publish_exact(host,policy,final,data,previous,commit):
    with deployment.site_cert_lock():
        assert_public_edge_proof(host,None,policy)
        if exact_owner(host,final)!=previous:
            raise OrderError('签发期间原证书已变化，保留当前文件')
        receipt={'host':host,'previous':previous,'current':hashlib.sha256(data).hexdigest()}
        publish(CA/(host+'.ops-exact.json'),json.dumps(receipt).encode(),0o600)
        # A crash between these writes leaves the previous digest recognizable.
        commit()


def request(host,policy,renew,*,binding=None):
    if not policy.allows(host,binding):raise OrderError('HTTP-01 需要明确授权')
    require_public_edge_proof(host,binding,policy)
    if policy.schema==2 and binding is None:
        previous=exact_owner(host,BASE/('panel' if host==PANEL else 'sites')/(host+'.pem'))
    helper=deployment.acme_bin(policy)
    group=proof_group(policy)
    root=webroot(host,group)
    home=ensure_cert_home(binding)
    d=certdir(host,binding)
    cmd=[helper,'--home',str(deployment.ACME_HELPER.parent),'--config-home',str(CA),'--cert-home',str(home),
         '--server',SERVER,'--no-color']
    if renew:
        saved=d/(host+'.conf')
        if not saved.is_file() or _saved_challenge(saved)!=str(root):
            raise OrderError('旧证书的验证方式与本次 HTTP-01 不符，保留原证书')
        cmd+=['--renew','--ecc','-d',host]
    else:
        cmd+=['--issue','--webroot',str(root),'--keylength','ec-384','-d',host]
    gate_gid=grp.getgrnam(group).gr_gid
    # Check immediately before invoking the helper. The authority lock is
    # released before launching the process or doing any network I/O.
    require_public_edge_proof(host,binding,policy)
    # Only the HTTP-01 tokens become readable by the proof server. Private keys stay in CA.
    with tempfile.TemporaryFile(dir=CA) as diagnostic, subprocess.Popen(
            cmd,stdout=diagnostic,stderr=subprocess.STDOUT,start_new_session=True,
            cwd=CA,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','HOME':str(CA)}) as p:
        end=time.monotonic()+480
        try:
            while p.poll() is None:
                if time.monotonic()>=end: raise TimeoutError()
                permit_http_tokens(root/'.well-known/acme-challenge',gate_gid)
                time.sleep(.25)
        finally:
            if p.poll() is None: os.killpg(p.pid,9)
        if p.returncode not in (0,2):
            diagnostic.seek(max(0,diagnostic.seek(0,2)-32768))
            raise OrderError(diagnosis(diagnostic.read(),'http'))
    def seal(final,data,commit):
        if binding:
            publish_automatic(host,binding,policy,final,data,commit)
        elif policy.schema==2:
            publish_exact(host,policy,final,data,previous,commit)
        else:
            commit()
    install(host,(d/'fullchain.cer').read_bytes()+b'\n'+(d/(host+'.key')).read_bytes(),before_publish=seal)

def read_config(p,default):
    try:
        value=json.loads(p.read_bytes())
        if isinstance(value,dict): return value
    except (OSError,ValueError): pass
    return default

def managed():
    try:
        obj=json.loads((WEB/'live.json').read_bytes())
        domains=deployment.site_bindings(obj['sites'])
        domains.pop(PANEL,None)
        return domains
    except (ValueError,KeyError,TypeError,OSError,deployment.DeploymentError):
        return None


def bounded_regular_bytes(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as stream:
        st=os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size>limit:
            raise ValueError('unsafe certificate state')
        value=stream.read(limit+1)
        if len(value)>limit:raise ValueError('certificate state exceeds limit')
        return value


def assert_public_edge_proof(host,binding,policy):
    # Caller holds the short site/policy lock. Do not trust a supplied hostname
    # or a status report: compute the same authority as the root edge from the
    # current exact enrolled domains and root installation policy.
    if policy.schema!=2:return
    try:
        import public_edge_authority
        import public_edge_reconcile
        active=deployment.issuance(POLICY)
        if active!=policy or not active.allows(host,binding):
            raise EdgeProofPending(EDGE_PROOF_PENDING)
        live=json.loads(bounded_regular_bytes(WEB/'live.json',16<<20),object_pairs_hook=deployment.pairs)
        authority=public_edge_authority.snapshot(PANEL,active,live)
        if host==PANEL:
            if binding is not None:raise EdgeProofPending(EDGE_PROOF_PENDING)
        else:
            current=deployment.site_bindings(live['sites']).get(host)
            current=current if active.automatic(host,current) else None
            if host not in authority.sites or current!=binding:
                raise EdgeProofPending(EDGE_PROOF_PENDING)
        if public_edge_reconcile.proof_authorized(host,authority.digest) is not True:
            raise EdgeProofPending(EDGE_PROOF_PENDING)
    except (ImportError,OSError,ValueError,TypeError,KeyError,deployment.DeploymentError):
        raise EdgeProofPending(EDGE_PROOF_PENDING) from None


def require_public_edge_proof(host,binding,policy):
    if policy.schema!=2:return
    try:
        with deployment.site_cert_lock():
            assert_public_edge_proof(host,binding,policy)
    except (OSError,ValueError,deployment.DeploymentError):
        raise EdgeProofPending(EDGE_PROOF_PENDING) from None


def ownership_file(host):
    return CA/(host+'.ops-auto.json')


def automatic_material(host,final):
    # An explicit import wins even if its cert happens to match an old receipt.
    # For an exact OPS-managed digest, report the binding that actually owns
    # the served bytes. A re-grant can issue fresh but must never reuse its key.
    if os.path.lexists(CREDS/(host+'.pem')):return False,None
    try:data=bounded_regular_bytes(final,65536)
    except FileNotFoundError:return True,None
    except (OSError,ValueError):return False,None
    digest=hashlib.sha256(data).hexdigest()
    try:
        saved=json.loads(bounded_regular_bytes(ownership_file(host),4096))
        if type(saved) is dict and saved.keys()=={'prior','current'}:
            for proof in (saved['current'],saved['prior']):
                if (type(proof) is dict and proof.keys()=={'binding','sha256'}
                        and type(proof['binding']) is str and deployment.BINDING.fullmatch(proof['binding'])
                        and proof['sha256']==digest):
                    return True,proof
    except (OSError,ValueError):pass
    return False,None


def assert_binding(host,binding,policy,final):
    active=deployment.issuance(POLICY)
    if (active!=policy or not active.automatic(host,binding)
            or (managed() or {}).get(host)!=binding):
        raise OrderError('域名配置已变更，保留原证书')
    allowed,prior=automatic_material(host,final)
    if not allowed:raise OrderError('已有外部证书，保持原配置')
    return prior


def publish_automatic(host,binding,policy,final,data,commit):
    # Re-validate with the site's commit lock after ACME network work. Changes
    # to the route/policy during issuance cannot publish to another binding.
    with deployment.site_cert_lock():
        prior=assert_binding(host,binding,policy,final)
        assert_public_edge_proof(host,binding,policy)
        # Write both hashes before the atomic certificate swap, so interruption
        # cannot cause the still-valid existing cert to be treated as manual.
        proof={'prior':prior,'current':{'binding':binding,'sha256':hashlib.sha256(data).hexdigest()}}
        publish(ownership_file(host),json.dumps(proof).encode(),0o600)
        commit()


def reconcile():
    status=BASE/'status.json'
    old=read_config(status,{})
    domains=managed()
    fallback=domains is None
    if fallback:
        domains={item['domain']:None for item in old.get('items',[]) if item['domain']!=PANEL and valid(item['domain'])}
    hosts=[PANEL,*sorted(domains)]
    policy=deployment.issuance(POLICY)
    bindings={h:t for h,t in domains.items() if policy.automatic(h,t)}
    address=policy.ipv4
    helper_ready=False
    if policy.provider=='letsencrypt-http01':
        try:
            deployment.acme_bin(policy)
            helper_ready=True
        except (OSError,deployment.DeploymentError):
            pass
    attempts={h:val for h,val in old.get('attempts',{}).items()
              if h in hosts and isinstance(val,dict) and val.get('binding')==bindings.get(h)}
    records={}
    previous={x['domain']:x['dns'] for x in old.get('items',[]) if 'dns' in x}
    pending=[]
    def save():
        payload={'checked':int(time.time()),'items':[records[h] for h in hosts if h in records],'attempts':attempts}
        publish(status,json.dumps(payload,ensure_ascii=False).encode(),0o644)
    for host in hosts:
        now=int(time.time())
        p=BASE/('panel' if host==PANEL else 'sites')/(host+'.pem')
        binding=bindings.get(host)
        mode=policy.method(host,binding)
        item=records[host]={'domain':host,'expires':0,'type':'未签发','state':'error','policy':'检查证书失败','method':mode}
        try:
            if binding:item['binding']=binding
            owned=None
            if binding or (mode=='http' and policy.schema==2):
                if binding:allowed,owned=automatic_material(host,p)
                else:allowed,_=exact_material(host,p)
                if not allowed:
                    item.update(state='external',policy='已有外部证书 · 保留原证书，由原签发方更新')
                    if p.is_file() and not p.is_symlink():item.update(meta(p,host))
                    continue
            if mode=='http' and host in previous and (not binding or host in attempts):item['dns']=previous[host]
            if p.exists(): item.update(meta(p,host))
            if mode=='disabled':
                item.update(state='disabled',policy='自动签发未授权，原证书保留' if p.exists() else '自动签发未授权',
                            reason=policy.reason or 'NO_EXACT_DOMAIN_RULE')
                continue
            if mode=='import':
                external=CREDS/(host+'.pem')
                if external.exists():
                    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
                    with os.fdopen(os.open(external,flags),'rb') as imported:
                        z=os.fstat(imported.fileno())
                        if not stat.S_ISREG(z.st_mode) or z.st_uid not in (0,os.geteuid()) or z.st_nlink!=1 or z.st_mode&0o027:
                            raise ValueError('unsafe credential file')
                        raw=imported.read(65537)
                    if len(raw)>65536:raise ValueError('import too large')
                    install(host,raw);item.update(meta(p,host))
                item.update(state='external',policy='已导入 · 由原签发方更新' if external.exists() else '等待外部证书')
                continue
            if mode=='private':
                if not p.exists() or (item['type']=='本机自签' and item['expires']-now<30*DAY):
                    selfsign(host); item.update(meta(p,host))
                if item['type']=='本机自签':
                    item.update(state='local',policy='私有自签 · 自动轮换',renewAt=item['expires']-30*DAY)
                else: item.update(state='external',policy='可信证书保留；私有自签不替换')
                continue
            if not policy.allows(host,binding):raise OrderError('HTTP-01 需要明确授权')
            if not helper_ready:
                item.update(state='disabled',policy='签发组件未配置或未通过校验，原证书保留',reason='HELPER_UNVERIFIED')
                continue
            regrant=owned is not None and owned['binding']!=binding
            fresh=not p.exists() or item['type']=='本机自签' or regrant
            label='ACME · HTTP-01'
            if not fresh:
                due=renew_time(host,item,binding)
                item['renewAt']=due
                if now<due:
                    item.update(state='ready',policy=label+' · 自动续签')
                    attempts.pop(host,None)
                    continue
            prev=attempts.get(host,{})
            if now<prev.get('retry',0):
                item.update(state=prev.get('state','retry'),policy=prev['status'],retry=prev['retry'],failures=prev.get('failures',0))
            else:
                note='等待重新签发，保留原证书' if regrant else '等待域名验证' if fresh else '等待自动续签'
                item.update(state='pending',policy=note)
                pending.append((host,mode,p,fresh,prev,binding))
        except Exception as exc:
            print('certificate check failed',host,type(exc).__name__,file=sys.stderr)
            item.update(state='error',policy='证书检查失败，保留现有版本')
    save()
    # Keep console renewals ahead of new orders; rotate failed attempts behind new domains.
    pending.sort(key=lambda c:(c[0]!=PANEL,c[3],c[4].get('time',0)))
    budget=3
    for host,mode,p,fresh,prev,binding in pending[:24]:
        if not budget: break
        item=records[host]
        now=int(time.time())
        if host!=PANEL and fallback: continue
        try:
            if not policy.allows(host,binding):continue
            require_public_edge_proof(host,binding,policy)
            if binding:
                # Detect a lost root lock, changed policy or stale binding
                # before starting an order; do not hold it across network I/O.
                with deployment.site_cert_lock():
                    assert_binding(host,binding,policy,p)
            # Refuse an unverified helper before any outbound DNS query.
            deployment.acme_bin(policy)
            item['dns']=dns_view(host)
            reason=dns_ready(host,address,item['dns'])
            if reason:
                # No order until routing is ready. Preserve the DNS retry floor
                # across service restarts and request-file event triggers.
                item.update(state='dns',policy=reason,retry=now+900)
                attempts[host]={'time':now,'status':reason,'state':'dns','retry':now+900,
                                'failures':prev.get('failures',0),'binding':binding}
                continue
            if host!=PANEL:
                current=managed() or {}
                if host not in current or (binding and current.get(host)!=binding):continue
            if binding:
                with deployment.site_cert_lock():
                    assert_binding(host,binding,policy,p)
            budget-=1
            item.update(state='issuing',policy='正在申请可信证书' if fresh else '正在续签')
            save()
            before=item.get('serial')
            request(host,policy,not fresh,binding=binding)
            item.update(meta(p,host))
            due=renew_time(host,item,binding)
            if item['type']!='CA 签发' or (item['serial']==before and due<=now):
                raise RuntimeError('unchanged')
            item.update(state='ready',policy='ACME · '+mode.upper()+'-01 · 自动续签',renewAt=due)
            attempts.pop(host,None)
        except EdgeProofPending:
            # This is an edge coordination wait, not a CA or DNS failure.
            # A new ACK can wake the issuer immediately; don't persist a delay.
            attempts.pop(host,None)
            item.update(state='pending',reason='EDGE_PROOF_PENDING',policy=EDGE_PROOF_PENDING)
        except Exception as exc:
            print('ACME verification failed',host,type(exc).__name__,file=sys.stderr)
            reason=('申请未通过，保留原证书' if p.exists() else '申请未通过，检查解析及 80 端口') if fresh else '续签未完成，保留原证书'
            if isinstance(exc,OrderError): reason=str(exc)
            if isinstance(exc,subprocess.CalledProcessError): reason='证书链、域名或密钥校验失败'
            failures=min(5,prev.get('failures',0)+1)
            if '限流' in reason:failures=5
            retry=int(time.time())+(900,3600,10800,21600,43200)[failures-1]
            attempts[host]={'time':now,'retry':retry,'failures':failures,'status':reason,'state':'retry','binding':binding}
            item.update(state='retry',policy=reason,retry=retry,failures=failures)
        finally:
            save()
    try:
        deployment.acme_bin(policy)
        stale=[h for h,x in records.items() if policy.allows(h,bindings.get(h))
               and x['state'] in ('ready','retry','pending')
               and x.get('dns',{}).get('time',0)<time.time()-900]
    except (OSError,deployment.DeploymentError):stale=[]
    refreshed=False
    for h in sorted(stale,key=lambda h:records[h].get('dns',{}).get('time',0))[:5]:
        binding=bindings.get(h)
        if binding:
            if records[h]['state']!='ready':continue
            try:
                with deployment.site_cert_lock():
                    assert_binding(h,binding,policy,BASE/'sites'/(h+'.pem'))
            except (OSError,ValueError,OrderError,deployment.DeploymentError):
                continue
        try:require_public_edge_proof(h,binding,policy)
        except EdgeProofPending:continue
        records[h]['dns']=dns_view(h)
        refreshed=True
    if refreshed:save()

def main():
    if os.geteuid()==0:raise RuntimeError('certificate worker must use its dedicated non-root account')
    with (CA/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        reconcile()

if __name__=='__main__': main()
