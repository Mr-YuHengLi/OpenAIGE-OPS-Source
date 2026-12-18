"""Independent certificate publisher, run only by oa-certs.service (never by the web server)."""
import errno, fcntl, grp, ipaddress, json, os, re, shutil, ssl, stat, subprocess, sys, tempfile, time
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

def install(host,data,local=False):
    dest='panel' if host==PANEL else 'sites'
    group='oa-panel' if host==PANEL else 'oa-gate'
    final=BASE/dest/(host+'.pem')
    with tempfile.TemporaryDirectory(dir=CA) as tmp:
        p=Path(tmp)/'check.pem'
        p.write_bytes(data)
        call('openssl','x509','-in',p,'-noout','-checkend','3600')
        if public('x509','-in',p,'-noout','-pubkey')!=public('pkey','-in',p,'-passin','pass:','-pubout'):
            raise ValueError('key mismatch')
        chain=['-CAfile',str(p)] if local else ['-CApath','/etc/ssl/certs','-untrusted',str(p)]
        call('openssl','verify','-purpose','sslserver','-verify_hostname',host,*chain,str(p))
        info=meta(p,host)
        if final.exists():
            old=final.read_bytes()
            if old==data: return
            publish(CA/(host+'.previous'),old,0o600)
        publish(final,data,0o640,group)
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
    return (isinstance(host,str) and len(host)<=244 and not host.rsplit('.',1)[-1].isnumeric()
            and re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+',host))

def private_name(host):
    return host.endswith(('.test','.example','.localhost','.local','.internal','.invalid','.home.arpa')) or any(
        host==d or host.endswith('.'+d) for d in ('example.com','example.org','example.net'))

def webroot(host):
    root=BASE/'http'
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
    # This release only verifies direct HTTP-01 over IPv4. A different A
    # answer is not necessarily a CDN, and an AAAA record is not itself bad.
    if view['aaaa'] and view['a']!=[address]:
        return 'HTTP-01 未满足本版的 IPv4 直连要求（A 不匹配且有 AAAA）；若使用双栈或 CDN，请配置已授权的 DNS-01'
    if view['a']!=[address]:
        return '等待 A 记录直接指向 '+address+'；若使用 CDN，请配置已授权的 DNS-01'
    if view['aaaa']:
        return '检测到 AAAA；本版未验证 IPv6 公网入口，双栈请配置已授权的 DNS-01'
    return ''

def certdir(host):
    return CA/(host+'_ecc')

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

def renew_time(host,item):
    # Read acme.sh's persisted CA/ARI schedule as data. Never source shell configuration.
    try:
        conf=(certdir(host)/(host+'.conf')).read_text()
        match=re.search(r"(?m)^Le_NextRenewTime=['\"]?(\d+)['\"]?\s*$",conf)
        if match:
            due=int(match[1])
            if item['start']<due<item['expires']: return due
    except (OSError,UnicodeError,ValueError): pass
    return item['expires']-min(30*DAY,max(3600,(item['expires']-item['start'])//3))

class OrderError(RuntimeError):
    pass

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

def request(host,policy,renew):
    if not policy.allows(host):raise OrderError('HTTP-01 需要明确授权')
    helper=deployment.acme_bin(policy)
    root=webroot(host)
    d=certdir(host)
    cmd=[helper,'--home',str(deployment.ACME_HELPER.parent),'--config-home',str(CA),'--cert-home',str(CA),
         '--server',SERVER,'--no-color']
    if renew:
        saved=d/(host+'.conf')
        if not saved.is_file() or _saved_challenge(saved)!=str(root):
            raise OrderError('旧证书的验证方式与本次 HTTP-01 不符，保留原证书')
        cmd+=['--renew','--ecc','-d',host]
    else:
        cmd+=['--issue','--webroot',str(root),'--keylength','ec-384','-d',host]
    gate_gid=grp.getgrnam('oa-gate').gr_gid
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
    install(host,(d/'fullchain.cer').read_bytes()+b'\n'+(d/(host+'.key')).read_bytes())

def read_config(p,default):
    try:
        value=json.loads(p.read_bytes())
        if isinstance(value,dict): return value
    except (OSError,ValueError): pass
    return default

def managed():
    try:
        obj=json.loads((WEB/'live.json').read_bytes())
        domains={h for site in obj['sites'].values() for h in site['domains'] if valid(h)}
        domains.discard(PANEL)
        return sorted(domains)[:384]
    except (ValueError,KeyError,TypeError,OSError):
        return None

def reconcile():
    status=BASE/'status.json'
    old=read_config(status,{})
    domains=managed()
    fallback=domains is None
    if fallback:
        domains=[item['domain'] for item in old.get('items',[]) if item['domain']!=PANEL and valid(item['domain'])]
    hosts=[PANEL,*domains]
    policy=deployment.issuance(POLICY)
    address=policy.ipv4
    helper_ready=False
    if policy.provider=='letsencrypt-http01':
        try:
            deployment.acme_bin(policy)
            helper_ready=True
        except (OSError,deployment.DeploymentError):
            pass
    attempts={h:val for h,val in old.get('attempts',{}).items() if h in hosts}
    records={}
    previous={x['domain']:x['dns'] for x in old.get('items',[]) if 'dns' in x}
    pending=[]
    def save():
        payload={'checked':int(time.time()),'items':[records[h] for h in hosts if h in records],'attempts':attempts}
        publish(status,json.dumps(payload,ensure_ascii=False).encode(),0o644)
    for host in hosts:
        now=int(time.time())
        p=BASE/('panel' if host==PANEL else 'sites')/(host+'.pem')
        mode=policy.method(host)
        item=records[host]={'domain':host,'expires':0,'type':'未签发','state':'error','policy':'检查证书失败','method':mode}
        try:
            if mode=='http' and host in previous: item['dns']=previous[host]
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
            if not policy.allows(host):raise OrderError('HTTP-01 需要明确授权')
            if not helper_ready:
                item.update(state='disabled',policy='签发组件未配置或未通过校验，原证书保留',reason='HELPER_UNVERIFIED')
                continue
            local=not p.exists() or item['type']=='本机自签'
            label='ACME · HTTP-01'
            if not local:
                due=renew_time(host,item)
                item['renewAt']=due
                if now<due:
                    item.update(state='ready',policy=label+' · 自动续签')
                    attempts.pop(host,None)
                    continue
            prev=attempts.get(host,{})
            if now<prev.get('retry',0):
                item.update(state=prev.get('state','retry'),policy=prev['status'],retry=prev['retry'],failures=prev.get('failures',0))
            else:
                item.update(state='pending',policy='等待域名验证' if local else '等待自动续签')
                pending.append((host,mode,p,local,prev))
        except Exception as exc:
            print('certificate check failed',host,type(exc).__name__,file=sys.stderr)
            item.update(state='error',policy='证书检查失败，保留现有版本')
    save()
    # Keep console renewals ahead of new orders; rotate failed attempts behind new domains.
    pending.sort(key=lambda c:(c[0]!=PANEL,c[3],c[4].get('time',0)))
    budget=3
    for host,mode,p,local,prev in pending[:24]:
        if not budget: break
        item=records[host]
        now=int(time.time())
        if host!=PANEL and fallback: continue
        try:
            if not policy.allows(host):continue
            # Refuse an unverified helper before any outbound DNS query.
            deployment.acme_bin(policy)
            item['dns']=dns_view(host)
            reason=dns_ready(host,address,item['dns'])
            if reason:
                # No order until routing is ready. DNS is rechecked at the next run.
                item.update(state='dns',policy=reason,retry=now+900)
                attempts[host]={'time':now,'status':reason,'state':'dns','failures':prev.get('failures',0)}
                continue
            if host!=PANEL and host not in (managed() or []): continue
            budget-=1
            item.update(state='issuing',policy='正在申请可信证书' if local else '正在续签')
            save()
            before=item.get('serial')
            request(host,policy,not local)
            item.update(meta(p,host))
            due=renew_time(host,item)
            if item['type']!='CA 签发' or (item['serial']==before and due<=now):
                raise RuntimeError('unchanged')
            item.update(state='ready',policy='ACME · '+mode.upper()+'-01 · 自动续签',renewAt=due)
            attempts.pop(host,None)
        except Exception as exc:
            print('ACME verification failed',host,type(exc).__name__,file=sys.stderr)
            reason='申请未通过，检查解析及 80 端口' if local else '续签未完成，保留原证书'
            if isinstance(exc,OrderError): reason=str(exc)
            if isinstance(exc,subprocess.CalledProcessError): reason='证书链、域名或密钥校验失败'
            failures=min(5,prev.get('failures',0)+1)
            if '限流' in reason:failures=5
            retry=int(time.time())+(900,3600,10800,21600,43200)[failures-1]
            attempts[host]={'time':now,'retry':retry,'failures':failures,'status':reason,'state':'retry'}
            item.update(state='retry',policy=reason,retry=retry,failures=failures)
        finally:
            save()
    try:
        deployment.acme_bin(policy)
        stale=[h for h,x in records.items() if policy.allows(h) and x.get('dns',{}).get('time',0)<time.time()-900]
    except (OSError,deployment.DeploymentError):stale=[]
    for h in sorted(stale,key=lambda h:records[h].get('dns',{}).get('time',0))[:5]:
        records[h]['dns']=dns_view(h)
    if stale:save()

def main():
    if os.geteuid()==0:raise RuntimeError('certificate worker must use its dedicated non-root account')
    with (CA/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        reconcile()

if __name__=='__main__': main()
