"""Installation authority shared by OPS host and certificate workers.

OPS_PANEL_HOST is injected by the trusted service launcher. The issuance
configuration is data, never shell, rooted at an exact protected path.
"""
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
from dataclasses import dataclass
from types import MappingProxyType

POLICY_FILE=Path('/etc/oa-ops/issuance.json')
SITE_CERT_LOCK=Path('/etc/oa-ops/site-cert.lock')
MAX_POLICY=65536
ACME_HELPER=Path('/opt/openaige-acme/acme.sh')
SHA=re.compile(r'[a-f0-9]{64}\Z')
BINDING=re.compile(r'[a-f0-9]{24}\Z')
LABEL=r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
NAME=re.compile(rf'{LABEL}(?:\.{LABEL})+\Z')
PROVIDERS={'disabled','letsencrypt-http01'}
METHODS={'http','import','private','disabled'}

class DeploymentError(RuntimeError):
    pass

def hostname(host):
    return isinstance(host,str) and 1<=len(host)<=244 and NAME.fullmatch(host) is not None and not host.rsplit('.',1)[1].isdigit()

def private_name(host):
    return host.endswith(('.test','.example','.localhost','.local','.internal','.invalid','.home.arpa')) or any(
        host==d or host.endswith('.'+d) for d in ('example.com','example.org','example.net'))

def configured_host(environ=None):
    source=os.environ if environ is None else environ
    value=source.get('OPS_PANEL_HOST','')
    if not hostname(value):raise DeploymentError('Missing or invalid OPS_PANEL_HOST in service configuration')
    return value

def root_tree(p):
    if not p.is_absolute() or p.resolve()!=p:raise DeploymentError('Unsafe installation configuration path')
    for d in p.parents:
        st=d.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:
            raise DeploymentError('Installation configuration requires root-controlled directories')

def root_regular(p,max_size):
    root_tree(p)
    f=os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC),'rb')
    z=os.fstat(f.fileno())
    if not stat.S_ISREG(z.st_mode) or z.st_uid!=0 or z.st_nlink!=1 or z.st_mode&0o022 or z.st_size>max_size:
        f.close();raise DeploymentError('Installation configuration requires a root-controlled regular file')
    return f

def pairs(values):
    found={}
    for k,v in values:
        if k in found:raise DeploymentError('Duplicate installation policy field')
        found[k]=v
    return found

@dataclass(frozen=True)
class Issuance:
    provider: str
    ipv4: str
    acme_sha256: str
    domains: object
    reason: str
    auto_sites: bool = False
    schema: int = 1
    def automatic(self,host,binding):
        return (self.auto_sites and self.provider=='letsencrypt-http01' and host not in self.domains
                and hostname(host) and not private_name(host) and isinstance(binding,str)
                and BINDING.fullmatch(binding) is not None)
    def method(self,host,binding=None):
        return self.domains.get(host,'http' if self.automatic(host,binding) else 'disabled')
    def allows(self,host,binding=None):
        return self.provider=='letsencrypt-http01' and self.method(host,binding)=='http' and hostname(host) and not private_name(host)

def site_grants(site):
    '''Read only enrollment entries that still match the current site.'''
    domains=site.get('domains',[])
    entries=site.get('autoTLS',{})
    if type(domains) is not list or type(entries) is not dict:return {}
    return {host:grant for host,grant in entries.items()
            if hostname(host) and host in domains and not private_name(host)
            and isinstance(grant,str) and BINDING.fullmatch(grant) is not None}


def site_bindings(sites):
    '''Exact hostname to owner enrollment, if active. Never infer a grant from a route.'''
    if type(sites) is not dict or len(sites)>24:raise DeploymentError('INVALID_SITES')
    hosts={}
    for site in sites.values():
        if type(site) is not dict or type(site.get('enabled')) is not bool:
            raise DeploymentError('INVALID_SITE')
        names=site.get('domains')
        if type(names) is not list or not 1<=len(names)<=16 or any(not hostname(name) for name in names):
            raise DeploymentError('INVALID_SITE_DOMAINS')
        enrolled=site_grants(site)
        for name in names:
            if name in hosts:raise DeploymentError('DUPLICATE_SITE_NAME')
            hosts[name]=enrolled.get(name) if site['enabled'] else None
    return hosts

@contextlib.contextmanager
def site_cert_lock(*,exclusive=False,path=None):
    # Root provisions this read-only inode. No site data permission or network
    # work is needed while holding it.
    with root_regular(SITE_CERT_LOCK if path is None else path,0) as guard:
        fcntl.flock(guard,fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield


def disabled(reason):
    return Issuance('disabled','','',MappingProxyType({}),reason)

def parse_policy(raw):
    try:
        if len(raw)>MAX_POLICY:raise DeploymentError('TOO_LARGE')
        x=json.loads(raw,object_pairs_hook=pairs)
        keys={'schema','provider','public_ipv4','acme_sha256','domains'}
        if type(x) is not dict or type(x.get('schema')) is not int:
            raise DeploymentError('INVALID_SCHEMA')
        schema=x['schema']
        if not ((schema==1 and x.keys()==keys) or
                (schema==2 and x.keys()==keys|{'auto_new_site_domains'} and type(x['auto_new_site_domains']) is bool)):
            raise DeploymentError('INVALID_SCHEMA')
        auto=schema==2 and x['auto_new_site_domains']

        provider=x['provider']
        if not isinstance(provider,str) or provider not in PROVIDERS:return disabled('UNKNOWN_PROVIDER')
        addr=x['public_ipv4']; checksum=x['acme_sha256']; rules=x['domains']
        if not isinstance(addr,str) or not isinstance(checksum,str) or type(rules) is not dict or len(rules)>385:
            raise DeploymentError('INVALID_FIELDS')
        if provider=='letsencrypt-http01':
            ip=ipaddress.IPv4Address(addr)
            if str(ip)!=addr or not ip.is_global or ip.is_multicast or not SHA.fullmatch(checksum):
                raise DeploymentError('INVALID_PUBLIC_CONFIGURATION')
        elif addr or checksum or auto:
            raise DeploymentError('UNEXPECTED_PUBLIC_CONFIGURATION')
        for host,mode in rules.items():
            if not hostname(host) or not isinstance(mode,str) or mode not in METHODS:
                raise DeploymentError('INVALID_EXACT_DOMAIN_RULE')
            if mode=='http' and (provider!='letsencrypt-http01' or private_name(host)):
                raise DeploymentError('UNAUTHORIZED_HTTP01')
            if mode=='private' and not private_name(host):
                raise DeploymentError('PUBLIC_HOST_PRIVATE_CERT_DENIED')
        return Issuance(provider,addr,checksum,MappingProxyType(rules),'',auto,schema)
    except (ValueError,TypeError,UnicodeError,DeploymentError):
        return disabled('INVALID_POLICY')

def issuance(path=POLICY_FILE):
    try:
        with root_regular(path,MAX_POLICY) as f:raw=f.read(MAX_POLICY+1)
    except (OSError,DeploymentError,RuntimeError):return disabled('POLICY_MISSING_OR_UNSAFE')
    return parse_policy(raw)

def acme_bin(policy,path=ACME_HELPER):
    if policy.provider!='letsencrypt-http01' or not SHA.fullmatch(policy.acme_sha256):
        raise DeploymentError('Certificate issuance provider is disabled')
    with root_regular(path,4<<20) as f:
        z=os.fstat(f.fileno())
        if not z.st_mode&0o111 or hashlib.file_digest(f,'sha256').hexdigest()!=policy.acme_sha256:
            raise DeploymentError('ACME helper is not the pinned release')
    return str(path)
