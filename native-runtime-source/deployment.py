"""Installation authority shared by OPS host and certificate workers.

OPS_PANEL_HOST is injected by the trusted service launcher. The issuance
configuration is data, never shell, rooted at an exact protected path.
"""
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
MAX_POLICY=65536
ACME_HELPER=Path('/opt/openaige-acme/acme.sh')
SHA=re.compile(r'[a-f0-9]{64}\Z')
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
    def method(self,host):
        return self.domains.get(host,'disabled')
    def allows(self,host):
        return self.provider=='letsencrypt-http01' and self.method(host)=='http' and hostname(host) and not private_name(host)

def disabled(reason):
    return Issuance('disabled','','',MappingProxyType({}),reason)

def parse_policy(raw):
    try:
        if len(raw)>MAX_POLICY:raise DeploymentError('TOO_LARGE')
        x=json.loads(raw,object_pairs_hook=pairs)
        if type(x) is not dict or x.keys()!={'schema','provider','public_ipv4','acme_sha256','domains'} or type(x['schema']) is not int or x['schema']!=1:
            raise DeploymentError('INVALID_SCHEMA')
        provider=x['provider']
        if not isinstance(provider,str) or provider not in PROVIDERS:return disabled('UNKNOWN_PROVIDER')
        addr=x['public_ipv4']; checksum=x['acme_sha256']; rules=x['domains']
        if not isinstance(addr,str) or not isinstance(checksum,str) or type(rules) is not dict or len(rules)>385:
            raise DeploymentError('INVALID_FIELDS')
        if provider=='letsencrypt-http01':
            ip=ipaddress.IPv4Address(addr)
            if str(ip)!=addr or not ip.is_global or ip.is_multicast or not SHA.fullmatch(checksum):
                raise DeploymentError('INVALID_PUBLIC_CONFIGURATION')
        elif addr or checksum:
            raise DeploymentError('UNEXPECTED_PUBLIC_CONFIGURATION')
        for host,mode in rules.items():
            if not hostname(host) or not isinstance(mode,str) or mode not in METHODS:
                raise DeploymentError('INVALID_EXACT_DOMAIN_RULE')
            if mode=='http' and (provider!='letsencrypt-http01' or private_name(host)):
                raise DeploymentError('UNAUTHORIZED_HTTP01')
            if mode=='private' and not private_name(host):
                raise DeploymentError('PUBLIC_HOST_PRIVATE_CERT_DENIED')
        return Issuance(provider,addr,checksum,MappingProxyType(rules),'')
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
