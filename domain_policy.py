"""Shared CLI hostname policy. Its canonical result follows state.ValidDomain."""
import ipaddress
import re
label=re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')

def configured_name(value, *, exact=False):
    if not isinstance(value,str) or not value.isascii():
        raise ValueError('use an ASCII hostname (Punycode for internationalized names)')
    host=value.removesuffix('.').lower()
    labels=host.split('.')
    if (len(host)>253 or len(labels)<2 or len(labels[-1])<2 or
        not any('a'<=c<='z' for c in labels[-1]) or
        labels[-1]=='localhost' or not all(label.fullmatch(x) for x in labels)):
        raise ValueError('invalid or reserved DNS hostname')
    if not exact and not host.startswith('ops.'):
        host='ops.'+host
    if len(host)>253:
        raise ValueError('suggested hostname is too long')
    return host

def configured_ip(value, version):
    if not value:return None
    ip=ipaddress.ip_address(value)
    if (ip.version!=version or not ip.is_global or ip.is_multicast or
        ip.is_reserved or '%' in value or getattr(ip,'ipv4_mapped',None) is not None):
        raise ValueError('supply the actual public IP of your server')
    return ip
