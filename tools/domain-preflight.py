#!/usr/bin/env python3
"""Read-only DNS preflight; never starts a server or performs an HTTP request."""
import argparse
import ipaddress
import json
import re
import runpy
from pathlib import Path
import shutil
import subprocess

_policy=runpy.run_path(str(Path(__file__).resolve().parents[1]/'domain_policy.py'))
def name(value, hostname=False):
    return _policy['configured_name'](value,exact=hostname)

def expected(value,family):
    return _policy['configured_ip'](value,family)

def lookup(host, family):
    dig=shutil.which('dig')
    if not dig:raise OSError('DNS preflight requires dig (Ubuntu dnsutils)')
    kind='A' if family==4 else 'AAAA'
    p=subprocess.run([dig,'-r','+time=2','+tries=1','+noall','+comments','+answer',host+'.',kind],capture_output=True,text=True,timeout=5)
    status=re.search(r'\bstatus: ([A-Z]+),',p.stdout)
    if p.returncode or status is None:raise OSError('resolver failed')
    if status.group(1)=='NXDOMAIN':return set()
    if status.group(1)!='NOERROR':raise OSError('resolver did not answer')
    out=set()
    for row in p.stdout.splitlines():
        if not row or row.startswith(';'):continue
        fields=row.split()
        if len(fields)==5 and fields[2:4]==['IN',kind]:
            try:out.add(ipaddress.ip_address(fields[4]))
            except ValueError as exc:raise OSError('malformed resolver reply') from exc
    return out

def check(host, v4, v6, resolver=lookup):
    result={}
    for family,label,want in ((4,'A',v4),(6,'AAAA',v6)):
        try:actual=resolver(host,family)
        except (OSError,TimeoutError,subprocess.TimeoutExpired) as exc:
            reason='timeout' if isinstance(exc,(TimeoutError,subprocess.TimeoutExpired)) else 'resolver_unavailable'
            result[label]={'status':'resolver_error','reason':reason,'answers':[],'expected':str(want) if want else None}
            continue
        wanted={want} if want else set()
        if actual==wanted: state='match' if want else 'not_configured'
        elif not actual: state='missing'
        elif not want: state='unexpected'
        elif len(actual)>1: state='multiple'
        else: state='wrong_address'
        result[label]={'status':state,'answers':[str(x) for x in sorted(actual)],'expected':str(want) if want else None}
    match=all(x['status'] in ('match','not_configured') for x in result.values())
    return {'hostname':host,'resolver_scope':'local_system_resolver_only','records':result,
            'dns_match':match,'https_verified':False,'public_enabled':False,
            'next':'Independently verify DNS and trusted HTTPS before any future exposure.' if match else 'Correct or wait for DNS; keep access on the SSH tunnel.'}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    labels=p.add_mutually_exclusive_group(required=True)
    labels.add_argument('--domain',help='base domain; defaults to ops.<domain>')
    labels.add_argument('--hostname',help='exact fully qualified hostname instead')
    p.add_argument('--ipv4',required=True)
    p.add_argument('--ipv6')
    a=p.parse_args()
    if not shutil.which('dig'):p.error('DNS preflight requires the dig command (Ubuntu package dnsutils)')
    try:
        host=name(a.hostname or a.domain,a.hostname is not None)
        result=check(host,expected(a.ipv4,4),expected(a.ipv6,6))
    except (UnicodeError,ValueError) as exc:p.error(str(exc))
    print(json.dumps(result,indent=2))
    return 0 if result['dns_match'] else 1
if __name__=='__main__':
    raise SystemExit(main())
