"""Systemd oneshot. Accept bounded release IDs only; no commands or paths in requests."""
import json, os, re, stat, subprocess, time
from pathlib import Path
ROOT=Path('/var/lib/oa-ops/web')
PREFIX=('php','node','python')
def read(name):
    fd=os.open(ROOT/name,os.O_NOFOLLOW|os.O_NONBLOCK|os.O_RDONLY)
    with os.fdopen(fd,'rb') as f:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size>1048576:raise ValueError()
        return json.loads(f.read(1048577))

def required(sites):
    result=set()
    for s in sites:
        kind=s.get('runtime')
        if kind not in PREFIX or s.get('upstream') or s.get('enabled') is not True:continue
        rev=s['release']
        if not re.fullmatch('[0-9a-f]{24}',rev):raise ValueError()
        folder=ROOT/'releases'/rev
        if folder.resolve()!=folder or not folder.is_dir():raise ValueError()
        version=s.get('nodeVersion','24.24.0')
        if kind=='node':
            if not isinstance(version,str) or version not in ('22.24.0','24.24.0','26.15.0'):raise ValueError('unknown Node.js branch')
            if version!='24.24.0':
                node=Path('/opt/oa-ops/engines/24-83-v1/engine/node-versions')/version/'node'
                if node.resolve()!=node or not node.is_file():raise ValueError('Node.js branch unavailable')
                kind+=version
        elif 'nodeVersion' in s:raise ValueError('version belongs to Node.js')
        result.add('oa-'+kind+'@'+rev+'.service')
    if len(result)>4: raise ValueError()
    return result

def ctl(*args):
    return subprocess.check_output(['/usr/bin/systemctl','--no-pager','--no-legend',*args],text=True,timeout=8)

def main():
    # Let paired writes coalesce; read candidate before live so a commit never loses both.
    time.sleep(.18)
    wanted=set()
    try:
        draft=read('starting.json')
        if time.time()<draft['until']<time.time()+90:wanted.update(required(draft['sites']))
    except FileNotFoundError:pass
    wanted.update(required(read('live.json')['sites'].values()))
    if len(wanted)!=len({name.split('@',1)[1] for name in wanted}):raise ValueError('conflicting Node.js units for release')
    running=set(re.findall(r'oa-(?:php|node|node22\.24\.0|node26\.15\.0|python)@[a-f0-9]{24}\.service',
        ctl('list-units','--plain','--state=active,activating','oa-php@*.service','oa-python@*.service','oa-node@*.service',
            'oa-node22.24.0@*.service','oa-node26.15.0@*.service')))
    if wanted-running:ctl('start','--no-block',*sorted(wanted-running))
    if running-wanted:ctl('stop',*sorted(running-wanted))

if __name__=='__main__': main()
