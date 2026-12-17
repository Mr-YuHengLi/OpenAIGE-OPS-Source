"""Synthetic 5188 snapshots only. No existing installation or credentials are accessed."""
import copy, hashlib, json, os, sqlite3, sys, tarfile, tempfile
from pathlib import Path

HERE=Path(__file__).resolve().parent
LIB=HERE if (HERE/'preflight.py').is_file() else HERE.parent/'tools'
sys.path.insert(0,str(LIB))
import preflight


def expect(test,reason):
    if not test:raise RuntimeError(reason)


def output(path,obj):
    path.write_text(json.dumps(obj,separators=(',',':'),sort_keys=True),encoding='utf-8')


def sha(file):
    with file.open('rb') as data:return preflight.hexdigest(data)


def evidence(root):
    return {p.relative_to(root).as_posix():(p.stat().st_mtime_ns,sha(p) if p.is_file() else '/') for p in root.rglob('*')}


def seal(root):
    entries={}
    dirs=[]
    for p in root.rglob('*'):
        name=p.relative_to(root).as_posix()
        if name=='OFFLINE.json':continue
        if p.is_dir():dirs.append(name)
        else:entries[name]={'size':p.stat().st_size,'sha256':sha(p)}
    doc=root/'OFFLINE.json'
    output(doc,{'schema':preflight.SCHEMA,'directories':sorted(dirs),'entries':entries})
    return sha(doc)


def inspect(root,digest):
    before=evidence(root)
    result=preflight.inspect(root,digest)
    expect(before==evidence(root),'read-only check changed source')
    expect(not result['readyToCutOver'] and result['readOnly'],'false release authorization')
    return result


def exercise(tmp):
    copyroot=Path(tmp)/'synthetic'
    target=Path(tmp)/'blank-target'
    target.mkdir()
    copyroot.mkdir()
    for folder in ['db','history','web','backups']:(copyroot/folder).mkdir()
    for kind in ('agent','certificate'):output(copyroot/(kind+'-references.json'),[])
    namespace='1'*24
    old={'v':namespace,'when':1700000000,'why':'isolated','sites':{},'db':{},'dbSites':{},'jobs':{}}
    def add(label,symbol,enabled=True,runtime='static',upstream=''):
        rev=symbol*24
        name={'node':'server.js','php':'index.php','python':'app.py','static':'index.html'}[runtime]
        folder=copyroot/'web'/rev
        folder.mkdir()
        raw=f'{label} data'.encode()
        (folder/name).write_bytes(raw)
        old['sites'][label]={'domains':[label+'.invalid'],'size':len(raw),'release':rev,'enabled':enabled,'upstream':upstream,'runtime':runtime,'health':'/','quotaMiB':8192}
    add('a','2')
    old['sites']['a']['domains'].append('aux-a.invalid')
    add('b','3',enabled=False)
    output(copyroot/'live.json',old)
    witness=seal(copyroot)
    report=inspect(copyroot,witness)
    expect(report['equivalentInventory'] and report['counts']['currentSites']==2 and
           report['counts']['currentDomains']==3 and sum(s['enabled'] for s in report['siteMap'])==1,'static cohort: '+str(report))
    print('PASS explicit static domain aliases, active + paused, files, digests, 8192 MiB; no source/target writes',flush=True)
    previous=copy.deepcopy(old)
    previous['v']='4'*24
    output(copyroot/'history'/(previous['v']+'.json'),previous)
    add('nodeapp','5',runtime='node')
    add('phpapp','6',runtime='php')
    add('pyapp','7',runtime='python')
    add('proxy','8',upstream='test-alias')
    old['jobs']={'daily':{'kind':'backup','enabled':True,'at':'03:20'}}
    dbid='9'*24
    sql=sqlite3.connect(str(copyroot/'db'/dbid))
    sql.execute('CREATE TABLE receipts (order_no TEXT PRIMARY KEY, price NUMERIC)')
    sql.execute('INSERT INTO receipts VALUES(?,?)',('sku123',3))
    sql.commit()
    sql.close()
    old['db']['billing']=dbid
    old['dbSites']['billing']='a'
    output(copyroot/'live.json',old)
    cert={'site':'a','domain':'a.invalid','enabled':True,'fingerprint':'a'*64,'reference':'b'*64}
    output(copyroot/'certificate-references.json',[cert])
    policy={'name':'a','mode':'custom','grants':['site.publish','app.restart'],'expires':1900000000,'binding':'c'*64}
    agent={'slot':'d'*16,'fingerprint':'e'*64,'status':'active','policies':[policy]}
    revoked=copy.deepcopy(agent)
    revoked.update(slot='f'*16,status='revoked',fingerprint='0'*64)
    output(copyroot/'agent-references.json',[agent,revoked])
    tarid='a'*24
    targettar=copyroot/'backups'/tarid
    with tarfile.open(targettar,'w:gz') as out:
        out.add(copyroot/'live.json',arcname='live.json')
        for release in (copyroot/'web').iterdir():out.add(release,arcname='web/'+release.name)
        out.add(copyroot/'db'/dbid,arcname='db/'+dbid)
    meta={'id':tarid,'when':1700000100,'sites':6,'db':1,'size':targettar.stat().st_size,'sha256':sha(targettar)}
    output(targettar.with_suffix('.json'),meta)
    witness=seal(copyroot)
    mixed=inspect(copyroot,witness)
    expect('fatal' not in mixed,'mixed inventory fatal: '+str(mixed.get('fatal')))
    errors={x['code'] for x in mixed['blockers']}
    expected={'legacy_history_needs_revision_map','dynamic_runtime_required','proxy_target_required','schema_not_editable',
        'schedule_not_translated','named_database_mapping_required','certificate_custody_and_renewal_unverified',
        'legacy_identity_and_signature_unmapped','grant_scope_not_equivalent','legacy_epoch_expiry_not_translated',
        'legacy_whole_server_snapshot_not_translated'}
    expect(errors==expected,'incorrect blocker codes: '+str(errors^expected))
    expect(mixed['counts']['checkedSQLite']==1 and mixed['counts']['checkedTarArchives']==1 and mixed['counts']['currentSites']==6
           and mixed['counts']['history']==1 and mixed['counts']['agentReferences']==2 and mixed['counts']['grantsActivated']==0,
           'incomplete counts')
    expect('a.invalid' not in json.dumps(mixed) and 'd'*16 not in json.dumps(mixed),'sensitive output')
    print('PASS synthetic mixed inventory: 6 sites, node/php/python + proxy, history, SQLite, whole-host tar.gz, cert reference, active/revoked MCP',
          len(mixed['blockers']),'records blocked;',len(errors),'blocker kinds; grants enabled = 0',flush=True)
    live=copyroot/'live.json'
    payload=live.read_bytes()
    live.write_bytes(payload+b' ')
    expect(inspect(copyroot,witness).get('fatal')=='content_mismatch','changed source')
    live.write_bytes(payload)
    extra=copyroot/'web'/('2'*24)/'extra.txt'
    extra.write_text('unexpected')
    expect(inspect(copyroot,witness).get('fatal')=='unlisted_file','omitted artifact')
    extra.unlink()
    expect(inspect(copyroot,'0'*64).get('fatal')=='untrusted_inventory','unapproved manifest')
    meta['sha256']='0'*64
    output(targettar.with_suffix('.json'),meta)
    expect(inspect(copyroot,seal(copyroot)).get('fatal')=='backup_metadata','bad archive metadata')
    output(copyroot/'agent-references.json',[{'token':'not-a-real-secret'}])
    expect(inspect(copyroot,seal(copyroot)).get('fatal')=='agent_reference_fields','unsanitized input')
    expect(not list(target.iterdir()),'target changed')
    print('PASS changed, omitted, unpinned, damaged and unsanitized evidence rejected; target empty',flush=True)


def roster_fixture():
    """No live legacy files or private identity values. These are declarations,
    not credentials. Names, grants and history include mutually exclusive states.
    """
    moment=1700000190
    pending={'Name':'Awaiting','Key':'','Granted':0,'LastAck':0,'Revoked':0,'Deleted':0,'Policy':None,'Witness':'1'*64}
    first={**pending,'Name':'Default','Granted':moment-60,'LastAck':moment-11,'Key':bytes(range(32)).hex(),'Witness':'2'*64}
    def grant(mode,**extras):
        return {'name':'alpha','mode':mode,'release':'3'*24,'stage':'','back':'',
                'identity':'a'*64,'epoch':'b'*64,'expires':moment+3300,**extras}
    retired={**pending,'Name':'Old','Granted':moment-60,'LastAck':moment-50,'Revoked':moment-40,'Witness':'3'*64}
    custom={**first,'Name':'网站编辑','Witness':'4'*64,'Key':'4'*64,'Policy':grant('custom',
            grants=['read','publish','rollback','site.file.write','site.file.organize'],stage='a'*24,staticGeneration='d'*64)}
    old={**first,'Name':'Retained','Key':'5'*64,'Witness':'5'*64,'Policy':grant('operate',expires=moment-5,back='4'*24)}
    tomb={**retired,'Deleted':moment-4,'Witness':'6'*64}
    rows=[preflight.registration_snapshot(slot,data,moment) for slot,data in
          [('default',first),('1'*16,pending),('2'*16,retired),('3'*16,custom),('4'*16,old),('5'*16,tomb)]]
    for wrong in [{**pending,'Key':'z'*64},{**retired,'LastAck':moment+1},
                  {**first,'Policy':grant('custom',grants=['rollback'])},{**first,'Policy':grant('custom',grants=['read','read'])},
                  {**first,'Policy':grant('custom',grants=['host.shell'])},{**first,'Policy':grant('inspect',stage='z'*24)},
                  {**first,'Pending':[]},{**old,'Policy':grant('inspect',staticGeneration='a'*64)}]:
        try:preflight.registration_snapshot('default',wrong,moment)
        except preflight.Stop:pass
        else:raise RuntimeError('inconsistent or unsanitized public declaration accepted')
    return rows


def stage_fixture(with_roster=False):
    import base64
    with tempfile.TemporaryDirectory(prefix='offline-copy-') as tmp:
        src=Path(tmp).resolve()
        for folder in ['db','history','web','backups']:(src/folder).mkdir()
        body={'when':1700000000,'v':'0'*24,'why':'empty','sites':{},'db':{},'jobs':{
            'daily':{'kind':'backup','enabled':True,'at':'02:47','enabledAt':1699999000,'generation':'8'*24},
            'health':{'kind':'health','enabled':True,'at':'07:23'}}}
        output(src/'history'/(body['v']+'.json'),body)
        for i in range(1,4):
            rev=str(i)*24
            data=src/'web'/rev
            (data/'assets').mkdir(parents=True)
            home=('test-site-'+str(i)).encode()
            (data/'index.html').write_bytes(home)
            (data/'assets'/'logo.svg').write_bytes(b'<svg/>')
            body.update(v=str(i+3)*24,when=1700000000+i*60,why='deploy')
            body['sites']['alpha']={'domains':['alpha.invalid','www.alpha.invalid'],'release':rev,'enabled':i!=2,
                  'upstream':'','runtime':'static','quotaMiB':8192,'size':len(home)+6,'health':'/','changed':body['when']-1}
            output(src/('live.json' if i==3 else 'history/'+body['v']+'.json'),body)
        output(src/'certificate-references.json',[{'site':'alpha','domain':'alpha.invalid','enabled':True,
                'fingerprint':'b'*64,'reference':'c'*64}])
        client=hashlib.sha256(bytes(range(32))).hexdigest()
        output(src/'agent-references.json',[{'slot':'e'*16,'fingerprint':client,'status':'active','policies':[
            {'name':'alpha','mode':'custom','expires':1900000000,'grants':['site.publish'],'binding':'f'*64}]}])
        if with_roster:
            rows=roster_fixture()
            path=src/'agent-references.json'
            output(path,rows+[{**rows[0],'slot':'c'*16}])
            expect(inspect(src,seal(src)).get('fatal')=='duplicate_identity','duplicate key')
            output(path,rows+[{**rows[1],'status':'active','slot':'d'*16}])
            expect(inspect(src,seal(src)).get('fatal')=='active_reference','blank key treated as active')
            output(path,rows)
            report=inspect(src,seal(src))
            expect(report.get('counts',{}).get('grantsActivated')==0 and
                   report['counts']['agentReferences']==6,'reference gate')
            expect('legacy_identity_and_signature_unmapped' in {x['code'] for x in report['blockers']},'retained is not connected')
        source=seal(src)
        before=evidence(src)
        witness=preflight.Bundle(src,source)
        order=[i*24 for i in '045']
        for bad_order in [order[:-1],list(reversed(order)),order+order]:
            try:preflight.static_projection(witness,bad_order)
            except preflight.Stop:pass
            else:raise RuntimeError('invalid chronology accepted')
        raw=preflight.static_projection(witness,order)
        payload={k:base64.b64encode(witness.read(k)).decode() for k in witness.entries if k.startswith('web/')}
        expect(before==evidence(src),'physical source modified')
        body['jobs']['health']['cron']='0 * * * *'
        output(src/'live.json',body)
        try:preflight.static_projection(preflight.Bundle(src,seal(src)),order)
        except preflight.Stop as e:expect(str(e)=='unsupported_job','wrong unsupported job code')
        else:raise RuntimeError('cron reduced to daily')
        return {'Manifest':base64.b64encode(raw).decode(),'Data':payload,'Source':source,'SHA':hashlib.sha256(raw).hexdigest()}


if __name__=='__main__':
    if sys.argv[1:] in (['--stage-fixture'],['--stage-roster']):
        print(json.dumps(stage_fixture(sys.argv[1]=='--stage-roster'),separators=(',',':')))
        raise SystemExit(0)
    with tempfile.TemporaryDirectory(prefix='ops-migration-fixture-') as tmp:
        exercise(Path(tmp).resolve())
