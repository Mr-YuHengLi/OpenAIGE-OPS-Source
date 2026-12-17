"""Read-only 5188 interchange preflight. No source discovery, private keys or write path."""
import argparse
import collections
import hashlib
import io
import json
import os
import re
import sqlite3
import stat
import tarfile
import time
from pathlib import Path, PurePosixPath

MIB = 1 << 20
ID = r'[a-f0-9]{24}'
HASH = r'[a-f0-9]{64}'
NAME = r'[a-z][a-z0-9-]{0,31}'
IDENT = r'[a-zA-Z][a-zA-Z0-9_]{0,39}'
DOMAIN = r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
SCHEMA = 'Openaige.5188.offline.v1'


class Stop(Exception):
    pass


def need(ok, reason='invalid_inventory'):
    if not ok:
        raise Stop(reason)


def matches(pattern, value):
    return isinstance(value, str) and bool(re.fullmatch(pattern, value))


def number(value):
    return type(value) is int and value >= 0


def pairs(items):
    out = {}
    for k, v in items:
        need(k not in out, 'duplicate_json_key')
        out[k] = v
    return out


def decode(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=pairs, parse_constant=lambda _:need(False))


def hexdigest(f):
    result = hashlib.sha256()
    while chunk := f.read(1 << 17):
        result.update(chunk)
    return result.hexdigest()


def clean(name):
    return (isinstance(name, str) and name and not name.startswith('/') and '\\' not in name and ':' not in name
            and all(p not in ('', '.', '..') and p == p.strip() and not p.endswith('.')
                    for p in name.split('/')) and not any(ord(c)<32 or ord(c)==127 for c in name))


def file_compatible(name):
    return (clean(name) and len(name.encode()) <= 240 and len(name.split('/')) <= 16
            and all(len(p.encode())<=100 and not p.startswith('.') and p.lower()!='web.config'
                    and not p.lower().endswith(('.key','.pem')) for p in name.split('/'))
            and not set(name).intersection('*?"<>|'))


def valid_domain(d):
    return (matches(DOMAIN,d) and len(d)<=244 and len(d.rsplit('.',1)[1])>1
            and not d.rsplit('.',1)[1].isdigit() and not (d=='localhost' or d.endswith('.localhost')))


def short(scope):
    return hashlib.sha256(scope.encode('utf-8')).hexdigest()[:12]



# The interchange carries only visible registration metadata and irreversible
# witnesses. It never carries client secrets, account files, challenges, signed
# command bodies, action handles, archived event payloads or live agent tokens.
SLOT = r'(?:default|[a-f0-9]{16})'
ROLES = {'inspect':['read'],'restart':['read','restart'],'publish':['read','publish','rollback'],
         'operate':['read','restart','publish','rollback']}
CUSTOM = {'read','restart','publish','rollback','site.file.write','site.file.organize'}


def witness_value(data):
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(',',':')).encode('utf-8')).hexdigest()


def accepted_grants(mode,grants):
    need(type(mode) is str and type(grants) is list and all(isinstance(v,str) for v in grants),'invalid_declaration')
    if mode=='custom':
        need(0<len(grants)<=len(CUSTOM) and set(grants)<=CUSTOM and len(grants)==len(set(grants))
             and ('rollback' not in grants or 'publish' in grants),'unknown_or_inconsistent_grant')
        return sorted(grants)
    need(mode in ROLES and not grants,'unknown_or_inconsistent_grant')
    return sorted(ROLES[mode])


def registration_snapshot(slot,public,observed):
    """Normalize a separately verified, sanitized *public* 5188 declaration.

    The source owner provides its digest and the visible declaration, not
    linkState JSON. The status is historical, never a proof of current liveness.
    """
    fields={'Name','Key','Granted','LastAck','Revoked','Deleted','Policy','Witness'}
    need(type(public) is dict and set(public)==fields and matches(SLOT,slot) and matches(HASH,public['Witness'])
         and number(observed) and observed>0,'public_declaration_fields')
    name=public['Name']
    need(type(name) is str and len(name.encode())<=120 and name==name.strip() and all(c.isprintable() for c in name),'invalid_display_label')
    key=public['Key']
    need(type(key) is str,'invalid_public_key')
    granted,ack,revoked,deleted=(public[k] for k in ['Granted','LastAck','Revoked','Deleted'])
    need(all(number(t) and t<=observed for t in [granted,ack,revoked,deleted]) and
        (not ack or granted and ack>=granted),'invalid_registration_time')
    if revoked or deleted:
        need(not key and public['Policy'] is None and (not granted or revoked>=granted)
          and (not deleted or deleted>=revoked) and (not ack or ack<=revoked),'invalid_tombstone')
        status='deleted' if deleted else 'revoked'
    elif not key:
        need(not granted and not ack and public['Policy'] is None,'invalid_profile')
        status='pending'
    else:
        need(matches(HASH,key) and int(key,16)!=0 and granted>0,'invalid_public_key')
        status='active'
    fp=hashlib.sha256(bytes.fromhex(key)).hexdigest() if key else ''
    r={'Name':name,'Recorded':observed,'Granted':granted,'LastAck':ack,'Revoked':revoked,'Deleted':deleted,
       'Witness':public['Witness'],'Stage':False,'Back':False,'StaticGeneration':False}
    policies=[]
    p=public['Policy']
    if p is not None:
        required={'name','mode','release','stage','identity','epoch','expires','back'}
        need(type(p) is dict and required<=set(p)<=required.union({'grants','staticGeneration'}) and
            matches(NAME,p['name']) and matches(ID,p['release']) and matches(HASH,p['epoch']) and matches(HASH,p['identity'])
            and number(p['expires']) and p['expires']>0,'legacy_policy_fields')
        need(all(p[k]=='' or matches(ID,p[k]) for k in ['stage','back']),'legacy_release_reference')
        grants=accepted_grants(p['mode'],p.get('grants',[]))
        need(not p['back'] or 'rollback' in grants,'unauthorized_rollback')
        if 'staticGeneration' in p:
            need(matches(HASH,p['staticGeneration']) and ('site.file.write' in grants or 'site.file.organize' in grants),'static_generation_shape')
        policies=[{'name':p['name'],'mode':p['mode'],'grants':p.get('grants',[]),'expires':p['expires'],'binding':witness_value(p)}]
        r.update(Stage=bool(p['stage']) and not p['back'] and 'publish' in grants,
                 Back=bool(p['back']) and 'rollback' in grants,StaticGeneration=bool(p.get('staticGeneration')))
    return {'slot':slot,'fingerprint':fp,'status':status,'policies':policies,'registration':r}


def registration_manifest(row):
    seen=row['registration']
    required={'Name','Recorded','Granted','LastAck','Revoked','Deleted','Witness','Stage','Back','StaticGeneration'}
    need(type(seen) is dict and set(seen)==required and matches(HASH,seen['Witness']) and type(seen['Name']) is str and
         len(seen['Name'].encode())<=120 and seen['Name'].strip()==seen['Name'] and all(c.isprintable() for c in seen['Name'])
         and all(type(seen[k]) is bool for k in ['Stage','Back','StaticGeneration']),'registration_fields')
    when=seen['Recorded']
    issued,ack,revoked,deleted=(seen[k] for k in ['Granted','LastAck','Revoked','Deleted'])
    need(number(when) and when>0 and all(number(t) and t<=when for t in [issued,ack,revoked,deleted])
         and (not ack or issued and ack>=issued),'registration_chronology')
    status=row['status']
    if status=='active':
        need(issued and not revoked and not deleted and matches(HASH,row['fingerprint']),'active_reference')
    else:
        need(status in ('pending','revoked','deleted') and not row['policies'] and row['fingerprint']==''
             and (bool(revoked) or bool(deleted))==(status!='pending') and bool(deleted)==(status=='deleted')
             and (not issued or revoked>=issued) and (not ack or ack<=revoked) and (not deleted or deleted>=revoked),'retired_reference')
    need(len(row['policies'])<=1,'legacy_policy_count')
    out={**seen,'Actions':[],'Site':'','Mode':'','Expires':0}
    if row['policies']:
        policy=row['policies'][0]
        actions=accepted_grants(policy['mode'],policy['grants'])
        out.update(Actions=actions,Site=policy['name'],Mode=policy['mode'],Expires=policy['expires'])
    need(not seen['Stage'] or 'publish' in out['Actions'],'invalid_stage')
    need(not seen['Back'] or 'rollback' in out['Actions'],'invalid_back')
    need(not seen['Stage'] or not seen['Back'],'conflicting_target')
    need(not seen['StaticGeneration'] or bool(set(out['Actions'])&{'site.file.write','site.file.organize'}),'static_generation_role')
    return out


def retained_entry(row):
    record={'Slot':row['slot'],'Fingerprint':row['fingerprint'],'Status':row['status'],'Policy':witness_value(row['policies'])}
    if 'registration' in row:record['Registration']=registration_manifest(row)
    return record



class Bundle:
    """Externally pinned allowlist. No path outside this explicit offline copy is accepted."""
    def __init__(self, source, approved_hash):
        self.root=Path(source)
        need(self.root.is_absolute() and self.root.resolve()==self.root and self.root.is_dir(),'copy_root')
        manifest=self.read('OFFLINE.json',8*MIB)
        need(matches(HASH,approved_hash) and hashlib.sha256(manifest).hexdigest()==approved_hash,'untrusted_inventory')
        data=decode(manifest)
        need(set(data)=={'schema','entries','directories'} and data['schema']==SCHEMA,'inventory_schema')
        self.entries=data['entries']
        self.directories=data['directories']
        need(isinstance(self.entries,dict) and 3<=len(self.entries)<=50000 and isinstance(self.directories,list),'inventory_size')
        need({'live.json','certificate-references.json','agent-references.json'}<=set(self.entries),'missing_category')
        need(all(clean(x) and not x.startswith('.') for x in [*self.directories,*self.entries]),'unsafe_name')
        self.witness=approved_hash
        self.verify()

    def open(self, name):
        need(clean(name),'unsafe_name')
        p=self.root
        for component in name.split('/'):
            p=p/component
            info=p.lstat()
            need(not stat.S_ISLNK(info.st_mode) and not getattr(info,'st_file_attributes',0)&0x400,'linked_path')
        need(stat.S_ISREG(info.st_mode) and info.st_nlink==1,'special_file')
        handle=p.open('rb')
        if not os.path.samestat(info,os.fstat(handle.fileno())):
            handle.close()
            raise Stop('source_changed')
        return handle

    def read(self,name,limit=4*MIB):
        with self.open(name) as f:
            data=f.read(limit+1)
        need(len(data)<=limit,'metadata_too_large')
        return data

    def verify(self):
        expected=set(self.directories)
        need(len(expected)==len(self.directories) and {'history','web','db','backups'}<=expected,'missing_tree')
        need(all(matches(r'history|db|backups|web(?:/'+ID+r'(?:/.*)?)?',p) for p in expected),'foreign_tree')
        need(len(expected)<=50000 and all(len(s.split('/'))<=32 for s in expected),'unsafe_depth')
        allowed={'live.json','certificate-references.json','agent-references.json'}
        for name,row in self.entries.items():
            need(name in allowed or matches(r'history/'+ID+r'\.json|db/'+ID+r'|web/'+ID+r'/.+|backups/'+ID+r'(?:\.json)?',name),'foreign_file')
            need(isinstance(row,dict) and set(row)=={'size','sha256'} and number(row['size']) and matches(HASH,row['sha256']),'inventory_entry')
        found=set()
        for d in ['']+sorted(self.directories,key=lambda p:(p.count('/'),p)):
            need(not d or d in found,'unverified_parent')
            with os.scandir(self.root/d) as children:
                for child in children:
                    path=d+'/'+child.name if d else child.name
                    info=child.stat(follow_symlinks=False)
                    need(not child.is_symlink() and not getattr(info,'st_file_attributes',0)&0x400,'linked_path')
                    if child.is_dir(follow_symlinks=False):
                        need(path in expected and stat.S_ISDIR(info.st_mode),'unlisted_directory')
                    else:
                        need(path=='OFFLINE.json' or path in self.entries,'unlisted_file')
                    found.add(path)
        need(found==set(self.entries)|expected|{'OFFLINE.json'},'inventory_mismatch')
        for name,ref in self.entries.items():
            with self.open(name) as body:
                need(os.fstat(body.fileno()).st_size==ref['size'] and hexdigest(body)==ref['sha256'],'content_mismatch')
        need(hashlib.sha256(self.read('OFFLINE.json',8*MIB)).hexdigest()==self.witness,'source_changed')


class Review:
    def __init__(self,source):
        self.data=source
        self.errors=[]
        self.counts=collections.Counter()
        self.shapes={}
        self.domains={}
        self.releases=set()
        self.databases=set()
        self.versions=set()
        self.plan=[]

    def block(self,code,resource='bundle'):
        issue={'code':code,'record':short(resource)}
        if issue not in self.errors:self.errors.append(issue)

    def scan(self):
        src=self.data
        for key in ['live.json']+sorted(p for p in src.entries if p.startswith('history/')):
            old=decode(src.read(key))
            current=key=='live.json'
            self.state(old,current)
            if not current:
                need(key=='history/'+old['v']+'.json','history_id')
                self.block('legacy_history_needs_revision_map',key)
        self.references()
        self.archives()
        for path in src.directories:
            if path.startswith('web/') and path.split('/')[1] not in self.releases:self.block('unreferenced_release',path)
        for path in src.entries:
            if path.startswith('db/') and path.split('/')[1] not in self.databases:self.block('unreferenced_database',path)
        # A second complete hash pass detects a changed or incomplete source snapshot.
        src.verify()
        return {'schema':SCHEMA,'source':src.witness,'readOnly':True,'readyToCutOver':False,
                'equivalentInventory':not self.errors,'counts':dict(self.counts),'siteMap':self.plan,'blockers':self.errors}

    def state(self,old,current):
        need(isinstance(old,dict) and {'v','when','why','sites','db','jobs'}<=set(old),'state_shape')
        ver=old['v']
        need(matches(ID,ver) and ver not in self.versions and number(old['when']) and isinstance(old['why'],str),'state_identity')
        self.versions.add(ver)
        self.counts['current' if current else 'history']+=1
        if set(old)-{'v','when','why','sites','db','jobs','dbSites'}:self.block('unmapped_state_fields',ver)
        sites,db,owners,jobs=old['sites'],old['db'],old.get('dbSites',{}),old['jobs']
        need(all(type(x) is dict for x in (sites,db,owners,jobs)) and set(owners)<=set(db),'state_collections')
        need(len(sites)<=256 and len(jobs)<=2048 and len(db)<=1024,'state_limits')
        for job in jobs:self.block('schedule_not_translated',ver+job)
        self.counts['scheduledJobs']+=len(jobs)
        totals=collections.Counter()
        per=collections.Counter()
        for dbname,dbid in db.items():
            ref=ver+':'+dbname
            need(matches(NAME,dbname) and matches(ID,dbid),'database_description')
            assigned=owners.get(dbname)
            if not assigned or assigned not in sites:self.block('database_owner_ambiguous',ref)
            per[assigned]+=1
            if per[assigned]>1:self.block('multiple_databases_not_equivalent',ref)
            key='db/'+dbid
            need(key in self.data.entries,'missing_database')
            totals[assigned]+=self.data.entries[key]['size']
            if dbid not in self.databases:
                self.databases.add(dbid)
                self.database(key)
            self.block('named_database_mapping_required',ref)
        bound=set()
        for id,site in sites.items():
            ref=ver+':'+id
            need(matches(NAME,id) and type(site) is dict and {'domains','enabled','upstream','release','size'}<=set(site),'site_shape')
            need(type(site['enabled']) is bool and number(site['size']) and type(site['upstream']) is str,'site_fields')
            if set(site)-{'domains','enabled','upstream','release','size','quotaMiB','runtime','health','changed'}:
                self.block('unmapped_site_fields',ref)
            if id.endswith('-') or id in ('ops','panel'):self.block('site_name_reserved',ref)
            names=site['domains']
            need(type(names) is list and 1<=len(names)<=16,'domain_count')
            for name in names:
                if not valid_domain(name) or name in bound:self.block('domain_conflict',ref)
                bound.add(name)
            if current:self.domains[id]=set(names)
            version=site['release']
            need(matches(ID,version) and 'web/'+version in self.data.directories,'release_missing')
            self.releases.add(version)
            kind=site.get('runtime','static')
            need(kind in ('static','node','php','python'),'runtime_unknown')
            if kind!='static':self.block('dynamic_runtime_required',ref)
            if site['upstream']:self.block('proxy_target_required',ref)
            if site.get('health','/')!='/':self.block('custom_health_check_required',ref)
            starts='web/'+version+'/'
            files={k[len(starts):]:v for k,v in self.data.entries.items() if k.startswith(starts)}
            dirs=[p[len(starts):] for p in self.data.directories if p.startswith(starts)]
            size=sum(v['size'] for v in files.values())
            if site['size']!=size:self.block('release_size_disagrees',ref)
            if len(files)+len(dirs)>4096:self.block('too_many_items',ref)
            if site['enabled'] and not site['upstream'] and kind=='static' and files and 'index.html' not in files:
                self.block('unverified_entrypoint',ref)
            folded=set()
            for name in [*files,*dirs]:
                entry=files.get(name)
                if not file_compatible(name) or name.lower() in folded:self.block('path_not_representable',ref+name)
                folded.add(name.lower())
                if entry and entry['size']>10*MIB:self.block('file_above_current_edit_limit',ref+name)
            quota=site.get('quotaMiB',8192)
            if not number(quota) or not 1<=quota<=8192 or size+totals[id]>quota*MIB:self.block('quota_not_representable',ref)
            if current:
                self.counts['currentSites']+=1
                self.counts['currentFiles']+=len(files)
                self.counts['currentDomains']+=len(names)
                self.counts['currentBytes']+=size+totals[id]
            self.plan.append({'ref':short(ref),'release':short(version),'current':current,'enabled':site['enabled'],
                'runtime':kind,'proxy':bool(site['upstream']),'domains':len(names),'quotaMiB':quota,
                'domainDigest':hashlib.sha256(json.dumps(names).encode()).hexdigest(),'files':len(files),
                'payloadDigest':hashlib.sha256(json.dumps([files,sorted(dirs)],sort_keys=True).encode()).hexdigest()})

    def database(self,key):
        self.counts['sqliteImages']+=1
        raw=self.data.entries[key]
        if not 512<=raw['size']<=32*MIB:
            self.block('database_size_not_supported',key)
            return
        with self.data.open(key) as f:
            header=f.read(100)
        need(header[:16]==b'SQLite format 3\x00','database_header')
        if header[18:20]!=b'\x01\x01':
            self.block('wal_or_journal_handoff_required',key)
            return
        try:
            db=sqlite3.connect((self.data.root/key).as_uri()+'?mode=ro&immutable=1',uri=True)
            try:
                stop=time.monotonic()+4
                db.set_progress_handler(lambda:time.monotonic()>stop,10000)
                db.execute('PRAGMA trusted_schema=OFF')
                db.execute('PRAGMA query_only=ON')
                db.execute('PRAGMA temp_store=MEMORY')
                need(db.execute('PRAGMA quick_check(1)').fetchall()==[('ok',)],'database_integrity')
                tables=db.execute('SELECT name,type FROM sqlite_schema LIMIT 33').fetchall()
                if not 1<=len(tables)<=32:self.block('table_count_unmapped',key)
                for name,kind in tables:
                    if kind!='table' or not matches(IDENT,name) or name.lower().startswith('sqlite_'):
                        self.block('schema_not_editable',key)
                        continue
                    cols=db.execute('PRAGMA table_info("'+name+'")').fetchmany(18)
                    if not 2<=len(cols)<=17 or cols[0][1:3]!=('id','INTEGER') or cols[0][5]!=1 or any(
                        not matches(IDENT,c[1]) or c[2] not in ('TEXT','INTEGER','REAL') or c[5] for c in cols[1:]):
                        self.block('schema_not_editable',key)
                self.counts['checkedSQLite']+=1
            finally:db.close()
        except sqlite3.Error:self.block('database_unverified',key)

    def references(self):
        certs=decode(self.data.read('certificate-references.json'))
        agents=decode(self.data.read('agent-references.json'))
        need(isinstance(certs,list) and isinstance(agents,list),'reference_categories')
        seen=set()
        for row in certs:
            need(isinstance(row,dict) and set(row)=={'site','domain','fingerprint','enabled','reference'},'certificate_reference_fields')
            domain,site=row['domain'],row['site']
            need(valid_domain(domain) and matches(NAME,site) and matches(HASH,row['fingerprint'])
                 and matches(HASH,row['reference']) and type(row['enabled']) is bool,'certificate_reference')
            if domain not in self.domains.get(site,set()) or domain in seen:self.block('certificate_binding_mismatch',domain)
            seen.add(domain)
            self.block('certificate_custody_and_renewal_unverified',domain)
        self.counts['certificateReferences']=len(certs)
        seen=set()
        fingerprints=set()
        for row in agents:
            fields={'slot','fingerprint','status','policies'}
            need(isinstance(row,dict) and set(row) in (fields,fields|{'registration'}),'agent_reference_fields')
            slot=row['slot']
            fp=row['fingerprint']
            details='registration' in row
            need(matches(SLOT if details else r'[a-f0-9]{16}',slot) and slot not in seen
                 and isinstance(row['policies'],list) and isinstance(fp,str),'agent_reference')
            if not details:
                need(matches(HASH,fp) and row['status'] in ('active','expired','revoked','pending'),'agent_reference')
            if fp:
                need(matches(HASH,fp) and fp not in fingerprints,'duplicate_identity')
                fingerprints.add(fp)
            seen.add(slot)
            # Slot signatures, epochs, expiry and restricted static edits are not interchangeable
            # with generic read/write. In particular, a previously denied permission stays denied.
            self.block('legacy_identity_and_signature_unmapped',slot)
            for entry in row['policies']:
                need(isinstance(entry,dict) and set(entry)=={'name','mode','grants','expires','binding'} and matches(NAME,entry['name'])
                     and isinstance(entry['grants'],list) and all(isinstance(s,str) for s in entry['grants'])
                     and isinstance(entry['mode'],str) and number(entry['expires']) and matches(HASH,entry['binding']),'grant_shape')
                if entry['name'] not in self.domains:self.block('orphan_grant',slot)
                if entry['mode']!='custom' or set(entry['grants'])-{'site.publish','site.rollback'}:
                    self.block('grant_scope_not_equivalent',slot)
                self.block('legacy_epoch_expiry_not_translated',slot)
                self.counts['policies']+=1
            if details:registration_manifest(row)
        self.counts['agentReferences']=len(agents)
        self.counts['grantsActivated']=0

    def archives(self):
        keys=[p for p in self.data.entries if p.startswith('backups/') and not p.endswith('.json')]
        need(len(keys)*2==sum(p.startswith('backups/') for p in self.data.entries),'archive_pairs')
        for key in keys:
            need(key+'.json' in self.data.entries,'missing_archive_sidecar')
            meta=decode(self.data.read(key+'.json',4096))
            ref=self.data.entries[key]
            need(set(meta)=={'id','when','sites','db','size','sha256'} and meta['id']==key.split('/')[1]
                 and all(number(meta[x]) for x in ('size','when','sites','db')) and meta['size']==ref['size']
                 and meta['sha256']==ref['sha256'],'backup_metadata')
            files={}
            old=None
            total=0
            with self.data.open(key) as body, tarfile.open(fileobj=body,mode='r|gz') as tar:
                for entry in tar:
                    name=entry.name
                    need(len(files)<50000 and clean(name) and name not in files and (entry.isfile() or entry.isdir())
                        and not entry.sparse and not entry.linkname and name.rstrip('/')==name,'backup_entry')
                    need(name=='live.json' or matches(r'web/'+ID+r'(?:/.+)?|db/'+ID,name),'backup_extra')
                    need(number(entry.size) and entry.size<=256*MIB,'backup_member_size')
                    total+=entry.size
                    need(total<=16*1024*MIB,'archive_budget')
                    if entry.isdir():
                        files[name]=None
                        continue
                    with tar.extractfile(entry) as file:
                        if name=='live.json':
                            need(entry.size<=4*MIB,'backup_metadata')
                            document=file.read()
                            old=decode(document)
                            files[name]=hashlib.sha256(document).hexdigest()
                        else:files[name]=hexdigest(file)
            need(isinstance(old,dict) and isinstance(old.get('sites'),dict) and isinstance(old.get('db'),dict),'backup_state')
            db=set(old['db'].values())
            releases={v['release'] for v in old['sites'].values()}
            need(len(db)==meta['db'] and len(releases)==meta['sites'] and
                 all(matches(ID,k) and files.get('db/'+k) for k in db) and
                 all(matches(ID,k) and 'web/'+k in files and files['web/'+k] is None for k in releases),'backup_membership')
            for path,hash_ in files.items():
                if path=='live.json':continue
                kind,rid,*_ = path.split('/')
                need(rid in (db if kind=='db' else releases),'orphan_archive_member')
                if hash_ and path in self.data.entries:
                    need(self.data.entries[path]['sha256']==hash_,'archive_reference_disagrees')
            self.counts['checkedTarArchives']+=1
            self.block('legacy_whole_server_snapshot_not_translated',key)


def static_projection(bundle,ordered_versions):
    """Frozen copies only. Return a private, deterministic map; never adopt live paths.

    'ordered_versions' must be supplied explicitly by the owner of the offline
    export. They attest its order (versions can share a second). Nothing here
    approves production cutover or duplicates the old issuer, jobs or grants.
    """
    report=Review(bundle).scan()
    retained={'legacy_history_needs_revision_map','schedule_not_translated',
              'certificate_custody_and_renewal_unverified','legacy_identity_and_signature_unmapped',
              'legacy_epoch_expiry_not_translated','grant_scope_not_equivalent',
              'legacy_whole_server_snapshot_not_translated'}
    need(not {x['code'] for x in report['blockers']}-retained,'incompatible_cohort')
    old=decode(bundle.read('live.json'))
    need(len(old['sites'])==1 and not old['db'],'single_static_only')
    id=next(iter(old['sites']))
    ordered=list(ordered_versions)
    versions={p.split('/')[1].split('.')[0] for p in bundle.entries if p.startswith('history/')}
    need(len(ordered)<=255 and set(ordered)==versions and len(set(ordered))==len(ordered),'need_complete_history_order')
    sequence=[]
    last=0
    def daily(raw):
        need(not set(raw)-{'kind','enabled','at','enabledAt','generation'} and raw.get('kind') in ('backup','health')
             and type(raw.get('enabled')) is bool and matches(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',raw.get('at'))
             and ('generation' not in raw or matches(ID,raw['generation']))
             and number(raw.get('enabledAt',0)),'unsupported_job')
        return {'Kind':raw['kind'],'At':raw['at'],'Enabled':raw['enabled'],
                'Generation':raw.get('generation',''),'EnabledAt':raw.get('enabledAt',0)}
    for key in ['history/'+v+'.json' for v in ordered]+['live.json']:
        image=decode(bundle.read(key))
        need(last<=image['when'] and image['when']>0,'history_out_of_order')
        last=image['when']
        need(not image['db'] and not image.get('dbSites') and (set(image['sites'])=={id} or
             (not image['sites'] and not any(r['Release'] for r in sequence))),'history_not_single_site')
        need(set(image['jobs'])=={'daily','health'},'unmapped_job_set')
        backup,health=daily(image['jobs']['daily']),daily(image['jobs']['health'])
        need(backup['Kind']=='backup' and health['Kind']=='health','unmapped_job_kind')
        row={'Revision':image['v'],'At':last,'Image':bundle.entries[key]['sha256'],'Backup':backup,'Health':health,
             'Release':'','Changed':0,'Names':[],'Enabled':False,'Bytes':0,'QuotaMiB':0,'Files':{}}
        if image['sites']:
            site=image['sites'][id]
            changed=site.get('changed',last)
            need(number(changed) and 0<changed<=last,'invalid_change_stamp')
            prefix='web/'+site['release']+'/'
            files={p[len(prefix):]:{'Digest':v['sha256'],'Size':v['size'],'Folder':False}
                   for p,v in bundle.entries.items() if p.startswith(prefix)}
            files.update({p[len(prefix):]:{'Digest':'','Size':0,'Folder':True}
                          for p in bundle.directories if p.startswith(prefix)})
            row.update(Release=site['release'],Changed=changed,Names=site['domains'],Enabled=site['enabled'],
                       Bytes=site['size'],QuotaMiB=site.get('quotaMiB',8192),Files=files)
        sequence.append(row)
    certs=[{'Name':c['domain'],'Fingerprint':c['fingerprint'],'Reference':c['reference'],'Enabled':c['enabled']}
           for c in decode(bundle.read('certificate-references.json'))]
    agents=[retained_entry(a) for a in decode(bundle.read('agent-references.json'))]
    archives=[{'ID':p.split('/')[1],'Digest':v['sha256'],'Size':v['size']}
              for p,v in sorted(bundle.entries.items()) if p.startswith('backups/') and not p.endswith('.json')]
    result={'Schema':'Openaige.5188.static-shadow.v1','Source':bundle.witness,'Site':id,
            'Versions':sequence,'Certificates':certs,'Clients':agents,'Backups':archives}
    bundle.verify()
    return json.dumps(result,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode('utf-8')


def inspect(source,approved_hash):
    try:return Review(Bundle(source,approved_hash)).scan()
    except (Stop,OSError,ValueError,TypeError,KeyError,RecursionError,EOFError,tarfile.TarError,AttributeError) as err:
        return {'schema':SCHEMA,'readOnly':True,'readyToCutOver':False,'equivalentInventory':False,
                'fatal':str(err) if isinstance(err,Stop) else 'malformed_or_inaccessible_source'}


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--copy',required=True)
    cli.add_argument('--sha256',required=True)
    options=cli.parse_args()
    checked=inspect(options.copy,options.sha256)
    print(json.dumps(checked,sort_keys=True,ensure_ascii=True,separators=(',',':')))
    # No passing result here constitutes release approval. Zero means only that all
    # representation checks in this inventory met the supported subset.
    raise SystemExit(2 if 'fatal' in checked else 1 if checked['blockers'] else 0)
