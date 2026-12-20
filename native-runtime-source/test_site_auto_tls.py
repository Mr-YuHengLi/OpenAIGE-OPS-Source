"""Offline owner/API, reconciliation, and automatic certificate publish regression."""
import contextlib
import copy
import json
import os
import stat
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest import mock

os.environ.setdefault('OPS_PANEL_HOST','panel.test')
import certs
import deployment
import ops


class AutoSiteCertificates(unittest.TestCase):
    HOST='customer.ops-demo-domain.com'
    OLD='old.ops-demo-domain.com'
    ALT='www.ops-demo-domain.com'
    IPV4='8.8.8.8'  # Input only; no network is used by these tests.
    START=1700000000

    def setUp(self):
        stack=contextlib.ExitStack()
        self.addCleanup(stack.close)
        here=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.web=here/'web'
        self.live=self.web/'live.json'
        self.ca=here/'ca'
        self.base=here/'tls'
        self.creds=here/'import'
        self.final=self.base/'sites'/(self.HOST+'.pem')
        self.status=self.base/'status.json'
        self.time=self.START
        self.valid_dns=True
        self.dns_queries=[]
        self.orders=[]
        for d in (self.ca,self.web/'releases',self.base/'panel',self.base/'sites',self.creds,here/'data/history',here/'data/db'):
            d.mkdir(parents=True)
        policy=dict(schema=2,provider='letsencrypt-http01',public_ipv4=self.IPV4,
                    acme_sha256='a'*64,domains={},auto_new_site_domains=True)
        self.raw=policy
        self.policy=deployment.parse_policy(json.dumps(policy).encode())
        guard=here/'cert.lock'
        guard.touch()
        # Keep real Linux flock, but use a local temp inode in the test.
        stack.enter_context(mock.patch.object(deployment,'root_regular',side_effect=lambda p,n:guard.open('rb')))
        stack.enter_context(mock.patch.object(deployment,'issuance',side_effect=lambda *a:self.policy))
        stack.enter_context(mock.patch.object(deployment,'acme_bin',return_value='/none'))
        # This suite qualifies site ownership and mocked ACME transitions.
        # The real edge gate and exact V3 ACK lifecycle are tested separately.
        stack.enter_context(mock.patch.object(certs,'assert_public_edge_proof'))
        stack.enter_context(mock.patch.object(certs,'publish',side_effect=self._publish_fixture))
        stack.enter_context(mock.patch.object(certs,'dns_view',side_effect=self._dns))
        stack.enter_context(mock.patch.object(certs,'request',side_effect=self._order))
        stack.enter_context(mock.patch.object(certs,'meta',side_effect=self._metadata))
        stack.enter_context(mock.patch.object(certs.time,'time',side_effect=lambda:self.time))
        for k,v in dict(WEB=self.web,CA=self.ca,BASE=self.base,CREDS=self.creds).items():
            stack.enter_context(mock.patch.object(certs,k,v))
        for k,v in dict(WEB=self.web,LIVE=self.live,REL=self.web/'releases',HIST=here/'data/history',
                        DB=here/'data/db',TLS=self.status).items():
            stack.enter_context(mock.patch.object(ops,k,v))
        for f in ('room','event','warmup'):
            stack.enter_context(mock.patch.object(ops,f))
        initial=ops.new_state()
        self.live.write_bytes(ops.pack(initial))

    def _publish_fixture(self,path,data,mode,group=None):
        # Real atomic file write and fsync; user/group provisioning is outside
        # this offline test. The certificate fixture is not used outside temp.
        return self.real_publish(path,data,mode)

    real_publish=staticmethod(certs.publish)

    def _dns(self,host):
        self.dns_queries.append(host)
        return dict(time=self.time,a=[self.IPV4] if self.valid_dns else [],aaaa=[],known=1,peers=1,mixed=False)

    def _order(self,host,policy,renew,*,binding=None):
        self.orders.append((host,renew,binding))
        pem=('signed order '+str(len(self.orders))).encode()
        final=self.base/'sites'/(host+'.pem')
        certs.publish_automatic(host,binding,policy,final,pem,lambda:certs.publish(final,pem,0o640))

    def _metadata(self,path,host):
        return dict(domain=host,start=self.START,expires=self.START+90*certs.DAY,
                    serial=path.read_bytes().decode(),type='CA 签发')

    def sites(self):
        return json.loads(self.live.read_bytes())

    def create(self,*,name='demo',domains=None,enabled=True,source='owner',edit=False):
        s=self.sites()
        q=dict(v=s['v'],name=name,domains=domains or [self.HOST],enabled=enabled,edit=edit)
        return ops.dispatch(s,'site',q,source=source)

    def item(self,host=None):
        return next(x for x in ops.certificates(self.sites())['items'] if x['domain']==(host or self.HOST))

    def test_owner_create_pending_then_issue_then_renew(self):
        start=self.sites()
        self.assertIs(ops.dispatch(start,'site',dict(v=start['v'],name='demo',domains=[self.HOST],enabled=True)),True)
        t=self.sites()['sites']['demo']['autoTLS'][self.HOST]
        self.assertRegex(t,r'^[0-9a-f]{24}$')
        self.assertTrue((self.web/'request').is_file())
        self.assertEqual(self.item()['state'],'pending')
        self.valid_dns=False
        certs.reconcile()
        self.assertEqual(self.item()['state'],'dns')
        self.assertEqual(self.item()['dnsState'],'absent')
        self.assertEqual(self.item()['retry'],self.START+900)
        self.assertFalse(self.orders)
        self.valid_dns=True
        self.time+=899
        certs.reconcile()
        self.assertEqual(self.dns_queries,[self.HOST])
        self.time+=1
        certs.reconcile()
        self.assertEqual(self.item()['state'],'ready')
        self.assertNotIn('binding',self.item())
        self.assertEqual(self.orders,[(self.HOST,False,t)])
        first=self.final.read_bytes()
        self.time+=1
        certs.reconcile()
        self.assertEqual(len(self.orders),1)
        self.time+=61*certs.DAY
        certs.reconcile()
        self.assertEqual(self.orders[-1],(self.HOST,True,t))
        self.assertNotEqual(first,self.final.read_bytes())

    def test_legacy_policy_preserves_exact_opt_in_only(self):
        old={**self.raw,'schema':1,'domains':{self.HOST:'http'}}
        del old['auto_new_site_domains']
        self.policy=deployment.parse_policy(json.dumps(old).encode())
        self.create()
        self.assertNotIn('autoTLS',self.sites()['sites']['demo'])
        self.assertTrue(self.policy.allows(self.HOST))
        self.assertFalse(self.policy.allows(self.ALT,'a'*24))
        self.assertFalse(self.policy.auto_sites)
        self.assertEqual(self.item()['state'],'pending')

    def test_import_disable_private_and_agent_avoid_implicit_enrollment(self):
        self.policy=deployment.parse_policy(json.dumps({**self.raw,'domains':{
            self.HOST:'import',self.OLD:'disabled'}}).encode())
        self.create(domains=[self.HOST,self.OLD,'demo.example.com','demo.test'])
        self.create(name='agent-site',domains=[self.ALT],source='agent')
        self.assertNotIn('autoTLS',self.sites()['sites']['demo'])
        self.assertNotIn('autoTLS',self.sites()['sites']['agent-site'])
        certs.reconcile()
        self.assertEqual(self.item()['state'],'external')
        self.assertEqual(self.item('demo.test')['state'],'disabled')
        self.assertEqual(self.item(self.ALT)['state'],'disabled')
        self.assertFalse(self.orders)

    def test_owner_explicitly_enrolls_existing_agent_created_domain(self):
        self.create(source='agent')
        self.assertEqual(self.item()['state'],'disabled')
        self.create(edit=True)
        self.assertEqual(self.item()['state'],'disabled')

        def approve(source='owner', release=None):
            s=self.sites()
            release=release if release is not None else s['sites']['demo']['release']
            return ops.dispatch(s,'site',dict(v=s['v'],name='demo',domains=[self.HOST],
                enabled=True,edit=True,release=release,approveCurrentAutoTLS=True),source=source)

        with self.assertRaises(ops.Problem): approve(source='agent')
        with self.assertRaises(ops.Problem): approve(release='stale')
        self.assertEqual(self.item()['state'],'disabled')
        approve()
        token=self.sites()['sites']['demo']['autoTLS'][self.HOST]
        self.assertEqual(self.item()['state'],'pending')
        approve()
        self.assertEqual(self.sites()['sites']['demo']['autoTLS'][self.HOST],token)
        self.valid_dns=False
        certs.reconcile()
        self.assertEqual(self.item()['state'],'dns')
        self.assertFalse(self.orders)
        self.valid_dns=True
        self.time+=900
        certs.reconcile()
        self.assertEqual(self.item()['state'],'ready')
        self.assertEqual(self.orders,[(self.HOST,False,token)])

    def test_disabled_then_enable_wakes_start_and_pause_during_order_stops(self):
        self.create(enabled=False)
        self.assertEqual(self.item()['state'],'disabled')
        (self.web/'request').unlink()
        self.create(edit=True)
        self.assertTrue((self.web/'request').is_file())
        grant=self.sites()['sites']['demo']['autoTLS'][self.HOST]
        real=certs.request.side_effect
        def pause(*args,**kwargs):
            self.create(edit=True,enabled=False)
            real(*args,**kwargs)
        with mock.patch.object(certs,'request',side_effect=pause):
            certs.reconcile()
        self.assertEqual(self.orders,[(self.HOST,False,grant)])
        self.assertFalse(self.final.exists())
        self.assertFalse(certs.ownership_file(self.HOST).exists())
        self.assertEqual(self.item()['state'],'disabled')

    def test_explicit_regrant_issues_fresh_and_retains_last_good_on_failure(self):
        self.create()
        original=self.sites()['sites']['demo']['autoTLS'][self.HOST]
        certs.reconcile()
        first=self.final.read_bytes()
        self.create(domains=[self.ALT],edit=True)
        self.create(name='second')
        grant=self.sites()['sites']['second']['autoTLS'][self.HOST]
        self.assertNotEqual(original,grant)
        self.assertNotEqual(certs.certdir(self.HOST,original),certs.certdir(self.HOST,grant))
        real=certs.request.side_effect
        def fail_order(host,policy,renew,*,binding):
            if host==self.HOST:
                self.assertFalse(renew)
                self.assertEqual(binding,grant)
                self.assertEqual(self.final.read_bytes(),first)
                raise certs.OrderError('CA 暂不可用')
            real(host,policy,renew,binding=binding)
        with mock.patch.object(certs,'request',side_effect=fail_order):
            certs.reconcile()
        self.assertEqual(self.item()['state'],'retry')
        self.assertEqual(self.final.read_bytes(),first)
        self.time+=900
        certs.reconcile()
        self.assertEqual(self.orders[-1],(self.HOST,False,grant))
        self.assertNotEqual(self.final.read_bytes(),first)
        self.assertEqual(self.item()['state'],'ready')

    def test_interrupted_regrant_receipt_keeps_prior_binding_for_served_bytes(self):
        self.create()
        original=self.sites()['sites']['demo']['autoTLS'][self.HOST]
        certs.reconcile()
        first=self.final.read_bytes()
        self.create(domains=[self.ALT],edit=True)
        self.create(name='second')
        grant=self.sites()['sites']['second']['autoTLS'][self.HOST]
        def interrupted():raise OSError('fixture did not replace file')
        with self.assertRaises(OSError):
            certs.publish_automatic(self.HOST,grant,self.policy,self.final,b'future certificate',interrupted)
        self.assertEqual(self.final.read_bytes(),first)
        allowed,proof=certs.automatic_material(self.HOST,self.final)
        self.assertTrue(allowed)
        self.assertEqual(proof['binding'],original)
        certs.reconcile()
        self.assertEqual(self.orders[-1],(self.ALT,False,self.sites()['sites']['demo']['autoTLS'][self.ALT]))
        self.assertIn((self.HOST,False,grant),self.orders)
        self.assertEqual(certs.automatic_material(self.HOST,self.final)[1]['binding'],grant)

    def test_stale_legacy_fields_do_not_block_unrelated_sites_or_regrant(self):
        self.create()
        original=self.sites()['sites']['demo']['autoTLS'][self.HOST]
        self.create(name='other',domains=[self.OLD])
        data=self.sites()
        data['sites']['demo']['domains']=[self.ALT]  # old binary left a stale grant
        self.live.write_bytes(ops.pack(data))
        overview=ops.certificates(self.sites())
        self.assertEqual({x['domain'] for x in overview['items']},{ops.PANEL,self.ALT,self.OLD})
        self.assertIsNone(certs.managed()[self.ALT])
        certs.reconcile()
        self.assertEqual([h for h,_,_ in self.orders],[self.OLD])
        self.create(edit=True,domains=[self.ALT,self.HOST])
        self.assertNotEqual(self.sites()['sites']['demo']['autoTLS'][self.HOST],original)

    def test_owner_rollback_and_agent_siteback_never_restore_historical_grants(self):
        self.create()
        historical=self.sites()
        self.create(edit=True,domains=[self.ALT])
        current=self.sites()
        ops.dispatch(current,'rollback',dict(v=current['v'],name=historical['v']))
        self.assertEqual(self.sites()['sites']['demo']['domains'],[self.HOST])
        self.assertNotIn('autoTLS',self.sites()['sites']['demo'])
        self.create(edit=True,domains=[self.ALT])
        current=self.sites()
        with mock.patch.object(ops,'resolve_retained_site_point',return_value=copy.deepcopy(historical['sites']['demo'])):
            ops.dispatch(current,'siteback',dict(v=current['v'],name='demo',**{'from':historical['v']}),source='agent')
        self.assertEqual(self.sites()['sites']['demo']['domains'],[self.HOST])
        self.assertNotIn('autoTLS',self.sites()['sites']['demo'])
        certs.reconcile()
        self.assertEqual(self.orders,[])

    def test_receipt_does_not_adopt_a_replaced_external_pem(self):
        self.create()
        certs.reconcile()
        self.final.write_bytes(b'external replacement after first OPS order')
        self.create(domains=[self.ALT],edit=True)
        self.create(name='second')
        certs.reconcile()
        self.assertEqual(self.item()['state'],'external')
        self.assertEqual(self.final.read_bytes(),b'external replacement after first OPS order')
        self.assertEqual(len([h for h,_,_ in self.orders if h==self.HOST]),1)

    def test_missing_public_bind_lock_prevents_dns_or_acme(self):
        self.create()
        @contextlib.contextmanager
        def missing():
            raise FileNotFoundError('fixture missing privileged lock')
            yield
        with mock.patch.object(deployment,'site_cert_lock',side_effect=missing):
            certs.reconcile()
        self.assertFalse(self.orders)
        self.assertFalse(self.dns_queries)
        self.assertEqual(self.item()['state'],'pending')
        self.assertEqual(self.item()['reason'],'EDGE_PROOF_PENDING')

    def test_stale_import_or_external_file_disallows_first_issue(self):
        self.create()
        self.final.write_bytes(b'manual certificate fixture')
        certs.reconcile()
        self.assertEqual(self.item()['state'],'external')
        self.assertFalse(self.orders)
        self.final.unlink()
        (self.creds/(self.HOST+'.pem')).write_bytes(b'configured import fixture')
        certs.reconcile()
        self.assertEqual(self.item()['state'],'external')
        self.assertFalse(self.final.exists())
        self.assertFalse(self.orders)

    def test_import_retains_only_matching_local_grants(self):
        self.create()
        before=self.sites()
        from_archive=copy.deepcopy(before)
        from_archive['sites']['demo']['autoTLS'][self.HOST]='b'*24
        from_archive['sites']['foreign']=dict(domains=[self.ALT],enabled=True,autoTLS={self.ALT:'c'*24})
        ops.retain_site_tls_enrollments(from_archive,before)
        self.assertEqual(from_archive['sites']['demo']['autoTLS'],before['sites']['demo']['autoTLS'])
        self.assertNotIn('autoTLS',from_archive['sites']['foreign'])

    def test_duplicate_routes_and_wrong_dns_state_are_fail_closed(self):
        self.create()
        data=self.sites()
        data['sites']['duplicate']=copy.deepcopy(data['sites']['demo'])
        self.live.write_bytes(ops.pack(data))
        certs.reconcile()
        self.assertFalse(self.orders)
        self.assertIsNone(certs.managed())
        cases=[
            dict(a=[self.IPV4],aaaa=['2600::1'],known=2,peers=2,mixed=False),
            dict(a=[self.IPV4],aaaa=[],known=1,peers=2,mixed=True),
            dict(a=['1.1.1.1'],aaaa=[],known=2,peers=2,mixed=False),
        ]
        for case in cases:self.assertTrue(certs.dns_ready(self.HOST,self.IPV4,case))

    def test_expiry_failure_retains_last_good_certificate(self):
        self.create()
        certs.reconcile()
        first=self.final.read_bytes()
        self.time+=61*certs.DAY
        with mock.patch.object(certs,'request',side_effect=certs.OrderError('签发机构限流，暂停重复申请')):
            certs.reconcile()
        self.assertEqual(self.item()['state'],'retry')
        self.assertEqual(self.item()['retry'],self.time+43200)
        self.assertEqual(self.final.read_bytes(),first)


    def test_actual_tls_key_and_san_are_validated_before_atomic_publication(self):
        self.create()
        binding=self.sites()['sites']['demo']['autoTLS'][self.HOST]
        trust=self.ca/'trust'
        trust.mkdir()
        ca_key,ca_cert=self.ca/'root.key',trust/'fixture.pem'
        def run(*args):
            return subprocess.run(['openssl',*map(str,args)],capture_output=True,check=True).stdout
        run('req','-new','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
            '-noenc','-keyout',ca_key,'-out',ca_cert,'-days','2',
            '-subj','/CN=Offline OPS fixture CA','-addext','basicConstraints=critical,CA:TRUE',
            '-addext','keyUsage=critical,keyCertSign,cRLSign')
        run('rehash',trust)
        def leaf(d,fixture):
            k,csr,crt,ext=(self.ca/(fixture+suffix) for suffix in ('.key','.csr','.pem','.ext'))
            run('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-noenc',
                '-keyout',k,'-out',csr,'-subj','/CN='+d)
            ext.write_text('subjectAltName=DNS:'+d+'\nextendedKeyUsage=serverAuth\n')
            run('x509','-req','-in',csr,'-CA',ca_cert,'-CAkey',ca_key,'-CAcreateserial',
                '-out',crt,'-days','2','-extfile',ext)
            return crt.read_bytes(),k.read_bytes()
        right,key=leaf(self.HOST,'right')
        wrong,mismatch=leaf(self.ALT,'wrong')
        seal=lambda f,d,c:certs.publish_automatic(self.HOST,binding,self.policy,f,d,c)
        with mock.patch.object(certs,'TRUST_PATH',trust),mock.patch.object(certs,'meta',wraps=self.real_metadata):
            certs.install(self.HOST,right+key,before_publish=seal)
            self.assertEqual(self.final.read_bytes(),right+key)
            with self.assertRaises(subprocess.CalledProcessError):
                certs.install(self.HOST,wrong+mismatch,before_publish=seal)
            with self.assertRaises(ValueError):
                certs.install(self.HOST,right+mismatch,before_publish=seal)
            self.assertEqual(self.final.read_bytes(),right+key)
    real_metadata=staticmethod(certs.meta)

    def test_distinct_acme_homes_and_tighter_schema(self):
        self.assertNotEqual(certs.certdir(self.HOST,'a'*24),certs.certdir(self.HOST,'b'*24))
        self.assertNotEqual(certs.certdir(self.HOST,'a'*24),certs.certdir(self.HOST))
        home=certs.ensure_cert_home('a'*24)
        self.assertEqual(stat.S_IMODE(home.stat().st_mode),0o700)
        home.chmod(0o750)
        with self.assertRaises(ValueError):certs.ensure_cert_home('a'*24)
        self.assertFalse(deployment.parse_policy(json.dumps({**self.raw,'auto_new_site_domains':1}).encode()).auto_sites)
        self.assertFalse(deployment.parse_policy(json.dumps({**self.raw,'schema':1}).encode()).auto_sites)


if __name__=='__main__':unittest.main()
