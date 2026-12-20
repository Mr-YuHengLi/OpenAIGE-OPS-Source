"""Worker integration against the real V3 ACK validator, no DNS or CA traffic."""
import contextlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

os.environ.setdefault('OPS_PANEL_HOST','panel.ops.test')
import certs
import deployment
import public_edge_authority
import public_edge_reconcile as edge


class WorkerProof(unittest.TestCase):
    PANEL='ops.worker-fixture-domain.com'
    SITE='demo.worker-fixture-domain.com'
    OTHER='other.worker-fixture-domain.com'
    GRANT='a'*24
    GENERATION='1'*64

    def setUp(self):
        stack=contextlib.ExitStack()
        self.addCleanup(stack.close)
        root=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.web=root/'web';self.run=root/'run';self.state=root/'state';self.ca=root/'ca'; self.base=root/'tls'
        self.guarded=self.run/'allow'
        self.live=self.web/'live.json'
        self.ackfile=self.run/'proof-ack.json'
        self.pointer=self.state/'current'
        self.record=self.guarded/self.SITE
        for directory in (self.web,self.guarded,self.state,self.ca,self.base/'panel',self.base/'sites'):
            directory.mkdir(parents=True)
        self.pointer.symlink_to('generations/'+self.GENERATION)
        self.policy=self.policy_with()
        self.inventory={'sites':{'demo':{'enabled':True,'release':'b'*24,'domains':[self.SITE],
                                          'autoTLS':{self.SITE:self.GRANT}}}}
        self.write_inventory()
        self.bootfile=root/'boot';self.bootfile.write_text('fixture-current-boot')
        self.now_ns=1_000_000_000
        lock=root/'guard'
        lock.touch()
        self.order=stack.enter_context(mock.patch.object(certs.subprocess,'Popen',side_effect=RuntimeError('fixture launch reached')))
        self.helper=stack.enter_context(mock.patch.object(deployment,'acme_bin',return_value='/fixture/no-actual-acme'))
        stack.enter_context(mock.patch.object(deployment,'issuance',side_effect=lambda *a:self.policy))
        stack.enter_context(mock.patch.object(deployment,'root_regular',side_effect=lambda *a:lock.open('rb')))
        stack.enter_context(mock.patch.object(certs,'PANEL',self.PANEL))
        stack.enter_context(mock.patch.object(certs,'WEB',self.web))
        stack.enter_context(mock.patch.object(certs,'CA',self.ca))
        stack.enter_context(mock.patch.object(certs,'BASE',self.base))
        stack.enter_context(mock.patch.object(certs,'CREDS',root/'imports'))
        token_dir=root/'webroot'/'.well-known'/'acme-challenge'
        token_dir.mkdir(parents=True)
        stack.enter_context(mock.patch.object(certs,'webroot',return_value=token_dir.parents[1]))
        stack.enter_context(mock.patch.object(certs.grp,'getgrnam',return_value=mock.Mock(gr_gid=os.getgid())))
        stack.enter_context(mock.patch.object(edge,'_BOOT',self.bootfile))
        stack.enter_context(mock.patch.object(edge,'_clock_ns',side_effect=lambda:self.now_ns))
        # Exact V3 checker with the dedicated test user's owned filesystem.
        # Production proof_authorized uses fixed privileged paths and UID 0.
        stack.enter_context(mock.patch.object(edge,'proof_authorized',
            side_effect=lambda host,digest:edge._ack_matches(self.state,self.run,host,digest,owner=os.geteuid())))

    def policy_with(self,schema=2,auto=True,extra=None):
        raw={'schema':schema,'provider':'letsencrypt-http01','public_ipv4':'8.8.8.8',
             'acme_sha256':'1'*64,'domains':{self.PANEL:'http',**(extra or {})}}
        if schema==2:raw['auto_new_site_domains']=auto
        return deployment.parse_policy(json.dumps(raw).encode())

    def write_inventory(self):
        self.live.write_text(json.dumps(self.inventory))

    def ack(self,*,scope=None,generation=None,boot=None,deadline=None):
        authority=public_edge_authority.snapshot(self.PANEL,self.policy,self.inventory)
        names=authority.sites if scope is None else scope
        receipt={'authority':authority.digest,'hosts':[self.PANEL,*names],
                 'generation':generation or self.GENERATION,'boot':boot or self.bootfile.read_text(),
                 'deadline':self.now_ns+30*10**9 if deadline is None else deadline}
        self.ackfile.write_text(json.dumps(receipt))
        expiry={k:receipt[k] for k in ('generation','boot','deadline')}
        for name in receipt['hosts']:(self.guarded/name).write_text(json.dumps(expiry))

    def cannot_launch(self,host=None,binding=None):
        with self.assertRaises(certs.EdgeProofPending):certs.request(host or self.SITE,self.policy,False,binding=binding)
        self.order.assert_not_called()

    def launch_reached(self,host=None,binding=None):
        with self.assertRaisesRegex(RuntimeError,'fixture launch reached'):
            certs.request(host or self.SITE,self.policy,False,binding=binding)
        self.assertEqual(self.order.call_count,1)
        self.order.reset_mock()

    def test_both_panel_and_exact_owner_site_require_current_ack(self):
        self.cannot_launch(self.PANEL)
        self.cannot_launch(binding=self.GRANT)
        self.helper.assert_not_called()
        self.ack()
        self.launch_reached(self.PANEL)
        self.launch_reached(binding=self.GRANT)

    def test_marker_missing_or_unacked_host_fail_closed(self):
        self.ack(scope=())
        self.cannot_launch(binding=self.GRANT)
        self.ack()
        self.record.unlink()
        self.cannot_launch(binding=self.GRANT)

    def test_wrong_boot_expired_wrong_generation_and_pending_transition(self):
        for spec in ({'boot':'before-current-boot'},{'deadline':self.now_ns-1},{'generation':'9'*64}):
            with self.subTest(spec=spec):
                self.ack(**spec)
                self.cannot_launch(binding=self.GRANT)
                self.cannot_launch(self.PANEL)
        self.ack()
        for name in ('pending.json','finishing.json','recovering.json'):
            f=self.state/name;f.write_text('{}')
            self.cannot_launch(binding=self.GRANT)
            f.unlink()
        self.launch_reached(binding=self.GRANT)

    def test_rebound_or_disabled_host_invalidates_old_ack(self):
        self.ack()
        site=self.inventory['sites']['demo']
        new='c'*24
        site['autoTLS'][self.SITE]=new
        self.write_inventory()
        self.cannot_launch(binding=self.GRANT)
        self.cannot_launch(binding=new)
        self.ack()
        self.launch_reached(binding=new)
        site['enabled']=False
        self.write_inventory()
        self.cannot_launch(binding=new)
        self.ack()
        self.cannot_launch(binding=new)

    def test_unrelated_content_revision_does_not_block_matching_ack(self):
        self.ack()
        self.inventory['sites']['demo']['release']='d'*24
        self.inventory['v']='b'*24
        self.write_inventory()
        self.launch_reached(binding=self.GRANT)

    def test_schema_one_exact_rule_unchanged_schema_two_manual_lane_gated(self):
        self.policy=self.policy_with(schema=1,extra={self.SITE:'http'})
        self.assertEqual(self.policy.schema,1)
        self.launch_reached(self.PANEL)
        self.launch_reached(self.SITE)
        self.policy=self.policy_with(auto=False,extra={self.SITE:'http'})
        self.assertFalse(self.policy.auto_sites)
        self.assertEqual(self.policy.schema,2)
        self.cannot_launch(self.PANEL)
        self.cannot_launch(self.SITE)
        self.ack()
        self.launch_reached(self.PANEL)
        self.launch_reached(self.SITE)
        self.inventory['sites']['demo']['enabled']=False
        self.write_inventory()
        self.ack()
        self.cannot_launch(self.SITE)

    def test_explicit_panel_and_site_do_not_adopt_manual_material(self):
        self.policy=self.policy_with(auto=False,extra={self.SITE:'http'})
        self.ack()
        for host,folder in ((self.PANEL,'panel'),(self.SITE,'sites')):
            final=self.base/folder/(host+'.pem')
            final.write_bytes(b'manual')
            with self.assertRaises(certs.OrderError):certs.request(host,self.policy,False)
            self.assertEqual(final.read_bytes(),b'manual')
        with mock.patch.object(certs,'meta',return_value={}),mock.patch.object(certs,'dns_view') as lookup:
            certs.reconcile()
            self.assertTrue(all(x['state']=='external' for x in json.loads((self.base/'status.json').read_bytes())['items']))
            lookup.assert_not_called()
        self.order.assert_not_called()

    def test_explicit_first_issue_interruption_renewal_and_late_manual_import(self):
        self.policy=self.policy_with(auto=False,extra={self.SITE:'http'})
        self.ack()
        for host,folder in ((self.PANEL,'panel'),(self.SITE,'sites')):
            final=self.base/folder/(host+'.pem')
            def write(data,before):
                certs.publish_exact(host,self.policy,final,data,before,lambda:final.write_bytes(data))
            write(b'first',None)
            before=certs.exact_owner(host,final)
            with self.assertRaises(OSError):
                certs.publish_exact(host,self.policy,final,b'interrupted',before,mock.Mock(side_effect=OSError()))
            self.assertEqual(before,certs.exact_owner(host,final))
            write(b'renewed',before)
            self.assertEqual(final.read_bytes(),b'renewed')
            after=certs.exact_owner(host,final)
            final.write_bytes(b'manual')
            with self.assertRaises(certs.OrderError):write(b'late',after)
            self.assertEqual(final.read_bytes(),b'manual')

    def test_explicit_import_appearing_during_first_order(self):
        self.ack()
        final=self.base/'panel'/(self.PANEL+'.pem')
        certs.CREDS.mkdir()
        (certs.CREDS/(self.PANEL+'.pem')).write_bytes(b'manual')
        commit=mock.Mock()
        with self.assertRaises(certs.OrderError):
            certs.publish_exact(self.PANEL,self.policy,final,b'first',None,commit)
        commit.assert_not_called()
        self.assertFalse(final.exists())

    def test_reconcile_pending_ack_then_immediate_resume(self):
        p=self.base/'status.json'
        dns=dict(a=[],aaaa=[],known=1,peers=1,mixed=False,time=int(certs.time.time()))
        with mock.patch.object(certs,'dns_view',return_value=dns) as lookout:
            certs.reconcile()
            states={x['domain']:x for x in json.loads(p.read_bytes())['items']}
            for h in (self.PANEL,self.SITE):
                self.assertEqual(states[h]['state'],'pending')
                self.assertEqual(states[h]['reason'],'EDGE_PROOF_PENDING')
            self.assertEqual(json.loads(p.read_bytes())['attempts'],{})
            lookout.assert_not_called()
            self.order.assert_not_called()
            self.ack()
            certs.reconcile()
            states={x['domain']:x for x in json.loads(p.read_bytes())['items']}
            self.assertEqual(states[self.PANEL]['state'],'dns')
            self.assertEqual(states[self.SITE]['state'],'dns')
            self.assertGreaterEqual(lookout.call_count,2)
            self.order.assert_not_called()

    def test_expired_ack_after_order_preserves_deployed_site_bytes(self):
        path=self.base/'sites'/(self.SITE+'.pem')
        self.ack()
        initial=b'existing exact fixture managed certificate'
        candidate=b'pending second fixture certificate'
        certs.publish_automatic(self.SITE,self.GRANT,self.policy,path,initial,lambda:path.write_bytes(initial))
        self.now_ns+=31*10**9
        with self.assertRaises(certs.EdgeProofPending):
            certs.publish_automatic(self.SITE,self.GRANT,self.policy,path,candidate,lambda:path.write_bytes(candidate))
        self.assertEqual(path.read_bytes(),initial)


if __name__=='__main__':unittest.main()
