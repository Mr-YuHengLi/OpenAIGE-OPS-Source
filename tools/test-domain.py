import ipaddress,runpy,socket,unittest
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path
m=runpy.run_path(str(Path(__file__).with_name('domain-preflight.py')))
ip=ipaddress.ip_address
class Cases(unittest.TestCase):
 def test_domain(self):
  self.assertEqual(m['name']('Example.COM.'),'ops.example.com')
  self.assertEqual(m['name']('lp.example.com',True),'lp.example.com')
  for n in ('https://example.com','example.com:443','203.0.113.1','localhost','-example.com','example.com..com'):
   with self.assertRaises(ValueError):m['name'](n)
 def test_records(self):
  good=ip('8.8.8.8'); wrong=ip('1.1.1.1'); v6=ip('2606:4700:4700::1111')
  for aaaa,a,wanted,expected in (
   (set(),{good},None,'match'),(set(),set(),None,'missing'),(set(),{wrong},None,'wrong_address'),
   (set(),{good,wrong},None,'multiple'),({v6},{good},v6,'match')):
   r=m['check']('ops.example.com',good,wanted,lambda h,f:a if f==4 else aaaa)
   self.assertEqual(r['records']['A']['status'],expected)
   self.assertEqual(r['dns_match'],expected=='match')
   self.assertFalse(r['public_enabled'] or r['https_verified'])
  r=m['check']('ops.example.com',good,None,lambda h,f:{good} if f==4 else {v6})
  self.assertEqual(r['records']['AAAA']['status'],'unexpected')
  def broken(h,f):raise socket.gaierror(socket.EAI_AGAIN,'temporary')
  self.assertEqual(m['check']('ops.example.com',good,None,broken)['records']['A']['status'],'resolver_error')
 def test_dns_command(self):
  with patch('shutil.which',return_value='/usr/bin/dig'), patch('subprocess.run') as run:
   run.return_value=SimpleNamespace(returncode=0,stdout=';; status: NOERROR, id: 1\nops.example.com. 60 IN CNAME node.example.com.\nnode.example.com. 60 IN A 8.8.8.8\n')
   self.assertEqual(m['lookup']('ops.example.com',4),{ip('8.8.8.8')})
   self.assertEqual(run.call_args.args[0][-2:],['ops.example.com.','A'])
   run.return_value.stdout=';; status: NXDOMAIN, id: 1\n'
   self.assertEqual(m['lookup']('ops.example.com',4),set())
   run.return_value.stdout=';; status: SERVFAIL, id: 1\n'
   with self.assertRaises(OSError):m['lookup']('ops.example.com',4)
if __name__=='__main__':unittest.main()
