import hashlib, json, os, tempfile, time, types, unittest
from pathlib import Path
from unittest.mock import patch
import vault

class VaultDescriptorTests(unittest.TestCase):
    def test_normal_roundtrip_and_freshness(self):
        with tempfile.TemporaryDirectory(prefix='vault-fd-fixture-') as tmp:
            root=Path(tmp)
            cold=root/'cold'
            source=root/'source'
            cold.mkdir()
            source.mkdir()
            payload=b'cold archive normal regression'
            snap=source/('a'*24)
            snap.write_bytes(payload)
            meta=snap.with_suffix('.json')
            meta.write_text(json.dumps({
                'id':snap.name, 'size':len(payload),
                'sha256':hashlib.sha256(payload).hexdigest(),
            }))
            with (
                patch.object(vault,'base',cold),
                patch.object(vault,'src',source),
                patch.object(vault.shutil,'disk_usage',return_value=types.SimpleNamespace(free=4*1024**3)),
            ):
                stale=time.time()-27*3600
                os.utime(snap,(stale,stale))
                with self.assertRaisesRegex(RuntimeError,'snapshot stale or future dated'):
                    vault.update()
                self.assertEqual(vault.cold_paths(),[])
                fresh=time.time()-2
                os.utime(snap,(fresh,fresh))
                vault.update()
                vault.update()
                copies=vault.verify()
                self.assertEqual(len(copies),1)
                self.assertEqual(copies[0].read_bytes(),payload)
                vault.retire(copies[0])
                self.assertEqual(vault.cold_paths(),[])

if __name__=='__main__':
    unittest.main()
