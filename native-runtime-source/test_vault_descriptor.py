"""Cold-vault checks using ordinary isolated backup data."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import vault


class VaultRoundTrip(unittest.TestCase):
    def test_update_verify_and_retire(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            cold = root / "cold"
            source = root / "src"
            cold.mkdir()
            source.mkdir()
            body = b"normal isolated archive fixture"
            snapshot = source / ("a" * 24)
            snapshot.write_bytes(body)
            snapshot.with_suffix(".json").write_text(json.dumps({
                "id": snapshot.name,
                "size": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
            }))
            with (
                patch.object(vault, "base", cold),
                patch.object(vault, "src", source),
                patch.object(vault.shutil, "disk_usage", return_value=SimpleNamespace(free=4 * 1024**3)),
            ):
                vault.update()
                vault.update()
                copies = vault.verify()
                self.assertEqual(len(copies), 1)
                self.assertEqual(copies[0].read_bytes(), body)
                vault.retire(copies[0])
                self.assertEqual(vault.cold_paths(), [])


if __name__ == "__main__":
    unittest.main()
