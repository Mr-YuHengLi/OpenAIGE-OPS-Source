import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

import public_challenge_dirs as d
from public_edge_authority import ProofAuthority


@unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "disposable root-only descriptor test")
class ChallengeLayout(unittest.TestCase):
    def test_exact_token_leaf_ownership_and_idempotence(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            fd = os.open(path, d.D_FLAGS)
            try:
                with patch.object(d, "_open_http_root", return_value=os.dup(fd)):
                    d.provision(ProofAuthority("ops.customer-demo-domain.com", ("site.customer-demo-domain.com",), "a" * 64),
                                34678, 34679)
                with patch.object(d, "_open_http_root", return_value=os.dup(fd)):
                    d.provision(ProofAuthority("ops.customer-demo-domain.com", ("site.customer-demo-domain.com",), "a" * 64),
                                34678, 34679)
            finally:
                os.close(fd)
            for parent in (path, path / "site.customer-demo-domain.com"):
                well = (parent / ".well-known").stat()
                leaf = (parent / ".well-known/acme-challenge").stat()
                self.assertEqual((well.st_uid, well.st_gid, stat.S_IMODE(well.st_mode)), (0, 34679, 0o750))
                self.assertEqual((leaf.st_uid, leaf.st_gid, stat.S_IMODE(leaf.st_mode)), (34678, 34679, 0o750))

    def test_existing_foreign_dir_not_adopted(self):
        with tempfile.TemporaryDirectory() as tmp:
            preexisting = Path(tmp) / "foreign"
            preexisting.mkdir(0o700)
            descriptor = os.open(tmp, d.D_FLAGS)
            try:
                with self.assertRaises(d.ProofRootRefused):
                    d._step(descriptor, "foreign", 34678, 34679)
            finally:
                os.close(descriptor)
            self.assertEqual((preexisting.stat().st_uid, stat.S_IMODE(preexisting.stat().st_mode)), (0, 0o700))

    def test_root_provision_respects_duplicate_host_refusal_before_io(self):
        authority = ProofAuthority("ops.customer-demo-domain.com", ("ops.customer-demo-domain.com",), "a" * 64)
        with patch.object(d, "_open_http_root") as root:
            with self.assertRaises(d.ProofRootRefused):
                d.provision(authority, 34678, 34679)
        root.assert_not_called()


if __name__ == "__main__":
    unittest.main()
