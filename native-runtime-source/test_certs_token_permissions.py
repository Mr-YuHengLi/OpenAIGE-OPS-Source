"""Offline regression for publishable HTTP-01 token permissions."""
import os
from pathlib import Path
import subprocess
import sys
import unittest


class TokenPermissions(unittest.TestCase):
    def test_only_regular_token_file_becomes_group_readable(self):
        script = """
import os
from pathlib import Path
import stat
import tempfile
from certs import permit_http_tokens
with tempfile.TemporaryDirectory() as directory:
    challenge = Path(directory)
    token = challenge / "A0123456789abcdef"
    token.write_text("sample token")
    token.chmod(0o600)
    unrelated = challenge / "note.txt"
    unrelated.write_text("unrelated")
    unrelated.chmod(0o600)
    (challenge / "B0123456789abcdef").symlink_to(unrelated)
    permit_http_tokens(challenge, os.getgid())
    assert stat.S_IMODE(token.stat().st_mode) == 0o640
    assert stat.S_IMODE(unrelated.stat().st_mode) == 0o600
    assert token.read_text() == "sample token"
"""
        subprocess.run(
            [sys.executable, "-B", "-c", script],
            cwd=Path(__file__).resolve().parent, check=True,
            env={**os.environ, "OPS_PANEL_HOST": "panel.example.test"},
        )


if __name__ == "__main__":
    unittest.main()
