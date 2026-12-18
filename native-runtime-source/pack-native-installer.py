#!/usr/bin/env python3
"""Build deterministic, unsigned artifacts for the standard native installer."""
import argparse
import ast
import hashlib
import io
import json
import os
import re
import stat
import struct
import subprocess
import zipfile
from pathlib import Path

PAYLOAD_WORKERS = frozenset({
    "deployment.py", "ops.py", "certs.py", "health.py", "auditlog.py",
    "jobplan.py", "site_edit_intent.py", "vault.py", "engines.py", "runner.py",
})
PAYLOAD_NAMES = PAYLOAD_WORKERS | {"native-panel"}
SCOPE = "native-linux-amd64-loopback"
MAX_FILE = 32 << 20
MAX_PACKAGE = 40 << 20


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def stable_read(path, max_bytes):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        first = os.fstat(stream.fileno())
        require(stat.S_ISREG(first.st_mode) and first.st_nlink == 1
                and 0 < first.st_size <= max_bytes, f"invalid file: {path.name}")
        data = stream.read(max_bytes + 1)
        last = os.fstat(stream.fileno())
        def stamp(st):
            return (st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode,
                    st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        require(len(data) == first.st_size and stamp(first) == stamp(last),
                f"file changed: {path.name}")
        return data


def contract(script, version, origin):
    require(re.fullmatch(r"[1-9][0-9]*\.[0-9]+\.[0-9]+", version) and
            re.fullmatch(r"[0-9a-f]{40}", origin), "invalid version or source commit")
    module = ast.parse(script, filename="install-native-system.py")
    expected = {"VERSION": version, "ORIGIN": origin, "SCOPE": SCOPE,
                "FORMAT": 1, "WORKERS": PAYLOAD_WORKERS}
    found = {}
    for item in module.body:
        if isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name):
            key = item.targets[0].id
            if key in expected:
                require(key not in found, f"duplicate installer contract: {key}")
                found[key] = ast.literal_eval(item.value)
    require(found == expected, "installer script does not match version/source/ABI pins")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True,
                       separators=(",", ":")) + "\n").encode("ascii")


def meta(name, data):
    return {"file": name, "bytes": len(data), "sha256": sha(data)}


def static_amd64_elf(elf):
    if not (len(elf) >= 64 and elf[:7] == b"\x7fELF\x02\x01\x01" and
            elf[16:18] in (b"\x02\x00", b"\x03\x00") and elf[18:20] == b"\x3e\x00"):
        return False
    offset, = struct.unpack_from("<Q", elf, 32)
    header_size, count = struct.unpack_from("<HH", elf, 54)
    if not (header_size == 56 and 1 <= count <= 128 and 64 <= offset and
            offset <= len(elf) - count * header_size):
        return False
    kinds = [struct.unpack_from("<I", elf, offset + i * header_size)[0]
             for i in range(count)]
    # PT_LOAD is present; PT_DYNAMIC and PT_INTERP are not.
    return 1 in kinds and 2 not in kinds and 3 not in kinds


def read_workers(checkout, origin, tree):
    require(re.fullmatch(r"[0-9a-f]{40}", origin) and
            re.fullmatch(r"[0-9a-f]{40}", tree), "invalid Git pins")
    def git(*args):
        return subprocess.run(["git", "-C", str(checkout), *args], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"}).stdout
    require(git("rev-parse", origin + "^{commit}").strip() == origin.encode() and
            git("rev-parse", origin + "^{tree}").strip() == tree.encode(),
            "source commit/tree mismatch")
    data = {}
    for name in sorted(PAYLOAD_WORKERS):
        path = "native-runtime-source/" + name
        row = git("ls-tree", origin, "--", path)
        require(row.startswith(b"100644 blob ") or row.startswith(b"100755 blob "),
                f"missing regular tracked source: {name}")
        size = int(git("cat-file", "-s", origin + ":" + path))
        require(0 < size <= MAX_FILE, f"out-of-range Git worker: {name}")
        blob = git("show", origin + ":" + path)
        require(len(blob) == size, f"Git worker size changed: {name}")
        data[name] = blob
    return data


def pack(script, payload, version, origin):
    contract(script, version, origin)
    require(set(payload) == PAYLOAD_NAMES, "wrong payload file set")
    require(static_amd64_elf(payload["native-panel"]),
            "native-panel must be a static Linux amd64 ELF")
    require(all(0 < len(data) <= MAX_FILE for data in payload.values()), "bad payload size")
    manifest = json_bytes({"version": version, "scope": SCOPE, "source_commit": origin,
                           "state_format": 1,
                           "entries": {name: sha(data) for name, data in payload.items()}})
    require(len(manifest) <= 4096 and
            len(manifest) + sum(map(len, payload.values())) <= MAX_PACKAGE,
            "unpacked payload exceeds installer limit")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as out:
        for name, data in sorted(dict(payload, **{"manifest.json": manifest}).items()):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | (0o755 if name == "native-panel" else 0o644)) << 16
            info.compress_type = zipfile.ZIP_STORED
            out.writestr(info, data)
    result = archive.getvalue()
    require(len(result) <= MAX_PACKAGE, "ZIP framing exceeds installer limit")
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--installer", type=Path, required=True)
    p.add_argument("--source-checkout", type=Path, required=True)
    p.add_argument("--source-tree", required=True)
    p.add_argument("--installer-sha256", required=True)
    p.add_argument("--panel-sha256", required=True)
    p.add_argument("--panel", type=Path, required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--source-commit", required=True)
    p.add_argument("--output", type=Path, required=True, help="new directory, not reused")
    a = p.parse_args()
    script = stable_read(a.installer, 1 << 20)
    require(sha(script) == a.installer_sha256, "installer SHA-256 mismatch")
    payload = read_workers(a.source_checkout, a.source_commit, a.source_tree)
    panel = stable_read(a.panel, MAX_FILE)
    require(sha(panel) == a.panel_sha256, "panel SHA-256 mismatch")
    payload["native-panel"] = panel
    archive = pack(script, payload, a.version, a.source_commit)
    names = {
        f"OpenAIGE-OPS-{a.version}-ubuntu-24.04-amd64.zip": archive,
        "install-native-system.py": script,
    }
    record = {"schema": 1, "source_commit": a.source_commit, "source_tree": a.source_tree, "version": a.version,
              "os": "ubuntu", "os_version": "24.04", "architecture": "amd64",
              "scope": SCOPE, "trust": "unsigned-content-hashes-not-signatures",
              "artifacts": [meta(n, names[n]) for n in sorted(names)],
              "payload": [meta(n, payload[n]) for n in sorted(payload)]}
    names["build-record.json"] = json_bytes(record)
    names["SHA256SUMS"] = "".join(f"{sha(names[n])}  {n}\n" for n in sorted(names)).encode("ascii")
    a.output.mkdir(mode=0o700)
    for name, data in sorted(names.items()):
        with (a.output / name).open("xb") as out:
            out.write(data)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, SyntaxError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"Packaging refused: {exc}")
