#!/usr/bin/env python3
"""Build the privately qualified no-autostart edge dependency payload.

Run this as a release-builder, not as an installer. It authenticates Ubuntu
archive metadata against the installed Ubuntu archive keyring and copies only
the named data members. It never invokes apt/dpkg package-maintainer scripts,
downloads from a URL found in metadata, or modifies global service config.
"""
import argparse
import hashlib
from pathlib import Path
import io
import json
import lzma
import os
import re
import stat
import subprocess
import tarfile
import tempfile

UBUNTU_KEY=Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
PROGRAMS={
    "nginx":("1.24.0-2ubuntu7.23","usr/sbin/nginx","nginx-bin",
             "55446abb0bdac0866b0d0d8df09cdee2ebcd575e89b985531329bf19b89615d3"),
    "haproxy":("2.8.30-0ubuntu0.24.04.2","usr/sbin/haproxy","haproxy-bin",
               "d433060cb3aa92cb719c93e6aba0f83185403f67923e61a583c0b2f642f1600b"),
    "liblua5.4-0":("5.4.6-3build2","usr/lib/x86_64-linux-gnu/liblua5.4.so.0.0.0","liblua5.4.so.0",
                   "6a520259e5b06e86191a25af6d448387cdd2b3d291a0aa956ce272e84d071260"),
}
INDEX_NAME="main/binary-amd64/Packages.xz"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"}
ELF64_AMD64=b"\x7fELF\x02\x01"
SUITES={"noble","noble-updates","noble-security"}


class PackagingRefused(RuntimeError):
    pass


def require(ok,msg):
    if not ok:
        raise PackagingRefused(msg)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path,maxbytes):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and 0<s.st_size<=maxbytes,
                "Expected bounded ordinary artifact.")
        data=f.read(maxbytes+1)
        require(len(data)==s.st_size,"Artifact changed while reading.")
        return data


def fields(block):
    result={}
    continued=None
    for line in block.splitlines():
        if not line:
            continue
        if line.startswith((" ","\t")):
            require(continued is not None,"Malformed Debian control continuation.")
            result[continued]+="\n"+line.strip()
            continue
        key,sep,value=line.partition(":")
        require(bool(sep) and re.fullmatch(r"[A-Za-z0-9-]+",key) and key not in result,
                "Malformed signed Debian control fields.")
        result[key]=value.strip()
        continued=key
    return result


def checked(command):
    return subprocess.run(list(map(str,command)),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,env=ENV,timeout=45,check=True).stdout


def verified_index(signed,index):
    s=read(signed,512<<10)
    ix=read(index,16<<20)
    # Validate the precise bytes written into a private first-created file; the
    # signature check and parser never consume a mutable public path twice.
    with tempfile.TemporaryDirectory(prefix="oa-ubuntu-release-") as d:
        source=Path(d)/"InRelease"
        answer=Path(d)/"Release"
        source.write_bytes(s)
        checked(("/usr/bin/gpgv","--keyring",UBUNTU_KEY,"--output",answer,source))
        doc=fields(read(answer,512<<10).decode("utf-8"))
    require(doc.get("Origin")=="Ubuntu" and doc.get("Codename")=="noble" and
            doc.get("Suite") in SUITES and "main" in doc.get("Components","").split() and
            "amd64" in doc.get("Architectures","").split(),"Archive is not the allowed Ubuntu Noble main archive.")
    exact=[ln.split() for ln in doc.get("SHA256","").splitlines()
           if ln.split() and ln.split()[-1]==INDEX_NAME]
    require(len(exact)==1 and exact[0]==[digest(ix),str(len(ix)),INDEX_NAME],
            "Signed index SHA-256 or byte length differs.")
    with lzma.LZMAFile(io.BytesIO(ix)) as f:
        content=f.read((80<<20)+1)
    require(len(content)<=80<<20,"Ubuntu packages index exceeds build budget.")
    return doc["Suite"],digest(ix),content.decode("utf-8")


def package_entry(name,indices):
    version,_,_,expected=PROGRAMS[name]
    found=[]
    for suite,index_sha,text in indices:
        prefix="Package: "+name+"\n"
        for entry in text.split("\n\n"):
            if not entry.startswith(prefix):
                continue
            record=fields(entry)
            if (record.get("Architecture"),record.get("Version"),record.get("SHA256"))==("amd64",version,expected):
                found.append((suite,index_sha,record))
    require(bool(found),"No exact vetted dependency in signed archive metadata.")
    return sorted(found,key=lambda x:x[0])[0]


def selected_elf(name,deb,indices):
    version,member,output,expected=PROGRAMS[name]
    suite,index_sha,record=package_entry(name,indices)
    package=read(deb,8<<20)
    require(digest(package)==expected and record.get("Size")==str(len(package)),
            "Dependency does not match its signed Ubuntu package record.")
    # Only dpkg-deb's data tar reader is used, against copied authenticated
    # bytes. Do not unpack paths or execute pre/post-install scripts.
    with tempfile.TemporaryDirectory(prefix="oa-ubuntu-data-") as tmp:
        p=Path(tmp)/"input.deb";p.write_bytes(package)
        tar=checked(("/usr/bin/dpkg-deb","--fsys-tarfile",p))
    require(len(tar)<=24<<20,"Dependency payload exceeds static build budget.")
    with tarfile.open(fileobj=io.BytesIO(tar),mode="r:") as q:
        match=[item for item in q.getmembers() if item.name.removeprefix("./")==member]
        require(len(match)==1 and match[0].isreg() and 0<match[0].size<12<<20,
                "Expected one exact ordinary installed ELF data member.")
        stream=q.extractfile(match[0])
        require(stream is not None,"Dependency ELF cannot be read.")
        data=stream.read((12<<20)+1)
    require(data.startswith(ELF64_AMD64) and data[18:20]==b"\x3e\0","Dependency is not an amd64 ELF.")
    return output,data,{"package":name,"version":version,"archive":suite,"package_sha256":expected,
                        "index_sha256":index_sha,"elf_sha256":digest(data),"size":len(data)}


def build(inputs,metadata,destination):
    indices=[verified_index(release,packages) for release,packages in metadata]
    candidates=[selected_elf(name,inputs[name],indices) for name in PROGRAMS]
    destination.mkdir(mode=0o755,parents=False,exist_ok=False)
    result={}
    for output,data,entry in candidates:
        target=destination/output
        with target.open("xb") as f:f.write(data)
        target.chmod(0o644 if output.endswith(".so.0") else 0o755)
        result[output]=entry
    manifest=destination/"edge-dependencies.json"
    with manifest.open("x",encoding="ascii") as f:json.dump(result,f,sort_keys=True,separators=(",",":"))
    return manifest


def main(argv=None):
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--index",action="append",nargs=2,type=Path,required=True,metavar=("INRELEASE","PACKAGES_XZ"))
    cli.add_argument("--nginx",type=Path,required=True)
    cli.add_argument("--haproxy",type=Path,required=True)
    cli.add_argument("--liblua",type=Path,required=True)
    cli.add_argument("--out",type=Path,required=True)
    a=cli.parse_args(argv)
    try:
        build({"nginx":a.nginx,"haproxy":a.haproxy,"liblua5.4-0":a.liblua},a.index,a.out)
        print("QUALIFIED_UBUNTU_DATA_ONLY_EDGE_PAYLOAD")
        return 0
    except (PackagingRefused,OSError,ValueError,lzma.LZMAError,tarfile.TarError,subprocess.SubprocessError):
        print("UBUNTU_EDGE_PAYLOAD_REFUSED")
        return 1


if __name__=="__main__":
    raise SystemExit(main())
