#!/usr/bin/env python3
"""Build OpenWrt/ImmortalWrt packages (ipk + apk) for luci-app-tinc.

Produces:
  luci-app-tinc_<ver>_all.ipk   (opkg / ar archive)
  luci-app-tinc_<ver>_all.apk   (apk-tools 3.x / v2 format)

The .apk follows the apk-tools v2 container format (researched against
apk-tools source + a real Alpine v2 package):

  * two gzip members: control (cut) + data
  * datahash = sha256(compressed data.tar.gz)
  * .PKGINFO carries size (installed_size) and datahash
  * per-file APK-TOOLS.checksum.SHA1 in pax headers (plus ctime/atime)
  * pax header names use "./PaxHeaders/<path>"
  * arch = noarch
"""

import gzip
import hashlib
import io
import os
import subprocess
import sys
import tempfile

VERSION = "1.0-r1"
ARCH = "all"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "luci-app-tinc")

# Install layout inside the package.
FILES = [
    ("luasrc/controller/tinc.lua", "usr/lib/lua/luci/controller/tinc.lua", 0o644),
    ("luasrc/model/cbi/tinc.lua", "usr/lib/lua/luci/model/cbi/tinc.lua", 0o644),
    ("luasrc/view/tinc/overview.htm", "usr/lib/lua/luci/view/tinc/overview.htm", 0o644),
    ("root/etc/config/luci_tinc", "etc/config/luci_tinc", 0o644),
    ("root/etc/init.d/tinc", "etc/init.d/tinc", 0o755),
]

PKGINFO = (
    "pkgname = luci-app-tinc\n"
    "pkgver = 1.0-r1\n"
    "pkgdesc = LuCI support for tinc VPN\n"
    "arch = noarch\n"
    "license = GPL-2.0\n"
    "depend = tinc\n"
    "depend = luci-base\n"
)

CONTROL = (
    "Package: luci-app-tinc\n"
    "Version: 1.0-r1\n"
    "Architecture: all\n"
    "Section: luci\n"
    "Maintainer: tinc-one <tinc@example.com>\n"
    "License: GPL-2.0\n"
    "Depends: tinc, luci-base\n"
    "Description: LuCI support for tinc VPN - web UI to control the tinc mesh VPN daemon\n"
)


def tar_header(name, size, typeflag=b"0", mode=0o644):
    h = bytearray(512)
    nb = name.encode()
    h[0:min(len(nb), 100)] = nb[:100]
    h[100:108] = f"{mode:07o}\0".encode()
    h[108:116] = b"0000000\0"
    h[116:124] = b"0000000\0"
    h[124:136] = f"{size:011o}\0".encode()
    h[136:148] = b"00000000000\0"
    h[148:156] = b"        "
    h[156] = typeflag[0]
    h[257:263] = b"ustar\0"
    h[263:265] = b"00"
    h[265:297] = b"\0" * 32  # uname empty (matches apk_tar)
    h[297:329] = b"\0" * 32  # gname empty
    chk = sum(h)
    h[148:156] = f"{chk:06o}\0 ".encode()
    return bytes(h)


def pax_record(key, value):
    body = f" {key}={value}\n".encode()
    total = len(body) + len(str(len(body)))
    while True:
        nt = len(body) + len(str(total))
        if nt == total:
            break
        total = nt
    return f"{total} {key}={value}\n".encode()


def pad(buf, align=512):
    return buf + b"\0" * ((align - len(buf) % align) % align)


def stage_files(dest):
    for src, dst, mode in FILES:
        full = os.path.join(dest, dst)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        data = open(os.path.join(SRC, src), "rb").read()
        open(full, "wb").write(data)
        os.chmod(full, mode)


def build_ipk(outdir):
    d = tempfile.mkdtemp()
    data = os.path.join(d, "data")
    ctrl = os.path.join(d, "control")
    os.makedirs(ctrl)
    stage_files(data)

    open(os.path.join(d, "debian-binary"), "w").write("2.0\n")
    open(os.path.join(ctrl, "control"), "w").write(CONTROL)
    subprocess.run(["tar", "czf", os.path.join(d, "control.tar.gz"),
                    "-C", ctrl, "./control"], check=True)
    subprocess.run(["tar", "czf", os.path.join(d, "data.tar.gz"),
                    "-C", data, "."], check=True)

    with open(os.path.join(d, "debian-binary"), "rb") as f:
        deb = f.read()
    with open(os.path.join(d, "control.tar.gz"), "rb") as f:
        ct = f.read()
    with open(os.path.join(d, "data.tar.gz"), "rb") as f:
        dt = f.read()

    out = os.path.join(outdir, f"luci-app-tinc_{VERSION}_{ARCH}.ipk")
    members = [("debian-binary", deb), ("control.tar.gz", ct), ("data.tar.gz", dt)]
    out_b = io.BytesIO()
    out_b.write(b"!<arch>\n")
    for name, payload in members:
        # GNU ar header: name/ (slash-suffixed), decimal mtime/uid/gid/size,
        # octal mode without the leading '100', terminated by "`\n".
        hdr = (
            (name + "/").ljust(16) +
            "0".ljust(12) +
            "0".ljust(6) +
            "0".ljust(6) +
            "644".ljust(8) +
            str(len(payload)).ljust(10) +
            "`\n"
        ).encode()
        out_b.write(hdr)
        out_b.write(payload)
        if len(payload) % 2:
            out_b.write(b"\n")
    open(out, "wb").write(out_b.getvalue())
    return out


def build_apk(outdir):
    d = tempfile.mkdtemp()
    data = os.path.join(d, "data")
    stage_files(data)

    total_size = 0
    out = io.BytesIO()
    for root, dirs, files in os.walk(data):
        dirs.sort()
        files.sort()
        for name in dirs:
            arc = os.path.relpath(os.path.join(root, name), data)
            pax = pax_record("ctime", "0") + pax_record("atime", "0")
            out.write(tar_header(f"./PaxHeaders/{arc}", len(pax), b"x"))
            out.write(pad(pax))
            out.write(tar_header(arc, 0, b"5", 0o755))
        for name in files:
            full = os.path.join(root, name)
            arc = os.path.relpath(full, data)
            blob = open(full, "rb").read()
            total_size += len(blob)
            sha1 = hashlib.sha1(blob).hexdigest()
            pax = (pax_record("ctime", "0") + pax_record("atime", "0") +
                   pax_record("APK-TOOLS.checksum.SHA1", sha1))
            out.write(tar_header(f"./PaxHeaders/{arc}", len(pax), b"x"))
            out.write(pad(pax))
            out.write(tar_header(arc, len(blob), b"0", 0o755))
            out.write(pad(blob))
    out.write(b"\0" * 1024)
    data_gz = gzip.compress(out.getvalue(), compresslevel=9, mtime=0)
    datahash = hashlib.sha256(data_gz).hexdigest()

    pkginfo = PKGINFO + f"size = {total_size}\ndatahash = {datahash}\n"

    ctrl = io.BytesIO()
    pax_ctrl = pax_record("ctime", "0") + pax_record("atime", "0")
    ctrl.write(tar_header("./PaxHeaders/.PKGINFO", len(pax_ctrl), b"x"))
    ctrl.write(pad(pax_ctrl))
    ctrl.write(tar_header(".PKGINFO", len(pkginfo), b"0", 0o644))
    ctrl.write(pad(pkginfo.encode()))
    ctrl.write(b"\0" * 1024)
    ctrl_raw = ctrl.getvalue()
    while len(ctrl_raw) >= 512 and ctrl_raw[-512:] == b"\0" * 512:
        ctrl_raw = ctrl_raw[:-512]
    ctrl_gz = gzip.compress(ctrl_raw, compresslevel=9, mtime=0)

    out = os.path.join(outdir, f"luci-app-tinc_{VERSION}_{ARCH}.apk")
    open(out, "wb").write(ctrl_gz + data_gz)
    return out


if __name__ == "__main__":
    outdir = sys.argv[1] if len(sys.argv) > 1 else "dist"
    os.makedirs(outdir, exist_ok=True)
    ipk = build_ipk(outdir)
    apk = build_apk(outdir)
    print(f"built {ipk}")
    print(f"built {apk}")
