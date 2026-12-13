#!/usr/bin/env python3
# bde-rescue - recover data from interrupted BitLocker encryption
# Copyright (C) 2026 DNA64
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""
bde-rescue - recover data from a BitLocker volume whose encryption (or
decryption) was interrupted, including Windows 11 "Encrypt-On-Write" (EOW,
used-space-only) volumes that dislocker and cryptsetup refuse to open.

It never writes to the source. It reads the BitLocker metadata, obtains the
Full Volume Encryption Key (FVEK), and rebuilds a plain NTFS image block by
block: for each 64 KiB block it keeps either the raw data (never encrypted)
or the decrypted data (encrypted), whichever looks like real data.

Commands:
  info     SRC                      show header, metadata and key protectors
  key      SRC [key options]        unwrap and show the FVEK (redacted by default)
  probe    SRC [key options]        sample the volume; check the key and the layout
  recover  SRC --out IMG [options]  write the rebuilt volume to IMG

SRC is the BitLocker *partition* (e.g. /dev/sdb2) or an image of it. For a
whole-disk image add --offset <partition start in bytes>.

Key options (default: use a Clear Key protector if one exists):
  --recovery-password 111111-222222-...   48-digit recovery password
  --password                              prompt for the user password
  --bek FILE                              startup key file (.BEK)
  --fvek HEX                              raw FVEK (e.g. from another tool)

Requirements: Python 3.8+, numpy, cryptography
  Debian/Ubuntu: sudo apt install python3-numpy python3-cryptography

bde-rescue is an independent open-source tool. It is not made by, affiliated
with or endorsed by Microsoft. BitLocker is a trademark of Microsoft.
"""
import argparse, getpass, hashlib, os, struct, sys, time, uuid

try:
    import numpy as np
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM
    from cryptography.exceptions import InvalidTag
except ImportError as e:
    sys.exit(f"Missing module: {e.name}. Install with: sudo apt install python3-numpy python3-cryptography")

VERSION = "1.0"
SECTOR = 512
BLK = 64 * 1024
SUB = 4096
BATCH = 16 * 1024 * 1024
RANDOM_CHI = 400.0      # byte-histogram chi-square: random data ~255 +/- 23

PROTECTORS = {0x0000: "Clear key", 0x0100: "TPM", 0x0200: "Startup key (.BEK)",
              0x0500: "TPM + PIN", 0x0800: "Recovery password", 0x2000: "Password",
              0x0110: "TPM + startup key", 0x0510: "TPM + PIN + startup key"}
CIPHERS = {0x8000: "AES-CBC-128 + diffuser", 0x8001: "AES-CBC-256 + diffuser",
           0x8002: "AES-CBC-128", 0x8003: "AES-CBC-256",
           0x8004: "XTS-AES-128", 0x8005: "XTS-AES-256"}
XTS_METHODS = (0x8004, 0x8005)


def die(msg):
    sys.exit("error: " + msg)


# ---------------------------------------------------------------- source I/O
class Source:
    def __init__(self, path, offset=0):
        self.fd = os.open(path, os.O_RDONLY)
        self.base = offset
        self.size = os.lseek(self.fd, 0, os.SEEK_END) - offset
        if self.size <= 0:
            die("source is empty or --offset is past its end")

    def read(self, off, n):
        n = max(0, min(n, self.size - off))
        b = os.pread(self.fd, n, self.base + off)
        if len(b) < n:  # short read on some devices
            b += os.pread(self.fd, n - len(b), self.base + off + len(b))
        return b


# ---------------------------------------------------------- metadata parsing
def datums(buf, start, end):
    """Yield (pos, size, entry_type, value_type) for datums in buf[start:end]."""
    pos = start
    while pos + 8 <= end:
        size, etype, vtype, _ = struct.unpack_from("<HHHH", buf, pos)
        if size < 8 or pos + size > end:
            return
        yield pos, size, etype, vtype
        pos += size


class Metadata:
    def __init__(self, raw, offset):
        if raw[:8] != b"-FVE-FS-":
            raise ValueError("no -FVE-FS- signature")
        self.offset = offset
        self.version = struct.unpack_from("<H", raw, 10)[0]
        self.encrypted_size = struct.unpack_from("<Q", raw, 16)[0]
        self.boot_sectors = struct.unpack_from("<I", raw, 28)[0]
        self.copies = struct.unpack_from("<QQQ", raw, 32)
        self.boot_offset = struct.unpack_from("<Q", raw, 56)[0]
        md_size = struct.unpack_from("<I", raw, 64)[0]
        if md_size < 48 or md_size > len(raw) - 64:
            raise ValueError(f"implausible metadata size {md_size}")
        self.guid = uuid.UUID(bytes_le=bytes(raw[80:96]))
        self.method = struct.unpack_from("<H", raw, 100)[0]
        self.raw = raw
        self.end = 64 + md_size
        self.vmks, self.fvek_blob, self.offsets = [], None, []
        for pos, size, etype, vtype in datums(raw, 112, self.end):
            if etype == 0x0002 and vtype == 0x0008:
                self.vmks.append(VMK(raw, pos, size))
            elif etype == 0x0003 and vtype == 0x0005:
                self.fvek_blob = bytes(raw[pos + 8:pos + size])
            elif vtype == 0x000F:
                self.offsets.append((etype,) + struct.unpack_from("<QQ", raw, pos + 8))


class VMK:
    def __init__(self, raw, pos, size):
        self.guid = uuid.UUID(bytes_le=bytes(raw[pos + 8:pos + 24]))
        self.ptype = struct.unpack_from("<H", raw, pos + 34)[0]
        self.clear_key = self.salt = self.ccm = None
        for p, s, _, vt in datums(raw, pos + 36, pos + size):
            if vt == 0x0001 and s >= 44:
                self.clear_key = bytes(raw[p + 12:p + 44])
            elif vt == 0x0003 and s >= 28:
                self.salt = bytes(raw[p + 12:p + 28])
            elif vt == 0x0005:
                self.ccm = bytes(raw[p + 8:p + s])

    @property
    def name(self):
        return PROTECTORS.get(self.ptype, hex(self.ptype))


def find_metadata(src, override=None):
    hdr = src.read(0, SECTOR)
    cands = []
    if override is not None:
        cands = [override]
    elif hdr[3:11] == b"-FVE-FS-":
        cands = [o for o in struct.unpack_from("<QQQ", hdr, 0xB0) if 0 < o < src.size]
    elif hdr[3:11] == b"NTFS    ":
        die("this partition starts with a normal NTFS boot sector: it is not (or no longer) BitLocker")
    else:
        die("no BitLocker header at the start of SRC. Point SRC at the partition, "
            "or give --offset for a whole-disk image, or --meta-offset if sector 0 is damaged.")
    errors = []
    for o in cands:
        try:
            return Metadata(src.read(o, 65536), o), cands
        except ValueError as e:
            errors.append(f"{hex(o)}: {e}")
    die("no readable FVE metadata block (" + "; ".join(errors) + ")")


# -------------------------------------------------------------- key unwrapping
def ccm_unwrap(key, blob):
    nonce, mac, ct = blob[:12], blob[12:28], blob[28:]
    return AESCCM(key, tag_length=16).decrypt(nonce, ct + mac, None)


def stretch(initial_sha, salt):
    last = bytes(32)
    for i in range(0x100000):
        last = hashlib.sha256(last + initial_sha + salt + struct.pack("<Q", i)).digest()
    return last


def recovery_password_bytes(pw):
    groups = pw.replace(" ", "").split("-")
    if len(groups) != 8 or not all(g.isdigit() and len(g) == 6 for g in groups):
        die("recovery password must be 8 groups of 6 digits separated by dashes")
    out = b""
    for g in groups:
        v = int(g)
        if v % 11 or v // 11 > 0xFFFF:
            die(f"recovery password group {g} is invalid (typo?)")
        out += struct.pack("<H", v // 11)
    return out


def get_fvek(md, a, quiet=False):
    say = (lambda *x: None) if quiet else print
    if a.fvek:
        k = bytes.fromhex(a.fvek.replace(" ", ""))
        if len(k) not in (32, 64):
            die("--fvek must be 32 bytes (XTS-AES-128) or 64 bytes (XTS-AES-256) of hex")
        return k
    if md.fvek_blob is None:
        die("metadata has no FVEK entry")
    tries = []
    if a.recovery_password:
        init = hashlib.sha256(recovery_password_bytes(a.recovery_password)).digest()
        tries = [(v, "recovery password", init) for v in md.vmks if v.salt]
    elif a.password:
        pw = getpass.getpass("BitLocker password: ")
        init = hashlib.sha256(hashlib.sha256(pw.encode("utf-16-le")).digest()).digest()
        tries = [(v, "password", init) for v in md.vmks if v.salt]
    elif a.bek:
        data = open(a.bek, "rb").read()
        keys = [data[i + 12:i + 44] for i in range(0, len(data) - 44)
                if struct.unpack_from("<HHH", data, i) == (44, 0, 1)]
        tries = [(v, "startup key", k) for v in md.vmks for k in keys]
        if not keys:
            die("no key found in the .BEK file")
    else:
        tries = [(v, "clear key", v.clear_key) for v in md.vmks if v.ptype == 0x0000 and v.clear_key]
        if not tries:
            have = ", ".join(v.name for v in md.vmks) or "none"
            die(f"no Clear Key protector (protectors present: {have}). "
                "Use --recovery-password, --password, --bek or --fvek.")
    if not tries:
        die("this volume has no protector of the requested type")
    for v, kind, secret in tries:
        if v.ccm is None:
            continue
        key = secret
        if kind in ("recovery password", "password"):
            if v.salt is None:
                continue
            say(f"Deriving key from {kind} (about a million SHA-256 rounds) ...")
            key = stretch(secret, v.salt)
        try:
            vmk = ccm_unwrap(key, v.ccm)[12:44]
            fv = ccm_unwrap(vmk, md.fvek_blob)
        except InvalidTag:
            continue
        say(f"Unlocked with {kind} protector {v.guid}")
        method = struct.unpack_from("<H", fv, 8)[0]
        k = fv[12:12 + (64 if method == 0x8005 else 32)]
        return k
    die(f"the {tries[0][1]} did not unlock any protector (wrong value, or damaged metadata)")


def redact(k, show):
    return k.hex() if show else f"{k[:2].hex()}...{k[-2:].hex()} (hidden; add --show-key)"


# ---------------------------------------------------------------- XTS (vectorised)
class XTS:
    """XTS-AES decryption of many 512-byte sectors at once. Tweak = sector number."""
    def __init__(self, key):
        h = len(key) // 2
        self.k1 = Cipher(algorithms.AES(key[:h]), modes.ECB())
        self.k2 = Cipher(algorithms.AES(key[h:]), modes.ECB())

    def decrypt(self, data, first_sector):
        n = len(data) // SECTOR
        if n == 0:
            return b""
        tw = np.zeros((n, 2), dtype="<u8")
        tw[:, 0] = np.arange(first_sector, first_sector + n, dtype=np.uint64)
        e = self.k2.encryptor()
        t = np.frombuffer(e.update(tw.tobytes()) + e.finalize(), dtype="<u8").reshape(n, 2).copy()
        T = np.empty((n, SECTOR // 16, 2), dtype="<u8")
        for j in range(SECTOR // 16):
            T[:, j] = t
            carry = t[:, 1] >> np.uint64(63)
            t[:, 1] = (t[:, 1] << np.uint64(1)) | (t[:, 0] >> np.uint64(63))
            t[:, 0] = (t[:, 0] << np.uint64(1)) ^ (carry * np.uint64(0x87))
        c = np.frombuffer(data[:n * SECTOR], dtype="<u8").reshape(n, SECTOR // 16, 2)
        d = self.k1.decryptor()
        p = np.frombuffer(d.update((c ^ T).tobytes()) + d.finalize(), dtype="<u8").reshape(T.shape)
        return (p ^ T).tobytes()


# ---------------------------------------------------------------- classification
def chis(buf, blk):
    """Chi-square of each block's byte histogram against uniform (random ~255)."""
    a = np.frombuffer(buf, dtype=np.uint8)
    n = len(a) // blk
    if n == 0:
        return np.zeros(0)
    a = a[:n * blk].reshape(n, blk)
    h = np.stack([np.bincount(a[i], minlength=256) for i in range(n)])
    e = blk / 256.0
    return ((h - e) ** 2 / e).sum(axis=1)


def decide(cr, cd, prev):
    if cr < RANDOM_CHI and cd < RANDOM_CHI:
        return prev, True
    return ("R" if cr >= cd else "D"), False


# ---------------------------------------------------------------- commands
def cmd_info(src, md, cands, a):
    print(f"Source size            : {src.size} bytes ({src.size / 1e12:.2f} TB)")
    print(f"Metadata blocks        : {', '.join(hex(c) for c in cands)} (using {hex(md.offset)})")
    print(f"Metadata version       : {md.version}")
    print(f"Volume GUID            : {md.guid}")
    print(f"Cipher                 : {CIPHERS.get(md.method, hex(md.method))}")
    print(f"Encrypted size field   : {md.encrypted_size} bytes ({md.encrypted_size / 1e9:.1f} GB)")
    print(f"Relocated boot sectors : {hex(md.boot_offset)} ({md.boot_sectors} sectors)")
    for et, o, s in md.offsets:
        print(f"Offset/size datum      : type {hex(et)} at {hex(o)}, {s} bytes")
    print("Key protectors:")
    for v in md.vmks:
        print(f"  - {v.name:<22} ID {str(v.guid).upper()}")
    if any(v.ptype == 0x0800 for v in md.vmks):
        print("  (The recovery-key ID's first 8 characters are what Microsoft's recovery key page shows.)")
    if md.method not in XTS_METHODS:
        print("NOTE: only XTS volumes (Windows 10 1511 and later) are supported by recover.")


def cmd_key(src, md, a):
    k = get_fvek(md, a)
    print(f"FVEK ({len(k) * 8} bits of key material): {redact(k, a.show_key)}")
    if a.save_key:
        fd = os.open(a.save_key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, k.hex().encode() + b"\n"); os.close(fd)
        print(f"Saved to {a.save_key} (keep it private).")


def probe(src, xts, samples=1500, quiet=False):
    step = max(BLK, (src.size // samples) // BLK * BLK)
    rand = good = 0
    for o in range(0, src.size - 4 * BLK, step):
        raw = src.read(o, 4 * BLK)
        cr = chis(raw, BLK)
        if (cr < RANDOM_CHI).any():
            cd = chis(xts.decrypt(raw, o // SECTOR), BLK)
            rand += int((cr < RANDOM_CHI).sum())
            good += int(((cr < RANDOM_CHI) & (cd > 1000)).sum())
    if not quiet:
        print(f"Blocks sampled           : {(src.size // step) * 4}")
        print(f"Random-looking raw blocks: {rand}  (encrypted, or compressed files)")
        print(f"... that decrypt to data : {good}")
    return rand, good


def cmd_probe(src, md, a):
    xts = XTS(get_fvek(md, a))
    rand, good = probe(src, xts)
    if good:
        print("OK: the key works and some of the volume is encrypted. Run 'recover'.")
    elif rand:
        print("No sampled block decrypted to real data. Either the key is wrong, or the few random-looking\n"
              "blocks are compressed files and almost nothing was encrypted. 'recover' will still work in that case.")
    else:
        print("The volume looks unencrypted in every sample; 'recover' will essentially copy it.")


def cmd_recover(src, md, a):
    if os.path.realpath(a.out) == os.path.realpath(a.src):
        die("--out must not be the source")
    xts = XTS(get_fvek(md, a))
    if md.method not in XTS_METHODS and not a.fvek:
        die(f"cipher {CIPHERS.get(md.method, hex(md.method))} is not supported (XTS only)")
    out = os.open(a.out, os.O_WRONLY | os.O_CREAT, 0o644)
    start = 0
    if a.resume:
        start = max(0, (os.lseek(out, 0, os.SEEK_END) // BATCH - 1) * BATCH)
        print(f"Resuming at {start / 1e9:.1f} GB")
    maplog = open(a.out + ".map.txt", "a" if a.resume else "w")
    prev, run_kind, run_start = "R", None, start
    stats = {"R": 0, "D": 0, "amb": 0}
    t0, o, last = time.time(), start, 0.0

    def mark(kind, at):
        nonlocal run_kind, run_start
        if kind != run_kind:
            if run_kind:
                maplog.write(f"{run_kind} {run_start} {at}\n")
            run_kind, run_start = kind, at

    while o < src.size:
        raw = src.read(o, BATCH)
        cr = chis(raw, BLK)
        buf = bytearray(raw)
        if len(cr) == 0 or cr.min() >= RANDOM_CHI:       # all clearly plain: fast path
            mark("R", o); prev = "R"; stats["R"] += len(cr)
        else:
            dec = xts.decrypt(raw, o // SECTOR)
            cd = chis(dec, BLK)
            picks = []
            for i in range(len(cr)):
                p, amb = decide(cr[i], cd[i], prev)
                stats["amb"] += amb; stats[p] += 1
                picks.append(p)
                if p == "D":
                    buf[i * BLK:(i + 1) * BLK] = dec[i * BLK:(i + 1) * BLK]
                if i and p != picks[i - 1]:              # refine boundary at 4 KiB
                    s, e = (i - 1) * BLK, (i + 1) * BLK
                    sr, sd, q = chis(raw[s:e], SUB), chis(dec[s:e], SUB), picks[i - 1]
                    for j in range(len(sr)):
                        q, _ = decide(sr[j], sd[j], q)
                        x = s + j * SUB
                        buf[x:x + SUB] = (raw if q == "R" else dec)[x:x + SUB]
                mark(p, o + i * BLK)
                prev = p
        os.pwrite(out, bytes(buf), o)
        o += len(raw)
        if time.time() - last > 2 or o >= src.size:
            last = time.time()
            rate = (o - start) / max(1e-9, last - t0)
            eta = (src.size - o) / rate / 3600 if rate else 0
            print(f"\r  {o / 1e9:8.1f} / {src.size / 1e9:.1f} GB  {rate / 1e6:5.0f} MB/s  "
                  f"ETA {eta:5.1f} h  decrypted {stats['D'] * BLK / 1e9:.1f} GB", end="", flush=True)
        if not raw:
            break
    if run_kind:
        maplog.write(f"{run_kind} {run_start} {src.size}\n")
    maplog.close()
    print()

    # restore the original NTFS boot sectors
    restored = False
    if md.boot_offset and md.boot_sectors:
        n = md.boot_sectors * SECTOR
        raw = src.read(md.boot_offset, n)
        for label, b in (("plain", raw),
                         ("decrypted at backup location", xts.decrypt(raw, md.boot_offset // SECTOR)),
                         ("decrypted as sectors 0..", xts.decrypt(raw, 0))):
            if b[3:11] == b"NTFS    ":
                os.pwrite(out, b, 0); restored = True
                print(f"NTFS boot sectors restored ({label}).")
                break
    if not restored:
        print("WARNING: NTFS boot sector not found. Run 'testdisk' on the image and use 'Rebuild BS'\n"
              "or restore the backup boot sector from the end of the volume.")
    os.close(out)
    print(f"Done. Decrypted {stats['D'] * BLK / 1e9:.1f} GB, kept {stats['R'] * BLK / 1e9:.1f} GB raw, "
          f"{stats['amb']} ambiguous blocks.")
    print(f"Map of decisions: {a.out}.map.txt")
    print(f"Next: sudo mkdir -p /mnt/rescued && sudo mount -o ro,loop '{a.out}' /mnt/rescued")


def main():
    ap = argparse.ArgumentParser(prog="bde-rescue", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version",
                    version=f"bde-rescue {VERSION}\nCopyright (C) 2026 DNA64\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>\nThis is free software; there is NO WARRANTY.")
    sp = ap.add_subparsers(dest="cmd", required=True)

    def common(p, keys=True):
        p.add_argument("src")
        p.add_argument("--offset", type=lambda x: int(x, 0), default=0,
                       help="partition start in bytes, for whole-disk images")
        p.add_argument("--meta-offset", type=lambda x: int(x, 0),
                       help="byte offset of an FVE metadata block if sector 0 is damaged")
        if keys:
            g = p.add_mutually_exclusive_group()
            g.add_argument("--recovery-password")
            g.add_argument("--password", action="store_true")
            g.add_argument("--bek")
            g.add_argument("--fvek")
        return p

    common(sp.add_parser("info", help="show metadata and key protectors"), keys=False)
    k = common(sp.add_parser("key", help="unwrap and show the FVEK"))
    k.add_argument("--show-key", action="store_true")
    k.add_argument("--save-key", metavar="FILE")
    common(sp.add_parser("probe", help="check the key and sample the volume"))
    r = common(sp.add_parser("recover", help="rebuild the volume into an image"))
    r.add_argument("--out", required=True)
    r.add_argument("--resume", action="store_true")
    a = ap.parse_args()

    src = Source(a.src, a.offset)
    md, cands = None, []
    if a.cmd == "info" or not getattr(a, "fvek", None):
        md, cands = find_metadata(src, a.meta_offset)
    else:
        try:
            md, cands = find_metadata(src, a.meta_offset)
        except SystemExit:
            md = type("NoMeta", (), {"method": 0x8004 if len(bytes.fromhex(a.fvek)) == 32 else 0x8005,
                                     "boot_offset": 0, "boot_sectors": 0})()
            print("Metadata unreadable; continuing with --fvek only (boot sectors will not be restored).")
    if a.cmd == "info":
        cmd_info(src, md, cands, a)
    elif a.cmd == "key":
        cmd_key(src, md, a)
    elif a.cmd == "probe":
        cmd_probe(src, md, a)
    else:
        cmd_recover(src, md, a)


if __name__ == "__main__":
    main()
