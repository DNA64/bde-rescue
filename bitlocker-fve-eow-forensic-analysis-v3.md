# Forensic Analysis and Recovery of an Interrupted Windows 11 BitLocker Encrypt-On-Write (EOW) Volume

**Date:** December 8, 2026
**Version:** 3.1: updated with the successful recovery, corrected offsets, cipher and script errors, and redacted key material
**Subject:** Partial BitLocker EOW encryption: metadata layout, why the standard tools failed, and the method that recovered the data

---

## Abstract

Windows 11 Automatic Device Encryption can start BitLocker in **Encrypt-On-Write (EOW)** mode, also called "used space only" encryption, on a newly attached data volume. While it runs, the Volume Master Key (VMK) is protected only by a **Clear Key** protector. No TPM protector or 48-digit recovery password has been added yet. In this incident, encryption of a 4 TB NTFS data volume was interrupted after a motherboard replacement, when the existing Windows 11 installation was booted on the new hardware. The volume had never been deliberately encrypted. The interruption left plaintext and ciphertext regions mixed on the disk, the original NTFS boot sectors relocated, and an EOW information structure that neither Windows nor the open-source Linux tools would accept.

This document records the on-disk structures, explains why `dislocker`, `cryptsetup`, UFS Explorer Professional Recovery and the earlier manual `dm-crypt` mappings failed, and describes the method that worked. That method is a read-only, block-by-block merge of the raw and decrypted views of the clone, which needs no EOW bitmap parser. The merge produced a mountable NTFS image. The image reports **185 GB allocated**, and `du` finds **184 GB of reachable files**. A small number of directory entries are unreadable. The source clone was never modified.

---

## 1. Incident Overview and Volume Geometry

| Item | Value |
| :--- | :--- |
| Volume | GPT partition 2 (`/dev/sda2` on the clone), starting at LBA `32,768` after a 16 MiB Microsoft Reserved partition |
| Size | `4,000,768,327,680` bytes = `7,814,000,640` × 512-byte sectors (3.64 TiB) |
| File system | NTFS, 4 KiB clusters |
| Trigger | Motherboard replaced; the existing Windows 11 installation (not reinstalled) was booted on the new hardware. Device Encryption started on the existing, previously unencrypted data volume and was interrupted |
| Preservation | Original drive cloned sector-by-sector to an identical 4 TB drive and set aside. All work was done on the clone. The output went to a separate 5 TB drive (`/dev/sdc1`, NTFS). |
| Analysis environment | Zorin OS 18.1 Pro live USB with persistence; dislocker 0.7.2; Python 3 with numpy |

### 1.1 On-disk structures

The values below are given as byte offsets within the partition. The anchor is the relocated boot-sector location, LBA `6,672,256`, which was used successfully in the working device-mapper table. The other rows are derived from it at 64 KiB spacing.

| Structure | Byte offset (dec) | Byte offset (hex) | 512-byte sector | Notes |
| :--- | :--- | :--- | :--- | :--- |
| BitLocker volume header (`-FVE-FS-`) | `0` | `0x0` | `0` | Replaces the NTFS boot sector at sector 0 |
| FVE metadata block 1 | `3,415,998,464` | `0xcb9c0000` | `6,671,872` | Three identical copies, 64 KiB apart |
| FVE metadata block 2 | `3,416,064,000` | `0xcb9d0000` | `6,672,000` | |
| FVE metadata block 3 | `3,416,129,536` | `0xcb9e0000` | `6,672,128` | |
| Relocated NTFS boot sectors | `3,416,195,072` | `0xcb9f0000` | `6,672,256` | 16 sectors (8 KiB), **plaintext** |
| EOW region start | `3,416,260,608` | `0xcba00000` | `6,672,384` | |
| EOW information structure | `3,416,268,800` | `0xcba02000` | `6,672,400` | Location reported by dislocker; failed its validation |
| EOW journal/bitmap extents | `0xcba8c000`–`0xcbc34000` | | `6,673,504`–`6,676,896` | |
| `$MFT` record 0 | `3,221,225,472` | `0xc0000000` | `6,291,456` | Cluster `786,432`, **encrypted** |
| End of the old mapping's crypt segment | `128,040,128,512` | `0x1dcfc95000` | `250,078,376` | About 119.2 GiB |

> **Correction from v2:** in v2 the hex column for metadata blocks 1–3 and the relocated boot sectors was one 64 KiB block too low (`0xcb9b0000`–`0xcb9e0000`), and it did not match the decimal and sector columns. "`0xcba00000 − 0x20000`" was also wrong: the boot sectors sit at `0xcba00000 − 0x10000`. The EOW lower bound `0xccc1c000` given in v2 is LBA `6,709,472`, not `6,688,256`. If the original drive is ever re-examined, confirm the block offsets with `dislocker-metadata` or Appendix A before relying on them.

---

## 2. Key Hierarchy and Encryption State

### 2.1 Clear Key only, no recovery password

The metadata held a single VMK protector of type **Clear Key** (`0x0000`). The key chain is:

1. **Clear key:** a 32-byte AES key stored in plaintext inside the VMK datum (a key sub-datum, 44 bytes including its header).
2. **VMK:** stored inside the same datum as an AES-CCM blob (12-byte nonce, 16-byte MAC, ciphertext). The clear key unwraps it.
3. **FVEK:** a top-level AES-CCM datum (entry type `0x0003`). The VMK unwraps it. Cipher `0x8004` = **XTS-AES-128**, so the FVEK is 32 bytes of key material: two 128-bit AES keys.

> **Correction from v2:** v2 called the FVEK a "256-bit AES-XTS key" and the summary said "AES-XTS-256". Cipher `0x8004` is XTS-AES-128. Its 32-byte key is 256 bits of material, but the cipher is AES-128 in XTS mode. XTS-AES-256 is `0x8005` and uses a 64-byte key.

> **Security note:** v2 printed the clear key and the FVEK in full. Together with the metadata, those values decrypt the **original drive**, which is still encrypted and in storage. They are redacted in this version. Keep the unredacted values only in a private copy until the original drive has been wiped.

Because there was no recovery-password protector (`0x0800`), the 48-digit recovery key stored in the user's Microsoft account could not have unlocked this volume. That key most likely belongs to the Windows system drive. Its Key ID would not match any protector GUID on this volume.

### 2.2 Mixed plaintext and ciphertext

- **Boot sectors:** sectors 0–15 of the original NTFS volume were moved, unencrypted, to LBA `6,672,256`, and sector 0 now holds the `-FVE-FS-` header.
- **Non-contiguous encryption:** in EOW mode, encryption does not run as a single front-to-back pass. The EOW information and bitmap structures record which regions have been converted. Direct inspection showed `$MFT` record 0 (LBA `6,291,456`) encrypted, while a directory index cluster at LBA `4,222,240` (cluster `527,780`, `\VirtualBox VMs\LCD-SHRINKER-TEST`) and regions beyond LBA `250,078,376` were plaintext (`INDX` magic).
- **How much was encrypted:** a probe of about 2,400 evenly spaced 64 KiB blocks across the volume found only 53 random-looking raw blocks. Only 3 of them decrypted to structured data. Encryption had touched only a small fraction of the volume before it stopped. Most of the drive was unallocated space and plaintext.

---

## 3. Why Each Tool Failed

| Tool or approach | Observed result | Cause |
| :--- | :--- | :--- |
| **Windows 11 (`fvevol.sys`)** | Volume reported as corrupt; encryption could not be resumed or reversed (reported) | Inconsistent EOW state after the interruption |
| **`repair-bde`** | Found the metadata blocks but could not authenticate (reported) | Requires a recovery password or `.bek` startup key; this volume has only a Clear Key protector |
| **dislocker 0.7.2** | `Volume has EOW_INFORMATION_OFFSET_GUID` → `EOW information at offset cba02000 failed to pass the tests` → `EOW volume GUID not supported` → `Cannot parse volume header. Abort.` | dislocker detects the EOW volume type, fails to validate the EOW information structure, and aborts before any key processing. It does not support EOW volumes. |
| **cryptsetup (BITLK)** | Identifies the clear-key VMK but refuses to activate: `BITLK devices with type encrypt-on-write cannot be activated` (reported) | libcryptsetup deliberately blocks EOW volumes, because a uniform dm-crypt mapping would corrupt them |
| **UFS Explorer Professional Recovery** | Did **not** recognize the partition as BitLocker. "Decrypt encrypted storage" opened a generic cipher dialog asking for a 32-byte hex key, with no way to describe the EOW layout. While open, it also held the device-mapper device busy. | Presumably the same EOW/metadata validation problem. Its generic mode would decrypt the whole partition uniformly. |
| **Manual `dm-crypt` table `win11_recovered`** | Produced garbage for files in both the encrypted and plaintext regions | Two independent errors: **(1)** it assumed three contiguous regions (plain / encrypted LBA `6,291,456`–`250,078,376` / plain), which an EOW volume does not have; **(2)** its crypt segment used `iv_offset 0` relative to the segment start, so the XTS tweak was wrong for every encrypted sector (see §4.2). |
| **Uniform full-volume decryption** (earlier attempts) | Encrypted regions readable; plaintext regions scrambled | Decrypting plaintext with XTS produces random data |
| **`chkdsk /f` on a mis-decrypted copy** (earlier attempt) | Removed many MFT records it judged orphaned | It treated scrambled directory indexes as corruption. **Never run `chkdsk /f` until the image is known to be correctly reassembled.** |

The table for the earlier mapping, as captured from `dmsetup table` (key masked):

```text
0        16          linear 8:2 6672256
16       6291440     linear 8:2 16
6291456  243786920   crypt aes-xts-plain64 <key> 0 8:2 6291456
250078376 7563922264 linear 8:2 250078376
```

---

## 4. Successful Recovery Method

### 4.1 Principle

For every block of the volume, exactly one of two views holds the real data:

- the **raw** partition, which is correct wherever the block was never encrypted, or
- a **decrypted** view of the whole partition, which is correct wherever the block was encrypted.

The wrong view always looks like random noise, whether it is raw ciphertext or plaintext run through XTS decryption. Real data (zeros, text, NTFS structures, most file formats) does not. So the EOW bitmap does not need to be parsed. The data shows which version is real.

### 4.2 IV (tweak) convention: the decisive detail

BitLocker's XTS tweak is the sector number counted from the **start of the volume**. In `dm-crypt` terms, the IV for a target is `(sector − target start) + iv_offset`. A crypt segment starting at volume sector *S* therefore needs `iv_offset = S`, not `0`. The script built both variants as read-only mappings and tested them on sampled blocks:

| Variant | dm table | Sampled blocks decrypting to real data |
| :--- | :--- | :--- |
| `abs` (IV = absolute volume sector) | `0 7814000640 crypt aes-xts-plain64 <FVEK> 0 /dev/sda2 0` | **3** |
| `rel` (as in `win11_recovered`) | `0 … crypt aes-xts-plain64 <FVEK> 0 /dev/sda2 6291456` | **0** |

Correctly keyed decryption almost never yields structured data from random-looking input by chance. So even 3 hits against 0 confirms both the key and the `abs` convention.

### 4.3 Procedure

1. **Key:** taken from the existing `win11_recovered` mapping with `dmsetup table --showkeys`, so it never had to be typed or copied by hand. Appendix A extracts it directly from the metadata instead.
2. **Probe** (`bl_merge.py --probe`): creates read-only `blm_abs` and `blm_rel` mappings, samples about 2,400 blocks, and picks the variant that produces real data. It writes nothing.
3. **Merge** (`bl_merge.py --out /media/zorin/WD5TB-ATDF/recovered.img`): reads the volume in 16 MiB batches and decides for each 64 KiB block:
   - It computes a byte-histogram χ² score for the raw block and for the decrypted block. Uniform random data scores about 255 ± 23. Real data usually scores far higher.
   - It keeps the version with the higher score. If both look random (an encrypted file that was already compressed or encrypted), it keeps the previous block's choice, since encrypted regions are contiguous runs.
   - Where the choice changes, it re-decides the two neighbouring blocks at 4 KiB (cluster) granularity, so region boundaries are placed on cluster edges.
   - **Fast path:** when every block in a batch is clearly plaintext, it skips reading the decrypted view. That halves the I/O over the mostly plaintext volume.
   - It writes the relocated NTFS boot sectors (LBA `6,672,256`) back to sector 0 after checking for the `NTFS    ` signature.
   - It records a run-length map of raw and decrypted regions in `recovered.img.map.txt`.
4. **Verify:** `sudo mount -o ro,loop recovered.img /mnt/data` succeeded. The file system was browsable.
5. **Copy out:** the clone was reformatted (GPT + NTFS, `/dev/sda1`, mounted at `/media/zorin/data1`), and the files were copied from the read-only image mount with
   `sudo rsync -a --info=progress2 /mnt/data/ /media/zorin/data1/ 2> ~/failed.txt`.

The full merge of 4 TB took **about 20 hours**, against an estimate of 5–8 hours. Throughput was most likely limited by the stretches where both views had to be read and compared, and by Python processing.

### 4.4 Results

| Check | Result |
| :--- | :--- |
| Image mounts read-only | Yes |
| NTFS allocated space (`df`) | **185 GB** |
| Size of reachable files (`du`) | **184 GB** |
| Unreadable entries | A small number (`Input/output error`), concentrated in `PlayStation Classic/Autobleem 1.0.0/retroarch/apps/sdlpop/data/VPALACE/res2xx.png` and `SNES Classic/Development/Temp/Theme Packing/…`. Exact count: `grep -c error ~/failed.txt` → **[fill in]** |
| Source clone modified during recovery | No (read-only device-mapper targets only) |

**Interpretation:**

- The `df` and `du` figures agree to within 1 GB. If many MFT records had been lost, `df` (from `$Bitmap`) would greatly exceed `du`. So the directory tree is essentially complete, and the volume actually held about **185 GB** of data. The 4 TB image size is simply the partition size.
- This also fits the probe, which found most sampled blocks empty or plaintext.
- Any larger figure seen during earlier attempts (such as the "~3.6 TB" in v2) came from mis-decrypted metadata, not real data.
- The few unreadable entries are most likely MFT or index records in a block near a region boundary that was misclassified, or that held already-random data. They can be scanned for with UFS Explorer or `photorec` run on `recovered.img`, or obtained again from their original sources. Autobleem, for example, is publicly distributed.

### 4.5 Limitations of the heuristic

- A block whose real content is itself indistinguishable from random data (encrypted archives, some compressed streams) gives no signal. Inside an encrypted run this is harmless, because it inherits the run's choice. At the exact start of a run, it can be misclassified.
- Region boundaries that do not fall on 4 KiB edges would leave part of a cluster wrong. BitLocker converts whole clusters, so this did not arise in testing.
- A parser for the EOW bitmap would make the classification exact. No open-source tool implemented one as of this incident.

---

## 5. Operational Lessons

### 5.1 Handling the volume

1. **Clone first, work only on copies.** Every destructive step (`chkdsk /f`, reformatting) happened on copies, which is why the earlier mistakes were recoverable.
2. **Never run `chkdsk /f`** on a BitLocker volume that has only been partly decrypted.
3. **Check the IV convention** whenever you build a manual `dm-crypt` table for BitLocker: `iv_offset` must equal the segment's starting sector within the volume.
4. **Release device holders before reformatting.** `dmsetup remove` returns "busy" while any program (here UFS Explorer, or an unclosed file descriptor) holds the device. `lsblk`, `dmsetup ls` and `/sys/block/<dev>/<part>/holders/` show what is holding it.
5. **Don't confuse folders with mount points.** One copy was written into `/media/zorin/data` (a folder on the live USB's persistence partition) instead of the new drive, and ran out of space after 12.7 GB. Check `df -h <target>` before copying.
6. **Treat extracted keys as secrets** until the encrypted original has been wiped.

### 5.2 Prevention

- After installing Windows 11 on new hardware, check `manage-bde -status` before attaching or using existing data drives. Either turn off Device Encryption (Settings → Privacy & security → Device encryption) or confirm a recovery-password protector exists for each volume and back it up (`manage-bde -protectors -get D:`).
- Let any encryption or decryption pass finish before shutting down or moving drives.

---

### 5.3 Follow-up tool

The method has since been turned into a standalone open-source tool, **bde-rescue** (`bde-rescue.py`). It reads the metadata and unwraps the key itself (clear key, recovery password, password, .BEK or raw FVEK), so it needs no existing dm-crypt mapping. It also decrypts with its own vectorised XTS-AES, so it needs no `dmsetup`. Usage: `info`, `probe`, `recover`. See its README.

**Validation on the original drive:** bde-rescue was later run directly on the original, still-locked drive, with no existing mapping or previously extracted key. It unwrapped the clear key itself, decrypted 0.1 GB, kept 4,000.6 GB raw and resolved 1,280,910 ambiguous blocks. The image mounted with **185 GB used**, the same as the first recovery, and compressed files, videos and images opened correctly.

### 5.4 Remaining actions

- [ ] Record the `failed.txt` count above, and decide whether any failed entries are worth a UFS Explorer or `photorec` scan of `recovered.img`.
- [ ] Verify the copied files on `/dev/sda1` from Windows.
- [ ] Keep the original drive untouched for several weeks, then securely wipe it, which also retires the exposed keys.
- [ ] Delete `recovered.img` from the 5 TB drive once the copy is verified.

---

## Appendix A: Read-Only FVE Metadata Parser and Clear-Key FVEK Extractor (corrected)

**Corrections from v2:**

- The protector type is read from offset +34 of the VMK datum. v2 read +26, which falls inside the timestamp.
- The volume GUID is read from offset 80. v2 read 48, which falls inside the metadata-block offsets.
- The entry loop ends at the metadata header's own size (offset 64). v2 used the wrong field.
- Entry type `0x000F` is the volume-header (relocated boot sector) offset-and-size datum, two `uint64` values, and is not labelled as EOW.
- The clear key is only used if it comes from a Clear Key protector.
- Keys are redacted unless `--show-keys` is given.

```bash
sudo apt install -y python3-cryptography
sudo python3 -I extract_bitlocker_fvek.py /dev/sdX2 3415998464
```

```python
#!/usr/bin/env python3
"""
Read-only BitLocker FVE metadata parser and clear-key FVEK extractor.

Reads one FVE metadata block, prints the volume header fields, lists the key
protectors, and, if a CLEAR KEY protector exists, unwraps
clear key -> VMK -> FVEK. Nothing is ever written to the device.

Requires: python3-cryptography  (sudo apt install python3-cryptography)
Usage:    sudo python3 -I extract_bitlocker_fvek.py <device_or_image> <metadata_block_byte_offset>
Example:  sudo python3 -I extract_bitlocker_fvek.py /dev/sda2 3415998464
"""
import struct
import sys
import uuid
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

PROTECTOR_TYPES = {
    0x0000: "CLEAR KEY",
    0x0100: "TPM",
    0x0200: "STARTUP KEY (.bek)",
    0x0500: "TPM + PIN",
    0x0800: "RECOVERY PASSWORD (48-digit)",
    0x2000: "USER PASSWORD",
}
CIPHERS = {
    0x8000: "AES-CBC 128-bit + Elephant diffuser",
    0x8001: "AES-CBC 256-bit + Elephant diffuser",
    0x8002: "AES-CBC 128-bit",
    0x8003: "AES-CBC 256-bit",
    0x8004: "XTS-AES-128 (32-byte key material)",
    0x8005: "XTS-AES-256 (64-byte key material)",
}


def ccm_unwrap(key, blob):
    """BitLocker AES-CCM datum payload: 12-byte nonce, 16-byte MAC, ciphertext."""
    nonce, mac, ct = blob[:12], blob[12:28], blob[28:]
    return AESCCM(key, tag_length=16).decrypt(nonce, ct + mac, None)


def show_key(label, key, redact):
    shown = f"{key[:4].hex()}...{key[-4:].hex()} (redacted)" if redact else key.hex()
    print(f"[+] {label:<16}: {shown} ({len(key)} bytes)")


def parse(dev, off, redact=True):
    with open(dev, "rb") as f:
        f.seek(off)
        d = f.read(65536)
    if d[:8] != b"-FVE-FS-":
        sys.exit(f"No -FVE-FS- signature at offset {off}: {d[:8]!r}")

    # --- FVE metadata block header (bytes 0-63) ---
    enc_size = struct.unpack_from("<Q", d, 16)[0]
    hdr_sectors = struct.unpack_from("<I", d, 28)[0]
    copies = struct.unpack_from("<QQQ", d, 32)
    vol_hdr = struct.unpack_from("<Q", d, 56)[0]
    print(f"[+] Encrypted volume size : {enc_size} bytes")
    print(f"[+] Metadata block copies : {', '.join(hex(c) for c in copies)}")
    print(f"[+] Relocated boot sectors: {hex(vol_hdr)} ({hdr_sectors} sectors)")

    # --- FVE metadata header (bytes 64-111) ---
    md_size = struct.unpack_from("<I", d, 64)[0]
    guid = uuid.UUID(bytes_le=bytes(d[80:96]))
    method = struct.unpack_from("<H", d, 100)[0]
    print(f"[+] Volume GUID           : {guid}")
    print(f"[+] Encryption method     : {CIPHERS.get(method, hex(method))}")

    end = min(64 + md_size, len(d))
    pos = 112
    clear_key = vmk_blob = fvek_blob = None
    while pos + 8 <= end:
        esize, etype, vtype, _ = struct.unpack_from("<HHHH", d, pos)
        if esize < 8:
            break
        if etype == 0x0002 and vtype == 0x0008:            # VMK datum
            pguid = uuid.UUID(bytes_le=bytes(d[pos + 8:pos + 24]))
            ptype = struct.unpack_from("<H", d, pos + 34)[0]
            print(f"[+] VMK protector         : {PROTECTOR_TYPES.get(ptype, hex(ptype))} ({pguid})")
            sub = pos + 36
            ck = blob = None
            while sub + 8 <= pos + esize:
                ssize, _, svtype, _ = struct.unpack_from("<HHHH", d, sub)
                if ssize < 8:
                    break
                if svtype == 0x0001 and ssize == 44:        # plain KEY datum
                    ck = bytes(d[sub + 12:sub + 44])
                elif svtype == 0x0005:                      # AES-CCM datum
                    blob = bytes(d[sub + 8:sub + ssize])
                sub += ssize
            if ptype == 0x0000 and ck and blob:
                clear_key, vmk_blob = ck, blob
        elif etype == 0x0003 and vtype == 0x0005:          # FVEK datum
            fvek_blob = bytes(d[pos + 8:pos + esize])
        elif vtype == 0x000F:                               # offset-and-size datum
            o, s = struct.unpack_from("<QQ", d, pos + 8)
            print(f"[+] Offset/size datum     : entry type {hex(etype)}, offset {hex(o)}, size {s}")
        pos += esize

    if not (clear_key and vmk_blob and fvek_blob):
        print("[-] No complete CLEAR KEY -> VMK -> FVEK chain in this block.")
        return
    vmk = ccm_unwrap(clear_key, vmk_blob)[12:44]
    plain = ccm_unwrap(vmk, fvek_blob)
    cid = struct.unpack_from("<H", plain, 8)[0]
    fvek = plain[12:]
    show_key("Clear key", clear_key, redact)
    show_key("VMK", vmk, redact)
    print(f"[+] FVEK cipher           : {CIPHERS.get(cid, hex(cid))}")
    show_key("FVEK", fvek, redact)
    if redact:
        print("    (run with --show-keys to print full keys; treat them like a password)")


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--show-keys"]
    if len(args) != 2:
        sys.exit(__doc__)
    parse(args[0], int(args[1], 0), redact="--show-keys" not in sys.argv)
```

## Appendix B: `bl_merge.py`, the Read-Only Block-Merge Recovery Script

Requirements: `sudo apt install python3-numpy`. An existing dm mapping holding the key (or edit `parse_existing` to take the FVEK from Appendix A).

```bash
sudo python3 -I bl_merge.py --probe                                          # writes nothing
sudo python3 -I bl_merge.py --out /media/zorin/WD5TB-ATDF/recovered.img       # full run
sudo python3 -I bl_merge.py --out /media/zorin/WD5TB-ATDF/recovered.img --resume
```

This version fixes a bug in the copy that was run: the `blm_abs` and `blm_rel` mappings were left behind because the script tried to remove them while its own file handles were still open. They had to be removed by hand with `dmsetup remove`.

```python
#!/usr/bin/env python3
"""
bl_merge.py - rebuild a BitLocker volume whose encryption was interrupted
(including "used space only" / encrypt-on-write volumes, where encrypted and
plain regions are interleaved).

It never writes to the source. It reads, side by side:
  * the raw partition (plain parts are correct here), and
  * a read-only dm-crypt view of the same partition (encrypted parts are correct here),
and for every 64 KiB block keeps whichever version looks like real data
(real data is non-random; decrypting plain data, or reading ciphertext raw,
gives random-looking bytes). The result is written as a plain NTFS image.

The decryption key is taken from your existing dm mapping (default
"win11_recovered"), so you never have to type it.

Usage (as root):
  python3 -I bl_merge.py --probe              # test only, writes nothing
  python3 -I bl_merge.py --out /media/zorin/WD5TB-ATDF/recovered.img
  python3 -I bl_merge.py --out ... --resume   # continue after an interruption
"""
import argparse, os, subprocess, sys, time
import numpy as np

OPEN_FDS = []  # closed before dm mappings are removed, so removal does not fail as "busy"

SECTOR = 512
BLK = 64 * 1024            # decision granularity
BATCH = 16 * 1024 * 1024   # read size
RANDOM_CHI = 400.0         # chi-square below this = random-looking (random data ~255 +/- 23)


def run(cmd, inp=None):
    r = subprocess.run(cmd, input=inp, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {r.stderr.strip()}")
    return r.stdout


def parse_existing(mapname):
    out = run(["dmsetup", "table", "--showkeys", mapname])
    crypt, boot = None, None
    for line in out.splitlines():
        f = line.split()
        if len(f) >= 8 and f[2] == "crypt":
            crypt = dict(cipher=f[3], key=f[4], ivoff=int(f[5]), off=int(f[7]))
        elif len(f) >= 5 and f[2] == "linear" and f[0] == "0":
            boot = int(f[4])
    if not crypt:
        sys.exit(f"No crypt segment found in mapping {mapname}.")
    if set(crypt["key"]) == {"0"}:
        sys.exit("The key in the mapping is all zeros; dmsetup did not reveal it. Run as root.")
    return crypt, boot


def dm_create(name, table):
    try:
        run(["dmsetup", "remove", name])
    except RuntimeError:
        pass
    run(["dmsetup", "create", "--readonly", name], inp=table + "\n")
    return f"/dev/mapper/{name}"


def dm_remove(*names):
    for n in names:
        try:
            run(["dmsetup", "remove", n])
        except RuntimeError:
            pass


def chis(buf):
    a = np.frombuffer(buf, dtype=np.uint8)
    n = len(a) // BLK
    if n == 0:
        return np.zeros(0)
    a = a[: n * BLK].reshape(n, BLK).astype(np.int32)
    a += (np.arange(n, dtype=np.int32) * 256)[:, None]
    h = np.bincount(a.ravel(), minlength=n * 256).reshape(n, 256)
    e = BLK / 256.0
    return ((h - e) ** 2 / e).sum(axis=1)


def refine(out, raw, dec, a, b, prev, sub=4096):
    global BLK
    save, BLK = BLK, sub
    try:
        cr, cd = chis(raw[a:b]), chis(dec[a:b])
    finally:
        BLK = save
    for j in range(len(cr)):
        if cr[j] < RANDOM_CHI and cd[j] < RANDOM_CHI:
            pick = prev
        else:
            pick = "R" if cr[j] >= cd[j] else "D"
        s = a + j * sub
        out[s:s + sub] = (raw if pick == "R" else dec)[s:s + sub]
        prev = pick


class View:
    """Decrypted view; byte o of the volume is at o - shift in the device."""
    def __init__(self, path, shift=0):
        self.fd = os.open(path, os.O_RDONLY)
        OPEN_FDS.append(self.fd)
        self.shift = shift

    def read(self, o, n, rawbuf):
        if o + n <= self.shift:
            return None
        if o >= self.shift:
            return os.pread(self.fd, n, o - self.shift)
        cut = self.shift - o
        return rawbuf[:cut] + os.pread(self.fd, n - cut, 0)


def probe(rawfd, size, views, samples=600):
    wins = {k: 0 for k in views}
    enc_seen = 0
    step = max(BLK, (size // samples) // BLK * BLK)
    for o in range(0, size - BATCH, step):
        raw = os.pread(rawfd, BLK * 4, o)
        cr = chis(raw)
        for k, v in views.items():
            d = v.read(o, len(raw), raw)
            if d is None:
                continue
            cd = chis(d)
            m = (cr < RANDOM_CHI) & (cd > 1000)
            wins[k] += int(m.sum())
        enc_seen += int((cr < RANDOM_CHI).sum())
    return wins, enc_seen


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dev", default="/dev/sda2")
    ap.add_argument("--map", default="win11_recovered")
    ap.add_argument("--out")
    ap.add_argument("--probe", action="store_true")
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--views", nargs=3, metavar=("RAW", "ABS", "REL"),
                    help="testing only: use files instead of dm devices")
    ap.add_argument("--rel-shift", type=int, default=0, help="testing only")
    ap.add_argument("--boot-backup", type=int, help="sector of relocated NTFS boot sectors")
    a = ap.parse_args()
    if not a.probe and not a.out:
        sys.exit("Give --out PATH or --probe")

    made = []
    try:
        if a.views:
            rawpath, abspath, relpath = a.views
            views = {"abs": View(abspath), "rel": View(relpath, a.rel_shift)}
            bootbk, boot0 = a.boot_backup, None
        else:
            if os.geteuid() != 0:
                sys.exit("Run with sudo.")
            crypt, bootbk = parse_existing(a.map)
            if a.boot_backup is not None:
                bootbk = a.boot_backup
            rawpath = a.dev
            nsec = int(run(["blockdev", "--getsz", a.dev]).strip())
            c, k, off, ivo = crypt["cipher"], crypt["key"], crypt["off"], crypt["ivoff"]
            # abs: IV = absolute sector number on the volume (BitLocker standard)
            abspath = dm_create("blm_abs", f"0 {nsec} crypt {c} {k} 0 {a.dev} 0"); made.append("blm_abs")
            # rel: same IV scheme as the old mapping
            relpath = dm_create("blm_rel", f"0 {nsec - off} crypt {c} {k} {ivo} {a.dev} {off}"); made.append("blm_rel")
            views = {"abs": View(abspath), "rel": View(relpath, off * SECTOR)}
            boot0 = None
            if bootbk:
                boot0 = dm_create("blm_boot", f"0 16 crypt {c} {k} 0 {a.dev} {bootbk}"); made.append("blm_boot")

        rawfd = os.open(rawpath, os.O_RDONLY)
        OPEN_FDS.append(rawfd)
        size = os.lseek(rawfd, 0, os.SEEK_END)
        print(f"Volume size: {size} bytes ({size / 1e12:.2f} TB)")

        print("Probing which decryption variant is correct ...")
        wins, enc = probe(rawfd, size, views)
        print(f"  random-looking raw blocks sampled: {enc}")
        print(f"  blocks that decrypt to real data:  abs={wins['abs']}  rel={wins['rel']}")
        best = max(wins, key=wins.get)
        if wins[best] == 0:
            sys.exit("Neither variant decrypts anything to real data. The key or cipher is wrong; stop here.")
        print(f"  -> using '{best}'")
        if a.probe:
            return
        view = views[best]

        flags = os.O_WRONLY | os.O_CREAT
        outfd = os.open(a.out, flags, 0o644)
        start = 0
        if a.resume:
            start = max(0, (os.lseek(outfd, 0, os.SEEK_END) // BATCH - 1) * BATCH)
            print(f"Resuming at {start / 1e9:.1f} GB")
        maplog = open(a.out + ".map.txt", "a")
        prev = "R"
        run_kind, run_start = None, start
        n_amb = 0
        t0 = time.time()
        o = start
        while o < size:
            n = min(BATCH, size - o)
            raw = os.pread(rawfd, n, o)
            cr = chis(raw)
            # fast path: every block clearly plain -> no need to read the decrypted view
            dec = None if (len(cr) and cr.min() >= RANDOM_CHI) else view.read(o, n, raw)
            out = bytearray(raw)
            if dec is None:
                if run_kind != "R":
                    if run_kind:
                        maplog.write(f"{run_kind} {run_start} {o}\n")
                    run_kind, run_start = "R", o
                prev = "R"
            else:
                cd = chis(dec)
                picks = []
                for i in range(len(cr)):
                    if cr[i] < RANDOM_CHI and cd[i] < RANDOM_CHI:
                        pick = prev; n_amb += 1
                    else:
                        pick = "R" if cr[i] >= cd[i] else "D"
                    picks.append(pick)
                    if pick == "D":
                        out[i * BLK:(i + 1) * BLK] = dec[i * BLK:(i + 1) * BLK]
                    if i > 0 and pick != picks[i - 1]:
                        # boundary inside block i-1 or i: decide those per 4 KiB
                        refine(out, raw, dec, (i - 1) * BLK, (i + 1) * BLK, picks[i - 1])
                    prev = pick
                    if pick != run_kind:
                        if run_kind:
                            maplog.write(f"{run_kind} {run_start} {o + i * BLK}\n")
                        run_kind, run_start = pick, o + i * BLK
            os.pwrite(outfd, bytes(out), o)
            o += n
            if (o // BATCH) % 64 == 0 or o >= size:
                el = time.time() - t0
                rate = (o - start) / el if el else 0
                eta = (size - o) / rate / 3600 if rate else 0
                print(f"\r  {o / 1e9:8.1f} / {size / 1e9:.1f} GB  {rate / 1e6:5.0f} MB/s  ETA {eta:4.1f} h  ambiguous blocks {n_amb}", end="", flush=True)
        if run_kind:
            maplog.write(f"{run_kind} {run_start} {size}\n")
        maplog.close()
        print()

        # Restore the NTFS boot sectors that BitLocker relocated
        if bootbk:
            cands = [("raw", os.pread(rawfd, 16 * SECTOR, bootbk * SECTOR))]
            d = views["abs"].read(bootbk * SECTOR, 16 * SECTOR, cands[0][1])
            if d: cands.append(("abs", d))
            if boot0:
                fd = os.open(boot0, os.O_RDONLY); cands.append(("iv0", os.pread(fd, 16 * SECTOR, 0))); os.close(fd)
            good = [c for c in cands if c[1][3:11] == b"NTFS    "]
            if good:
                os.pwrite(outfd, good[0][1], 0)
                print(f"NTFS boot sector restored (from {good[0][0]}).")
            else:
                print("Could not find the NTFS boot sector; use testdisk on the image to rebuild it from the backup.")
        os.close(outfd)
        print(f"Done. Ambiguous blocks: {n_amb}. Image: {a.out}")
    finally:
        for fd in OPEN_FDS:
            try:
                os.close(fd)
            except OSError:
                pass
        dm_remove(*made)
        if made:
            left = [n for n in made if os.path.exists(f"/dev/mapper/{n}")]
            if left:
                print("Warning: could not remove mapping(s): " + ", ".join(left) +
                      ". Remove with: sudo dmsetup remove <name>")


if __name__ == "__main__":
    main()
```
