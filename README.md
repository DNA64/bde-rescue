# bde-rescue

> **Independent tool.** bde-rescue is not made by, affiliated with or endorsed by Microsoft. BitLocker is a trademark of Microsoft Corporation.

Recover the data from a **BitLocker volume whose encryption was interrupted**. That includes Windows 11 **Encrypt-On-Write (EOW / "used space only")** volumes, which `dislocker` rejects with `EOW volume GUID not supported` and `cryptsetup` refuses to activate.

`bde-rescue` reads the BitLocker metadata, unwraps the encryption key, and rebuilds a normal, mountable NTFS image. It **never writes to the source**.

## Is this your situation?

- Windows 11 (for example after a motherboard replacement or reinstall) started **Device Encryption** on a drive, and it was interrupted.
- Windows says the drive is corrupt, or it can't resume or turn off BitLocker.
- Your recovery key doesn't work, or there isn't one. Tools show a **"Clear key"** protector, sometimes with an all-zero salt.
- `dislocker` fails with `EOW ... not supported`, or `cryptsetup` says `encrypt-on-write cannot be activated`.
- Decrypting the whole volume with any tool gives you **some good files and some garbage**.

That last symptom is the key one. Part of the drive is encrypted and part never was. Decrypting everything scrambles the never-encrypted part, and decrypting nothing leaves the encrypted part unreadable. `bde-rescue` decides block by block.

## Requirements

- Linux or macOS, Python 3.8+
- `numpy` and `cryptography`. On Debian, Ubuntu, Zorin or Mint: `sudo apt install python3-numpy python3-cryptography`
- A destination with free space **at least the size of the partition**. The output is a full-size image.

## Safety first

1. **Clone the drive** (`ddrescue`, or a hardware cloner) and put the original away. Work on the clone.
2. **Don't run `chkdsk /f`** or any repair tool on a half-encrypted volume. It treats scrambled areas as corruption and deletes file records.
3. Write the output to a **different drive** from the source.

## Usage

Find the BitLocker partition with `lsblk -f` (FSTYPE `BitLocker`). Below it's `/dev/sdX2`.

```bash
# 1. What is on the volume? (protectors, cipher, metadata locations)
sudo python3 -I bde-rescue.py info /dev/sdX2

# 2. Check the key works and see how much is encrypted (reads only)
sudo python3 -I bde-rescue.py probe /dev/sdX2

# 3. Rebuild the volume into an image on another drive
sudo python3 -I bde-rescue.py recover /dev/sdX2 --out /media/you/BigDrive/recovered.img

# 4. Mount it read-only and copy your files off
sudo mkdir -p /mnt/rescued
sudo mount -o ro,loop /media/you/BigDrive/recovered.img /mnt/rescued
```

If the run is interrupted, repeat step 3 with `--resume` added.

### Key options

By default the **Clear Key** protector is used, which interrupted automatic encryption usually leaves behind. Otherwise:

| Option | Use when |
| :--- | :--- |
| `--recovery-password 123456-...` | You have the 48-digit recovery key **for this volume**. `info` lists the protector IDs: the first 8 characters must match the Key ID shown with your saved key. |
| `--password` | The drive was protected with a BitLocker password (you are prompted). |
| `--bek FILE` | You have the startup key file (`.BEK`). |
| `--fvek HEX` | You already have the raw volume key from another tool. This also works when all metadata copies are damaged. |

`key` prints the unwrapped key, hidden by default. Use `--show-key` to print it in full or `--save-key FILE` to save it. Treat the key like a password: anyone holding it can unlock the original drive.

Wrong passwords are detected by BitLocker's own authentication check (AES-CCM), so a wrong key can't produce a silently corrupt image.

### Other options

- `--offset BYTES` lets SRC be a whole-disk image. Give the partition's start in bytes (start sector × 512).
- `--meta-offset BYTES` tells the tool where an FVE metadata block is, for when sector 0 is damaged.

## How it works

1. **Metadata:** locates the FVE metadata blocks from the volume header and parses the key protectors.
2. **Key:** unwraps the chain clear key (or stretched password, recovery key or BEK) → VMK → FVEK using AES-CCM.
3. **Classification:** real data (zeros, text, file-system structures, most file formats) has a lopsided byte distribution. Ciphertext, and plaintext that was wrongly "decrypted", look uniformly random. For each 64 KiB block, the tool scores both the raw and the decrypted version (byte-histogram χ²) and keeps the one that isn't random. Boundaries between regions are refined to 4 KiB.
4. **Decryption:** XTS-AES with the BitLocker tweak (the absolute 512-byte sector number from the start of the volume), vectorised with numpy. Blocks that are clearly plaintext skip decryption entirely.
5. **Boot sector:** BitLocker moves the original NTFS boot sectors elsewhere on the volume. They're copied back to sector 0 after the `NTFS` signature is checked.
6. **Log:** `recovered.img.map.txt` records which byte ranges were taken raw (`R`) and which decrypted (`D`).

## Limitations

- **Supported ciphers:** XTS-AES-128 and XTS-AES-256, which Windows 10 1511 and later use. Old AES-CBC and diffuser volumes aren't supported.
- **TPM-only protectors** can't be used. Try the Clear Key protector, a recovery password, or `--fvek`.
- **Already-random content:** a block whose real content looks random (an encrypted archive, some compressed data) can't be classified on its own. It follows its neighbour. This is only wrong right at the edge of an encrypted region, and usually affects a handful of files at most. Those files show up as unreadable or corrupt. Try `photorec` or a commercial scanner on the image.
- **No EOW bitmap parsing:** the tool doesn't read the EOW bitmap. It classifies by content instead, which is what makes it work on damaged or unsupported EOW metadata.
- **Sector size:** tested with 512-byte sector numbering. Native 4K-sector drives are untested.
- **Speed:** roughly disk speed in plaintext areas, and slower where decryption is needed. A 4TB drive can take most of a day, in my case it took roughly 20 hours.

## Checking the result

```bash
df -h /mnt/rescued     # space the file system says is used
sudo du -sh /mnt/rescued  # space taken by files it can actually reach
```

If the two roughly agree, the directory tree is intact. A large gap means file records were lost. Scan the image with a recovery tool in that case.

When copying files off, keep a list of failures:

```bash
sudo rsync -a --info=progress2 /mnt/rescued/ /media/you/NewDrive/ 2> failed.txt
grep -c error failed.txt
```

## Preventing this

On a new Windows 11 install, run `manage-bde -status` before using existing data drives. Either turn off Device Encryption, or check that every volume has a recovery-password protector and back it up (`manage-bde -protectors -get D:`). Let any encryption pass finish before shutting down or moving drives.

## Background

This tool is the result of a real recovery of a 4TB volume left in this state. That recovery got back 184 GB of 185 GB of files after `dislocker`, `cryptsetup`, `repair-bde`, UFS Explorer and manual `dm-crypt` mappings had all failed.

Testing: the XTS implementation is checked against the `cryptography` library's reference XTS. The full pipeline (clear key, recovery password, damaged sector 0, resume) is tested on synthetic volumes. The approach itself was proven on the real incident as discussed below.

# Incident Summary: Interrupted Windows 11 BitLocker Encryption on a 4 TB Data Drive

**Date:** December 8, 2026
**Status:** **Recovered.** About 185 GB of data was restored to a readable NTFS drive. A small number of entries are unreadable.

---

## 1. What happened

- After a motherboard replacement, when the existing Windows 11 installation was booted on the new hardware, **Automatic Device Encryption** started BitLocker on an existing 4TB data drive that had never been encrypted.
- It used **Encrypt-On-Write (EOW)** mode with **XTS-AES-128**. During this phase the key is protected only by a **Clear Key**, an unprotected key stored on the disk. No recovery password exists yet.
- The process was interrupted. The drive was left with encrypted and unencrypted areas mixed together, and the original NTFS boot sectors had been moved to sector `6,672,256`.

## 2. Why the usual fixes failed

- **Recovery key:** the volume never received a recovery-password protector. The 48-digit key in my Microsoft account belonged to different volumes, so it could not unlock this one.
- **Windows / `repair-bde`:** could not resume, reverse or authenticate the half-converted volume.
- **dislocker 0.7.2:** aborted with `EOW volume GUID not supported`. **cryptsetup** refuses to activate EOW volumes.
- **UFS Explorer Professional Recovery:** did not recognize the volume as BitLocker. It only offered generic decryption with a manually entered key.
- **Earlier manual decryption attempts:** decrypted the whole volume or assumed fixed regions, which scrambled the never-encrypted data. The manual mapping also used the wrong XTS tweak (IV) offset, which scrambled the encrypted data as well.

## 3. What worked

1. **Worked only on a sector clone.** The original drive was never touched.
2. **Used the decryption key** that an earlier attempt had already extracted from the Clear Key, and confirmed that the correct IV convention is the absolute sector number on the volume.
3. **Ran a custom read-only merge script** (`bl_merge.py`, since developed into the standalone tool **bde-rescue** which will be made available here shortly). For each 64 KiB block it compared the raw data with the decrypted data and kept whichever looked like real data instead of random noise. It refined boundaries to 4 KiB and restored the relocated boot sector. The output was a clean NTFS image on a separate 5 TB drive. The run took about 20 hours.
4. **Mounted the image read-only.** NTFS reports 185 GB used, and `du` finds 184 GB of files. Those figures agree, so the directory tree is essentially intact.
5. **Copied the files** to the reformatted clone with `rsync`, logging any failures to `failed.txt`.

## 4. Outstanding items

- A few entries were still unreadable, fortunately they weren't important. If any matter to you, scan `recovered.img` with UFS Explorer or `photorec`, or get them again from their original sources where possible.
- Keep the original drive untouched for a few weeks, then wipe it. Its encryption keys were exposed during the analysis.

## 5. Lessons

- Clone first. Never run `chkdsk /f` on a drive that has only been partly decrypted.
- On new Windows 11 installs, check `manage-bde -status`. Turn off Device Encryption for data drives, or back up each volume's recovery key before anything can interrupt the encryption.

If you're interested, I've included a more detailed **Forensic Analysis** here [bitlocker-fve-eow-forensic-analysis-v3.md](https://github.com/DNA64/bde-rescue/blob/main/bitlocker-fve-eow-forensic-analysis-v3.md).

## License

Copyright (C) 2026 DNA64

bde-rescue is free software, released under the **GNU General Public License v3.0 or later** (see `LICENSE`). You can use, study, share and modify it. If you distribute it or a modified version, you must keep the copyright and license notices, state your changes, and release your source code under the same license.

## Disclaimer

Provided as is, with no warranty (see sections 15 and 16 of the license). Always work on a clone. Use it only on drives you own or are authorised to recover. Please report any issues here. Pull requests are welcome.
