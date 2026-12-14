# bde-rescue

> **Independent tool.** - bde-rescue is not made by, affiliated with or endorsed by Microsoft. BitLocker is a trademark of Microsoft Corporation.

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

- Linux ([WSL on Windows works](https://learn.microsoft.com/en-us/windows/wsl/install)), or macOS, Python 3.8+
- `numpy` and `cryptography`. On Debian, Ubuntu, Zorin or Mint: `sudo apt install python3-numpy python3-cryptography`
- A destination with free space **at least the size of the partition**. The output is a full-size image.
- You don't need to install Linux, you can boot from a USB or CD and select the `Try` option.

## Safety first

1. **Clone the drive** (`ddrescue`, or a hardware cloner) and put the original away. Work on the clone.
2. **Don't run `chkdsk /f`** or any repair tool on a half-encrypted volume. It treats scrambled areas as corruption and deletes file records.
3. Write the output to a **different drive** from the source.

## Usage

Find the BitLocker partition with `lsblk -f` (FSTYPE `BitLocker`). Below it's `/dev/sda2`, make sure to update this to match your own. Also regarding `/media/username/target/`, make sure to update this to match your own as well. For example mine was `/media/zorin/bdetarget/`, where zorin was my account username and my drive was named bdetarget.

```bash
# 1. What is on the volume? (protectors, cipher, metadata locations)
sudo python3 -I bde-rescue.py info /dev/sda2

# 2. Check the key works and see how much is encrypted (reads only)
sudo python3 -I bde-rescue.py probe /dev/sda2

# 3. Rebuild the volume into an image on another drive
sudo python3 -I bde-rescue.py recover /dev/sda2 --out /media/username/target/recovered.img

# 4. Mount it read-only and copy your files off
sudo mkdir -p /mnt/rescued
sudo mount -o ro,loop /media/username/target/recovered.img /mnt/rescued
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

## Forensic Analasys

- If you're interested, I've included a more detailed **Forensic Analysis** here [bitlocker-fve-eow-forensic-analysis-v3.md](https://github.com/DNA64/bde-rescue/blob/main/bitlocker-fve-eow-forensic-analysis-v3.md).

## The Back Story

- The story told in plain English is posted to my blog for those interested. [New Motherboard, New CPU, Five Days of BitLocker Hell](https://dna64.net/blog/2026/12/bitlocker-motherboard-upgrade-nightmare/)

## Limitations

- **Supported ciphers:** XTS-AES-128 and XTS-AES-256, which Windows 10 1511 and later use. Old AES-CBC and diffuser volumes aren't supported.
- **TPM-only protectors** can't be used. Try the Clear Key protector, a recovery password, or `--fvek`.
- **Already-random content:** a block whose real content looks random (an encrypted archive, some compressed data) can't be classified on its own. It follows its neighbour. This is only wrong right at the edge of an encrypted region, and usually affects a handful of files at most. Those files show up as unreadable or corrupt. Try `photorec` or a commercial scanner on the image.
- **No EOW bitmap parsing:** the tool doesn't read the EOW bitmap. It classifies by content instead, which is what makes it work on damaged or unsupported EOW metadata.
- **Sector size:** tested with 512-byte sector numbering. Native 4K-sector drives are untested.
- **Speed:** roughly disk speed in plaintext areas, and slower where decryption is needed. A 4 TB drive can take most of a day.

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

The tool comes out of a real recovery of a 4 TB volume left in this state. That recovery got back 184 GB of 185 GB of files after `dislocker`, `cryptsetup`, `repair-bde`, UFS Explorer and manual `dm-crypt` mappings had all failed. The full write-up is in `bitlocker-fve-eow-forensic-analysis-v3.md`.

Testing:

- **Real drive:** bde-rescue was run directly on the original, still-locked 4 TB Windows 11 EOW volume (December 2026). It found the clear key on its own, decrypted 0.1 GB, kept 4,000.6 GB raw and resolved 1,280,910 ambiguous blocks. The resulting image mounted with 185 GB used, matching the first recovery, and compressed files, videos and images opened correctly.
- **Reference check:** the XTS implementation matches the `cryptography` library's reference XTS.
- **Synthetic volumes:** the full pipeline is also tested on simulated volumes (clear key, recovery password, damaged sector 0, resume). The recovery-password, password and .BEK paths have only been tested this way so far.

## License

Copyright (C) 2026 DNA64

bde-rescue is free software, released under the **GNU General Public License v3.0 or later** (see `LICENSE`). You can use, study, share and modify it. If you distribute it or a modified version, you must keep the copyright and license notices, state your changes, and release your source code under the same license.

## Disclaimer
bde-rescue is provided free of charge and "as is", without any warranty of any kind (see sections 15 and 16 of the license). Always work on a clone. Use it only on drives you own or are authorised to recover.

Data recovery is inherently risky. bde-rescue only reads from the source drive, but mistakes in how it is used, such as choosing the wrong drive, writing the output over important data, or skipping a backup, can still lead to permanent data loss. Always work on a clone of the affected drive and keep the original untouched.

In no event shall DNA64, any contributor, or anyone else involved in creating or distributing bde-rescue be liable or responsible for any loss of data, damage to hardware or software, lost time or income, or any other harm arising from the use, misuse or inability to use this tool, even if advised of the possibility of such loss. You use it entirely at your own risk.

If you cannot accept these terms, do not use bde-rescue.

