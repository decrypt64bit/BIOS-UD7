# BIOS Analysis — Gigabyte GA-X58A-UD7 Rev 1.0, Award BIOS F9A

**Phase:** 1 — Firmware Analysis (read-only)  
**Analyzed image:** `X58AUD7.F9A`  
**SHA-256:** `16E49E955AD65EAF2D2435099F5B264B8B3D4A9D5AAC3658FF3E255A90B85399`  
**Analysis date:** 2026-12-25  
**Safety status:** No firmware was modified, generated, or flashed. No hardware testing was performed. No UEFI support is claimed.

**Finding labels used in this report:**

- **[CONFIRMED]** — directly observed in the image bytes, disassembly, extraction output, or reproducible scripts.
- **[HYPOTHESIS]** — reasonable interpretation supported by indirect evidence; not proven.
- **[UNKNOWN]** — requires further analysis, external evidence, or hardware testing.

---

## 1. Executive summary

- **[CONFIRMED]** The original `X58AUD7.F9A` is a 2,097,152-byte (2 MiB) Award legacy BIOS image for the Gigabyte GA-X58A-UD7 Rev 1.0. Its SHA-256, MD5, and SHA-1 are recorded below. The image-wide byte sum is `0x00` modulo 256.
- **[CONFIRMED]** The image is not a standard UEFI firmware image. Scans of all 24 extracted payloads found no `_FVH` firmware-volume header, no FFS GUIDs, and no plaintext `UEFI`, `EDK`, `PEI`, `DXE`, `GOP`, or `SecureBoot` strings. The raw 2 MiB image likewise has no `_FVH`, `UEFI`, `EDK`, `PEI`, `DXE`, or `SecureBoot` hits; its single raw `GOP` byte hit at file offset `0xABC67` is incidental data inside the compressed LHA stream, not a GOP structure. The raw image is compressed, so the extracted-payload scan strengthens the finding but cannot exclude a wrapped/encoded payload inside `EXTBIOS.BIN`.
- **[CONFIRMED]** The main BIOS payload is an Award LHA stream beginning at file offset `0x080000`, containing 24 LHA Level-1 module headers. Twenty-two modules use `-lh5-` and pass the stored LHA CRC-16. Two modules use `-lh0-` and have invalid header checksums and LHA CRC mismatches.
- **[CONFIRMED]** The image contains an 8 KiB boot block at `[0x1FE000, 0x200000)`, a reset vector at `0x1FFFF0`, an x86 microcode chain at `[0x1D37DF, 0x1E3FDF)`, and a compressed/encoded boot-support area in the top 64 KiB.
- **[CONFIRMED]** Legacy option ROMs are present for Intel ICH10 AHCI (`8086:3A22`), Intel ICH10 RAID (`8086:2822`), JMicron SATA (`197B:2363`), Realtek GbE PXE (`10EC:8168`), and Marvell (`1B4B:91A3`). ACPI tables, Award setup/hardware-monitor groups, bitmaps, PE32 helper images, and a 512 KiB Marvell firmware container are also present.
- **[CONFIRMED]** The English setup-string module `10 _EN_CODE.BIN` contains `EFI CD/DVD Boot Option` and explanatory text about booting a 64-bit Windows 7 installation CD via EFI and supporting `>2.2TB` HDDs.
- **[CONFIRMED]** Module `22 EXTBIOS.BIN` is 471,040 bytes uncompressed (`0x73000`), LHA CRC-16 valid, SHA-256 `ad939fe3e564b32ebb53812cf9317c56c5f8d99a870ea1d87134d9f43fd09ecc`. It contains no readable ASCII strings, has a high-entropy central region, and contains a long 128-byte-periodic region from approximately `0x47000` to `0x6C000`.
- **[HYPOTHESIS]** Together, `EXTBIOS.BIN` and the EFI setup strings are consistent with the Gigabyte "Hybrid EFI" feature described by Gigabyte and third-party sources for 2011 Gigabyte chipsets. The local image alone does not prove that `EXTBIOS.BIN` is a TianoCore/DUET-derived UEFI implementation, nor does it prove any specific runtime behavior on this board.
- **[UNKNOWN]** The internal format, compression/encoding, entry point, loader integration, and runtime capabilities of `EXTBIOS.BIN` remain unidentified. No hardware test of EFI boot, UEFI shell, GPT boot, GOP output, or Secure Boot has been performed.

---

## 2. Image identity and integrity

### 2.1 File and hash record

| Property | Value |
|---|---|
| File | `D:\Projects\BIOS_UD7\X58AUD7.F9A` |
| Size | 2,097,152 bytes (`0x200000`, 2 MiB) |
| Filesystem timestamp | `2011-05-16 07:43:18` (local filesystem metadata, not an embedded field) |
| SHA-256 | `16E49E955AD65EAF2D2435099F5B264B8B3D4A9D5AAC3658FF3E255A90B85399` |
| MD5 | `81BCC362E938D7E19B1F65FD076AA98E` |
| SHA-1 | `BA7D8F6FD1528E9003CFB62758D9BDB9C4FC134C` |
| First 16 bytes | `FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF` |
| Last 16 bytes | `E9 EA FA 00 00 2A 4D 52 42 2A 02 00 00 00 60 FF` |

**[CONFIRMED]** The original file was hashed after all analysis and still matched the SHA-256 above. All extraction and analysis outputs were written under `extracted/` and `analysis/`; `X58AUD7.F9A` was never opened for writing.

### 2.2 Whole-image checksum observations

| Observation | Value |
|---|---|
| Sum of all bytes modulo 256 | `0x00` |
| Sum of bytes `[0x000000, 0x1FFFFE)` modulo 256 | `0xA1` |
| Byte at `0x1FFFFE` | `0x60` |
| Byte at `0x1FFFFF` | `0xFF` |

**[CONFIRMED]** These exact values are reproducible with `analysis/checksums.py`. The zero whole-image modulo-256 sum and the `0x60 0xFF` ending at `0x1FFFFE-0x1FFFFF` are consistent with an 8-bit checksum/trailer convention; the exact vendor algorithm is **[UNKNOWN]** (see `reports/FIRMWARE_STRUCTURE.md` and `reports/SECURITY_AND_RECOVERY.md`).

### 2.3 Version and build strings

| String | Location | Evidence |
|---|---|---|
| `X58A-UD7 F9a` | `00 test.BIN` payload offset `0x3EE4` | Preceded at `0x3EE2` by `4F 20` (`"O "`) |
| `05/16/2011-X58-ICH10-7A89QG0IC-00` | `00 test.BIN` payload offset `0x1EC71` | Embedded Award build string |
| `7A89QG0I` | `00 test.BIN` payload `0x1EC86`; `05 y2group.bin` payload `0x9F0`; boot block file offset `0x1FFFE8` | Award ROM ID repeated in code and boot block |
| `Award BootBlock BIOS v1.0` | file offset `0x1FE000` region | Plaintext boot-block header |
| `*MRB*` | file offset `0x1FFFF5` | Followed by `02 00 00 00 60 FF` |

**[CONFIRMED]** The image identifies itself as `X58A-UD7 F9a` and carries the build string `05/16/2011-X58-ICH10-7A89QG0IC-00`.

**[UNKNOWN / discrepancy]** The third-party The Retro Web BIOS database lists `F9a` with POST/build string `04/28/2011-X58-ICH10-7A89QG0IC-00` and `F9d` with `05/16/2011-X58-ICH10-7A89QG0IC-00`. The local image says `F9a` but has the `05/16/2011` build string, and the filesystem timestamp is also `2011-05-16`. Possible explanations are a vendor re-spin/mislabel, a third-party database error, or a modified/relabelled file. No conclusion is drawn from the discrepancy alone; the original hash is the authoritative identity for this project. See `reports/SECURITY_AND_RECOVERY.md`.

---

## 3. Format and architecture

### 3.1 High-level format

**[CONFIRMED]** The image has the characteristics of an Award legacy BIOS layout:

- Reset vector and boot block in the top 8 KiB of the 2 MiB flash image.
- Main BIOS module stream in an LHA-style compressed container starting at `0x080000`.
- Two contiguous copies/areas of early boot-support code and microcode between the module stream and the top 64 KiB.
- 16-bit x86 reset/boot-block code; legacy PCI option ROMs using `55 AA` + `PCIR` structures; an El Torito CD boot path string in the main payload.
- ACPI tables compressed inside `02 ACPITBL.BIN`; no UEFI firmware volume or FFS filesystem is visible.

The board database and project description identify the core as Award BIOS 6.00PG. The image itself confirms Award Software strings, `Award BootBlock BIOS v1.0`, the Award build-string format, and `Award Decompression Bios`.

### 3.2 Physical layout summary

Exact region definitions, lengths, and checksums are in `reports/FIRMWARE_STRUCTURE.md`. In brief:

| File range (inclusive) | Length | Content |
|---|---:|---|
| `0x000000-0x07FFFF` | 524,288 | Erased `0xFF` |
| `0x080000-0x18BDFB` | 1,097,212 | LHA stream: modules `00`-`22` |
| `0x18BDFC-0x1D37DE` | 293,347 | 4-byte gap marker + `0xFF` fill |
| `0x1D37DF-0x1E3FDE` | 67,584 | Eight-entry x86 microcode chain |
| `0x1E3FE0-0x1EBED5` | 32,502 | `*ALIN16*` / `NCPUCODE.BIN` / decompression-support block |
| `0x1EE000-0x1EE357` | 856 | Dword table ending in `0xFFFFFFFE` terminator |
| `0x1EFF80-0x1F5F9D` | 24,606 | Boot-support code, including embedded `crcinit.bin` LHA at `0x1F4B30` |
| `0x1F8B30-0x1FDFFF` | 21,712 | All-zero region |
| `0x1FE000-0x1FFFFF` | 8,192 | Boot block (F000:E000-FFFF mapping), reset vector at `0x1FFFF0` |

---

## 4. Award LHA module extraction and anomalies

### 4.1 Extraction method

**[CONFIRMED]** `analysis/extract_all.py` scans `[0x80000, 0x190000)` for LHA Level-1 headers with valid header checksums and either `-lh5-` or `-lh0-` compression. It then creates per-module slices ending at the next header, extracts them with Windows `bsdtar` (`tar.exe`, libarchive 3.8.9), computes CRC-16 with `lzhlib.crc16()`, and writes SHA-256 hashes to `extracted/lha/manifest.json`.

- `lhafile` 0.4.1 failed with `BadLhafile` on these headers and was not used for final extraction.
- `bsdtar` extracted all 22 `-lh5-` payloads successfully and their CRC-16 values matched the LHA headers.
- `bsdtar` returned exit code 1 and emitted CRC/header warnings for both `-lh0-` modules, while still producing output files. Details are in Section 4.3.

The canonical extracted payloads are at `extracted/lha/payload/NN_<name>`; full per-module SHA-256 hashes are in `reports/FIRMWARE_STRUCTURE.md` and `analysis/report_table.txt`.

### 4.2 Module inventory

Roles marked "inferred" are supported by embedded strings or container signatures but were not fully reverse-engineered. `PASS`/`FAIL` refers to the stored LHA CRC-16 versus the CRC-16 of the extracted payload.

| Idx | Module name (from LHA header) | Observed content / inferred role | Header offset | Original size | LHA `-lh5-`/`-lh0-` CRC |
|---:|---|---|---:|---:|---|
| 00 | `test.BIN` | Award main POST/boot payload (inferred); `BsG` header, version/build strings, El Torito CD boot string | `0x80000` | 131,072 | PASS |
| 01 | `awardext.rom` | Award extension ROM; includes SMBIOS/DMI-style `_SM_`/`_DMI_` table at payload `0xD2A9` | `0x93BA4` | 58,144 | PASS |
| 02 | `ACPITBL.BIN` | ACPI tables: RSDT, FACP, DSDT, APIC, HPET, MCFG, FACS | `0x9D61E` | 23,565 | PASS |
| 03 | `ggroup.bin` | `GGROUP.BIN`; XpressRecovery2 and overclock-failure warning/setup strings | `0x9EF04` | 20,160 | PASS |
| 04 | `ffgroup.bin` | `FFGROUP.BIN`; DualBIOS/main/backup/recovery strings and BIOS status strings | `0xA2109` | 25,024 | PASS |
| 05 | `y2group.bin` | `Y2GROUP.BIN`; contains `*BBSS*`, `lh0-MEMINITENTRYPOINT*FIXBIOS`, `IMGCKM`, `7A89QG0I` | `0xA5CB6` | 15,488 | PASS |
| 06 | `awardeyt.rom` | Award extension module; role not decoded | `0xA825D` | 56,272 | PASS |
| 07 | `tgroup.bin` | `TGROUP.BIN`; `$HEALTH$`, System 1/2/3 status strings | `0xAFFA1` | 63,024 | PASS |
| 08 | `t1group.bin` | `T1GROUP.BIN`; CPU, memory, temperature, voltage, DIMM/slot status strings | `0xB2093` | 63,024 | PASS |
| 09 | `t2group.bin` | `T2GROUP.BIN`; hardware-monitor/status strings and `$EZVOLT$` | `0xB5FA1` | 63,024 | PASS |
| 10 | `_EN_CODE.BIN` | English setup strings; includes the EFI CD/DVD boot option strings | `0xB736C` | 36,240 | PASS |
| 11 | `csimemrc.bin` | PE32 x86 helper (name suggests chipset/memory RC code); `-lh0-` anomalies | `0xBA340` | 171,104 | FAIL |
| 12 | `ICHAAHCI.BIN` | Legacy option ROM: Intel `8086:3A22`, class `010600` (ICH10 AHCI) | `0xE3FD1` | 16,384 | PASS |
| 13 | `ICHARAID.BIN` | Legacy option ROM: Intel `8086:2822`, class `010400`, RAID v8.9.1.1002 | `0xE6B19` | 81,408 | PASS |
| 14 | `jmb10706.bin` | Legacy option ROM: JMicron `197B:2363`, class `010600`, v1.07.06 | `0xF2A92` | 32,768 | PASS |
| 15 | `rtegrom.lom` | Legacy option ROM: Realtek `10EC:8168`, class `000002`, PXE 2.1 v2.29 | `0xF70BA` | 65,536 | PASS |
| 16 | `dbios.bmp` | Award `AWBm` bitmap resource (header words `0x0088 x 0x002A`) | `0x100480` | 2,916 | PASS |
| 17 | `PPMINIT.ROM` | `55 AA 90 00`-prefixed container holding a PE32 image with PDB path `PPMINITDLL.pdb` | `0x1009A0` | 14,592 | PASS |
| 18 | `SBF.BIN` | `$DBF#` utility/Q-Flash v2.23 module; contains GPT/EFI partition-signature scanning code, not UEFI firmware | `0x102C1B` | 13,558 | PASS |
| 19 | `x58aud7.bmp` | Award `AWBm` bitmap resource (header words `0x0280 x 0x01E0`, 640 x 480) | `0x105276` | 307,980 | PASS |
| 20 | `GRAID.BIN` | Legacy option ROM: Marvell `1B4B:91A3`, class `01018F`, v1.0.0.1003 | `0x120A62` | 25,600 | PASS |
| 21 | `M9123FW.BIN` | 512 KiB Marvell `1B4B:91A3` firmware container with embedded legacy option ROM at `0x10000` | `0x124859` | 524,288 | PASS |
| 22 | `EXTBIOS.BIN` | Likely Gigabyte Hybrid EFI container; no readable strings; high-entropy and periodic structure | `0x143CB4` | 471,040 | PASS |
| 23 | `crcinit.bin` | PE32 x86 helper (name suggests CRC-init DLL); embedded in top-of-64K boot-support area; `-lh0-` anomalies | `0x1F4B30` | 5,184 | FAIL |

### 4.3 `-lh0-` module anomalies (confirmed byte-level observations)

| Item | `csimemrc.bin` | `crcinit.bin` |
|---|---|---|
| LHA header offset | `0xBA340` | `0x1F4B30` |
| Header size | `0x25` (37) | `0x24` (36) |
| Data start | `0xBA365` | `0x1F4B54` |
| Declared packed / original | 171,113 / 171,104 (difference 9) | 5,194 / 5,184 (difference 10) |
| Header checksum stored / calculated | `65` / `5C` (invalid) | `3B` / `31` (invalid) |
| Bytes before `MZ` in stored block | 11 bytes: `09` + ten `00` | 12 bytes: `0A` + eleven `00` |
| `MZ` location | `0xBA370` (block `+0x0B`) | `0x1F4B60` (block `+0x0C`) |
| Stored LHA CRC-16 / extracted CRC-16 | `0xB297` / `0xEAE9` | `0x76CC` / `0x1D11` |
| Declared block end vs `MZ + original size` | block ends `0xE3FCE`; `MZ + 171104 = 0xE3FD0` (2 bytes later) | block ends `0x1F5F9E`; `MZ + 5184 = 0x1F5FA0` (2 bytes later) |
| Two bytes drawn from beyond declared block by canonical extraction | `0xE3FCE-0xE3FCF`: `00 00` | `0x1F5F9E-0x1F5F9F`: `00 FF` |

**[CONFIRMED]** The canonical extracted payloads begin at `MZ` (`4D 5A 90 00...`) and have length equal to the declared original size. Because the `MZ` start lies 11/12 bytes into the stored block while the declared packed size is only 9/10 bytes larger than the original size, the extracted `MZ..MZ+orig` span extends exactly two bytes past the declared block boundary. This is an extraction/container anomaly, not a conclusion that the PE images are corrupt.

**[CONFIRMED]** The PE images themselves are structurally coherent:

- `csimemrc.bin`: PE32, machine `0x014C` (x86), 3 sections (`.text`, `.data`, `.reloc`), PE timestamp `0x4CF71571` (`2010-12-02 03:41:37 UTC`).
- `crcinit.bin`: PE32, machine `0x014C` (x86), 4 sections (`.text`, `.rdata`, `.data`, `.reloc`), PE timestamp `0x4C07697B` (`2010-06-03 08:36:11 UTC`), PDB string `F:\BIOS\060310\RC\p210new\P210\OUT32\CRCINITDLL.pdb` at payload offset `0x11B8`.

**[UNKNOWN]** Whether these `-lh0-` headers are intentional vendor tool output, an Award-specific wrapper quirk, or corruption has not been proven. They must not be "normalized" or "repaired" without explicit authorization and a known-good reference.

---

## 5. Option ROM, ACPI, and microcode findings

### 5.1 Legacy PCI option ROMs parsed

All parsed `PCIR` entries have code type `0` (x86 legacy BIOS image), not UEFI driver code type `3`.

| Module | Image size | `55 AA` offset | `PCIR` offset | Vendor:Device | Class | Length (units) | Version / name evidence |
|---|---:|---:|---:|---|---|---:|---|
| `12 ICHAAHCI.BIN` | 16,384 | `0x0` | `0x1C` | `8086:3A22` | `010600` | 32 | Intel ICH10 AHCI SATA legacy ROM |
| `13 ICHARAID.BIN` | 81,408 | `0x0` | `0x90` | `8086:2822` | `010400` | 159 | `Intel(R) RAID for SATA - v8.9.1.1002` |
| `14 jmb10706.bin` | 32,768 | `0x0` | `0x20` | `197B:2363` | `010600` | 64 | `PCI Express to SATAII HOST Controller ROM v1.07.06` |
| `15 rtegrom.lom` | 65,536 | `0x0` | `0x40` and `0xC3A0` | `10EC:8168` | `000002` | 128 / 32 | `Realtek PCIe GBE Family Controller Series v2.29 (06/30/09)`; PXE 2.1 |
| `20 GRAID.BIN` | 25,600 | `0x0` | `0x1C` | `1B4B:91A3` | `01018F` | 50 | `1.0.0.1003.`, `Marvell Semiconductors` |
| `21 M9123FW.BIN` | 524,288 container; ROM at `+0x10000` | `0x10000` | `0x1001C` | `1B4B:91A3` | `01018F` | 54 (27,648 bytes) | `1.0.0.1029`; Marvell firmware container |

Additional parsing notes:

- **[CONFIRMED]** `15 rtegrom.lom` also contains a false `PCIR` byte sequence at offset `0x32` inside code; the validated `PCIR` structures are at `0x40` and `0xC3A0` (both `10EC:8168`).
- **[CONFIRMED]** `00 test.BIN` contains byte sequences spelling `PCIR` at payload offsets `0xD766`, `0xDA8B`, and `0xDF89`, but disassembly shows these are x86 comparison instructions checking option-ROM headers, not embedded `PCIR` structures.
- **[CONFIRMED]** `17 PPMINIT.ROM` begins with `55 AA 90 00` but has no valid `PCIR` structure and is shorter than its `55 AA` size field would imply for a standard option ROM; it is a container holding a PE32 image, not a standard legacy PCI option ROM.

### 5.2 ACPI tables (`02 ACPITBL.BIN`)

Parsed valid ACPI table headers inside the 23,565-byte module:

| Table | Payload offset | Length field | End offset | Notes |
|---|---:|---:|---:|---|
| `RSDT` | `0x0000` | 60 | `0x003C` | Entry dwords are zero in the compressed payload; likely patched when tables are published to memory **[HYPOTHESIS]** |
| `FACP` | `0x0044` | 116 | `0x00B8` | OEM ID `GBT   `, OEM table ID `GBTUACPI` |
| `FACS` | `0x00B8` | 64 | `0x00F8` | Signature/length header followed by zero bytes |
| `APIC` | `0x00F8` | 300 | `0x0224` | — |
| `HPET` | `0x0224` | 56 | `0x025C` | — |
| `MCFG` | `0x025C` | 60 | `0x0298` | PCIe ECAM base appears as `0xE0000000` in table bytes |
| `DSDT` | `0x0298` | 22,901 | `0x5C0D` | AML body follows |

**[CONFIRMED]** No valid `XSDT`, `SSDT`, `SRAT`, `DMAR`, `BGRT`, `TCPA`, `TPM2`, or `SLIC` ACPI table header was found in `02 ACPITBL.BIN`. Two `SLIC` byte hits at `0x3C22` and `0x3D2E` fail the ACPI length/signature checks and are incidental bytes inside the DSDT. The `TPM` substrings found in the DSDT are parts of ACPI identifier names such as `PIOTPMIO` and are not TPM 2.0 tables.

### 5.3 CPU microcode chain

Eight microcode headers were parsed starting at file offset `0x1D37DF`:

| Entry | Header offset | Size | Date | CPU signature | Revision | Checksum | Flags | Data size |
|---:|---:|---:|---|---|---|---|---|---:|
| 0 | `0x1D37DF` | `0x2C00` | 2008-07-14 | `0x000106A2` | `0xFFFF0019` | `0xD990B74E` | `0x3` | `0x2BD0` |
| 1 | `0x1D63DF` | `0x2400` | 2008-09-19 | `0x000106A4` | `0x0000000A` | `0x6D0F43C1` | `0x2` | `0x23D0` |
| 2 | `0x1D87DF` | `0x2800` | 2008-11-26 | `0x000106A4` | `0x0000000D` | `0xE9811522` | `0x1` | `0x27D0` |
| 3 | `0x1DAFDF` | `0x2000` | 2009-04-14 | `0x000106A5` | `0x00000011` | `0xC2D891C3` | `0x3` | `0x1FD0` |
| 4 | `0x1DCFDF` | `0x2000` | 2009-08-20 | `0x000206C0` | `0xFFFF0016` | `0x764EEA44` | `0x13` | `0x1FD0` |
| 5 | `0x1DEFDF` | `0x1800` | 2009-12-22 | `0x000206C1` | `0x00000006` | `0x45E27C49` | `0x3` | `0x17D0` |
| 6 | `0x1E07DF` | `0x1C00` | 2010-09-07 | `0x000206C2` | `0x00000013` | `0x62F14FDF` | `0x3` | `0x1BD0` |
| 7 | `0x1E23DF` | `0x1C00` | 2010-06-18 | `0x000206C2` | `0x0000000F` | `0xFECACCE7` | `0x3` | `0x1BD0` |

**[CONFIRMED]** Immediately after the chain are `*ALIN16*` at `0x1E3FE0` and `NCPUCODE.BIN` at `0x1E3FF0`. A `*BS1` record is at `0x1EBE90` (with dword at `+0x0B` equal to `0xFFFD37DF`) and a `*BBSS*` record is at `0x1EBEB0`.

---

## 6. Key payload findings

### 6.1 `00 test.BIN` — main BIOS code

**[CONFIRMED]** Fixed string locations in this payload:

| String | Offset |
|---|---:|
| `= Award Decompression Bios =` | `0x2249` |
| `Boot from CD/DVD :` | `0x14F97` |
| `EL TORITO SPECIFICATION` | `0x1596F` |
| `X58A-UD7 F9a` | `0x3EE4` |
| Build string `05/16/2011-X58-ICH10-7A89QG0IC-00` | `0x1EC71` |
| `7A89QG0I` | `0x1EC86` |

**[HYPOTHESIS]** This 131,072-byte module is the main Award POST/boot code payload. It contains boot/decompression strings, CD boot strings, version/build data, the `BsG` header, and option-ROM scanning code. Full control-flow reconstruction was not performed.

### 6.2 `10 _EN_CODE.BIN` — Hybrid EFI setup strings

**[CONFIRMED]** This module contains the only plaintext EFI setup-option text found in the image:

| Payload offset | String |
|---:|---|
| `0x310D` | `EFI CD/DVD Boot Option` |
| `0x3124` | `NON-EFI` |
| `0x312C` | `EFI    ` |
| `0x3144` | `To choose whether to boot CD via EFI interface such as 64bit Window 7 installation CD.` |
| `0x319C` | `EFI is essential to support >2.2TB HDD.` |
| `0x31C5` | `If there is no >2.2TB HDD installed, You may choose Non-EFI CD boot.` |

**[CONFIRMED]** No other extracted module contains these EFI setup messages. The strings establish an EFI-mode CD/DVD boot option in setup, but do not by themselves prove that the EFI environment is functional or what it implements.

### 6.3 `18 SBF.BIN` — EFI/GPT partition scanning, not UEFI firmware

**[CONFIRMED]** The `EFI` byte hits at payload offsets `0xD8C`, `0xE8A`, and `0xF37` are inside x86 code, not UEFI identifiers. Disassembly/context inspection shows code comparing against the `EFI ` partition signature (`45 46 49 20`) and checking for `PART`. The module also contains `Q-Flash Utility v2.23` and `$DBF#`. These hits are not evidence of a UEFI firmware volume.

### 6.4 `22 EXTBIOS.BIN` — likely Hybrid EFI container

**[CONFIRMED]** Basic facts:

- 471,040 bytes uncompressed (`0x73000`), packed size 295,204, LHA `-lh5-` CRC-16 valid (`0xD3F1`).
- SHA-256: `ad939fe3e564b32ebb53812cf9317c56c5f8d99a870ea1d87134d9f43fd09ecc`.
- No readable ASCII strings of meaningful length were found; the `MZ`/`BM`/`55 AA` byte hits are unaligned/random and are not valid PE/BMP/option-ROM headers.
- Entropy is approximately 7.70 at the start, 7.95 across the central region `0x1400-0x46800`, then transitions lower. The interval `0x47000-0x6C000` is 128-byte periodic with a 1.0000 match ratio (16 KiB blocks `0x48000` through `0x68000` have identical SHA-1), and `0x6C000-0x73000` contains structured mutations of the same pattern.
- No `_FVH`, FFS GUID, LHA, zlib, xz, bzip2, or LZMA stream signature was identified from probes at the start or common header positions. This is not proof that no compression/encryption exists; the exact codec/format remains **[UNKNOWN]**.

A reference `EXTBIOS.BIN` obtained from a public Win-RAID link is also 471,040 bytes but has a different SHA-256 (`3a58451f7b209990207e9d28d2d0aff9fc6afbac9104f2419870373977f49a0c`), shares only the first `0xBAE2` bytes with the local copy, and is mostly `0x7E`-filled/zeroed after that prefix. It appears partially erased and was not treated as a clean decode reference.

See `reports/FIRMWARE_STRUCTURE.md` Section 6 and `reports/UEFI_FEASIBILITY.md` for the detailed structural comparison and feasibility implications.

### 6.5 Other payload observations

- **[CONFIRMED]** `01 awardext.rom` contains a DMI/SMBIOS-style `_SM_`/`_DMI_` structure at payload offset `0xD2A9` (preceded by `Flash ROM Protected` messages), not a UEFI SMBIOS table.
- **[CONFIRMED]** `03 ggroup.bin` contains `XpressRecovery2`, `Last settings in this page may not coincide with current H/W states`, and CPU/BCLK/memory speed messages.
- **[CONFIRMED]** `04 ffgroup.bin` contains `Warning: MAIN BIOS CHECKSUM ERROR!`, `Warning: BACKUP BIOS CHECKSUM ERROR!`, `Retrieving recovery source from HPA....`, `Retrieving recovery source from Backup BIOS.... Done!`, `BIOS successfully recovered! Power off or reset system !`, and `Main: F9a / Backup:`.
- **[CONFIRMED]** `17 PPMINIT.ROM` embeds a PE32 image at offset `0xC0`; its PDB path is `F:\BIOS\102010\ppm\OUT32\PPMINITDLL.pdb` (PE timestamp `0x4CBEC49B`, 2010-10-20 10:29:47 UTC).
- **[CONFIRMED]** `21 M9123FW.BIN` has a 64 KiB prefix beginning `A5 A5 A5 A5 78 51 01 D0...`, a legacy option ROM at `0x10000`, and additional embedded data after the option ROM. It is not just a standalone 27 KiB option ROM.

---

## 7. Compatibility of components with a UEFI interpretation

**[CONFIRMED]** The following table records conventional UEFI marker scans. None was found as a valid structure in the raw image or in the extracted payloads; the only raw `GOP` occurrence is the incidental byte sequence noted below, and it is absent from all extracted payloads.

| Marker | Raw image count | Extracted payload scan |
|---|---:|---|
| `_FVH` | 0 | 0 |
| FFS filesystem GUIDs | 0 | 0 |
| `UEFI` | 0 | 0 |
| `EDK` / `EDK2` | 0 | 0 |
| `PEI` / `DXE` | 0 | 0 |
| `GOP` | 1 (`0xABC67`, incidental bytes in compressed LHA data) | 0 |
| `SecureBoot` / `Secure Boot` | 0 | 0 |
| UTF-16LE `UEFI` / `EFI` | — | 0 |

**[CONFIRMED]** All extracted option ROMs have legacy x86 code type `0` in their `PCIR` headers. No UEFI driver option ROM (code type `3`) was found.

**[HYPOTHESIS]** The stock F9A image's only plausible UEFI-related component is the `EXTBIOS.BIN` module plus the EFI setup-option strings. Whether it implements UEFI boot services, runtime services, GOP, filesystem access, or a full TianoCore/DUET environment is not established from local bytes.

---

## 8. Phase 1 status

| Area | Status |
|---|---|
| Original image preserved and verified | Complete (hash rechecked) |
| LHA extraction and CRC audit | Complete; two `-lh0-` anomalies documented |
| Payload identification and signature scan | Complete for extracted payloads |
| ACPI/microcode/option-ROM parsing | Complete |
| Boot-block reset flow analysis | Initial disassembly/control-flow tracing complete; full symbolization not performed |
| `EXTBIOS.BIN` format/decoder | **Unresolved** |
| Hardware/runtime validation | **Not performed and not authorized in Phase 1** |
| Firmware modification or flashing | **Not authorized; not performed** |

---

## Confirmed findings

1. The original `X58AUD7.F9A` is a 2 MiB Award legacy BIOS image with the hashes and byte-sum properties recorded in Section 2.
2. The image contains 24 LHA Level-1 modules in a stream starting at `0x080000`; 22 `-lh5-` modules pass CRC-16 and two `-lh0-` modules (`csimemrc.bin`, `crcinit.bin`) fail header checksum and CRC verification.
3. The boot block is at `[0x1FE000, 0x200000)`, the reset vector at `0x1FFFF0` jumps (`E9 EA FA`) to `F000:FADD` (which executes `mov cx, ds` and falls through to `F000:FADF`), and the `F000` boot path is present and partially disassembled.
4. A valid eight-entry microcode chain is present at `[0x1D37DF, 0x1E3FDF)` with signatures `106A2`, `106A4`, `106A5`, `206C0`, `206C1`, and `206C2`.
5. Legacy option ROMs for Intel AHCI/RAID, JMicron SATA, Realtek PXE, and Marvell devices are present; all parsed `PCIR` entries are legacy code type `0`.
6. ACPI tables (`RSDT`, `FACP`, `DSDT`, `APIC`, `HPET`, `MCFG`, `FACS`) are present in `02 ACPITBL.BIN`.
7. `10 _EN_CODE.BIN` contains the EFI CD/DVD boot option strings and `>2.2TB` / Windows 7 x64 EFI help text.
8. `22 EXTBIOS.BIN` is a 471,040-byte, CRC-valid LHA payload with high entropy, a 128-byte-periodic region, and no readable strings.
9. No standard UEFI firmware volume (`_FVH`) or FFS GUID was found in the raw image or extracted payloads.

## Reasonable hypotheses

1. `00 test.BIN` is the main Award POST/boot code; setup/hardware-monitor/status roles for `ggroup.bin`, `tgroup.bin`, `t1group.bin`, `t2group.bin`, `ffgroup.bin`, and `y2group.bin` are inferred from their names and embedded strings.
2. `csimemrc.bin`, `PPMINIT.ROM`, and `crcinit.bin` are chipset/memory, power-management, and CRC-initialization helpers, respectively, based on names and PE/PDB evidence.
3. `EXTBIOS.BIN` is a wrapped or encoded Gigabyte Hybrid EFI component, likely using a proprietary container/compression scheme that has not yet been identified.
4. The zero RSDT entry dwords are filled at POST when the ACPI tables are copied or relocated into memory.
5. The `F9a` label versus `05/16/2011` build-string discrepancy reflects a vendor relabel/re-spin or a third-party database error rather than necessarily a corrupt image.

## Unknowns requiring further investigation

1. **EXTBIOS internal format and entry point:** compression/encryption/codec, loader mechanism, memory layout, and whether it contains a TianoCore/DUET-derived UEFI core.
2. **Actual EFI capabilities:** EFI CD/DVD boot, ESP/disk boot, UEFI runtime services, GOP/framebuffer behavior, UEFI drivers, shell/boot-manager support, and Secure Boot are all unverified on this image/board.
3. **Checksum and boot-block metadata:** exact vendor algorithm for the whole-image sum, `*MRB*` fields, `*BS1`/`*BBSS*` roles, and the dword table at `0x1EE000`.
4. **`-lh0-` anomalies:** whether they are intentional Award wrapper behavior or image corruption; no repair was attempted.
5. **Dword table / zero region:** purpose of the table at `0x1EE000` and the 21,712-byte zero-filled region at `0x1F8B30-0x1FDFFF`.
6. **Runtime hardware behavior:** CPU stepping/microcode actually applied, GPU GOP availability, UEFI storage/NIC drivers, USB boot, TPM 2.0/Secure Boot, and DualBIOS recovery are outside Phase 1 and must not be assumed.

---

## Evidence artifacts and reproducibility

| Script / artifact | Purpose |
|---|---|
| `analysis/extract_all.py`, `extracted/lha/manifest.json` | LHA header parsing, slice extraction, CRC-16, SHA-256 |
| `analysis/final_lha.py`, `analysis/final_lha.txt` | Full header/gap/`-lh0-` audit |
| `analysis/report_table.py`, `analysis/report_table.txt` | Consolidated module hash/size/CRC table |
| `analysis/module_id.py`, `analysis/module_id.txt`, `analysis/deep_modules.py`, `analysis/deep_modules.txt` | Module strings, PE/BMP/PCIR signatures |
| `analysis/rom_parse.py`, `analysis/rom_parse.txt` | Legacy option ROM and `PCIR` parsing |
| `analysis/acpi_parse.py`, `analysis/acpi_valid.py` | ACPI table discovery and bounds checks |
| `analysis/microcode_parse.py`, `analysis/microcode_parse.txt` | Microcode chain parser |
| `analysis/sigscan.py`, `analysis/sigscan.txt` | Raw-image signature scan |
| `analysis/payload_scan.py` | Extracted-payload signature scan |
| `analysis/extbios_struct.py`, `analysis/extbios_struct.txt` | ENTROPY/periodicity/structure profile of `EXTBIOS.BIN` |
| `analysis/extbios_ref_struct.py`, `analysis/extbios_ref_struct.txt` | Reference-vs-local `EXTBIOS.BIN` comparison |
| `analysis/bb_disasm1.py`..`bb_disasm4.py`, `analysis/bb_ucode_loader.py` and `.txt` logs | Boot-block and reset-path disassembly |
| `analysis/checksums.py` | Whole-image and region byte sums, hashes, string offsets |

Tool versions and exact commands are documented in `reports/TOOLS_AND_DEPENDENCIES.md`.

---

## Sources (external references)

External sources below were accessed on 2026-12-25. They are used only as context and are explicitly separated from local binary evidence; none substitutes for testing the GA-X58A-UD7 Rev 1.0 F9A image or hardware.

1. Gigabyte Tech Daily, "GIGABYTE Hybrid EFI Technology" (2011-01-25). <https://gigabytedaily.blogspot.com/2011/01/gigabyte-hybrid-efi-technology.html>
2. Rod Smith, "Gigabyte's Hybrid EFI" (created 2012-02-26; updated 2012-03-15). <https://www.rodsbooks.com/gb-hybrid-efi/>
3. Win-RAID forum, "Another Legacy NVMe request with a twist" (posts including 2020-2021 discussion of `EXTBIOS.BIN`). <https://winraid.level1techs.com/t/another-legacy-nvme-request-with-a-twist/35050>
4. The Retro Web, "Gigabyte GA-X58A-UD7 (rev. 1.0)" (BIOS list and board specifications). <https://theretroweb.com/motherboards/s/gigabyte-ga-x58a-ud7-rev-1-0>
