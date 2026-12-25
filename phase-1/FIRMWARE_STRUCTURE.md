# Firmware Structure — Gigabyte GA-X58A-UD7 Rev 1.0, Award BIOS F9A

**Phase:** 1 — Firmware Analysis (read-only)  
**Analyzed image:** `X58AUD7.F9A`  
**SHA-256:** `16E49E955AD65EAF2D2435099F5B264B8B3D4A9D5AAC3658FF3E255A90B85399`  
**Analysis date:** 2026-12-25  
**Safety status:** No firmware was modified, generated, or flashed. No hardware testing was performed.

**Finding labels:**

- **[CONFIRMED]** — directly observed in the image bytes, disassembly, or reproducible script output.
- **[HYPOTHESIS]** — reasonable interpretation supported by indirect evidence; not proven.
- **[UNKNOWN]** — requires further analysis, external evidence, or hardware testing.

All file ranges in this report are **half-open** `[start, end)`. The original image was opened read-only. Authoritative reproducible outputs are `analysis/verify_canonical.txt`, `analysis/verify_bootflow.txt`, and `analysis/final_lha.txt`.

---

## 1. Executive summary

- **[CONFIRMED]** The 2,097,152-byte (`0x200000`) image is fully covered by a canonical set of 17 non-overlapping half-open regions whose lengths reconcile exactly to the file size (Section 2).
- **[CONFIRMED]** `[0x000000, 0x080000)` (512 KiB) is erased `0xFF`. The Award LHA stream starts at `0x080000` and extends to `0x18BDFC` for modules `00`–`22`.
- **[CONFIRMED]** There are 24 LHA Level-1 modules: 22 are `-lh5-` and pass LHA CRC-16; two are `-lh0-` (`csimemrc.bin`, `crcinit.bin`) with invalid header checksums and CRC mismatches. Module `23` is separate from the main stream at `0x1F4B30` inside the top-of-64K boot-support area.
- **[CONFIRMED]** A valid eight-entry x86 microcode chain occupies `[0x1D37DF, 0x1E3FDF)`, each entry's 32-bit dword sum is zero, and a zero pad byte sits at `0x1E3FDF`.
- **[CONFIRMED]** The block `[0x1E3FE0, 0x1EBED6)` starts with `*ALIN16*` and `NCPUCODE.BIN` and contains decompression/boot-support code and data. The supposed erased gap between that block and the dword table is **not** entirely `0xFF`: `[0x1EBFFE, 0x1EC000)` holds the bytes `B8 AB`.
- **[CONFIRMED]** The dword table at `[0x1EE000, 0x1EE358)` contains 214 dwords: `0x00004F40`, 212 copies of `0x0000FFFE`, and terminator `0xFFFFFFFE`.
- **[CONFIRMED]** The boot block occupies `[0x1FE000, 0x200000)` (8 KiB, mapped at `F000:E000`–`F000:FFFF`). The reset vector at `0x1FFFF0` jumps to `F000:FADD`; the verified path then reaches `F000:E05B`, `F000:E070`, and finally `F000:2BE3` (file offset `0x1F2BE3`).
- **[CONFIRMED]** A boot-block microcode loader at `F000:ED6E` (file offset `0x1FED6E`) enters protected mode, scans downward for `*BS1`, reads its chain pointer (`0xFFFD37DF`), selects matching microcode entries using CPUID leaf 1 and MSR `0x17`, and writes matching updates through MSR `0x79`.
- **[UNKNOWN]** The exact vendor checksum algorithm, purpose of the `1F 80 00 FF` marker and `B8 AB` residue, dword-table semantics, full boot-support/`ALIN16` control flow, and `EXTBIOS.BIN` codec/entry point remain unresolved.

---

## 2. Canonical region layout

### 2.1 Method and reconciliation

`analysis/verify_canonical.py` defines the regions below directly from the image and prints first/last bytes, byte sum modulo 256, XOR of all bytes, and CRC-32 for each region. Its output `analysis/verify_canonical.txt` reports:

- `covered 2097152 image_len 2097152 reconciles True`
- Total coverage is exhaustive and non-overlapping.

Earlier exploratory region lists (for example `analysis/final_regions.txt`) used differing inclusive or overlapping boundaries and must not be used for offset arithmetic. The table below is authoritative.

### 2.2 Canonical region table

| Range `[start, end)` | Length | First 4 bytes | Last 4 bytes | Sum8 | XOR8 | CRC-32 | Description |
|---|---:|---|---|---|---|---|---|
| `[0x000000, 0x080000)` | 524,288 | `FF FF FF FF` | `FF FF FF FF` | `00` | `00` | `504BF849` | Erased `0xFF` |
| `[0x080000, 0x18BDFC)` | 1,097,212 | `21 4B 2D 6C` | `FB BF ED FE` | `95` | `DF` | `A45FB966` | LHA stream: modules `00`–`22` |
| `[0x18BDFC, 0x1D37DF)` | 293,347 | `1F 80 00 FF` | `FF FF FF FF` | `BF` | `9F` | `0BE1DFB9` | 4-byte marker `1F 80 00 FF` + `0xFF` fill |
| `[0x1D37DF, 0x1E3FDF)` | 67,584 | `01 00 00 00` | `DA 95 69 BE` | `77` | `23` | `9EB872A7` | Microcode chain (8 entries) |
| `[0x1E3FDF, 0x1E3FE0)` | 1 | `00` | `00` | `00` | `00` | `D202EF8D` | Zero pad byte |
| `[0x1E3FE0, 0x1EBED6)` | 32,502 | `2A 41 4C 49` | `F0 00 00 6A` | `15` | `ED` | `9A70FE49` | `*ALIN16*` / `NCPUCODE.BIN` / boot-support block |
| `[0x1EBED6, 0x1EBFFE)` | 296 | `FF FF FF FF` | `FF FF FF FF` | `D8` | `00` | `B94C91DB` | `0xFF` fill |
| `[0x1EBFFE, 0x1EC000)` | 2 | `B8 AB` | `B8 AB` | `63` | `13` | `2CC14C2F` | Residue bytes `B8 AB` |
| `[0x1EC000, 0x1EE000)` | 8,192 | `FF FF FF FF` | `FF FF FF FF` | `00` | `00` | `B4293435` | `0xFF` fill |
| `[0x1EE000, 0x1EE358)` | 856 | `40 4F 00 00` | `FE FF FF FF` | `0E` | `0E` | `834DDB0E` | Dword table + `0xFFFFFFFE` terminator |
| `[0x1EE358, 0x1EFF80)` | 7,208 | `FF FF FF FF` | `FF FF FF FF` | `D8` | `00` | `FFD32FE2` | `0xFF` fill |
| `[0x1EFF80, 0x1F4B30)` | 19,376 | `66 B8 F0 F8` | `00 40 00 00` | `DE` | `5E` | `2EF2F041` | Boot-support code/data |
| `[0x1F4B30, 0x1F5F9E)` | 5,230 | `24 3B 2D 6C` | `00 00 00 00` | `93` | `FD` | `6663B614` | `crcinit.bin` LHA declared block |
| `[0x1F5F9E, 0x1F5F9F)` | 1 | `00` | `00` | `00` | `00` | `D202EF8D` | Zero pad byte |
| `[0x1F5F9F, 0x1F8B30)` | 11,153 | `FF FF FF FF` | `FF FF FF FF` | `6F` | `FF` | `7431675D` | `0xFF` fill |
| `[0x1F8B30, 0x1FE000)` | 21,712 | `00 00 00 00` | `00 00 00 00` | `00` | `00` | `405001D7` | All-zero region |
| `[0x1FE000, 0x200000)` | 8,192 | `41 77 61 72` | `00 00 60 FF` | `1F` | `3D` | `25485B42` | Boot block / reset vector |

### 2.3 Fill and residue confirmation

**[CONFIRMED]** `analysis/verify_canonical.txt` checks each named fill region byte-for-byte:

- `[0x000000, 0x080000)` — all `0xFF`.
- `[0x1EBED6, 0x1EBFFE)` — all `0xFF`.
- `[0x1EBFFE, 0x1EC000)` — exactly `B8 AB` (neighbors at `0x1EBFF0`–`0x1EC010`: only these two bytes differ from `0xFF`).
- `[0x1EC000, 0x1EE000)` — all `0xFF`.
- `[0x1EE358, 0x1EFF80)` — all `0xFF`.
- `[0x1F5F9F, 0x1F8B30)` — all `0xFF`.
- `[0x1F8B30, 0x1FE000)` — all `0x00`.

The `B8 AB` bytes are not normalized away in this analysis. Whether they are stray build residue, an intentional signature, or an artifact of image construction is **[UNKNOWN]**.

### 2.4 Whole-image and boot-area integrity values

| Observation | Value | Evidence |
|---|---|---|
| Size | 2,097,152 bytes (`0x200000`) | `verify_canonical.txt` |
| SHA-256 | `16E49E955AD65EAF2D2435099F5B264B8B3D4A9D5AAC3658FF3E255A90B85399` | `verify_canonical.txt` |
| MD5 | `81BCC362E938D7E19B1F65FD076AA98E` | `verify_canonical.txt` |
| SHA-1 | `BA7D8F6FD1528E9003CFB62758D9BDB9C4FC134C` | `verify_canonical.txt` |
| First 16 bytes | `FF` × 16 | `verify_canonical.txt` |
| Last 16 bytes | `E9 EA FA 00 00 2A 4D 52 42 2A 02 00 00 00 60 FF` | `verify_canonical.txt` |
| Sum of all bytes mod 256 | `0x00` | `verify_canonical.txt` |
| Sum `[0x000000, 0x1FFFFE)` mod 256 | `0xA1` | `verify_canonical.txt` |
| Byte at `0x1FFFFE` / `0x1FFFFF` | `0x60` / `0xFF` | `verify_canonical.txt` |
| Boot block `[0x1FE000, 0x1FFFFE)` sum mod 256 | `0xC0` | `verify_canonical.txt` |
| Full boot block `[0x1FE000, 0x200000)` sum mod 256 | `0x1F` | `verify_canonical.txt` |
| Top 64 KiB `[0x1F0000, 0x200000)` sum mod 256 | `0x1D` | `verify_canonical.txt` |
| Top 64 KiB CRC-32 | `4A475F2A` | `verify_canonical.txt` |

**[HYPOTHESIS]** The zero whole-image byte sum and the `0x60 0xFF` trailer at `0x1FFFFE`–`0x1FFFFF` are consistent with an 8-bit checksum convention. The exact vendor algorithm and byte coverage are **[UNKNOWN]**; see `reports/SECURITY_AND_RECOVERY.md`.

---

## 3. Award LHA module stream

### 3.1 Header form and extraction

**[CONFIRMED]** `analysis/extract_all.py` scans `[0x80000, 0x190000)` for LHA Level-1 headers that satisfy the header checksum and use `-lh5-` or `-lh0-`. It slices each block to the next header (or file end), extracts with Windows `bsdtar` (`tar.exe`, libarchive 3.8.9), and verifies CRC-16 with `lzhlib.crc16(data, 0)`.

- Module count: **24** (indices `00`–`23`).
- Sum of declared packed sizes: **1,101,517** bytes.
- Sum of declared original sizes: **2,287,395** bytes.
- `-lh5-`: **22**, all CRC-valid.
- `-lh0-`: **2**, both with invalid header checksums and CRC mismatches (`csimemrc.bin`, `crcinit.bin`).
- Modules `00`–`22` occupy `[0x080000, 0x18BDFC)`.
- Module `23` (`crcinit.bin`) is at `0x1F4B30`, not contiguous with the earlier modules.

`extracted/lha/manifest.json` records extraction results, with one caveat: its `out_file` field is stale (`payload/NN/name`); the canonical extracted files are `extracted/lha/payload/NN_<name>`.

### 3.2 Module offset table

`CRC` is PASS when the CRC-16 of the extracted canonical payload equals the 16-bit CRC stored in the LHA header. Full per-module SHA-256 values are in `analysis/report_table.txt`.

| Idx | Name | LHA header | Data start | Packed | Original | Method | CRC |
|---:|---|---:|---:|---:|---:|---|---|
| 00 | `test.BIN` | `0x080000` | `0x080021` | 80,767 | 131,072 | `-lh5-` | PASS |
| 01 | `awardext.rom` | `0x093BA4` | `0x093BC9` | 39,506 | 58,144 | `-lh5-` | PASS |
| 02 | `ACPITBL.BIN` | `0x09D61E` | `0x09D642` | 6,335 | 23,565 | `-lh5-` | PASS |
| 03 | `ggroup.bin` | `0x09EF04` | `0x09EF27` | 12,767 | 20,160 | `-lh5-` | PASS |
| 04 | `ffgroup.bin` | `0x0A2109` | `0x0A212D` | 15,238 | 25,024 | `-lh5-` | PASS |
| 05 | `y2group.bin` | `0x0A5CB6` | `0x0A5CDA` | 9,600 | 15,488 | `-lh5-` | PASS |
| 06 | `awardeyt.rom` | `0x0A825D` | `0x0A8282` | 32,028 | 56,272 | `-lh5-` | PASS |
| 07 | `tgroup.bin` | `0x0AFFA1` | `0x0AFFC4` | 8,396 | 63,024 | `-lh5-` | PASS |
| 08 | `t1group.bin` | `0x0B2093` | `0x0B20B7` | 16,103 | 63,024 | `-lh5-` | PASS |
| 09 | `t2group.bin` | `0x0B5FA1` | `0x0B5FC5` | 5,028 | 63,024 | `-lh5-` | PASS |
| 10 | `_EN_CODE.BIN` | `0x0B736C` | `0x0B7391` | 12,204 | 36,240 | `-lh5-` | PASS |
| 11 | `csimemrc.bin` | `0x0BA340` | `0x0BA365` | 171,113 | 171,104 | `-lh0-` | FAIL |
| 12 | `ICHAAHCI.BIN` | `0x0E3FD1` | `0x0E3FF6` | 11,040 | 16,384 | `-lh5-` | PASS |
| 13 | `ICHARAID.BIN` | `0x0E6B19` | `0x0E6B3E` | 48,977 | 81,408 | `-lh5-` | PASS |
| 14 | `jmb10706.bin` | `0x0F2A92` | `0x0F2AB7` | 17,920 | 32,768 | `-lh5-` | PASS |
| 15 | `rtegrom.lom` | `0x0F70BA` | `0x0F70DE` | 37,791 | 65,536 | `-lh5-` | PASS |
| 16 | `dbios.bmp` | `0x100480` | `0x1004A2` | 1,275 | 2,916 | `-lh5-` | PASS |
| 17 | `PPMINIT.ROM` | `0x1009A0` | `0x1009C4` | 8,788 | 14,592 | `-lh5-` | PASS |
| 18 | `SBF.BIN` | `0x102C1B` | `0x102C3B` | 9,784 | 13,558 | `-lh5-` | PASS |
| 19 | `x58aud7.bmp` | `0x105276` | `0x10529A` | 112,581 | 307,980 | `-lh5-` | PASS |
| 20 | `GRAID.BIN` | `0x120A62` | `0x120A84` | 15,826 | 25,600 | `-lh5-` | PASS |
| 21 | `M9123FW.BIN` | `0x124859` | `0x12487D` | 128,052 | 524,288 | `-lh5-` | PASS |
| 22 | `EXTBIOS.BIN` | `0x143CB4` | `0x143CD8` | 295,204 | 471,040 | `-lh5-` | PASS |
| 23 | `crcinit.bin` | `0x1F4B30` | `0x1F4B54` | 5,194 | 5,184 | `-lh0-` | FAIL |

Key module SHA-256 values (all values in `analysis/report_table.txt`):

| Module | SHA-256 |
|---|---|
| `00 test.BIN` | `643d05f2678348132ea2c8c56ed0c2c82699999d048af20a92ccc0704c6bc9b6` |
| `02 ACPITBL.BIN` | `e086ece3d3feab8e0db5c335a3c412daba6b1332dc3d38e2aab17c0e9b9940ec` |
| `10 _EN_CODE.BIN` | `8d961b8fdf65ffe61b52c11adc20fd8e8e41659a4ba27f15b4608c48486973e2` |
| `11 csimemrc.bin` | `1ffa59d0db1088354e72ad75a47ba85cba29b58f0c95d57a17a209834b375eed` |
| `22 EXTBIOS.BIN` | `ad939fe3e564b32ebb53812cf9317c56c5f8d99a870ea1d87134d9f43fd09ecc` |
| `23 crcinit.bin` | `64aa361c9c846d297502ede95ce4724bdcfbc351389991e3dde742083a3bbe72` |

### 3.3 Inter-module gaps and trailing layout

**[CONFIRMED]** `analysis/final_lha.txt` records the exact gaps between consecutive LHA headers:

- After module `00`: 4 bytes `24 80 00 FF`.
- After modules `01`–`21`: 3-byte gaps (values such as `48 79 00`, `32 78 00`, `a3 38 00`, `00 00 FF`), recorded byte-for-byte in `analysis/final_lha.txt`.
- After module `22` (declared end `0x18BDFC`), the bytes are `1F 80 00 FF`, followed by `0xFF` fill up to the microcode chain at `0x1D37DF`.
- After module `23` declared block end `0x1F5F9E`: zero byte at `0x1F5F9E`, then `0xFF` fill, then the all-zero region `[0x1F8B30, 0x1FE000)`, then boot block.

The varying 3-byte gaps are **[UNKNOWN]** in purpose. They are part of the image and must not be replaced with generic padding without understanding the builder/checksum rules.

### 3.4 `-lh0-` module anomalies

**[CONFIRMED]** Both `-lh0-` blocks fail the LHA header checksum and stored data CRC-16. Their stored block lengths also disagree with their declared original sizes and `MZ` starts:

| Item | `csimemrc.bin` | `crcinit.bin` |
|---|---|---|
| LHA header offset | `0x0BA340` | `0x1F4B30` |
| Header size | `0x25` (37) | `0x24` (36) |
| Data start | `0x0BA365` | `0x1F4B54` |
| Stored header checksum / computed | `0x65` / `0x5C` (invalid) | `0x3B` / `0x31` (invalid) |
| Stored LHA CRC-16 / extracted CRC-16 | `0xB297` / `0xEAE9` | `0x76CC` / `0x1D11` |
| Declared packed / original | 171,113 / 171,104 | 5,194 / 5,184 |
| Bytes before `MZ` in stored block | 11 (`09` + ten `00`) | 12 (`0A` + eleven `00`) |
| `MZ` offset in stored block | block `+0x0B` (`0x0BA370`) | block `+0x0C` (`0x1F4B60`) |
| Declared block end | `0x0E3FCE` | `0x1F5F9E` |
| `MZ + original size` | `0x0E3FD0` (2 bytes beyond block) | `0x1F5FA0` (2 bytes beyond block) |
| Bytes beyond declared block used by canonical payload | `[0x0E3FCE, 0x0E3FD0)` = `00 00` | `[0x1F5F9E, 0x1F5FA0)` = `00 FF` |

**[CONFIRMED]** `bsdtar` returned exit code 1 for both modules and emitted LHA CRC/truncation warnings, while still producing 171,104-byte and 5,184-byte outputs starting at `MZ`. The extracted PE32 images are structurally coherent (see `reports/BIOS_ANALYSIS.md` Section 4.3).

**[UNKNOWN]** Whether these headers are intentional vendor tool output, an Award wrapper quirk, or corruption. They were not repaired or normalized.

---

## 4. Microcode chain and boot-support blocks

### 4.1 Microcode chain `[0x1D37DF, 0x1E3FDF)`

**[CONFIRMED]** Eight headers parse sequentially; each entry's entire dword sum modulo 2^32 is zero (`analysis/verify_bootflow.txt`). The chain ends exactly at `0x1E3FDF`, followed by a zero byte at `0x1E3FDF`.

| # | Header | End | Size | Date | CPUID signature | Revision | Checksum field | Flags | Data size |
|---:|---:|---:|---:|---|---|---|---|---|---:|
| 0 | `0x1D37DF` | `0x1D63DF` | `0x2C00` | 2008-07-14 | `0x000106A2` | `0xFFFF0019` | `0xD990B74E` | `0x03` | `0x2BD0` |
| 1 | `0x1D63DF` | `0x1D87DF` | `0x2400` | 2008-09-19 | `0x000106A4` | `0x0000000A` | `0x6D0F43C1` | `0x02` | `0x23D0` |
| 2 | `0x1D87DF` | `0x1DAFDF` | `0x2800` | 2008-11-26 | `0x000106A4` | `0x0000000D` | `0xE9811522` | `0x01` | `0x27D0` |
| 3 | `0x1DAFDF` | `0x1DCFDF` | `0x2000` | 2009-04-14 | `0x000106A5` | `0x00000011` | `0xC2D891C3` | `0x03` | `0x1FD0` |
| 4 | `0x1DCFDF` | `0x1DEFDF` | `0x2000` | 2009-08-20 | `0x000206C0` | `0xFFFF0016` | `0x764EEA44` | `0x13` | `0x1FD0` |
| 5 | `0x1DEFDF` | `0x1E07DF` | `0x1800` | 2009-12-22 | `0x000206C1` | `0x00000006` | `0x45E27C49` | `0x03` | `0x17D0` |
| 6 | `0x1E07DF` | `0x1E23DF` | `0x1C00` | 2010-09-07 | `0x000206C2` | `0x00000013` | `0x62F14FDF` | `0x03` | `0x1BD0` |
| 7 | `0x1E23DF` | `0x1E3FDF` | `0x1C00` | 2010-06-18 | `0x000206C2` | `0x0000000F` | `0xFECACCE7` | `0x03` | `0x1BD0` |

- Entry 0's first bytes are `01 00 00 00 19 00 FF FF ...`; entry 0 and entry 4 carry `0xFFFF` high revision fields.
- The chain is referenced by the `*BS1` record at `0x1EBE90` (Section 4.2), not stored as an LHA module. `test.BIN` also contains `*BS1` scanning code (`cpu_code`-like loop at payload `0x2493`), discussed in `reports/BIOS_ANALYSIS.md`.
- Microcode application/selection is performed by boot-block code at `F000:ED6E` (Section 5.3).

### 4.2 `ALIN16` / `NCPUCODE.BIN` block `[0x1E3FE0, 0x1EBED6)`

**[CONFIRMED]** Layout and markers:

- `0x1E3FE0`: `*ALIN16*` signature, bytes `2A 41 4C 49 4E 31 36 2A 01 08 01 00 00 00 00 00`.
- `0x1E3FF0`: `NCPUCODE.BIN` identifier, bytes `4E 43 50 55 43 4F 44 45 2E 42 49 4E 00 00 00 00`.
- `0x1E4000`: body starts `00 40 94 5F 00 E4 60 73 94 7A D6 7E 3E 03 FF FF`.
- `0x1E4478`: `BootGDTtable`; `0x1E44BA`: `MEMINITENTRYPOINT`; `0x1E44D5`: `*FIXBIOS*` followed by `3F 97 00 50 03 66 56 66 57 66`.
- `0x1E8629` onward: memory-module identification strings (`Xtreem-D2-1200`, `KTC1G-UDIMM`, `CM2X1024-6400C4`, `PSD31G106681`, `EBJ11UD8BAFA-AE-E`, `FLED45F-A8EB7`, `IMSH1GU13A1F1C13H`, `9905402-015.A00LF`, `9905402-071.A00LF`).
- `0x1E8FC5`: `*STACKGDT`.
- `0x1EB360`: `= Award Decompression Bios =`.
- `0x1EBE90`: `*BS1` record `2A 42 53 31 10 08 37 0F 00 80 BE DF 37 FD FF 00` followed by zeros; dword at `+0x0B` is `0xFFFD37DF`.
- `0x1EBEB0`: `*BBSS*` record beginning `2A 42 42 53 53 2A 0E 40 6E B3 0E 40 0E 40 16 C0 3E BA 16 E0 94 BA 6E B0 74 B0 99 00 00 04 04 FF FF 06 F0 00 00 6A`.
- Block ends at `0x1EBED6`, followed by `FF` fill, `B8 AB` at `0x1EBFFE`, and further `FF` fill.

**[HYPOTHESIS]** This block is the chipset/memory initialization and decompression support area referenced by boot-block and main-POST code. Its internal code/data boundaries, relocation behavior, and relationship to `EXTBIOS.BIN` are not fully decoded.

### 4.3 Top-of-64K boot-support block `[0x1EFF80, 0x1F4B30)`

**[CONFIRMED]** This 19,376-byte region is physically in the top 64 KiB (file base `0x1F0000` corresponds to `0xF0000`; `F000:xxxx` maps to file `0x1F0000 + xxxx` when `CS=0xF000`). It contains code, strings, and marker records:

| File offset | Item |
|---:|---|
| `0x1EFF80` | Region start; bytes `66 B8 F0 F8 ...` |
| `0x1F06A0` | `$bIoSfIx` |
| `0x1F0EC6` | `BIOS Auto-Recovering .Scanning BIOS Image in Hard Drive ...` |
| `0x1F1469` | `Unknown Flash Memory !` |
| `0x1F16B0` | `IMGCKM` |
| `0x1F18B0` | `*FIXBIOS` |
| `0x1F1BBC` | `*STACKGDT` (second occurrence; first at `0x1E8FC5`) |
| `0x1F4104` | `*BBLKSTR` |
| `0x1F46E0` | `BootGDTtable` (second occurrence; first at `0x1E4478`) |
| `0x1F4722` | `MEMINITENTRYPOINT` (second occurrence; first at `0x1E44BA`) |
| `0x1F4B20` | `BTCBROMARENA` |
| `0x1F4B30` | `crcinit.bin` LHA header begins |

The block ends at `0x1F4B30`, immediately after `BTCBROMARENA`. The `crcinit.bin` LHA block occupies `[0x1F4B30, 0x1F5F9E)`.

### 4.4 Dword table `[0x1EE000, 0x1EE358)`

**[CONFIRMED]** 856 bytes = 214 little-endian dwords (`analysis/verify_bootflow.txt`):

- `0x1EE000`: `0x00004F40` (bytes `40 4F 00 00`) — one occurrence.
- `0x1EE004`–`0x1EE350`: 212 occurrences of `0x0000FFFE` (bytes `FE FF 00 00`).
- `0x1EE354`: `0xFFFFFFFE` (bytes `FE FF FF FF`) — terminator.
- Immediately followed by `0xFF` fill at `[0x1EE358, 0x1EFF80)`.

**[UNKNOWN]** The purpose and consumer of this table are not established. No code reference was traced in Phase 1; it must not be assumed to be an offset table, checksum table, or free space.

---

## 5. Boot block and verified reset flow

### 5.1 Boot-block header, markers, and trailer

**[CONFIRMED]** File `[0x1FE000, 0x200000)` (8,192 bytes; mapped `F000:E000`–`F000:FFFF`) contains:

| File offset | Address | Bytes / text | Meaning |
|---:|---|---|---|
| `0x1FE000` | `F000:E000` | `41 77 61 72 64 20 42 6F 6F 74 42 6C 6F 63 6B 20 42 49 4F 53 20 76 31 2E 30 0D 0A` (`Award BootBlock BIOS v1.0\r\n`) | Boot-block banner |
| `0x1FE01B` | `F000:E01B` | `Copyright (c) 2000, Award Software, Inc.\r\n` | Copyright string |
| `0x1FE045` | `F000:E045` | `2A 42 42 53 53 2A 00` (`*BBSS*`) | Marker (also at `0x1EBEB0`) |
| `0x1FE054` | `F000:E054` | `1D 00 00 00 55 5C 00` | Boot-block metadata bytes; purpose **[UNKNOWN]** |
| `0x1FE05B` | `F000:E05B` | `EA 70 E0 00 F0` (`ljmp F000:E070`) | Trampoline |
| `0x1FE060` | `F000:E060` | `5A A5 0C 00` | Data/identifier; purpose **[UNKNOWN]** |
| `0x1FE070` | `F000:E070` | `8E EA FA FC 8C C8 8E D0 BC 7E E0 E9 65 4B` | Setup sequence; see Section 5.2 |
| `0x1FF9B7` | `F000:F9B7` | `Drive A error. System halt` | Boot-block message |
| `0x1FF9D3` | `F000:F9D3` | `Can not Find BIOS Image in Hard Drive !` | Boot-block message |
| `0x1FFFE8` | `F000:FFE8` | `37 41 38 39 51 47 30 49` (`7A89QG0I`) | Award ROM ID |
| `0x1FFFF0` | `F000:FFF0` | `E9 EA FA` | Reset vector near jump to `F000:FADD` |
| `0x1FFFF5` | `F000:FFF5` | `2A 4D 52 42 2A 02 00 00 00 60 FF` (`*MRB*`, `02 00 00 00`, `60 FF`) | Trailer |

**[CONFIRMED]** The boot block contains the only `*MRB*` occurrence in the image (`0x1FFFF5`). `*BS1` occurs twice: as the record at `0x1EBE90` and as an immediate operand inside loader code at `0x1FEDA1`. `*BBSS*` occurs twice: `0x1EBEB0` and `0x1FE045`.

### 5.2 Verified reset path

The following path was rechecked byte-for-byte (`analysis/verify_bootflow.txt`). File offset mapping for `CS=0xF000` real-mode execution is `file = 0x1F0000 + offset`.

| Step | File offset | Address | Bytes | Effect |
|---:|---:|---|---|---|
| 1 | `0x1FFFF0` | `F000:FFF0` | `E9 EA FA` | Relative near jump to `F000:FADD` (target of reset vector). |
| 2 | `0x1FFADD` | `F000:FADD` | `8C D9` | `mov cx, ds`; falls through to `F000:FADF`. |
| 3 | `0x1FFADF` | `F000:FADF` | `8B FA` | `mov di, dx`; enters PCI configuration sequence. |
| 4 | `0x1FFAE1`–`0x1FFB43` | `F000:FAE1`–`F000:FB43` | see disassembly | Saves/modifies/restores PCI configuration-space state via ports `0xCF8`/`0xCFC`, touches memory at segment `0xD000` offsets `0x3400`/`0x3410`/`0x3411`, writes POST code `0xCE` to port `0x80`, restores `DX`/`DS`. |
| 5 | `0x1FFB45` | `F000:FB45` | `EA 5B E0 00 F0` | Far jump to `F000:E05B`. |
| 6 | `0x1FE05B` | `F000:E05B` | `EA 70 E0 00 F0` | Far jump to `F000:E070`. |
| 7 | `0x1FE070` | `F000:E070` | `8E EA FA FC 8C C8 8E D0 BC 7E E0 E9 65 4B` | `mov gs, dx`; `cli`; `cld`; `mov ax, cs`; `mov ss, ax`; `mov sp, 0xE07E`; `jmp 0x12BE3` → `F000:2BE3` (physical `0xF2BE3`, file `0x1F2BE3`). |
| 8 | `0x1F2BE3` | `F000:2BE3` | `87 EC B9 83 F8 B0 34 BC F0 2B E9 97 CB ...` | Entry stub begins `xchg sp, bp`; `mov cx, 0xF883`; `mov al, 0x34`; `mov sp, 0x2BF0`; relative jump decodes in 16-bit wrapping arithmetic to `F000:F787`. Subsequent control flow was not fully traced in Phase 1. |

**Mapping caveats (important for future analysis):**

- **[CONFIRMED]** The top 64 KiB of the image starts at file offset `0x1F0000`, corresponding to physical `0xF0000`. Therefore `F000:2BE3` is file `0x1F2BE3`, **not** `0x202BE3`. Some exploratory output in `analysis/bb_disasm3.txt` prints `file 202BE3` due to a script base bug; do not reuse that mapping.
- **[CONFIRMED]** File `0x1FF000` (physical `0xFF000`, `F000:F000`) begins with zeros. The `F000:0000` disassembly block in `analysis/bb_disasm3.txt` is unreliable/mislabeled and must not be treated as code at the reset target.
- Full control-flow reconstruction of the main POST path beyond `F000:2BE3` is **[UNKNOWN]** and is outside the Phase 1 scope.

### 5.3 Boot-block microcode loader at `F000:ED6E`

**[CONFIRMED]** `analysis/bb_ucode_loader.txt` disassembles `0x1FED6E` (`F000:ED6E`). Verified behavior:

1. Loads `DS`, then `lgdt [0xFB50]` (`F000:FB50`), sets `CR0.PE` (`or al, 1; mov cr0, eax`), and jumps to the next instruction.
2. Loads `AX=0x08`, sets `DS=ES=0x08`, executes `CPUID` leaf 1 (`EAX=1`), and saves `EAX` (signature) in `EDI`.
3. Scans downward from `ESI=0xEFFF0` in `0x10`-byte steps with `ECX=0x1000` iterations, comparing dword `[ESI]` to `0x3153422A` (`*BS1`). The aligned `*BS1` record at physical `0xEBE90` (file `0x1EBE90`) is found; the literal `*BS1` at file `0x1FEDA1` is not on the aligned scan path.
4. Reads `EBX = dword [ESI+0x0B]` = `0xFFFD37DF`; rejects zero and `-1`.
5. Walks entries starting at `EBX`:
   - checks version `[EBX] == 1`, loader revision `[EBX+0x14] == 1`;
   - for a single-signature header (`word [EBX+0x0C] != 0`), compares the low 16 bits of the CPUID leaf-1 signature (`DI`) with `[EBX+0x0C]`, reads MSR `0x17`, extracts platform-ID bits 18–20, and tests the corresponding bit in flags byte `[EBX+0x18]`;
   - if matched, executes `WRMSR` to MSR `0x79` with `EAX = EBX+0x30` (entry data start) and `EDX = 0`, then exits the loop;
   - if unmatched, advances by dword `[EBX+0x20]` (entry total size), or `0x800` if that field is zero, and repeats;
   - also contains a multi-entry signature-table path for headers whose `word [EBX+0x0C]` is zero.
6. Loop exit goes to `F000:EE66`: `mov sp, 0xEE6C; jmp F000:EB9D`.

**[HYPOTHESIS]** The pointer `0xFFFD37DF` is a protected-mode 4 GiB-relative address: if the 2 MiB flash is aliased at `0xFFE00000`–`0xFFFFFFFF` in this phase, `0xFFFD37DF` corresponds to flash offset `0x1D37DF` (`0xFFFD37DF - 0xFFE00000 = 0x1D37DF`), matching the microcode chain. This alias mapping is not directly verified by hardware test.

**[UNKNOWN]** The exact GDT descriptor contents at `F000:FB5C`, runtime memory mapping, effect of the `0xFFFD37DF` pointer on actual hardware, and code path after `F000:EB9D` remain to be traced.

---

## 6. `22_EXTBIOS.BIN` structural summary

**[CONFIRMED]** Located at LHA header `0x143CB4`, data `0x143CD8`, declared packed size 295,204, original size 471,040 (`0x73000`), `-lh5-` CRC-valid, SHA-256 `ad939fe3e564b32ebb53812cf9317c56c5f8d99a870ea1d87134d9f43fd09ecc`.

Observed structure (`analysis/extbios_struct.txt`, `analysis/verify_canonical.txt`, `analysis/rom_parse.txt`):

| Offset range (payload) | Observation |
|---|---|
| `0x00000`–`0x01400` | Entropy ~7.2–7.7; first bytes `77 54 5B 02 B2 4D 26 6B 92 20 4B 24 00 58 9A 10`; no readable strings |
| `0x01400`–`0x46800` | High entropy ~7.95; no `MZ`/`BM`/`55 AA` headers, no `_FVH`, no FFS GUIDs, no LHA/zlib/xz/bzip2/LZMA stream signature at probed positions |
| `0x046C00`–`0x06C000` | Exactly 128-byte periodic (and 256/512/etc. periodic); 16 KiB blocks `0x48000` through `0x68000` all have SHA-1 `fc9cc0934870c8036a349adf0c6484295d5ae321` |
| `0x06C000`–`0x070000` | 16 KiB block differs from `0x48000` in 1,611 bytes; SHA-1 `b11f214ffdf96d25a912cc623acc40765d9b5ca4` |
| `0x070000`–`0x073000` | 12,288 bytes structured data; entropy ~5.45; SHA-1 `966c06e507d8f011e9d9f82c5b77cf53f2e86ca3` |

**[CONFIRMED]** The unaligned `MZ`, `BM`, and `55 AA` byte hits inside `EXTBIOS.BIN` are not valid PE, BMP, or option-ROM headers. No meaningful ASCII strings were found.

**[CONFIRMED]** A reference `EXTBIOS.BIN` obtained from a public Win-RAID link is also 471,040 bytes but has SHA-256 `3a58451f7b209990207e9d28d2d0aff9fc6afbac9104f2419870373977f49a0c`, shares only the first `0xBAE2` bytes with the local module, and is predominantly `0x7E` and `0x00` afterward. It is not a clean decode reference.

**[UNKNOWN]** Compression/encryption/encoding, entry point, loader integration, and whether it contains a TianoCore/DUET-derived UEFI core remain unresolved. See `reports/UEFI_FEASIBILITY.md`.

---

## 7. Phase 1 status and unresolved structure

| Structural item | Status |
|---|---|
| Exhaustive canonical region map | Complete; 17 regions sum to 2,097,152 bytes |
| LHA header/gap/CRC audit | Complete; two `-lh0-` anomalies documented |
| Microcode chain parse and dword-sum check | Complete for 8 entries |
| Boot-block header/trailer/reset path | Verified through `F000:2BE3`; later POST path not traced |
| Boot-block microcode loader | Disassembly and branch logic verified at `F000:ED6E` |
| Dword table / `B8 AB` / `1F 80 00 FF` purpose | Unresolved |
| `ALIN16` / boot-support block code boundaries | Not fully decoded |
| `EXTBIOS.BIN` codec/entry | Unresolved |
| Hardware validation | Not performed and not authorized in Phase 1 |

---

## Confirmed findings

1. The canonical 17-region half-open map covers exactly 2,097,152 bytes with no gaps or overlaps; all region checksums/CRC-32 values are reproducible in `analysis/verify_canonical.txt`.
2. The image has 512 KiB of erased `0xFF` at `[0x000000, 0x080000)` and an Award LHA stream of modules `00`–`22` at `[0x080000, 0x18BDFC)`; module `23` sits separately at `0x1F4B30`.
3. Twenty-two `-lh5-` modules pass LHA CRC-16; `-lh0-` modules `csimemrc.bin` (`0x0BA340`) and `crcinit.bin` (`0x1F4B30`) fail header checksums and CRC verification and show the documented `MZ`/block-length mismatch.
4. The 8-entry microcode chain at `[0x1D37DF, 0x1E3FDF)` has valid header structure and zero dword sum for every entry.
5. `[0x1E3FE0, 0x1EBED6)` starts with `*ALIN16*`/`NCPUCODE.BIN` and contains `*BS1` at `0x1EBE90`, `*BBSS*` at `0x1EBEB0`, and `= Award Decompression Bios =` at `0x1EB360`.
6. The gap before the dword table is not all `0xFF`: `[0x1EBFFE, 0x1EC000)` contains `B8 AB`.
7. The dword table at `[0x1EE000, 0x1EE358)` contains `0x00004F40`, 212 × `0x0000FFFE`, and `0xFFFFFFFE`.
8. The boot block at `[0x1FE000, 0x200000)` contains the `Award BootBlock BIOS v1.0` banner, `*BBSS*`, `7A89QG0I`, reset vector `E9 EA FA` at `0x1FFFF0`, and `*MRB*` at `0x1FFFF5`.
9. The verified reset path is `F000:FFF0` → `F000:FADD` → `F000:FADF` → PCI config stub → `F000:FB45` (`F000:E05B`) → `F000:E070` → `F000:2BE3` (file `0x1F2BE3`), with `F000:F000` in file `0x1FF000` being zeros.
10. The boot-block loader at `F000:ED6E` scans for `*BS1`, reads pointer `0xFFFD37DF`, matches microcode entries using CPUID leaf 1 and MSR `0x17`, and writes MSR `0x79`.
11. `22_EXTBIOS.BIN` is 471,040 bytes, CRC-valid, high-entropy in its central region, 128-byte periodic in `[0x46C00, 0x6C000)`, and has no readable strings or standard container signatures.

## Reasonable hypotheses

1. The `*BS1` pointer `0xFFFD37DF` addresses flash offset `0x1D37DF` through a protected-mode flash alias at `0xFFE00000`.
2. `07`–`09` tgroup modules, `03`/`04` group modules, and `10 _EN_CODE.BIN` correspond to setup, hardware-monitor, DualBIOS, and English setup-string data, respectively, based on names and contents.
3. `ALIN16`/`NCPUCODE.BIN` and the `0x1EFF80` top-of-64K block are the chipset/memory/decompression support areas used during early POST.
4. `EXTBIOS.BIN` is a wrapped or encoded Gigabyte Hybrid EFI component; its high-entropy core and periodic tail are consistent with an encoded/compressed payload plus repetitive padding/tables.
5. RSDT zero entries and non-zero table checksums in the compressed ACPI module are patched when POST publishes the tables.

## Unknowns requiring further investigation

1. Exact vendor whole-image/top-64K/boot-block checksum algorithm and the meaning of `*MRB*` fields and trailer bytes.
2. Purpose of the `1F 80 00 FF` marker, the 3-byte inter-module gaps, the `B8 AB` residue, the 214-dword table, and the 21,712-byte all-zero region.
3. Internal boundaries, relocation, and execution path of the `ALIN16`/`NCPUCODE.BIN` block and the top-of-64K boot-support block.
4. Full POST control flow after `F000:2BE3`, GDT contents at `F000:FB5C`, and runtime effect of the microcode loader.
5. `EXTBIOS.BIN` encoding, entry point, loader, and capability set.
6. Whether any erased/zero region is safe or writable on hardware; this cannot be inferred from the image alone.
7. Hardware behavior of the flash mapping, option ROMs, microcode application, DualBIOS, and recovery paths; none was tested in Phase 1.

---

## Evidence artifacts and reproducibility

| Artifact | Purpose |
|---|---|
| `analysis/verify_canonical.py`, `analysis/verify_canonical.txt` | Canonical region map, checksums, raw marker scan, PE metadata, boot trailer, microcode parsing |
| `analysis/verify_bootflow.py`, `analysis/verify_bootflow.txt` | Reset path bytes/disassembly, marker occurrences, `*BS1`/`*BBSS*` bytes, dword-table counts, `B8 AB`, microcode dword sums, top-64K strings |
| `analysis/extract_all.py`, `extracted/lha/manifest.json` | LHA extraction and manifest |
| `analysis/final_lha.py`, `analysis/final_lha.txt` | Exact LHA header/gap audit and `-lh0-` anomaly details |
| `analysis/report_table.py`, `analysis/report_table.txt` | Per-module offsets, sizes, CRC status, SHA-256 |
| `analysis/extbios_struct.py`, `analysis/extbios_struct.txt` | `EXTBIOS.BIN` entropy/periodicity/blocks |
| `analysis/extbios_ref_struct.py`, `analysis/extbios_ref_struct.txt` | Local vs reference `EXTBIOS.BIN` comparison |
| `analysis/bb_ucode_loader.py`, `analysis/bb_ucode_loader.txt` | Boot-block microcode loader disassembly |
| `analysis/region1d_detail.txt`, `analysis/region1d_profile.txt` | Microcode/`ALIN16`/`*BS1`/`*BBSS*` dump and entropy profile |
| `analysis/rom_parse.py`, `analysis/rom_parse.txt` | Option-ROM parsing and EXTBIOS block hashes |
| `analysis/verify_acpi.py`, `analysis/verify_acpi.txt` | ACPI raw-header/checksum/entry verification |

Authoritative mapping rule: trust byte-level tables generated from the original image (`verify_canonical.txt`, `verify_bootflow.txt`) over earlier exploratory comments where they conflict.
