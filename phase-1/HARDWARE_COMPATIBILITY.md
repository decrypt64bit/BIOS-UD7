# Hardware Compatibility — Gigabyte GA-X58A-UD7 Rev 1.0, Award BIOS F9A

**Phase:** 1 — Firmware Analysis (read-only)  
**Analyzed image:** `X58AUD7.F9A`  
**SHA-256:** `16E49E955AD65EAF2D2435099F5B264B8B3D4A9D5AAC3658FF3E255A90B85399`  
**Analysis date:** 2026-12-25  
**Safety status:** Read-only analysis only. No firmware was modified, generated, or flashed. No hardware testing was performed. No compatibility, UEFI support, GOP availability, or boot success is claimed.

**Finding labels:**

- **[CONFIRMED]** — directly observed in the image bytes, extraction output, disassembly, or a reproducible script.
- **[HYPOTHESIS]** — reasonable interpretation supported by indirect evidence; not proven.
- **[UNKNOWN]** — requires further analysis, external evidence, or hardware testing.

Local evidence is in `analysis/verify_bootflow.txt`, `analysis/verify_acpi.txt`, `analysis/rom_parse.txt`, `analysis/microcode_parse.txt`, `analysis/bb_ucode_loader.txt`, `analysis/deep_modules.txt`, and `analysis/payload_scan.txt`.

---

## 1. Executive summary

- **[CONFIRMED]** The target hardware configuration stated in `AGENTS.md` is a Gigabyte GA-X58A-UD7 Rev 1.0 (Intel X58 / ICH10R), Intel Core i7-920 Bloomfield CPU, and Sapphire Pulse Radeon RX 5500 XT 8 GB GPU. The image is an Award legacy BIOS F9A.
- **[CONFIRMED]** The stock image contains legacy option ROMs for five on-board controller functions:
  - Intel ICH10 AHCI SATA (`8086:3A22`)
  - Intel ICH10 RAID (`8086:2822`) with Intel RAID option ROM v8.9.1.1002
  - JMicron SATA (`197B:2363`) v1.07.06
  - Realtek GbE PXE (`10EC:8168`) v2.29
  - Marvell SATA (`1B4B:91A3`) v1.0.0.1003, plus a 512 KiB Marvell firmware container `M9123FW.BIN` holding a second option ROM v1.0.0.1029
- **[CONFIRMED]** Every valid `PCIR` entry in those option ROMs has code type `0` (legacy x86 BIOS code). No UEFI driver option ROM (code type `3`) is present. No display-class option ROM is embedded in the BIOS image; the RX 5500 XT's video BIOS/GOP is on the add-in card, not in `X58AUD7.F9A`.
- **[CONFIRMED]** The image contains an eight-entry x86 microcode chain with valid header fields and zero dword checksums. The entry matching the i7-920's expected CPU family is `0x000106A5` revision `0x11` (dated 2009-04-14). The boot-block microcode loader at `F000:ED6E` implements CPUID/MSR matching and writes a matching entry through MSR `0x79`. Actual application on this CPU was not tested.
- **[CONFIRMED]** Valid ACPI tables are present for `RSDT`, `FACP`, `FACS`, `APIC`, `HPET`, `MCFG`, and `DSDT`; no valid `TPM2`, `TCPA`, `SRAT`, `DMAR`, `SLIC`, `XSDT`, or `SSDT` table is present. RSDT entry dwords are zero and most table checksums are non-zero inside the compressed module, implying runtime patching at POST **[HYPOTHESIS]**.
- **[UNKNOWN]** No hardware behavior has been tested. Compatibility of the stock BIOS with the RX 5500 XT's legacy VGA ROM and/or UEFI GOP, EFI CD/DVD boot, GPT/`>2.2TB` disks, Windows/Linux UEFI boot, UEFI shell, TPM/Secure Boot, and the installed memory/storage configuration is unverified.

---

## 2. Platform inventory relevant to firmware

### 2.1 Target hardware from project documentation

| Component | Target | Evidence status |
|---|---|---|
| Motherboard | Gigabyte GA-X58A-UD7 Rev 1.0 | Project specification (`AGENTS.md`); board identity strings `X58A-UD7` in `04 ffgroup.bin` at `0x2F9F` and `01 awardext.rom` at `0xCBB4`/`0xCBEA` |
| Chipset | Intel X58 northbridge / ICH10R southbridge | Project specification; legacy option ROM device IDs match ICH10-family SATA functions |
| CPU | Intel Core i7-920 Bloomfield | Project specification; microcode entry for `106A5` is present; CPUID not measured in Phase 1 |
| GPU | Sapphire Pulse Radeon RX 5500 XT 8 GB | Project specification; no GPU VBIOS/GOP in the BIOS image |
| Firmware | Gigabyte Award BIOS F9A, 2 MiB | Original `X58AUD7.F9A`; identity/hash verified |

### 2.2 On-board controller option ROMs (confirmed)

Source: `analysis/rom_parse.txt` (`55 AA` and `PCIR` validated structures).

| Module | ROM image size | `55 AA` offset | Valid `PCIR` offset(s) | Vendor:Device | Parsed class | Image length (units) | Version / identity evidence | Code type |
|---|---:|---:|---:|---|---|---:|---|---|
| `12 ICHAAHCI.BIN` | 16,384 | `0x0` | `0x1C` | `8086:3A22` | `010600` | 32 (16,384 bytes) | Intel ICH10 AHCI SATA class | `0` |
| `13 ICHARAID.BIN` | 81,408 | `0x0` | `0x90` | `8086:2822` | `010400` | 159 (81,408 bytes) | `Intel(R) RAID for SATA - v8.9.1.1002` | `0` |
| `14 jmb10706.bin` | 32,768 | `0x0` | `0x20` | `197B:2363` | `010600` | 64 (32,768 bytes) | `PCI Express to SATAII HOST Controller ROM v1.07.06` | `0` |
| `15 rtegrom.lom` | 65,536 | `0x0` | `0x40` and `0xC3A0` | `10EC:8168` | `000002` | 128 (65,536) and 32 (16,384) | `Realtek PCIe GBE Family Controller Series v2.29 (06/30/09)`; PXE 2.1 | `0` |
| `20 GRAID.BIN` | 25,600 | `0x0` | `0x1C` | `1B4B:91A3` | `01018f` | 50 (25,600 bytes) | `1.0.0.1003`; `Marvell Semiconductors` | `0` |
| `21 M9123FW.BIN` (container) | 524,288 | `0x10000` | `0x1001C` | `1B4B:91A3` | `01018f` | 54 (27,648 bytes) | `1.0.0.1029`; Marvell firmware container with embedded legacy ROM | `0` |

Parsing caveats (confirmed):

- `15 rtegrom.lom` has a false `PCIR` byte pattern at `0x32`; only `0x40` and `0xC3A0` validate structurally.
- `00 test.BIN` contains `PCIR` byte sequences at payload `0xD766`, `0xDA8B`, and `0xDF89`, but code context shows x86 comparisons against option-ROM headers, not embedded `PCIR` tables.
- `17 PPMINIT.ROM` begins with `55 AA 90 00` but has no valid `PCIR`; it is a 14,592-byte container embedding a PE32 i386 image at `0xC0`, not a standard PCI option ROM.
- `module_id.txt` contains stale/misparsed class values for some modules; `rom_parse.txt` is the authoritative option-ROM parse.

### 2.3 Storage and network implications

- **[CONFIRMED]** The storage and network controllers are supported in the stock legacy boot path by legacy x86 option ROMs only. These option ROMs are unsigned and use legacy BIOS interfaces; they do not provide UEFI protocols such as `EFI_BLOCK_IO_PROTOCOL`, `EFI_SIMPLE_NETWORK_PROTOCOL`, or `EFI_PXE_BASE_CODE_PROTOCOL`.
- **[HYPOTHESIS]** A UEFI boot environment would need its own UEFI drivers for whichever controllers it intends to boot from. None are visible in the image. Whether `EXTBIOS.BIN` contains embedded UEFI drivers is **[UNKNOWN]**.
- **[CONFIRMED]** `21 M9123FW.BIN` includes a 64 KiB prefix beginning `A5 A5 A5 A5 78 51 01 D0...`, a legacy option ROM at `+0x10000`, and additional vendor firmware/data containing RAID and flash-update strings. Its full behavior is not decoded.
- **[CONFIRMED]** `01 awardext.rom` and `04 ffgroup.bin` contain SATA3 mode/RAID and Marvell "Hyper Duo" firmware-update strings, consistent with vendor setup support for the Marvell controller. They do not establish UEFI support.

### 2.4 Graphics (RX 5500 XT) and display

- **[CONFIRMED]** No valid display-class option ROM is embedded in the BIOS image; the parsed option ROMs are storage and network controllers only.
- **[CONFIRMED]** No `GOP` marker is present in the extracted payloads, and no UEFI GOP protocol/driver structure is visible in the image.
- **[HYPOTHESIS]** Legacy boot display relies on the RX 5500 XT's add-in card video option ROM (if the card exposes a legacy VGA BIOS compatible with Award BIOS). EFI/UEFI display would rely on the card's UEFI GOP, if present and if the vendor Hybrid EFI layer or a custom UEFI core can consume it.
- **[UNKNOWN]** Whether the Sapphire Pulse RX 5500 XT 8 GB VBIOS provides a working legacy VGA option ROM on this board, and whether its UEFI GOP is usable by stock Hybrid EFI, are untested. Modern add-in cards may prioritize UEFI GOP and may behave differently in legacy BIOS versus UEFI mode; no assumption is made here.

### 2.5 USB, CD/DVD, and boot media

- **[CONFIRMED]** `00 test.BIN` contains `EL TORITO SPECIFICATION` (`0x1596F`) and `Boot from CD/DVD :` (`0x14F97`); `10 _EN_CODE.BIN` contains legacy boot strings for HDD, CDROM, LAN, USB-CDROM/ZIP/FDD/HDD and setup text for USB devices. Legacy CD/DVD and USB boot support is present.
- **[CONFIRMED]** `10 _EN_CODE.BIN` contains the EFI CD/DVD setup option at `0x310D`–`0x31C5`.
- **[CONFIRMED]** `04 ffgroup.bin` contains `BOOT\BOOT*`, `MICROS*\BOOT\BOOTMGFW`, `MICROS*\WINNT50\IA64LDR`, `REDHAT\ELILO`, `SUSE\ELILO`, and `HPUX\HPUX` (offsets `0x4956`–`0x49A7`), and `18 SBF.BIN` contains `EFI ` partition-signature comparison code. Their exact role in booting is **[UNKNOWN]**.
- **[UNKNOWN]** Whether EFI CD/DVD boot, ESP/GPT disk boot, or Windows/Linux UEFI boot actually works with stock F9A on this board.

---

## 3. CPU and microcode compatibility

### 3.1 Microcode chain (confirmed contents)

Source: `analysis/microcode_parse.txt`, `analysis/verify_bootflow.txt`. Every entry's total dword sum mod 2^32 is `0x00000000`.

| # | Header offset | Size | Date | CPUID signature | Revision | Flags | Loader rev | Data size |
|---:|---:|---:|---|---|---|---:|---:|---:|
| 0 | `0x1D37DF` | `0x2C00` | 2008-07-14 | `0x000106A2` | `0xFFFF0019` | `0x03` | 1 | `0x2BD0` |
| 1 | `0x1D63DF` | `0x2400` | 2008-09-19 | `0x000106A4` | `0x0000000A` | `0x02` | 1 | `0x23D0` |
| 2 | `0x1D87DF` | `0x2800` | 2008-11-26 | `0x000106A4` | `0x0000000D` | `0x01` | 1 | `0x27D0` |
| 3 | `0x1DAFDF` | `0x2000` | 2009-04-14 | `0x000106A5` | `0x00000011` | `0x03` | 1 | `0x1FD0` |
| 4 | `0x1DCFDF` | `0x2000` | 2009-08-20 | `0x000206C0` | `0xFFFF0016` | `0x13` | 1 | `0x1FD0` |
| 5 | `0x1DEFDF` | `0x1800` | 2009-12-22 | `0x000206C1` | `0x00000006` | `0x03` | 1 | `0x17D0` |
| 6 | `0x1E07DF` | `0x1C00` | 2010-09-07 | `0x000206C2` | `0x00000013` | `0x03` | 1 | `0x1BD0` |
| 7 | `0x1E23DF` | `0x1C00` | 2010-06-18 | `0x000206C2` | `0x0000000F` | `0x03` | 1 | `0x1BD0` |

### 3.2 Loader behavior (confirmed from disassembly)

`analysis/bb_ucode_loader.txt` disassembles boot-block code at `F000:ED6E` (file `0x1FED6E`):

1. Enables protected mode (`lgdt [0xFB50]`, sets `CR0.PE`), loads `DS=ES=0x08`.
2. Executes `CPUID` leaf 1, saves `EAX` (signature) in `EDI`.
3. Scans downward from `ESI=0xEFFF0` in `0x10`-byte steps for dword `0x3153422A` (`*BS1`), finding the record at file `0x1EBE90`.
4. Reads `EBX = dword [ESI+0x0B]` = `0xFFFD37DF`; rejects zero or `-1`.
5. For each entry at `[EBX]`:
   - requires version dword `== 1` and loader revision `[EBX+0x14] == 1`;
   - if `word [EBX+0x0C] != 0` (single-signature header), compares `DI` (low 16 bits of the CPUID leaf-1 signature) with `[EBX+0x0C]`;
   - if `word [EBX+0x0C] == 0`, follows a multi-entry table addressed via `EBX + 0x30 + dword [EBX+0x1C]`: it loads a count word, then scans 12-byte records starting at table `+0x14`, matching the signature word at record `+0` and platform bit in the flags byte at record `+4`;
   - reads MSR `0x17`, takes platform-ID bits 18–20, and tests `flags & (1 << platform_id)`;
   - on match, executes `WRMSR` to MSR `0x79` with `EAX = EBX + 0x30` (data start), `EDX = 0`;
   - on mismatch, advances by `dword [EBX+0x20]` (entry size) or `0x800` if zero and repeats.
6. Returns via `F000:EE66` to `F000:EB9D`.

### 3.3 i7-920 mapping and caveats

- **[CONFIRMED]** The loader's matching logic will select an entry for a CPU whose leaf-1 signature low 16 bits equal `0x06A5` and whose MSR `0x17` platform-ID bit is set in flags `0x03` (platform IDs 0 or 1). Entry 3 (`0x000106A5`, revision `0x11`) is the only `106A5` entry.
- **[HYPOTHESIS]** The Core i7-920 Bloomfield is documented externally as CPUID signature `0x000106A5`; if the installed CPU reports that signature and platform ID 0 or 1, entry 3 is the intended microcode update. This was not measured on hardware in Phase 1.
- **[UNKNOWN]** Actual CPU stepping/signature/platform ID, whether the loader runs before the OS, whether the CPU accepts the microcode update via MSR `0x79`, and whether any other code applies a newer update are unverified.
- **[HYPOTHESIS / security note]** The `106A5` entry is dated 2009-04-14 (revision `0x11`), older than the 2011 BIOS build and much older than later microcode revisions released for subsequent errata/security mitigations. This image does not contain evidence of later microcode; impact on OS security posture is untested and must not be inferred beyond the image.

---

## 4. Memory and chipset support evidence

### 4.1 Memory initialization code

- **[CONFIRMED]** `11 csimemrc.bin` is a 171,104-byte PE32 i386 image (3 sections; PE timestamp `0x4CF71571`) containing memory-training and DIMM diagnostics strings, for example:
  - `DIMM location  | dimmPresent | mapOut | Mfg. ID |   Mfg. Date   | DRAM Id |    Part #`
  - `Maximum number of ranks per channel has been exceeded for socket %X channel %X`
  - `Fatal Error! The third DIMM slot can not be populated when a quad-rank DIMM is present!`
  - `Fatal Error! All channels have been disabled due to Memory Test failures!`
  - write-leveling and clock-offset diagnostic messages.
- **[CONFIRMED]** The `*ALIN16*` / `NCPUCODE.BIN` block at `[0x1E3FE0, 0x1EBED6)` contains memory-module identification strings (for example `Xtreem-D2-1200`, `KTC1G-UDIMM`, `CM2X1024-6400C4`, `PSD31G106681`, `EBJ11UD8BAFA-AE-E`, `IMSH1GU13A1F1C13H`, `9905402-015.A00LF`, `9905402-071.A00LF`) around image offsets `0x1E8629`–`0x1E8929`.
- **[HYPOTHESIS]** `csimemrc.bin` and the `ALIN16` block provide vendor/Intel-style memory reference code and memory-parameter tables used during early POST. Their exact invocation and relocation are not decoded.
- **[UNKNOWN]** Maximum supported memory, supported DDR3 speeds/timings, rank/topology limits for the installed DIMMs, and actual memory-test results on this board are not established by Phase 1.

### 4.2 Chipset and platform tables

- **[CONFIRMED]** ACPI `MCFG` describes PCIe ECAM base `0xE0000000`, PCI segment `0`, bus range `0`–`255`.
- **[CONFIRMED]** ACPI `HPET` describes HPET base `0xFED00000`, event-timer block ID `0x8086A201`, minimum tick `16`, page protection `0`.
- **[CONFIRMED]** ACPI `FACP` reports SCI interrupt `9`, SMI command port `0xB2`, ACPI enable `0xA1`, ACPI disable `0xA0`, PM1 event block `0x400`, PM1 control block `0x404`, PM timer `0x408`, GPE0 block `0x420`, and flags `0`.
- **[CONFIRMED]** ACPI `APIC` describes local APIC at `0xFEE00000` with flags `1`, 16 processor entries (APIC IDs `0x0`–`0xF`), one IOAPIC (ID `2`, address `0xFEC00000`, GSI base `0`), two interrupt source overrides (IRQ0→GSI2 flags `0x0`; IRQ9→GSI9 flags `0xD`), and 16 LAPIC NMI entries (LINT1).
- **[CONFIRMED]** No valid `XSDT`, `SSDT`, `SRAT`, `DMAR`, `SLIT`, `BGRT`, `TPM2`, `TCPA`, or `SLIC` table is present in `02 ACPITBL.BIN`.
- **[UNKNOWN]** SMM/SMI behavior, MTRR/PCI resource configuration, actual RAM map, IOMMU/VT-d availability, and how runtime firmware would reserve memory and reprogram chipset registers are not decoded.

---

## 5. ACPI table inventory

Source: `analysis/verify_acpi.py` / `analysis/verify_acpi.txt` (half-open payload offsets inside `02 ACPITBL.BIN`, length 23,565 bytes).

| Table | Payload offset | Length | OEM / table ID | Checksum sum8 in module | Notes |
|---|---:|---:|---|---:|---|
| `RSDT` | `0x0000` | 60 | `GBT   ` / `GBTUACPI` | `0x0D` | Six entry dwords are all zero in compressed module |
| `FACP` | `0x0044` | 116 | `GBT   ` / `GBTUACPI` | `0x1A` | SCI 9, SMI cmd `0xB2`, PM bases listed in Section 4.2 |
| `FACS` | `0x00B8` | 64 | zeroed | `0x5D` | Signature/length header then zero fields; not a standard checksum-bearing table in this form |
| `APIC` | `0x00F8` | 300 | `GBT   ` / `GBTUACPI` | `0x5C` | Parses exactly to `0x0224`; entry counts `{0:16, 1:1, 2:2, 4:16}` |
| `HPET` | `0x0224` | 56 | `GBT   ` / `GBTUACPI` | `0x18` | Base `0xFED00000` |
| `MCFG` | `0x025C` | 60 | `GBT   ` / `GBTUACPI` | `0xCC` | ECAM base `0xE0000000`, segment 0, bus 0–255 |
| `DSDT` | `0x0298` | 22,901 | `GBT   ` / `GBTUACPI` | `0x00` | Rev `1`; creator `MSFT`; AML body follows |

Notes:

- **[CONFIRMED]** Raw signature searches in `02 ACPITBL.BIN` produce false hits (`APIC` at `0x0FC6`, `0x1260`, `0x388A`, `0x3910`; `HPET` at `0x402F`; `SLIC` at `0x3C22` and `0x3D2E`) that fail length/bounds checks. The two `SLIC` byte hits lie inside DSDT content near the NVIDIA SLI string and are not valid ACPI tables.
- **[CONFIRMED]** The strings `TPM` in the DSDT are parts of ACPI identifier names (`PIOTPMIO`, `PIOTPSIO`), not TPM tables.
- **[HYPOTHESIS]** Zero RSDT entry dwords and non-zero table checksum fields (except DSDT, whose sum8 is `0x00`) are corrected by Award POST when it copies/publishes the tables in memory. This is not verified at runtime.
- **[UNKNOWN]** Whether a 64-bit Windows/Linux UEFI loader could consume these tables as-is after POST, and whether the DSDT exposes the devices needed by a UEFI environment (storage, USB, GPU, TPM), is unverified.

---

## 6. Compatibility matrix for the target configuration

Status key: **Confirmed in image** = byte-level evidence; **Hypothesis** = inferential; **Unknown** = needs hardware testing.

| Component / capability | Evidence in F9A image | Stock legacy path | UEFI path requirement | Status |
|---|---|---|---|---|
| Intel Core i7-920 Bloomfield | Microcode entry `106A5` rev `0x11`; loader at `F000:ED6E` | Award POST + boot-block microcode loader | Long-mode-capable UEFI core; CPU-state handoff | CPUID/compatibility not physically tested; **[UNKNOWN]** for UEFI |
| X58 / ICH10R chipset | Legacy option ROMs with ICH10 device IDs; ACPI MCFG/HPET/FACP | Award chipset init (not fully traced) | UEFI drivers / chipset init in payload | **[UNKNOWN]** |
| DDR3 memory | Memory training PE (`csimemrc.bin`) + `ALIN16` strings | Award memory init | UEFI memory map/reservations | Capacity and stability **[UNKNOWN]** |
| RX 5500 XT graphics (legacy) | No GPU option ROM in BIOS | Card's VGA ROM (if compatible) | N/A | **[UNKNOWN]** test required |
| RX 5500 XT GOP (UEFI) | No GOP in BIOS | N/A | Card GOP + compatible UEFI console | **[UNKNOWN]**; cannot assume |
| ICH10 AHCI (`8086:3A22`) | Legacy option ROM `12 ICHAAHCI.BIN` | Legacy INT 13/AHCI BIOS | UEFI AHCI/Block I/O driver not present as option ROM | Legacy **[CONFIRMED]**; UEFI **[UNKNOWN]** |
| ICH10 RAID (`8086:2822`) | Legacy option ROM `13 ICHARAID.BIN` v8.9.1.1002 | Legacy RAID option ROM | UEFI RAID driver not present | Legacy **[CONFIRMED]**; UEFI **[UNKNOWN]** |
| JMicron SATA (`197B:2363`) | Legacy option ROM `14 jmb10706.bin` v1.07.06 | Legacy option ROM | UEFI driver not present | Legacy **[CONFIRMED]**; UEFI **[UNKNOWN]** |
| Marvell SATA (`1B4B:91A3`) | `20 GRAID.BIN` v1.0.0.1003; `21 M9123FW.BIN` v1.0.0.1029 | Legacy option ROM / vendor firmware | UEFI driver not present | Legacy **[CONFIRMED]**; UEFI **[UNKNOWN]** |
| Realtek GbE PXE (`10EC:8168`) | `15 rtegrom.lom` v2.29/PXE 2.1 | Legacy PXE | UEFI SNP/PXE driver not present | Legacy **[CONFIRMED]**; UEFI **[UNKNOWN]** |
| USB boot | Setup strings for USB-FDD/ZIP/CDROM/HDD; `00 test.BIN` USB/CD strings | Award legacy USB boot | UEFI USB stack/drivers | Legacy strings **[CONFIRMED]**; UEFI **[UNKNOWN]** |
| CD/DVD boot | `EL TORITO SPECIFICATION`; `Boot from CD/DVD :`; EFI CD/DVD setup option | Legacy El Torito + optional EFI CD path | EFI CD boot via vendor layer or UEFI core | Legacy strings **[CONFIRMED]**; EFI behavior **[UNKNOWN]** |
| GPT / `>2.2TB` disk boot | `>2.2TB` help text; `SBF.BIN` EFI partition checks; `BOOTMGFW` path strings | Legacy INT 13 normally limited; vendor EFI claimed via setup text | GPT + ESP + UEFI block I/O + boot manager | **[UNKNOWN]**; strings are not proof |
| UEFI shell / boot manager | None visible in raw/extracted image | N/A | Must be implemented/embedded | **[UNKNOWN]**; no evidence |
| UEFI runtime services | None visible | N/A | Must be implemented with NVRAM/memory reservations | **[UNKNOWN]**; no evidence |
| Secure Boot | No Secure Boot strings/keys/signing; PE security dirs zero; no FV/FFS | N/A | UEFI variable auth + signature verification + key UI | **[CONFIRMED absent]**; not supported by visible firmware |
| TPM / measured boot | No `TPM2`/`TCPA` ACPI tables; DSDT names only | N/A | TPM driver/interface + ACPI table | **[UNKNOWN]** hardware presence; no firmware evidence |
| DualBIOS recovery | Recovery/DualBIOS strings in `ffgroup.bin` and boot block | Vendor recovery paths (HPA/Backup/floppy/HDD) | Not a substitute for UEFI recovery/update design | Strings **[CONFIRMED]**; behavior **[UNKNOWN]** |

---

## 7. Hardware validation required in a future phase

No hardware test was performed in Phase 1. If hardware testing is later authorized, the following observations must be recorded before any firmware modification:

1. **Baseline board identity and recovery assets**
   - Confirm board revision, BIOS chip markings/count, and current main/backup firmware versions.
   - Dump both flash devices with an external programmer and verify main against the original SHA-256; document DualBIOS/HPA presence and any write-protect jumpers/fixtures.
   - Verify whether the installed CPU reports CPUID `0x000106A5` and platform ID 0/1; capture microcode revision before/after POST if tools permit.
2. **Stock BIOS functional baseline**
   - Verify stock POST, setup entry, overclocking menus, memory detection, CPU/memory/voltage monitoring, and all SATA/RAID/USB boot devices.
   - Test the stock `EFI CD/DVD Boot Option` with carefully prepared EFI-bootable media and record screens/errors; do not assume it works.
   - Test whether any UEFI shell/boot manager, GPT/ESP disk, Windows UEFI boot, Linux UEFI boot, or `>2.2TB` disk access is possible with stock firmware.
   - Test RX 5500 XT in legacy and EFI modes; capture GPU VBIOS version and whether GOP output appears on the stock layer.
   - Verify DualBIOS recovery only on a non-critical baseline with known-good backup and programmer available; do not treat the presence of recovery strings as proof.
3. **Experimental isolation**
   - Keep any experimental firmware images outside the original path; never flash experimental firmware without explicit authorization; never rely on DualBIOS as a guarantee.
   - Record every hardware test result with date, firmware hashes, media/OS versions, and failures.

---

## 8. Conclusion

- **[CONFIRMED]** The stock F9A image supplies legacy BIOS support for the board's storage and network controllers via legacy option ROMs, an 8-entry microcode chain (including a `106A5` entry for the i7-920 family), and ACPI tables for the platform.
- **[CONFIRMED]** It contains no display option ROM, no UEFI option ROMs, no GOP, no TPM2/TCPA ACPI tables, and no Secure Boot evidence.
- **[HYPOTHESIS]** Stock EFI CD/DVD boot and possible access to `>2.2TB` disks depend on the unidentified `EXTBIOS.BIN` vendor layer; their actual behavior and hardware support are unverified.
- **[UNKNOWN]** Compatibility of the RX 5500 XT, target storage/network devices, memory configuration, and any UEFI boot path with this firmware must be established by hardware testing; no such claim is made in Phase 1.

---

## Confirmed findings

1. The image contains legacy option ROMs with `PCIR` code type `0` for Intel AHCI `8086:3A22`, Intel RAID `8086:2822` v8.9.1.1002, JMicron `197B:2363` v1.07.06, Realtek `10EC:8168` v2.29/PXE 2.1, and Marvell `1B4B:91A3` v1.0.0.1003 plus embedded v1.0.0.1029 in the 512 KiB `M9123FW.BIN` container.
2. No UEFI driver option ROM (code type `3`) and no display-class option ROM are embedded in the BIOS image.
3. All eight microcode chain entries parse with valid headers and zero dword sums; entry 3 is `0x000106A5` revision `0x11` dated 2009-04-14, and the boot-block loader at `F000:ED6E` implements CPUID low-16-bit/platform-ID matching and MSR `0x79` writes.
4. Valid ACPI tables in `02 ACPITBL.BIN` are `RSDT`, `FACP`, `FACS`, `APIC`, `HPET`, `MCFG`, and `DSDT`; there is no valid `TPM2`, `TCPA`, `SRAT`, `DMAR`, `SLIC`, `XSDT`, or `SSDT`.
5. RSDT entries are zero and most table checksum fields are non-zero in the compressed ACPI module (DSDT sum8 is `0x00`); this implies POST-time patching as a hypothesis, not a verified runtime behavior.
6. `10 _EN_CODE.BIN` contains the EFI CD/DVD boot option and `>2.2TB` help strings; `00 test.BIN` contains legacy El Torito CD boot strings; `SBF.BIN` contains EFI partition-signature checks; `ffgroup.bin` contains `BOOTMGFW`/boot-loader path strings.
7. No hardware tests were performed; CPU microcode application, GPU legacy/GOP behavior, EFI CD boot, GPT boot, and memory/storage compatibility remain unverified.

## Reasonable hypotheses

1. The i7-920 is intended to match microcode entry `0x000106A5` rev `0x11` if its CPUID and platform ID satisfy the loader checks; older microcode may lack later security mitigations.
2. `csimemrc.bin` and the `ALIN16` block implement memory initialization/training used by Award POST.
3. The stock Hybrid EFI layer (`EXTBIOS.BIN`) may support a narrow EFI CD/DVD boot path and possibly `>2.2TB` disk access, but not necessarily full UEFI boot services, GOP, shell, or Secure Boot.
4. The RX 5500 XT must supply its own legacy VGA ROM and/or UEFI GOP; stock BIOS compatibility with either mode is uncertain.
5. Award POST patches ACPI RSDT entries/checksums and initializes the Marvell/SATA/network option ROMs before boot.

## Unknowns requiring further investigation

1. Actual CPU CPUID/platform ID, microcode revision before/after POST, and host stability/overclocking behavior.
2. Whether the RX 5500 XT provides a compatible legacy VGA ROM and/or a GOP usable by stock Hybrid EFI or a custom UEFI core.
3. Whether stock F9A can boot EFI CD/DVD media, GPT/ESP disks, Windows/Linux UEFI loaders, or any UEFI shell/boot manager; whether it has UEFI runtime services.
4. Whether `EXTBIOS.BIN` contains UEFI drivers (storage, USB, network, GOP) and what hardware they support.
5. ACPI runtime patching, SMM/SMI behavior, memory map, TPM hardware presence, and SATA/USB controller behavior under any UEFI environment.
6. Safe flash regions and checksum rules for any future firmware modification; none may be assumed from the image alone.

---

## Evidence artifacts and reproducibility

| Artifact | Purpose |
|---|---|
| `analysis/rom_parse.py`, `analysis/rom_parse.txt` | Validated option-ROM `55 AA`/`PCIR` parsing |
| `analysis/microcode_parse.py`, `analysis/microcode_parse.txt` | Microcode chain metadata and headers |
| `analysis/bb_ucode_loader.py`, `analysis/bb_ucode_loader.txt` | Boot-block microcode loader disassembly |
| `analysis/verify_bootflow.py`, `analysis/verify_bootflow.txt` | Microcode dword sums, marker positions, reset flow |
| `analysis/verify_acpi.py`, `analysis/verify_acpi.txt` | ACPI table headers, entries, false-positive checks |
| `analysis/deep_modules.txt` | Selected embedded strings (option ROMs, memory/RAID/utility modules) |
| `analysis/payload_scan.txt` | Extracted-payload signature counts |
| `analysis/extbios_struct.txt`, `analysis/extbios_ref_struct.txt` | `EXTBIOS.BIN` structure/reference comparison |

Tool versions and exact commands are documented in `reports/TOOLS_AND_DEPENDENCIES.md`.
