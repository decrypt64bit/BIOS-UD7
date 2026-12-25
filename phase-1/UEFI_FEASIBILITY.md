# UEFI Feasibility — Gigabyte GA-X58A-UD7 Rev 1.0, Award BIOS F9A

**Phase:** 1 — Firmware Analysis (read-only)  
**Analyzed image:** `X58AUD7.F9A`  
**SHA-256:** `16E49E955AD65EAF2D2435099F5B264B8B3D4A9D5AAC3658FF3E255A90B85399`  
**Analysis date:** 2026-12-25  
**Safety status:** Read-only analysis only. No firmware was modified, generated, or flashed. No hardware testing was performed. No UEFI capability, shell, Secure Boot support, or hardware compatibility is claimed.

**Finding labels:**

- **[CONFIRMED]** — directly observed in the image bytes, extraction output, disassembly, or a reproducible script.
- **[HYPOTHESIS]** — reasonable interpretation supported by indirect evidence; not proven.
- **[UNKNOWN]** — requires further analysis, external evidence, or hardware testing.

All file ranges in this report are **half-open `[start, end)`** offsets into the original 2 MiB image. Local evidence is in `analysis/verify_canonical.txt`, `analysis/verify_bootflow.txt`, `analysis/verify_acpi.txt`, `analysis/rom_parse.txt`, `analysis/final_lha.txt`, `analysis/payload_scan.txt`, `analysis/sigscan.txt`, and `analysis/extbios_struct.txt`.

---

## 1. Executive summary

- **[CONFIRMED]** The stock F9A image is an Award legacy BIOS image, not a conventional UEFI firmware image. It has no `_FVH` firmware-volume header, no FFS GUIDs, no PEI/DXE modules, no UEFI option ROMs (all parsed `PCIR` entries are legacy code type `0`), and no `UEFI`, `EDK`, `PEI`, `DXE`, `GOP`, `SecureBoot`, or `Secure Boot` plaintext markers in the raw image or any of the 24 extracted payloads.
- **[CONFIRMED]** The image does contain a plausible vendor "Hybrid EFI" layer:
  - `10 _EN_CODE.BIN` contains `EFI CD/DVD Boot Option`, `NON-EFI`, `EFI    `, and help text referring to a 64-bit Windows 7 installation CD, `>2.2TB HDD`, and non-EFI CD boot fallback.
  - `22 EXTBIOS.BIN` is a 471,040-byte, LHA CRC-valid payload with high entropy, no readable ASCII strings, and no standard container signature. It is the most likely home of vendor EFI code/data.
  - `04 ffgroup.bin` contains the strings `BOOT\BOOT*`, `MICROS*\BOOT\BOOTMGFW`, `MICROS*\WINNT50\IA64LDR`, `REDHAT\ELILO`, `SUSE\ELILO`, and `HPUX\HPUX`; their consumer and purpose are unverified.
- **[HYPOTHESIS]** The stock Hybrid EFI layer may be intended to boot certain EFI CD/DVD media (for example, a 64-bit Windows 7 installation CD) and to expose EFI-style access to disks larger than 2.2 TB. The local image and third-party descriptions are consistent with that intent, but no runtime behavior has been verified on this board.
- **[CONFIRMED]** A public reference copy of `EXTBIOS.BIN` (same 471,040-byte size, different SHA-256) shares only the first `0xBAE2` bytes with the local module and is mostly `0x7E`/zero afterwards. It is not a usable decode reference.
- **[UNKNOWN]** The encoding/compression, entry point, loader hook, memory layout, service set, and runtime semantics of `EXTBIOS.BIN` are unidentified. Consequently, there is no confirmed basis for assuming that stock F9A provides UEFI boot services, runtime services, GOP, a UEFI shell, a UEFI boot manager, GPT disk boot, or Secure Boot.
- **[HYPOTHESIS]** A vendor Hybrid EFI layer bolted onto Award POST is not equivalent to a full UEFI platform even if it works for a narrow EFI CD/DVD boot path. Full firmware-resident UEFI capabilities would require understanding or replacing the layer, or integrating a new UEFI core (for example, DUET/EDK II) with a deliberate execution handoff.
- **[UNKNOWN / not authorized]** Whether DUET or an EDK II-derived payload can be embedded in the 2 MiB Award image without breaking POST, setup, overclocking, DualBIOS, or checksums cannot be determined in Phase 1. No modification or flashing is authorized.

---

## 2. What the stock image proves and does not prove

### 2.1 Confirmed local evidence

| Observation | Where | What it establishes | What it does **not** establish |
|---|---|---|---|
| `EFI CD/DVD Boot Option`, `NON-EFI`, `EFI    `, Windows 7 x64 / `>2.2TB` help text | `10 _EN_CODE.BIN` offsets `0x310D`–`0x31C5` | Setup exposes an EFI-mode CD/DVD choice | That the option is functional, what it launches, or that disk/GPT/shell boot exists |
| `22 EXTBIOS.BIN`, 471,040 bytes, CRC-valid, high entropy, 128-byte-periodic tail | LHA module `22`, data `0x143CD8` | A large encoded/structured vendor payload is present | Its format, codec, entry point, architecture, or UEFI service implementation |
| Raw/extracted `_FVH`, FFS GUID, `PEI`, `DXE`, `GOP`, `UEFI`, `EDK` scans = 0 | `sigscan.txt`, `payload_scan.txt`, `verify_canonical.txt` | No conventional UEFI firmware volume or plaintext markers are exposed | That no encoded UEFI core exists inside `EXTBIOS.BIN` |
| `PCIR` code type `0` on all parsed option ROMs | `rom_parse.txt` | The option ROMs are legacy x86 BIOS images | That no UEFI drivers exist inside `EXTBIOS.BIN` |
| `EFI ` partition-signature comparisons and `PART` checks in `18 SBF.BIN` | payload offsets `0xD8C`, `0xE8A`, `0xF37` | Some legacy code understands GPT/EFI partition signatures (likely Q-Flash/file or device handling) | That the BIOS can boot a GPT disk via UEFI |
| `BOOT\BOOT*`, `MICROS*\BOOT\BOOTMGFW`, `ELILO`, `HPUX` strings | `04 ffgroup.bin` offsets `0x4956`–`0x49A7` | Legacy BIOS code references several OS/EFI loader path names | Which path is used, or whether it is a boot menu, recovery filter, or unrelated string table |
| `EL TORITO SPECIFICATION`, `Boot from CD/DVD :`, USB boot strings | `00 test.BIN`, `10 _EN_CODE.BIN` | Legacy CD/DVD and USB boot support exists in Award BIOS | EFI boot success or UEFI boot-manager behavior |
| No Secure Boot/TPM markers or ACPI TPM tables | raw + payload scans, `verify_acpi.txt` | No evidence of Secure Boot or TPM 2.0 support in the image | Whether a vendor layer implements an undocumented verification policy |
| 512 KiB erased `0xFF` at `[0x000000, 0x080000)` and other erased/zero gaps | `verify_canonical.txt` | The image file does not use every byte | That any gap is free, writable, safe to execute, or usable for new firmware volume data |

### 2.2 External context (not local proof)

External sources, accessed 2026-12-25, describe Gigabyte's 2011 "Hybrid EFI" marketing and third-party analysis:

- Gigabyte's announcement page is titled "GIGABYTE Hybrid EFI Technology" and presents Hybrid EFI as a Gigabyte feature of that era.
- Rod Smith's analysis describes Hybrid EFI as a UEFI based on the open-source TianoCore reference implementation, conceptually similar to UEFI DUET but bolted onto a legacy BIOS, and characterizes its user-visible options as limited. That is consistent with the local image's narrow `EFI CD/DVD Boot Option` strings and encoded `EXTBIOS.BIN`, but it is not proof of the exact code in this F9A image.
- A Win-RAID discussion thread was the source of the public reference `EXTBIOS.BIN` used for comparison. That reference copy has a different SHA-256 and is extensively `0x7E`/zero after the common prefix, so it was not treated as an authoritative decode.

These external descriptions are context only. The authoritative identity for this project remains the original `X58AUD7.F9A` SHA-256 recorded above.

---

## 3. Constraints on any hybrid UEFI integration

### 3.1 Flash image and layout constraints

**[CONFIRMED]** The image is exactly 2,097,152 bytes (`0x200000`). Its canonical layout leaves these erased or structured gaps (see `reports/FIRMWARE_STRUCTURE.md`):

| Range | Length | State | Integration caveat |
|---|---:|---|---|
| `[0x000000, 0x080000)` | 524,288 | All `0xFF` | Largest erased region; runtime meaning (shadow/decompression/reserved) is **[UNKNOWN]** |
| `[0x18BDFC, 0x1D37DF)` | 293,347 | `1F 80 00 FF` marker + `0xFF` | Purpose of marker is **[UNKNOWN]**; likely not safe to overwrite blindly |
| `[0x1EBED6, 0x1EC000)` | 298 | `0xFF` plus `B8 AB` at `0x1EBFFE` | Residue `B8 AB` must be explained before changing region |
| `[0x1EC000, 0x1EE000)` | 8,192 | All `0xFF` | Adjacent to dword table of unknown purpose |
| `[0x1EE358, 0x1EFF80)` | 7,208 | All `0xFF` | Adjacent to boot-support code at `0x1EFF80` |
| `[0x1F5F9F, 0x1F8B30)` | 11,153 | All `0xFF` | Follows `crcinit.bin` and precedes zero region |
| `[0x1F8B30, 0x1FE000)` | 21,712 | All `0x00` | Purpose **[UNKNOWN]**; may be reserved for boot/decompression |

**[CONFIRMED]** Other fixed structures constrain relocation:

- Boot block at `[0x1FE000, 0x200000)` (8 KiB) contains the reset vector and boot-block recovery/flash code.
- Eight-entry microcode chain at `[0x1D37DF, 0x1E3FDF)`; `*BS1` record at `0x1EBE90` points to `0xFFFD37DF`.
- `*ALIN16*` / `NCPUCODE.BIN` boot-support block at `[0x1E3FE0, 0x1EBED6)`.
- Top-of-64K boot-support code/data at `[0x1EFF80, 0x1F4B30)` and `crcinit.bin` at `[0x1F4B30, 0x1F5F9E)`.
- Unknown-purpose dword table at `[0x1EE000, 0x1EE358)`.

**[HYPOTHESIS]** The erased regions may be used as decompression destinations, BIOS shadow areas, ACPI/table workspaces, or reserved alignment space. Their use cannot be inferred from `0xFF` alone. Adding a UEFI payload would require proving which regions are safe on hardware and recomputing whatever integrity fields the vendor uses.

### 3.2 Platform constraints

| Constraint | Confirmed facts | Implications / unknowns |
|---|---|---|
| CPU | Target CPU is Intel Core i7-920 Bloomfield; image has microcode entry for signature `0x000106A5`, revision `0x11` (`[0x1DAFDF, 0x1DCFDF)`) | CPU supports x86-64, but actual CPUID/MSR state and long-mode handoff are untested **[UNKNOWN]** |
| Chipset | X58 / ICH10R per project and board documentation; legacy option ROMs for ICH10 AHCI/RAID, JMicron, Marvell, Realtek | No UEFI drivers for these controllers are present as option ROMs; a UEFI environment needs its own drivers or must rely on legacy services **[UNKNOWN]** |
| Graphics | Sapphire Pulse Radeon RX 5500 XT 8GB is an add-in card; no VGA option ROM or GOP is embedded in the BIOS image | GOP availability depends on the card's own VBIOS and on the UEFI environment; stock BIOS GOP support is unproven **[UNKNOWN]** |
| Storage/boot | Legacy option ROMs + Award INT 13/CD boot; `SBF.BIN` has GPT/EFI signature checks | No UEFI Block I/O, FAT, GPT boot manager, or ESP boot path is visible in the image **[UNKNOWN]** |
| ACPI | Valid RSDT, FACP, FACS, APIC, HPET, MCFG, DSDT in `02 ACPITBL.BIN`; RSDT entries zero and most table checksum fields nonzero in the compressed module (DSDT sum8 is `0x00`) | Tables must be located/patched at POST; no evidence yet of how a UEFI runtime layer would receive them **[HYPOTHESIS]** |
| TPM / Secure Boot | No TPM2/TCPA ACPI table, no Secure Boot markers, no signature metadata in embedded PE files | Secure Boot and measured boot are not supported by any visible component **[CONFIRMED absence of evidence]** |
| Boot variables | No FFS/FV or UEFI variable store visible in image | Persistent UEFI boot variables would need a new storage mechanism; whether erased flash, CMOS, or another region is suitable is **[UNKNOWN]** |
| Integrity / recovery | Whole-image byte sum `0x00` mod 256; microcode dword sums zero; 22 LHA CRCs valid; 2 `-lh0-` anomalies; DualBIOS/recovery strings present | Any modification can break multiple integrity checks and recovery assumptions; exact vendor checksum algorithm and DualBIOS behavior are **[UNKNOWN]** |

### 3.3 Preservation constraints from `AGENTS.md`

The project objective requires preserving existing Award POST, hardware initialization, BIOS setup, CPU/memory configuration, overclocking, chipset initialization, and DualBIOS recovery where possible. Any approach that replaces the Award code path with a different core firmware (for example, a full coreboot/UEFI replacement) would sacrifice those functions and therefore conflicts with the stated objective unless the user explicitly changes requirements.

Mandatory safety rules remain in force: never overwrite/modify/delete the original image, never flash experimental firmware, never execute motherboard flashing utilities, never assume hardware compatibility without evidence, preserve backups, and keep experimental images separate.

---

## 4. Evaluation of implementation approaches

### 4.1 Option A — Understand and use the stock vendor Hybrid EFI layer

**Concept:** Reverse-engineer `EXTBIOS.BIN` and its loader/hook, characterize what it actually supports, and decide whether it can be extended, replaced, or invoked more broadly while keeping Award POST/setup/overclocking intact.

- **Confirmed enablers:** `EXTBIOS.BIN` is present and CRC-valid; setup strings show an EFI CD/DVD option; `ffgroup.bin` contains OS/EFI loader path strings.
- **Confirmed blockers:** `EXTBIOS.BIN` has no readable symbols, strings, standard container header, or proven codec; no UEFI FV/FFS structure is exposed; no loader xref to `EXTBIOS.BIN` has been traced.
- **Work required:** identify how `EXTBIOS.BIN` is decompressed/decoded and invoked; locate the call path from setup/option-ROM/POST; map its memory footprint; determine whether it has UEFI boot/runtime services, drivers, GOP, and variable storage.
- **Advantages:** least likely to break Award POST/setup/overclocking if the existing hook can be reused; closest to the vendor's intended hybrid design.
- **Limitations:** likely a narrow vendor implementation; external descriptions suggest limited options; no evidence of shell, boot manager, Secure Boot, or arbitrary driver loading; replacing it with a custom image may be constrained by unknown wrapper/loader and checksums.
- **Status:** **[HYPOTHESIS / UNKNOWN]** Potentially the lowest-disruption path for the vendor's intended EFI CD/DVD feature, but not proven practical for adding general UEFI capabilities.

### 4.2 Option B — Boot DUET/EDK II from removable media or a disk without flashing

**Concept:** Use a legacy-bootable DUET/EDK II image or another UEFI-on-legacy-BIOS bootstrap loaded from USB/CD/disk, leaving the original F9A image untouched.

- **Advantages:** no firmware modification or flashing; preserves original Award BIOS and all existing functionality; allows early evaluation of whether a UEFI environment can drive the board's CPU, memory, storage, input, and graphics; aligns with read-only/experimental separation rules.
- **Limitations:** not firmware-resident; depends on legacy BIOS boot and whatever legacy services the bootstrap uses; UEFI drivers for X58/ICH10R, USB, storage, NIC, and GPU may be incomplete or unavailable; boot variables and runtime services may be limited; Secure Boot root of trust would not cover Award POST or legacy option ROMs; behavior on RX 5500 XT GOP is unverified.
- **Status:** **[HYPOTHESIS]** Useful as a low-risk investigation/prototyping route after explicit authorization for hardware testing, but it does not by itself satisfy the project's "firmware-resident hybrid UEFI" objective.

### 4.3 Option C — Embed a DUET/EDK II or custom UEFI payload in the 2 MiB image

**Concept:** Place a UEFI core (for example, an EDK II DUET-derived payload) in flash or in the vendor `EXTBIOS` slot, and arrange a handoff from the existing Award boot flow or boot block while preserving legacy POST, setup, and overclocking.

- **Confirmed enablers:** image has significant erased byte ranges; system has x86-64 CPU; ACPI tables and microcode chain exist; boot block and 1.5 MiB main region are understood at a structural level.
- **Major technical requirements (all unverified for this board):**
  1. **Entry/hook:** identify a safe execution point after chipset/memory initialization and before/alongside legacy boot, or a chainload mechanism from an option ROM/boot block; avoid breaking Award POST, SMM, and setup.
  2. **Memory map:** obtain a reliable E820/INT 15h memory map; reserve UEFI runtime regions; avoid clobbering Award shadow RAM, ACPI tables, SMRAM, and memory-training data.
  3. **Mode transitions:** real mode → protected mode → long mode; GDT/IDT; paging; CPU state; A20; interrupt controllers; HPET/ACPI timer.
  4. **UEFI drivers:** implement or integrate UEFI drivers for ICH10R AHCI/RAID, JMicron, Marvell, Realtek NIC, USB, input, and GOP/console; legacy option ROMs execute only in legacy mode and do not provide UEFI protocols.
  5. **Boot devices/filesystems:** GPT, FAT, ESP, El Torito/EFI CD boot, boot manager, UEFI shell, and OS loader handoff (Windows/Linux).
  6. **Variables/runtime:** persistent variable store (NV storage), authenticated variables if Secure Boot is targeted, `SetVirtualAddressMap`, reset/time/runtime services, and safe coexistence with DualBIOS/CMOS layout.
  7. **Integrity/recovery:** preserve or recompute all vendor checksums/IDs; keep DualBIOS and boot block functional; ensure a recovery path on hardware (external programmer recommended).
  8. **Flash space:** verify whether erased gaps are writable and not used at runtime; a 2 MiB image with existing vendor code/ tables may not fit a general-purpose UEFI core plus drivers.
- **Risks:** high; an error can brick the board or corrupt DualBIOS/HPA recovery; no hardware validation is authorized in Phase 1.
- **Status:** **[HYPOTHESIS]** The only candidate approach that could meet a firmware-resident objective while preserving Award, but feasibility is unproven. Phase 1 cannot recommend flashing it.

### 4.4 Option D — Replace Award with a full UEFI/coreboot implementation

**Concept:** Build a coreboot port with an EDK II UEFI payload, or a full UEFI firmware port, replacing Award entirely.

- **Advantages:** avoids vendor blob limitations; potentially full UEFI services if hardware support exists.
- **Disadvantages:** would not preserve Award POST, setup, overclocking, or DualBIOS; X58A-UD7 coreboot support is not established; high development and hardware-bricking risk; conflicts with the project objective unless requirements are explicitly changed.
- **Status:** **[HYPOTHESIS]** Not recommended for this project objective.

### 4.5 Option E — UEFI option ROMs / add-in cards

**Concept:** Add a UEFI driver as a PCI option ROM (code type `3`).

- **Limitation:** a UEFI option ROM requires a UEFI firmware core to execute it. Legacy Award POST scans and executes legacy option ROMs (`PCIR` code type `0`); it has no evidence of UEFI driver dispatch. UEFI option ROMs are not a solution for creating the firmware core itself.
- **Status:** **[CONFIRMED limitation]** Not standalone; potentially useful only after a UEFI core exists.

### 4.6 Approach comparison

| Criterion | A: Stock Hybrid EFI | B: Removable-media DUET | C: Embedded DUET/custom UEFI | D: Replace Award |
|---|---|---|---|---|
| Preserves original POST/setup/overclock | Likely if unchanged | Yes | Yes, if hook is clean | No |
| Firmware-resident | Stock yes; capabilities unknown | No | Yes if built | Yes |
| General UEFI shell/boot manager | **[UNKNOWN]** | Depends on bootstrap | Depends on implementation | Likely |
| GPT/ESP boot | **[UNKNOWN]** | Depends on drivers | Needs drivers + boot manager | Likely if built |
| Secure Boot | No evidence; likely no | No root-of-trust coverage | Would require new stack + key storage | Would require new stack |
| Flash modification risk | None for analysis; modification later | None | High | High |
| Evidence level in Phase 1 | Vendor strings + encoded blob | General architecture only | General architecture only | General architecture only |
| Current recommendation | Decode first; no flashing | Possible future non-invasive probe | Only after decode and review | Conflicts with objective |

---

## 5. DUET/EDK II technical feasibility notes

The project brief specifically asks to investigate TianoCore EDK II and DUET and not to assume DUET can be embedded directly into Award BIOS. The following items must be resolved before any embedding claim:

1. **Execution handoff:** The verified reset path ends at `F000:2BE3` (file `0x1F2BE3`), which jumps to `F000:F787`; the later POST flow, protected-mode transitions, and memory initialization are not yet traced. A UEFI payload needs a deterministic handoff with control of CPU mode and a known memory map.
2. **Memory ownership:** The purpose of the `ALIN16`/`NCPUCODE.BIN` block, top-of-64K boot-support block, dword table, erased gaps, and zero region is only partially understood. Reserving memory for UEFI runtime services (especially at the 4 GiB boundary and within the first 1 MiB) risks colliding with Award/SMM/ACPI use.
3. **Storage access:** Each storage controller has a legacy option ROM only (Intel AHCI `8086:3A22`, Intel RAID `8086:2822`, JMicron `197B:2363`, Marvell `1B4B:91A3`). UEFI Block I/O/disk drivers for these controllers are not present as UEFI option ROMs in the image.
4. **Network boot:** Realtek `10EC:8168` has a legacy PXE ROM only. UEFI PXE would require a UEFI SNP/UNDI driver not evidenced in the image.
5. **Graphics/GOP:** The BIOS has no VGA option ROM or GOP. The RX 5500 XT's VBIOS is outside the BIOS image. Whether the card exposes a UEFI GOP that a vendor Hybrid EFI layer (or an embedded UEFI core) can use is **[UNKNOWN]** and requires hardware testing.
6. **Console/input:** UEFI console requires GOP or a UEFI graphics driver plus USB/PS2 keyboard driver. The legacy BIOS setup/console code is not a UEFI simple-text protocol provider.
7. **Boot variables:** NVRAM layout for UEFI variables (`Boot####`, `BootOrder`, etc.) is not identified. CMOS is the legacy setup store; SPI flash gaps may be candidates but are unverified. DualBIOS mirroring/updates could interact with variable storage.
8. **ACPI handoff:** Valid tables exist in `02 ACPITBL.BIN`, but RSDT entries are zero and most table checksum fields are nonzero in the compressed module (DSDT sum8 is `0x00`). POST likely fixes them at runtime; the handoff must publish the corrected tables to the UEFI layer.
9. **CPU:** The i7-920 is x86-64 capable in principle, and the boot block's microcode loader supports the `106A5` entry, but long-mode paging, MTRRs, AP startup, and CPU state in a UEFI layer are unverified.
10. **Secure Boot:** Requires UEFI variable services, authenticated variable storage (`PK`, `KEK`, `db`, `dbx`), image/driver/OS signature verification (PE/COFF Authenticode), and key management. Nothing in the image provides these. A Secure Boot layer launched after legacy Award POST/option ROMs would not authenticate the legacy chain unless it becomes the root of trust; this is a design constraint, not a solved problem.
11. **Signed/unsigned option ROMs:** All option ROMs are legacy unsigned images; they execute before or alongside any UEFI layer in a hybrid design. Secure Boot cannot be claimed if untrusted legacy code remains in the boot chain.

### 5.1 Potential low-risk research sequence (requires explicit authorization; not performed in Phase 1)

| Stage | Activity | Output | Risk |
|---|---|---|---|
| 0 | Preserve original image and verify SHA-256; archive logs | Verified baseline | None |
| 1 | Static analysis of `EXTBIOS.BIN`: entropy/structure tests, loader xrefs from `test.BIN`/boot-support code, possible format identification | Format/entry hypothesis | None (read-only) |
| 2 | Trace main POST flow from `F000:2BE3`; map memory initialization and option-ROM scan; locate any call into Hybrid EFI | Handoff map | None (static) |
| 3 | If a format/entry is identified, build a parser/inspector; compare against vendor behavior; do not modify original | Decoder/prototype | Low |
| 4 | Evaluate removable-media DUET/UEFI shell only after hardware-test authorization; no flashing | Hardware capability observations | Medium (boot media only) |
| 5 | Design embedded prototype in a separate experimental image only; validate checksums/recovery assumptions; do not flash until reviewed and approved | Experimental image + test plan | High if flashed |

Success criteria for future phases: every claim backed by reproducible static evidence or documented hardware tests; original image hash unchanged; no changes to POST/setup/overclocking/DualBIOS without explicit approval.

---

## 6. Conclusion

- **[CONFIRMED]** Stock F9A is a legacy Award BIOS with a likely vendor Hybrid EFI payload (`EXTBIOS.BIN`) and EFI CD/DVD setup strings, not a standard UEFI firmware image.
- **[CONFIRMED]** There is no evidence in the image of a UEFI firmware volume, FFS, UEFI drivers, UEFI shell, UEFI boot manager, GOP, Secure Boot keys, or TPM 2.0 tables.
- **[HYPOTHESIS]** The stock Hybrid EFI layer may provide a limited EFI CD/DVD boot capability, but its codec, loader, runtime behavior, and hardware support are unverified.
- **[UNKNOWN]** Embedding DUET/EDK II or any UEFI core in this 2 MiB image while preserving Award functionality is technically unresolved and carries high risk. It cannot be assumed feasible or safe without further reverse engineering and hardware testing under explicit authorization.
- **No flashing and no claim of UEFI support is made.**

---

## Sources (external references)

External sources were accessed on 2026-12-25 and are used only as context, not as local binary evidence:

1. Gigabyte Tech Daily, "GIGABYTE Hybrid EFI Technology". <https://gigabytedaily.blogspot.com/2011/01/gigabyte-hybrid-efi-technology.html>
2. Rod Smith, "Gigabyte's Hybrid EFI". <https://www.rodsbooks.com/gb-hybrid-efi/>
3. Rod Smith, "UEFI DUET" (`bios2uefi`). <https://www.rodsbooks.com/bios2uefi/>
4. Win-RAID forum, "Another Legacy NVMe request with a twist". <https://winraid.level1techs.com/t/another-legacy-nvme-request-with-a-twist/35050>
5. Microsoft, "Secure Boot" OEM guidance. <https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-secure-boot>

---

## Confirmed findings

1. The raw 2 MiB image and all 24 extracted payloads contain no `_FVH`, FFS GUID, `UEFI`, `EDK`, `PEI`, `DXE`, `GOP`, `SecureBoot`, or `Secure Boot` marker; the single raw `GOP` hit at `0xABC67` is incidental compressed LHA data and absent from extracted payloads.
2. All parsed option ROMs use legacy `PCIR` code type `0`; no UEFI driver option ROM is present.
3. `10 _EN_CODE.BIN` contains the only plaintext EFI setup option strings (`EFI CD/DVD Boot Option`, `NON-EFI`, `EFI    `, Windows 7 x64/`>2.2TB`/non-EFI CD help).
4. `22 EXTBIOS.BIN` is a 471,040-byte, LHA CRC-valid, high-entropy payload with no readable strings or standard container signature; a reference copy is same-size but different-hash, shares only `0xBAE2` bytes, and is mostly `0x7E`/zero afterward.
5. `04 ffgroup.bin` contains OS/EFI loader path strings `BOOT\BOOT*`, `MICROS*\BOOT\BOOTMGFW`, `MICROS*\WINNT50\IA64LDR`, `REDHAT\ELILO`, `SUSE\ELILO`, and `HPUX\HPUX` at offsets `0x4956`–`0x49A7`.
6. `18 SBF.BIN` contains `EFI ` partition-signature comparisons and `PART` checks, Q-Flash strings, and `$DBF#`; it is not UEFI firmware.
7. The image has substantial erased byte ranges (including 512 KiB at `[0x000000, 0x080000)`) but their runtime usability is unknown; the image also has multiple integrity conventions (whole-image sum `0x00`, microcode dword sums zero, 22 valid LHA CRCs, two invalid `-lh0-` blocks).
8. No TPM2/TCPA ACPI table or Secure Boot key/signature metadata is present in the image.

## Reasonable hypotheses

1. `EXTBIOS.BIN` implements or contains a vendor Hybrid EFI component (possibly TianoCore/DUET-derived based on external descriptions), and is loaded by an unidentified legacy hook.
2. The EFI CD/DVD setup option may launch a limited EFI CD boot environment for 64-bit Windows 7 or similar media; its functionality, driver set, and GOP support are unverified.
3. Erased image regions are reserved for decompression/shadow/runtime use and cannot be assumed free for new firmware code.
4. A UEFI layer bolted onto Award POST would not itself provide a full root of trust or Secure Boot for the legacy boot chain.
5. Removable-media DUET could be a lower-risk way to probe UEFI capability on the hardware without flashing, but it would not meet the firmware-resident objective.

## Unknowns requiring further investigation

1. `EXTBIOS.BIN` encoding/compression/encryption, entry point, loader, memory map, and actual UEFI/EFI services.
2. Whether stock F9A can boot EFI CD/DVD media, GPT disks, Windows or Linux UEFI loaders, or a UEFI shell; whether it has a UEFI boot manager or runtime services.
3. Whether the RX 5500 XT exposes a usable UEFI GOP to stock Hybrid EFI or a custom UEFI layer.
4. Whether the erased gaps are safe/writable and whether enough space exists for a UEFI core plus drivers within 2 MiB.
5. Whether DUET/EDK II can be handed off after Award POST without breaking memory initialization, setup, overclocking, SMM, or DualBIOS, and what checksum/ROM-ID changes would be required.
6. Secure Boot and TPM feasibility: key storage, authenticated variables, signature verification, and trust-chain implications remain entirely unimplemented/unverified.

---

## Evidence artifacts and reproducibility

| Artifact | Purpose |
|---|---|
| `analysis/verify_canonical.py`, `.txt` | Image hashes/checksums, 17 canonical regions, raw marker scan, PE metadata, microcode parse |
| `analysis/verify_bootflow.py`, `.txt` | Reset path, boot-block markers, dword table, `B8 AB`, microcode sums, top-64K strings |
| `analysis/verify_acpi.py`, `.txt` | ACPI table headers/entries/checksum observations |
| `analysis/rom_parse.py`, `.txt` | Legacy option ROM `PCIR` parsing |
| `analysis/final_lha.py`, `.txt` | LHA header/gap/CRC audit and `-lh0-` anomaly details |
| `analysis/extbios_struct.py`, `.txt`; `analysis/extbios_ref_struct.py`, `.txt` | `EXTBIOS.BIN` structure and reference comparison |
| `analysis/payload_scan.py`, `.txt`; `analysis/sigscan.py`, `.txt` | Raw and extracted-payload marker scans |
| `analysis/bb_ucode_loader.py`, `.txt` | Boot-block microcode loader disassembly |

Reproduction commands and tool versions are in `reports/TOOLS_AND_DEPENDENCIES.md`.
