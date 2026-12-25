# Security and Recovery — Gigabyte GA-X58A-UD7 Rev 1.0, Award BIOS F9A

**Phase:** 1 — Firmware Analysis (read-only)  
**Analyzed image:** `X58AUD7.F9A`  
**SHA-256:** `16E49E955AD65EAF2D2435099F5B264B8B3D4A9D5AAC3658FF3E255A90B85399`  
**Analysis date:** 2026-12-25  
**Safety status:** Read-only analysis only. No firmware was modified, generated, or flashed. No hardware testing was performed. No recovery capability, Secure Boot support, or flash-protection guarantee is claimed.

**Finding labels:**

- **[CONFIRMED]** — directly observed in the image bytes, extraction output, disassembly, or a reproducible script.
- **[HYPOTHESIS]** — reasonable interpretation supported by indirect evidence; not proven.
- **[UNKNOWN]** — requires further analysis, external evidence, or hardware testing.

All file ranges are **half-open `[start, end)`**. Evidence is in `analysis/verify_canonical.txt`, `analysis/verify_bootflow.txt`, `analysis/verify_acpi.txt`, `analysis/final_lha.txt`, `analysis/deep_modules.txt`, `analysis/sigscan.txt`, and `analysis/payload_scan.txt`.

---

## 1. Executive summary

- **[CONFIRMED]** The stock image is a legacy Award BIOS with a likely vendor Hybrid EFI component (`EXTBIOS.BIN` + EFI CD/DVD setup strings). It has no `_FVH` firmware volume, no FFS, no `SecureBoot`/`Secure Boot` strings, no Secure Boot keys/databases, no TPM2/TCPA ACPI table, and no valid SLIC table.
- **[CONFIRMED]** All embedded PE32 helper images (`csimemrc.bin`, `PPMINIT.ROM`'s PE, `crcinit.bin`) have an empty security directory (`0/0`) and PE checksum field `0`. No Authenticode/RSA/certificate evidence was found. All parsed option ROMs are legacy code type `0` and unsigned in the Authenticode sense.
- **[CONFIRMED]** Multiple integrity conventions are present: whole-image byte sum `0x00` mod 256, a `*MRB*` trailer with `60 FF` at `0x1FFFFE`–`0x1FFFFF`, boot-block byte sums (`0xC0` for `[0x1FE000, 0x1FFFFE)`, excluding the final two bytes `0x60 0xFF`; `0x1F` for the full `[0x1FE000, 0x200000)` boot block), top-64K sum `0x1D` and CRC-32 `4A475F2A`, zero dword sums for all eight microcode entries, and LHA CRC-16 pass for 22 modules. Two `-lh0-` modules fail header checksum and CRC-16 verification, and unknown residue/marker bytes (`B8 AB`, `1F 80 00 FF`) are present.
- **[CONFIRMED]** DualBIOS/recovery-related strings exist in `04 ffgroup.bin` and the top-of-64K boot code, including prompts for checking main/backup checksums, retrieving recovery from HPA or Backup BIOS, copying Main to Backup, writing a BIOS image, and floppy/hard-disk BIOS image scanning. The boot block contains `Award BootBlock BIOS v1.0`, `*BBSS*`, reset-vector code, and recovery error messages.
- **[UNKNOWN]** The presence of these strings does not prove that any recovery path works on this Rev 1.0 board, which flash devices are main/backup, whether HPA is populated, or how a modified/corrupt image would be treated. DualBIOS must not be assumed to recover from arbitrary firmware changes.
- **[CONFIRMED / UNKNOWN discrepancy]** The image identifies itself as `X58A-UD7 F9a` but carries build string `05/16/2011-X58-ICH10-7A89QG0IC-00`; a third-party BIOS database associates F9a with `04/28/2011` and F9d with `05/16/2011`. Possible relabel/respin, mislabeled file, or database error; no conclusion is drawn. The original SHA-256 is the authoritative identity.

---

## 2. Integrity checks and anomaly inventory

### 2.1 Observed checksums and integrity fields

| Observation | Value | Evidence |
|---|---|---|
| File size | 2,097,152 bytes (`0x200000`) | `verify_canonical.txt` |
| Sum of all bytes mod 256 | `0x00` | `verify_canonical.txt` |
| Sum `[0x000000, 0x1FFFFE)` mod 256 | `0xA1` | `verify_canonical.txt` |
| Byte at `0x1FFFFE` | `0x60` | `verify_canonical.txt` |
| Byte at `0x1FFFFF` | `0xFF` | `verify_canonical.txt` |
| Boot block `[0x1FE000, 0x1FFFFE)` sum mod 256 | `0xC0` | `verify_canonical.txt` |
| Full boot block `[0x1FE000, 0x200000)` sum mod 256 | `0x1F` | `verify_canonical.txt` |
| Top 64 KiB `[0x1F0000, 0x200000)` sum mod 256 | `0x1D` | `verify_canonical.txt` |
| Top 64 KiB CRC-32 | `4A475F2A` | `verify_canonical.txt` |
| Boot trailer bytes at `0x1FFFF0`–`0x1FFFFF` | `E9 EA FA 00 00 2A 4D 52 42 2A 02 00 00 00 60 FF` (`*MRB*`, `02 00 00 00`, `60 FF`) | `verify_canonical.txt` |
| Award ROM ID at `0x1FFFE8` | `37 41 38 39 51 47 30 49` (`7A89QG0I`) | `verify_canonical.txt` |
| Microcode dword sum (8 entries) | `0x00000000` for each entire entry | `verify_bootflow.txt` |
| LHA CRC-16 | 22 `-lh5-` pass; 2 `-lh0-` fail | `final_lha.txt`, `verify_canonical.txt` |
| LHA header checksum | 22 valid; 2 invalid (`csimemrc.bin`, `crcinit.bin`) | `final_lha.txt` |
| PE checksum field / security directory | `0` / `0, 0` for all three PE-like images | `verify_canonical.txt` |
| ACPI table byte sums in compressed module | RSDT `0x0D`, FACP `0x1A`, FACS `0x5D`, APIC `0x5C`, HPET `0x18`, MCFG `0xCC`, DSDT `0x00` | `verify_acpi.txt` |
| ACPI RSDT entry dwords | Six entries, all `0x00000000` in module | `verify_acpi.txt` |

**[HYPOTHESIS]** The whole-image modulo-256 sum of `0x00`, the trailer byte at `0x1FFFFE`, the boot-block sums, and the top-64K CRC-32 are vendor integrity fields or alignment conventions. The exact algorithm, coverage, and whether all are checked at boot or flash time are **[UNKNOWN]**.

### 2.2 Structure and anomalies that must not be normalized

| Item | Confirmed observation | Security/recovery implication |
|---|---|---|
| `-lh0-` `csimemrc.bin` | Header `0xBA340`, stored header checksum invalid (`0x65` vs computed `0x5C`), stored CRC-16 `0xB297` vs extracted `0xEAE9`; stored block has 11-byte prefix `09` + ten `00` before `MZ` at block `+0x0B`; `MZ + original size` extends 2 bytes past declared block | Its integrity is anomalous by standard LHA rules; `bsdtar` reports CRC/header warnings yet outputs a coherent PE32 image. Repair/normalizing risks breaking vendor behavior or comparison; do not "fix" without authorization. |
| `-lh0-` `crcinit.bin` | Header `0x1F4B30`, invalid header checksum (`0x3B` vs `0x31`), stored CRC-16 `0x76CC` vs extracted `0x1D11`; 12-byte prefix `0A` + eleven `00` before `MZ` at block `+0x0C`; canonical tail draws 2 bytes past declared block (`00 FF` at `0x1F5F9E`–`0x1F5F9F`) | Same concern; `crcinit.bin` is physically embedded near the top-of-64K boot-support area, so moving/modifying it may affect recovery/boot code. |
| `B8 AB` residue | `[0x1EBFFE, 0x1EC000)` contains exactly `B8 AB`; all surrounding fill is `0xFF` | Purpose **[UNKNOWN]**; could be build residue, marker, or checksum-related. Do not overwrite blindly. |
| Gap marker `1F 80 00 FF` | First 4 bytes of `[0x18BDFC, 0x1D37DF)` after module `22`; followed by `0xFF` | Purpose **[UNKNOWN]**; likely image construction metadata; preserve if analyzing/building. |
| Varying 3-byte inter-module gaps | Each gap between LHA modules (e.g., `48 79 00`, `32 78 00`, `A3 38 00`, `00 00 FF`) | Purpose **[UNKNOWN]**; likely alignment/container metadata; naive repacking may break offsets/checksums. |
| Dword table | 856 bytes at `[0x1EE000, 0x1EE358)`: `0x00004F40`, 212 × `0x0000FFFE`, terminator `0xFFFFFFFE` | Purpose/consumer **[UNKNOWN]**; must not be treated as free space or arbitrary checksum table. |
| Zero region | 21,712 zero bytes at `[0x1F8B30, 0x1FE000)` | Purpose **[UNKNOWN]**; next to boot block; do not assume it is free scratch space. |
| ACPI tables in compressed module | RSDT entries zero; table byte sums non-zero except DSDT; DSDT rev 1, 22,901 bytes | Likely patched at POST **[HYPOTHESIS]**; a naive static rebuild that assumes self-consistent ACPI bytes may diverge from vendor behavior. |

**[CONFIRMED]** These features are recorded, not corrected. No repair, normalization, or image rebuild was attempted.

---

## 3. Flash write and update mechanisms (static evidence)

### 3.1 Observed utility and protection strings

| Location | String | Interpretation / status |
|---|---|---|
| `18 SBF.BIN` `0x30C0` | `Q-Flash Utility v2.23` | Q-Flash update utility code is embedded |
| `18 SBF.BIN` `0x30D6` | `Flash Type/Size ........ ` | Flash-part identification UI |
| `18 SBF.BIN` `0x31B9` | `Are you sure to update BIOS ?` | Update confirmation |
| `18 SBF.BIN` `0x324D` | `Updating BIOS Now...` | Update flow |
| `18 SBF.BIN` `0x3262` | `Erasing Bios Now... ` | Flash erase step |
| `18 SBF.BIN` `0x3277` | `!! Copy BIOS completed - Pass !!` | Copy/verify result |
| `18 SBF.BIN` `0x3298` | `!! BIOS ROM Programming error !!` | Flash programming failure message |
| `18 SBF.BIN` `0x32B9` | `!! Copy BIOS Failure !!` | Copy failure |
| `18 SBF.BIN` `0x32D1` | `!! BIOS ROM Erasing error !!` | Erase failure |
| `18 SBF.BIN` `0x3355` | `BIOS ID check error.` | ID validation exists in Q-Flash flow |
| `18 SBF.BIN` `0x34B0` | `BIOS flash is protected` | Flash-protection message/state |
| `18 SBF.BIN` `0x34E2` | `Invalid BIOS Image!` | Image validation exists |
| `01 awardext.rom` `0xD28F` | ` Flash ROM Protected` | Flash protection status string |
| `01 awardext.rom` `0x56B5` | `Unknown Flash Type` | Flash-part identification failure string |
| `04 ffgroup.bin` `0x88D` | `FLASH PART NOT SUPPORTED or DAMAGED! ` | Recovery/flash error message |
| `04 ffgroup.bin` `0x960` | `Writing BIOS Image.....` | Recovery/update write message |
| `00 test.BIN` `0x160D0` / `0x16250` | `$@AWDFLASH` / `KAFLASH` | Award flash utility identifier strings |
| `10 _EN_CODE.BIN` `0xC45`, etc. | `Qflash`, `F8 : Q-Flash`, `Enter Q-Flash Utility (Y/N)?` | Setup hotkey/Q-Flash UI |
| Top 64 KiB `0x1F06A0` | `$bIoSfIx` | Unknown vendor marker/string |
| Top 64 KiB `0x1F18B0` | `*FIXBIOS` | Unknown vendor marker/string |
| `04 ffgroup.bin` `0x7C3` | `$bIoSfIx` | Unknown vendor marker/string (second occurrence) |

- **[CONFIRMED]** Q-Flash strings show validation-related error messages (`BIOS ID check error`, `Invalid BIOS Image`, `CHECKSUM =` at `18 SBF.BIN` `0x34A5`) and flash-protection reporting. They do not prove which checks are enforced, whether protection is hardware/software, or whether modified images are accepted.
- **[UNKNOWN]** The execution context of `18 SBF.BIN` (Q-Flash + `$DBF#` + EFI partition checks), whether it is reachable from BIOS setup or only as an embedded utility, how it writes flash, and how it behaves with the `-lh0-` anomalies, altered checksums, or a modified `EXTBIOS.BIN` are not established.
- **[UNKNOWN]** Whether SPI flash status-register write protection, chipset write-protect, or a hardware jumper is active; whether `$bIoSfIx`/`*FIXBIOS`/`IMGCKM`/`BTCBROMARENA` relate to flash write or integrity checking.

---

## 4. Secure Boot, code signing, and TPM status

### 4.1 Confirmed evidence

| Check | Result | Evidence |
|---|---|---|
| Raw image `_FVH`, FFS GUIDs, `UEFI`, `EDK`, `PEI`, `DXE`, `GOP`, `Secure Boot`, `SecureBoot`, `TPM`, `TPM2` | Zero for all except incidental raw `GOP` at `0xABC67` (compressed LHA bytes; zero extracted) | `sigscan.txt`, `verify_canonical.txt`, `payload_scan.txt` |
| Extracted payloads `_FVH`, FFS GUIDs, `UEFI`, `EDK`, `PEI`, `DXE`, `GOP`, `Secure Boot`, `SecureBoot` | Zero | `payload_scan.txt` |
| Valid option ROM `PCIR` code type | All `0` (legacy x86); no code type `3` UEFI driver | `rom_parse.txt` |
| PE32 images | `11 csimemrc.bin`, `17 PPMINIT.ROM` embedded PE, `23 crcinit.bin`: PE32 i386; security directory `0/0`; PE checksum field `0`; no Authenticode/RSA/certificate strings found | `verify_canonical.txt`, `payload_scan.txt`, `deep_modules.txt` |
| Secure Boot key/database markers (`PK`, `KEK`, `db`, `dbx`) | No structured evidence in extracted payloads; naive substring matches are random/compressed bytes, not key databases | `payload_scan.txt`; manual inspection |
| ACPI TPM tables | No valid `TPM2` or `TCPA`; DSDT `TPM` substrings are identifier names `PIOTPMIO`/`PIOTPSIO` | `verify_acpi.txt` |
| ACPI SLIC | No valid `SLIC`; two raw `SLIC` byte hits at `0x3C22`/`0x3D2E` fail validation and sit inside DSDT content near NVIDIA SLI text | `verify_acpi.txt` |
| EFI setup option | `EFI CD/DVD Boot Option`, `NON-EFI`, `EFI    `; Windows 7 x64/`>2.2TB` help text only | `10 _EN_CODE.BIN` `0x310D`–`0x31C5` |
| Setup password strings | `Set Supervisor Password`, `Set User Password`, `PASSWORD DISABLED !!!`, `Enter Password:`, `Invalid Password !` | `10 _EN_CODE.BIN` `0x114B`, `0x1163`, `0x1665`, `0x168B`, `0x16C4`, etc. |

### 4.2 Interpretation

- **[CONFIRMED]** There is no evidence of Secure Boot, authenticated firmware updates, or code-signing enforcement in the image. The embedded PE32 helpers have no certificate table (`security_dir = 0/0`) and zero PE checksum. The option ROMs are legacy x86 images, which lack UEFI Authenticode signatures.
- **[HYPOTHESIS]** The vendor Hybrid EFI layer (`EXTBIOS.BIN`) is unlikely to implement Secure Boot: no key database, signature-verification metadata, setup strings, or FFS/NVRAM region are visible. Because `EXTBIOS.BIN` is encoded and unread, this remains a hypothesis rather than a proven negative for hidden proprietary verification.
- **[CONFIRMED]** No TPM2/TCPA table is present. Whether the board has TPM 1.2/2.0 hardware or header is **[UNKNOWN]** and cannot be inferred from the image alone. Secure Boot and measured boot are separate mechanisms; Microsoft's OEM guidance describes Secure Boot as firmware verifying signatures of boot software (including UEFI drivers/option ROMs, EFI applications, and the OS), with OEM-generated keys stored in firmware. The image contains none of the visible elements of that design.
- **[HYPOTHESIS]** Any future Secure Boot implementation would need to become the root of trust for the boot chain, including firmware drivers/option ROMs and OS loaders. A UEFI layer launched after legacy Award POST and unsigned legacy option ROMs would not retroactively authenticate those components.
- **[CONFIRMED]** The setup password feature is BIOS setup/boot-menu password protection only in the visible strings; it is not disk encryption or measured boot, and its bypass resistance is unverified.
- **[UNKNOWN]** SMM/SMI security: `FACP` advertises SMI command port `0xB2`; SMM handler code was not analyzed. SMI/SMM is part of the legacy platform attack surface, but no vulnerability claim is made.
- **[UNKNOWN]** Whether the RX 5500 XT's VBIOS or GOP is signed/verified in any path; out of scope of the BIOS image.

---

## 5. DualBIOS and recovery evidence

### 5.1 Recovery-related strings confirmed in the image

#### `04 ffgroup.bin` (payload offsets)

| Offset | String |
|---:|---|
| `0x33D` | `Warning: MAIN BIOS CHECKSUM ERROR!` |
| `0x362` | `Warning: BACKUP BIOS CHECKSUM ERROR!` |
| `0x5D2` | `Retrieving recovery source from HPA.... ` |
| `0x5FB` | `HPA BIOS not available!!` |
| `0x616` | `Retrieving recovery source from Backup BIOS.... Done!` |
| `0x64C` | `Begin to update Backup BIOS to latest version...` |
| `0x7CC` | `1. Remove fixture or change jumper` |
| `0x7EF` | `2. Press [Enter] to start BIOS recovery....` |
| `0x81C` | `Press [Enter] to start copying Main BIOS to Backup BIOS...` |
| `0x85A` | `BIOS is the same! Press any key to continue....` |
| `0x88D` | `FLASH PART NOT SUPPORTED or DAMAGED! ` |
| `0x8B7` | `BIOS successfully recovered! Power off or reset system !` |
| `0x960` | `Writing BIOS Image.....` |
| `0x2F9F` | `X58A-UD7` |
| `0x2FBF` | `Main: F9a / Backup: ` |

#### Top-of-64K boot-support and boot block

| File offset | String |
|---:|---|
| `0x1F0EC6` | `BIOS Auto-Recovering .Scanning BIOS Image in Hard Drive ...` |
| `0x1F1469` | `Unknown Flash Memory !` |
| `0x1FF9B7` | `Drive A error. System halt` |
| `0x1FF9D3` | `Can not Find BIOS Image in Hard Drive !` |
| `0x1FF9FC` | `Detecting floppy drive A media...Drive media is : 1.44Mb` |
| `0x1FFA36` | `1.2Mb ` |
| `0x1FFA3E` | `720Kb ` |
| `0x1FFA46` | `360Kb ` |
| `0x1FE000` | `Award BootBlock BIOS v1.0` |
| `0x1FE045` | `*BBSS*` |
| `0x1FFFE8` | `7A89QG0I` |
| `0x1FFFF0` | `E9 EA FA` reset-vector near jump to `F000:FADD` |
| `0x1FFFF5` | `*MRB*` + `02 00 00 00 60 FF` |

#### Other utility/update evidence

- `18 SBF.BIN`: `Q-Flash Utility v2.23`, `BIOS flash is protected`, `BIOS ID check error.`, `Invalid BIOS Image!`, `!! Copy BIOS completed - Pass !!`, `!! Copy BIOS Failure !!`, `!! BIOS ROM Programming error !!`, `!! BIOS ROM Erasing error !!`, `$DBF#`, `*BBSS*`, and EFI partition-signature checks.
- `10 _EN_CODE.BIN`: `Qflash`, `F8 : Q-Flash`, `Enter Q-Flash Utility (Y/N)?`.
- `04 ffgroup.bin`: `BOOT\BOOT*`, `MICROS*\BOOT\BOOTMGFW`, `MICROS*\WINNT50\IA64LDR`, `REDHAT\ELILO`, `SUSE\ELILO`, `HPUX\HPUX` (offsets `0x4956`–`0x49A7`).

### 5.2 Reasonable interpretation of recovery flows

**[HYPOTHESIS]** The strings indicate an Award/DualBIOS recovery design with several possible sources and actions:

1. **Main/backup checksum check:** startup or recovery code may detect a main or backup checksum error and display warning text.
2. **Recovery source order:** the visible messages suggest trying an HPA (Host Protected Area) recovery source, then Backup BIOS if HPA is unavailable, and possibly scanning a hard drive or floppy for a BIOS image via the boot block. The actual priority/conditions are unverified.
3. **Backup/main synchronization:** messages such as `Retrieving recovery source from Backup BIOS.... Done!`, `Begin to update Backup BIOS to latest version...`, `Press [Enter] to start copying Main BIOS to Backup BIOS...`, `BIOS is the same!`, and `Main: F9a / Backup:` suggest logic that compares versions and can copy in either direction. Whether recovery overwrites Main, Backup, or both cannot be concluded from strings.
4. **Hardware recovery prompt:** `Remove fixture or change jumper` and `Press [Enter] to start BIOS recovery....` suggest a manual recovery mode triggered by a board fixture/jumper or service condition; its exact trigger is unknown.
5. **Boot-block fallback:** `Award BootBlock BIOS v1.0` messages for hard-drive BIOS image scanning and floppy media detection indicate a minimal boot-block recovery path independent of the main Award code, but only its strings and partial entry/reset code were analyzed.
6. **Version display:** `Main: F9a / Backup:` indicates the UI can show main/backup firmware labels; exact backup version is not present in the image.

### 5.3 What the evidence does not prove

- **[CONFIRMED]** The strings are embedded data/code references; they do not prove that recovery succeeds on this specific board revision, with the installed flash chips, or after any given modification.
- **[UNKNOWN]** Which physical flash chip is Main and which is Backup, whether DualBIOS uses two SPI chips, how HPA is located/populated, whether the backup is write-protected, and whether the boot block exists in both chips.
- **[UNKNOWN]** Whether a main checksum error triggers automatic restoration or just a prompt; whether a modified main image with a valid recomputed checksum bypasses recovery; whether a modified image is accepted or rejected by BIOS ID/checksum checks; whether DualBIOS ever overwrites an experimental main image from Backup or vice versa.
- **[UNKNOWN]** Whether the `-lh0-` anomalies, `B8 AB`, `1F 80 00 FF`, gap bytes, or ACPI zero entries are checked by recovery/update code or are benign.
- **[UNKNOWN]** Behavior if both flash chips or the boot block are corrupted, if the flash part is unsupported/damaged, or if HPA recovery data is absent/overwritten.

### 5.4 Safety limits and rules

- **[CONFIRMED] (project rule)** DualBIOS must not be assumed to guarantee recovery from arbitrary firmware modifications.
- **No experimental firmware may be flashed**, and no motherboard flashing utility may be executed, until Phase 1 reports are reviewed and firmware modification/flashing is explicitly authorized.
- The original `X58AUD7.F9A` must never be overwritten, modified, or deleted; its hash is rechecked in this analysis.
- Future modification work, if authorized, should treat an external SPI programmer and verified full dumps of all flash devices as the primary recovery mechanism, not DualBIOS strings.
- Any experimental image must remain separate from the original, with documented checksums and a rollback plan. The boot block (`[0x1FE000, 0x200000)`) and microcode loader should be left untouched unless a reviewed design requires changes.

---

## 6. Version/build discrepancy and authenticity considerations

| Evidence | Value |
|---|---|
| Local firmware label | `X58A-UD7 F9a` at `00 test.BIN` payload `0x3EE4` (preceded by `O ` at `0x3EE2`) |
| Local build string | `05/16/2011-X58-ICH10-7A89QG0IC-00` at `00 test.BIN` payload `0x1EC71` |
| Local Award ROM ID | `7A89QG0I` at `00 test.BIN` `0x1EC86`, `05 y2group.bin` `0x9F0`, boot block `0x1FFFE8` |
| Local filesystem timestamp | `2011-05-16 07:43:18` |
| Third-party The Retro Web listing (accessed 2026-12-25) | Lists F9a build `04/28/2011-X58-ICH10-7A89QG0IC-00` and F9d build `05/16/2011-X58-ICH10-7A89QG0IC-00` |

- **[UNKNOWN]** Possible explanations include a vendor relabel/respin, a mislabeled third-party file or database entry, or a modified/relabelled image. Phase 1 makes no authenticity conclusion beyond the verified SHA-256 of the local file.
- **[HYPOTHESIS]** Because Q-Flash/recovery strings include `BIOS ID check error`, `BIOS is the same!`, and `Main: F9a / Backup:`, version/ID mismatches could affect update or recovery decisions. Whether the build date or version label is checked exactly is unknown.
- **[CONFIRMED]** The SHA-256 (`16E49E955AD65EAF2D2435099F5B264B8B3D4A9D5AAC3658FF3E255A90B85399`) is the authoritative identity for this project.

---

## 7. Security posture summary and future work requirements

| Area | Stock F9A status (image evidence) |
|---|---|
| Boot integrity / verified boot | No verified-boot mechanism visible; legacy option ROMs unsigned; `SecureBoot`/FFS absent |
| Secure Boot | Not present in visible structures; no keys/DB; requires adding UEFI variable/auth/signature verification stack as a future objective |
| TPM/measured boot | No TPM2/TCPA ACPI table; hardware TPM presence unknown |
| Code signing of embedded PE helpers | Security directory `0/0`, PE checksum `0`; no certificates |
| Option ROM trust | Legacy unsigned x86 code executes in legacy environment; no UEFI driver signature model |
| Setup password | Present as BIOS password strings; not a boot-chain root of trust; bypass resistance untested |
| Flash update/validation | Q-Flash + BIOS ID/checksum/image validation strings present; enforcement and protection state unverified |
| DualBIOS recovery | Recovery/HPA/Backup/FDD/HDD strings present; actual behavior unverified; **not** a guarantee |
| Image integrity | Multiple checksum/CRC conventions with two `-lh0-` anomalies and unknown residue/table bytes; exact vendor algorithm unknown |

If firmware modification becomes authorized in a later phase, the following security work items are prerequisites for any Secure Boot / UEFI claims:

1. Decode `EXTBIOS.BIN` and verify whether any signature verification or secure update logic already exists.
2. Define a protected root of trust that covers all executed firmware, including any legacy option ROMs or Award POST path; otherwise Secure Boot cannot honestly be claimed.
3. Design authenticated UEFI variable storage (`PK`, `KEK`, `db`, `dbx`), key enrollment/update UI, and signed capsule/update validation.
4. Verify flash write protection and recovery assumptions on hardware with external programmer backups.
5. Test and document every boot path (legacy, EFI CD, disk, shell, OS) before making compatibility claims.

---

## 8. Conclusion

- **[CONFIRMED]** The image shows no evidence of Secure Boot, authenticated embedded PE images, TPM2/TCPA tables, or signed option ROMs. It is a legacy Award BIOS with a likely vendor Hybrid EFI layer and embedded Q-Flash/DualBIOS recovery code/strings.
- **[CONFIRMED]** Integrity mechanisms and anomalies are documented exactly without normalization; naive modification could break unknown checks and recovery behavior.
- **[HYPOTHESIS]** Recovery strings suggest HPA/Backup/hard-drive/floppy recovery and main/backup copy paths, but none is proven on hardware.
- **[UNKNOWN]** DualBIOS/HPA behavior, flash part protection, version-check enforcement, and Secure Boot feasibility remain unresolved. No flashing is authorized or performed.

---

## Sources (external references)

External sources were accessed on 2026-12-25 and are context only:

1. Microsoft, "Secure Boot" OEM guidance. <https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-secure-boot>
2. The Retro Web, "Gigabyte GA-X58A-UD7 (rev. 1.0)" (BIOS listing/specifications). <https://theretroweb.com/motherboards/s/gigabyte-ga-x58a-ud7-rev-1-0>
3. Gigabyte Tech Daily, "GIGABYTE Hybrid EFI Technology". <https://gigabytedaily.blogspot.com/2011/01/gigabyte-hybrid-efi-technology.html>
4. Rod Smith, "Gigabyte's Hybrid EFI". <https://www.rodsbooks.com/gb-hybrid-efi/>

---

## Confirmed findings

1. The raw image and extracted payloads contain no `_FVH`, FFS GUID, `UEFI`, `EDK`, `PEI`, `DXE`, `GOP`, `SecureBoot`, or `Secure Boot` markers (raw incidental `GOP` at `0xABC67` is compressed data; extracted count zero).
2. All parsed option ROMs are legacy code type `0`; the three embedded PE32 images have empty security directories (`0/0`) and PE checksum `0`; no Authenticode/RSA/certificate strings were found.
3. No valid `TPM2`, `TCPA`, or `SLIC` ACPI table is present; DSDT `TPM` substrings are identifier names; two `SLIC` byte hits are invalid.
4. Integrity values observed: whole-image sum mod 256 `0x00`; `[0,0x1FFFFE)` sum `0xA1`; bytes `0x1FFFFE=0x60`, `0x1FFFFF=0xFF`; boot-block sum `0xC0`/full `0x1F`; top-64K sum `0x1D`/CRC-32 `4A475F2A`; all 8 microcode entries have zero dword sum; 22 LHA CRCs pass.
5. Two `-lh0-` modules fail LHA header checksum and CRC-16 and have documented `MZ`/block-length anomalies; `B8 AB` at `0x1EBFFE` and `1F 80 00 FF` at `0x18BDFC` are not normalized.
6. Recovery-related strings are present in `04 ffgroup.bin`, top-of-64K boot-support code, the boot block, and `18 SBF.BIN` (Q-Flash, BIOS ID/checksum/invalid-image messages, HPA/Backup recovery, main/backup copy, floppy/hard-disk recovery messages).
7. The image labels itself `X58A-UD7 F9a` but contains build string `05/16/2011-X58-ICH10-7A89QG0IC-00`, which differs from the third-party F9a build date; no authenticity conclusion is drawn.
8. No firmware was modified or flashed; no hardware testing was performed.

## Reasonable hypotheses

1. The observed byte sums, `*MRB*` trailer, top-64K CRC-32, microcode checksums, and LHA CRCs are vendor integrity conventions, but exact algorithms/coverage are unknown.
2. Recovery logic may try HPA, Backup BIOS, hard-drive image scan, and floppy recovery, and may copy between Main and Backup; actual triggers, direction, and success are unverified.
3. Q-Flash/BIOS ID/checksum validation may reject some modified images, but enforcement and bypass conditions are unknown.
4. The stock Hybrid EFI layer is unlikely to implement Secure Boot because no keys/signature metadata/NVRAM/FFS are visible; this is a hypothesis pending `EXTBIOS.BIN` decode.
5. The F9a/build-date mismatch may reflect a vendor relabel/respin or third-party database error.

## Unknowns requiring further investigation

1. Actual DualBIOS topology, flash part protection, HPA presence/content, recovery trigger conditions, and behavior when main/backup/boot block are modified or corrupted.
2. Whether Q-Flash or boot-block recovery checks recomputed whole-image sums, boot-block sums, top-64K CRC, LHA headers, ROM ID, build date, or microcode checksums; and whether `-lh0-` anomalies affect those checks.
3. Meaning of `$bIoSfIx`, `*FIXBIOS`, `IMGCKM`, `BTCBROMARENA`, `B8 AB`, `1F 80 00 FF`, gap bytes, the dword table, and the zero region.
4. Presence/absence of hardware TPM, SMM vulnerabilities, flash write-protect jumper/state, and code-signing verification in any decoded `EXTBIOS.BIN`.
5. Whether Secure Boot can be added without replacing or authenticating the legacy Award/option-ROM boot chain.
6. Exact vendor checksum algorithm(s) and hardware recovery behavior; must be established before any modification/flashing is considered.

---

## Evidence artifacts and reproducibility

| Artifact | Purpose |
|---|---|
| `analysis/verify_canonical.py`, `.txt` | Hashes, checksums, canonical regions, marker scan, PE metadata |
| `analysis/verify_bootflow.py`, `.txt` | Boot-block trailer, marker positions, dword table, `B8 AB`, microcode dword sums, top-64K strings |
| `analysis/verify_acpi.py`, `.txt` | ACPI table/checksum observations and false-positive checks |
| `analysis/final_lha.py`, `.txt` | LHA header/gap/`-lh0-` anomaly audit |
| `analysis/payload_scan.py`, `.txt`; `analysis/sigscan.py`, `.txt` | Security/marker scans of raw and extracted data |
| `analysis/deep_modules.py`, `.txt` | Embedded strings (Q-Flash, recovery, memory, option ROM identifiers) |
| `analysis/rom_parse.py`, `.txt` | Option ROM `PCIR` parsing/code type |
| `analysis/bb_ucode_loader.py`, `.txt` | Boot-block microcode loader disassembly |

Tool versions and exact commands are in `reports/TOOLS_AND_DEPENDENCIES.md`.
