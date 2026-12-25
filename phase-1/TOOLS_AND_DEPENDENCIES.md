# Tools and Dependencies — Gigabyte GA-X58A-UD7 Rev 1.0, Award BIOS F9A

**Phase:** 1 — Firmware Analysis (read-only)  
**Analyzed image:** `X58AUD7.F9A`  
**SHA-256:** `16E49E955AD65EAF2D2435099F5B264B8B3D4A9D5AAC3658FF3E255A90B85399`  
**Analysis date:** 2026-12-25  
**Safety status:** Read-only analysis only. No firmware was modified, generated, or flashed. No motherboard flashing utility was executed. No hardware testing was performed.

**Finding labels:**

- **[CONFIRMED]** — directly observed in the image bytes, extraction output, disassembly, command output, or a reproducible script.
- **[HYPOTHESIS]** — reasonable interpretation supported by indirect evidence; not proven.
- **[UNKNOWN]** — requires further analysis, external evidence, or hardware testing.

This report records the exact tools, versions, commands, dependency quirks, and evidence-file precedence needed to reproduce the Phase 1 analysis. It does not authorize firmware modification or flashing.

---

## 1. Executive summary

- **[CONFIRMED]** The analysis was performed on Windows with Python `3.13.15` and custom read-only Python scripts (70 `.py` files under `analysis/`). The primary reusable components were Python's standard library (`struct`, `hashlib`, `zlib`, `json`, `re`, `subprocess`, `shutil`), Capstone for 16/32-bit x86 disassembly, `lzhlib` for LHA CRC-16 verification, and Windows `tar.exe` (bsdtar/libarchive `3.8.9`) for LHA payload extraction.
- **[CONFIRMED]** Capstone has a metadata/runtime version discrepancy: `pip` metadata reports `capstone 5.0.9`, while imported `capstone.__version__` reports `5.0.7` and `capstone.cs_version()` returns `(5, 0, 1280)`. Disassembly outputs were produced under the runtime version actually loaded by Python on 2026-12-25; this discrepancy must be kept in mind if rebuilding outputs in another environment.
- **[CONFIRMED]** `numpy 2.5.5` is installed in the environment but is not imported by any `analysis/*.py` script. `lhafile 0.4.1` is installed but is not used for the final extraction; `lhafile` trial scripts hit `BadLhafile` on this image. `lzhlib` is a native extension (`lzhlib.cp313-win_amd64.pyd`) with no version attributes.
- **[CONFIRMED]** Windows `tar.exe` extracted all 24 module slices, returning exit code `1` and CRC/header warnings for the two anomalous `-lh0-` modules (`csimemrc.bin`, `crcinit.bin`) while still producing usable payloads. The extraction manifest records `out_file` paths before renaming files, so `manifest.json` `out_file` strings are stale; the canonical extracted payloads are the flat files `extracted/lha/payload/NN_<name>`.
- **[CONFIRMED]** Several early exploratory outputs are superseded or contain known errors (inconsistent region ranges, false ACPI signature hits, misparsed option-ROM class fields, unreliable boot-block disassembly comments). The authoritative outputs and their replacements are identified in Section 5 and must be used instead.
- **[CONFIRMED]** Ghidra, Binwalk, UEFITool, IDA, radare2, CBROM, UMOD, and similar dedicated firmware-reverse-engineering tools were not available via `Get-Command`; no analysis was performed with them. The actual Phase 1 evidence is derived from the custom scripts and the tools listed below.
- **[CONFIRMED]** All writes were confined to `analysis/` and `extracted/`. The original `X58AUD7.F9A` was opened read-only by all scripts and its SHA-256 was rechecked at completion; it remains `16E49E955AD65EAF2D2435099F5B264B8B3D4A9D5AAC3658FF3E255A90B85399`.
- **[UNKNOWN]** The exact provenance/build of the installed `lzhlib` binary and why `lhafile 0.4.1` rejects these modules were not investigated beyond observing the failures; they are not needed for reproduction because final extraction uses bsdtar and CRC checks use `lzhlib`/Python.

---

## 2. Verified software environment

Versions were queried on 2026-12-25. Paths are the observed locations in this environment.

| Component | Observed version / identity | Role in Phase 1 | Notes |
|---|---|---|---|
| Operating system | `Windows-11-10.0.26300-SP0` | Host environment | Reported by Python `platform.platform()` |
| PowerShell | `7.7.0` | Shell/redirection | `pwsh` 7; `>` writes UTF-8 in this environment. Windows PowerShell 5.1 would write UTF-16LE for `>`; use explicit UTF-8 if re-running there. |
| Python | `3.13.15`; `C:\Users\nemo\AppData\Local\Programs\Python\Python313\python.exe`; file version `3.13.15` | Runs all analysis scripts | No virtual environment was recorded; packages are user-global |
| Capstone | `pip` metadata `5.0.9`; imported `capstone.__version__ == 5.0.7`; `cs_version() == (5, 0, 1280)` | x86 16/32-bit disassembly of boot-block and reset code | **Version mismatch confirmed**; see Section 4 |
| numpy | `2.5.5` | Installed; **unused** | No `analysis/*.py` imports numpy |
| lhafile | `0.4.1`; no `__version__` attribute | Installed; exploratory tests only | Final extraction does not use `lhafile`; trial scripts produced `BadLhafile` |
| lzhlib | Native extension `lzhlib.cp313-win_amd64.pyd`; no version attributes; SHA-256 `BCC148FFD93F67CB0D9D2BCAC8E02161D04E322931FBE153D408E96A90211C35` | LHA CRC-16 verification in extraction/checks | Exports `LZHDecodeSession`, `crc16`; binary located at `...\Python313\Lib\site-packages\lzhlib.cp313-win_amd64.pyd` |
| Windows `tar.exe` / bsdtar | `C:\WINDOWS\system32\tar.exe`; bsdtar `3.8.9` / libarchive `3.8.9`; zlib `1.2.13.1-motley`, liblzma `5.8.3`, bz2lib `1.0.8`, libzstd `1.5.7`, cng `2.0`, libb2 bundled | LHA slice extraction (`tar -xf`) | GNU tar is not assumed to support LHA; use a libarchive/bsdtar build |
| NanaZip `7z.exe` | NanaZip 7.0, version `2610.2` x64; `C:\Users\nemo\AppData\Local\Microsoft\WindowsApps\7z.exe` | Found but not used for final extraction | `nanazip.exe` and `7zG.exe` also present in the WindowsApps directory |
| Git | `2.55.0.windows.5` | Environment inventory only | Workspace is not a Git repository; no commits/branches apply |
| pip metadata | `capstone==5.0.9`, `lhafile==0.4.1`, `numpy==2.5.5` | Environment record | `pip freeze` also emitted a harmless invalid-distribution warning for `~ingling`, unrelated to this project |

### 2.1 Tools not available on `PATH`

`Get-Command` found none of the following: `ghidraRun.bat`, `analyzeHeadless.bat`, `binwalk.exe`, `uefitool.exe`, `UEFITool.exe`, `umod.exe`, `cbrom.exe`, `xz.exe`, `zstd.exe`, `bcompare.exe`, `ida64.exe`, `radare2.exe`, `r2.exe`.

This means those tools were not on the active `PATH`; it does not by itself prove they are absent elsewhere on the system. None were used to generate Phase 1 evidence.

### 2.2 Reference comparison artifact

A public reference copy of `EXTBIOS.BIN` was obtained from an external link and inspected read-only from `C:\Users\nemo\AppData\Local\Temp\EXTBIOS_ref_dropbox.bin`:

- Size: 471,040 bytes
- SHA-256: `3A58451F7B209990207E9D28D2D0AFF9FC6AFBAC9104F2419870373977F49A0C`

It is not part of the project tree, is not required for reproduction, and is not a clean decode reference: it shares only the first `0xBAE2` bytes with the local module and is mostly `0x7E`/zero afterward. Details are in `analysis/extbios_ref_struct.txt`.

---

## 3. Read-only handling and integrity verification

### 3.1 Original-image handling

- **[CONFIRMED]** Every script opens `X58AUD7.F9A` only through read operations (`Path.read_bytes()` or equivalent); no script opens it for writing.
- **[CONFIRMED]** Extraction, disassembly, scanning, and parsing outputs are written under `analysis/` and `extracted/`.
- **[CONFIRMED]** `analysis/extract_all.py` intentionally deletes and recreates only `extracted/lha/` (`shutil.rmtree(base)` on `extracted/lha`) before extraction. It never deletes or modifies `X58AUD7.F9A`.
- **[CONFIRMED]** No firmware image was generated, patched, rebuilt, or flashed. No motherboard flashing utility (`AWDFLASH`, Q-Flash, etc.) was executed; the names appear only as strings inside the analyzed image.
- **[CONFIRMED]** `AGENTS.md` was not modified and still records Phase 1 as not started in its project-status text.
- **[CONFIRMED]** The original image hash was rechecked after all analysis:

| Algorithm | Value |
|---|---|
| Size | `2,097,152` bytes (`0x200000`) |
| SHA-256 | `16E49E955AD65EAF2D2435099F5B264B8B3D4A9D5AAC3658FF3E255A90B85399` |
| SHA-1 | `BA7D8F6FD1528E9003CFB62758D9BDB9C4FC134C` |
| MD5 | `81BCC362E938D7E19B1F65FD076AA98E` |

### 3.2 Quick hash recheck command

```powershell
Get-Item .\X58AUD7.F9A | Select-Object FullName,Length,LastWriteTime
Get-FileHash .\X58AUD7.F9A -Algorithm SHA256
```

Expected SHA-256: `16E49E955AD65EAF2D2435099F5B264B8B3D4A9D5AAC3658FF3E255A90B85399`.

---

## 4. Reproducible analysis workflow

Run commands from the project root `D:\Projects\BIOS_UD7` with Python `3.13.15` and `tar.exe` (bsdtar) on `PATH`. The sequence is ordered because `verify_canonical.py` reads `extracted/lha/manifest.json` and extracted payloads.

```powershell
# 0. Verify original image identity
Get-FileHash .\X58AUD7.F9A -Algorithm SHA256

# 1. Re-extract all LHA slices into extracted/lha/ (recreates that directory only)
python analysis/extract_all.py

# 2. Regenerate canonical verification outputs
python analysis/verify_canonical.py > analysis/verify_canonical.txt
python analysis/verify_bootflow.py  > analysis/verify_bootflow.txt
python analysis/verify_acpi.py      > analysis/verify_acpi.txt

# 3. Regenerate supporting authoritative outputs as needed
python analysis/final_lha.py        > analysis/final_lha.txt
python analysis/rom_parse.py        > analysis/rom_parse.txt
python analysis/microcode_parse.py  > analysis/microcode_parse.txt
python analysis/bb_ucode_loader.py  > analysis/bb_ucode_loader.txt
python analysis/payload_scan.py     > analysis/payload_scan.txt
python analysis/sigscan.py          > analysis/sigscan.txt
python analysis/extbios_struct.py   > analysis/extbios_struct.txt
python analysis/extbios_ref_struct.py > analysis/extbios_ref_struct.txt
```

### 4.1 Expected sanity markers after rerun

| Output | Expected sanity markers |
|---|---|
| `extract_all.py` stdout | `valid lh5 modules: 22`; 24 extraction lines; indices 11 and 23 show `tar_rc 1` and `crc_ok False`; other modules show `tar_rc 0` and `crc_ok True` |
| `verify_canonical.txt` | `size 2097152 0x200000`; `sum_all_mod256 00`; `covered 2097152 image_len 2097152 reconciles True`; `lh5_count 22 lh0_count 2`; `crc_ok_count 22`; `chain_end 0x1e3fdf` |
| `verify_bootflow.txt` | reset vector `E9 EA FA` at `0x1FFFF0`; `*BS1` at `0x1EBE90` and `0x1FEDA1`; `*MRB*` at `0x1FFFF5`; `B8 AB` residue at `0x1EBFFE`–`0x1EBFFF` (only non-`FF` bytes in the checked `[0x1EBFF0,0x1EC010)` window); all 8 microcode `sum32_all=0x00000000 zero=True` |
| `verify_acpi.txt` | `module_len 23565`; valid tables `RSDT` `0x0000`, `FACP` `0x0044`, `FACS` `0x00B8`, `APIC` `0x00F8`, `HPET` `0x0224`, `MCFG` `0x025C`, `DSDT` `0x0298`; false hits listed separately; no valid `XSDT`/`SSDT`/`SRAT`/`DMAR`/`BGRT`/`TCPA`/`TPM2` |
| `final_lha.txt` | 24 module rows; exact `gap_before` values; gaps printed from `after 00` through `after 23`; `-lh0-` detail lines for offsets `0xBA340` and `0x1F4B30` |

### 4.2 Dependency and extraction caveats

- **[CONFIRMED]** `extract_all.py` expects `tar` to resolve to a bsdtar/libarchive build capable of extracting LHA (`-lh5-` and `-lh0-`). With Windows bsdtar `3.8.9`, modules `00`–`10` and `12`–`22` extract with `tar_rc 0`; modules `11 csimemrc.bin` and `23 crcinit.bin` return `tar_rc 1` with CRC/header warnings and still leave extracted files. The script computes extracted payload CRC-16 with `lzhlib.crc16` and compares it against the stored LHA CRC.
- **[CONFIRMED]** `extract_all.py` first extracts into `extracted/lha/payload/<NN>/<name>`, records that path in `manifest.json` as `out_file`, then renames the file to `extracted/lha/payload/<NN>_<name>`. Consequently:
  - The canonical payload files are `extracted/lha/payload/00_test.BIN`, `01_awardext.rom`, …, `23_crcinit.bin` (24 flat files).
  - Empty `payload/<NN>/` directories may remain.
  - `manifest.json` `out_file` values such as `payload/00/test.BIN` are **stale relative to the final tree**; use `out_file` only as an index label, not as a literal current path.
  - All other manifest fields (`header_off`, `data_off`, `packed`, `orig`, `lha_crc`, `out_len`, `out_crc16`, `crc_ok`, `sha256`) describe the canonical extracted flat payloads.
- **[CONFIRMED]** `manifest.json` records `tar_rc: 1` and `crc_ok: false` for `11 csimemrc.bin` and `23 crcinit.bin`; do not interpret `tar_rc 1` as an extraction-script crash or as permission to "repair" the `-lh0-` blocks.
- **[CONFIRMED]** `verify_bootflow.py` contains no `\P` Python string-escape warning after its docstring was corrected; a clean rerun produced `analysis/verify_bootflow.txt`.
- **[UNKNOWN]** Reproducing byte-identical disassembly on a different Capstone runtime may require matching runtime `5.0.7` (`cs_version` `(5,0,1280)`), not merely the `pip` metadata version `5.0.9`. The exact cause of the metadata/runtime mismatch in this environment is unknown.

---

## 5. Evidence-file precedence: authoritative vs superseded/quirky outputs

### 5.1 Authoritative Phase 1 outputs

| Output file | Generated by | Authority / purpose |
|---|---|---|
| `analysis/verify_canonical.txt` | `analysis/verify_canonical.py` | **Canonical** for image identity, checksums, 17 half-open `[start,end)` regions, raw marker scan, PE metadata, boot trailer, microcode chain summary |
| `analysis/verify_bootflow.txt` | `analysis/verify_bootflow.py` | **Canonical** for reset-vector/trampoline flow, marker offsets, `*BS1`/`*BBSS*` records, dword table, `B8 AB` residue, microcode dword-sum checks, cited top-64K strings |
| `analysis/verify_acpi.txt` | `analysis/verify_acpi.py` | **Canonical** ACPI table headers, lengths, checksums, entries, and false-signature-hit classification |
| `analysis/final_lha.txt` | `analysis/final_lha.py` | **Canonical** LHA header/gap audit, extraction CRC results, `-lh0-` anomaly details, trailing layout |
| `analysis/rom_parse.txt` | `analysis/rom_parse.py` | **Canonical** option-ROM `55 AA`/`PCIR` parse, `test.BIN` false `PCIR` context, `EXTBIOS` 16 KiB block hashes |
| `analysis/extbios_struct.txt`, `analysis/extbios_ref_struct.txt` | `extbios_struct.py`, `extbios_ref_struct.py` | `EXTBIOS.BIN` entropy/periodicity/structure and public-reference comparison |
| `analysis/bb_ucode_loader.txt` | `analysis/bb_ucode_loader.py` | Boot-block microcode loader disassembly at `F000:ED6E` |
| `analysis/microcode_parse.txt` | `analysis/microcode_parse.py` | Microcode chain entry metadata and headers |
| `analysis/payload_scan.txt`, `analysis/sigscan.txt` | `payload_scan.py`, `sigscan.py` | Extracted-payload and raw-image marker/string scans |
| `analysis/deep_modules.txt` | `deep_modules.py` | Selected embedded strings from key payloads |
| `analysis/report_table.txt` | `report_table.py` | Per-module offsets, sizes, CRC status, SHA-256 hashes |
| `extracted/lha/manifest.json` | `extract_all.py` | Per-module extraction metadata and canonical payload CRC-16/SHA-256 (but `out_file` paths are stale; see Section 4.2) |

### 5.2 Superseded, exploratory, or known-quirky outputs

| Output / script | Issue | Correct replacement / usage |
|---|---|---|
| `analysis/checksums.py`; `analysis/final_regions.txt` | Inconsistent/inclusive region bounds that can overlap or double-count; not canonical half-open coverage | Use `analysis/verify_canonical.py` / `analysis/verify_canonical.txt`; regions are 17 half-open ranges covering exactly 2,097,152 bytes |
| `analysis/acpi_parse.py`; `analysis/acpi_parse_out.txt` | Naive signature scanning reports false `APIC` hits at `0x0FC6`, `0x1260`, `0x388A`, `0x3910`; false `HPET` at `0x402F`; false `SLIC` at `0x3C22`/`0x3D2E`; duplicate `FACS` handling | Use `analysis/verify_acpi.py` / `analysis/verify_acpi.txt`; only validated tables there |
| `analysis/module_id.py`; `analysis/module_id.txt` | Misparsed class fields for some option ROM entries | Use `analysis/rom_parse.py` / `analysis/rom_parse.txt` |
| `analysis/bb_disasm3.py`; `analysis/bb_disasm3.txt` | Contains unreliable `F000:0000` block; file `0x1FF000` is all zero and is not executable code in this context. Also contains stale comments such as `file 202BE3` that do not match the verified mapping `F000:2BE3` → file `0x1F2BE3` | Use `analysis/verify_bootflow.txt` and `analysis/bb_ucode_loader.txt`; for `F000:xxxx`, top-64K file offset is `0x1F0000 + xxxx` |
| `analysis/bb_disasm1.py`, `bb_disasm2.py`, `bb_disasm4.py` | Exploratory disassembly attempts; superseded by verified bootflow/loader outputs | Use `verify_bootflow.txt` / `bb_ucode_loader.txt` |
| `analysis/final_lha.txt` field `crc_mz_slice` | Values `E69E`/`133D` reflect the `MZ` span inside the declared block, not the canonical extracted payload; the payload overruns the declared block by two bytes | Use `manifest.json` / `final_lha.txt` `outcrc` values for canonical extracted payloads: `csimemrc.bin` `0xEAE9` (stored `0xB297`), `crcinit.bin` `0x1D11` (stored `0x76CC`) |
| `extracted/lha/manifest.json` `out_file` | Paths point to pre-rename `payload/NN/name`; files now live at flat `payload/NN_name` | Use `extracted/lha/payload/NN_<name>` |
| `analysis/report_table.txt` | Valid summary table, but module metadata/header/gap details should be cross-checked against `final_lha.txt` and `verify_canonical.txt` | Use for quick per-module offsets/hashes; bump `final_lha.txt` for exact gaps/anomalies |

Exploratory scripts that were used to investigate the image but are not primary evidence generators include `extbios_art.py`, `extbios_blocks.py`, `extbios_detail.py`, `extbios_focus.py`, `extbios_head.py`, `extbios_ref_cmp.py`, `extbios_ref_detail.py`, `extbios_trydec.py`, `lh0_*.py`, `gaps.py`, `cut_test.py`, `cmp_region_test.py`, `entropy_regions.py`, `region*_*.py`, `test_lhafile*.py`, `test_lzhlib*.py`, and `mk_test_lha*.py`. Results cited in the Phase 1 reports come from the authoritative outputs listed in Section 5.1; exploratory outputs were not used to override confirmed findings.

---

## 6. Script inventory (70 Python files)

**[CONFIRMED]** `analysis/` contains 70 `.py` files as of 2026-12-25. No `requirements.txt`, lockfile, or project virtual environment was present; the environment record is Section 2.

| Group | Scripts |
|---|---|
| Canonical verification | `verify_canonical.py`, `verify_bootflow.py`, `verify_acpi.py` |
| Extraction, LHA, manifest | `extract_all.py`, `final_lha.py`, `report_table.py`, `final_regions.py`, `parse_lha_headers.py`, `scan_lha.py`, `gaps.py`, `hdr_dump.py`, `lh0_check.py`, `lh0_crc.py`, `lh0_detail.py`, `lh0_idx.py`, `manifest_check.py`, `mk_test_lha.py`, `mk_test_lha2.py`, `test_lhafile.py`, `test_lhafile2.py`, `test_lzhlib.py`, `test_lzhlib2.py` |
| Region, entropy, checksum, strings | `regions.py`, `minor_regions.py`, `dump_regions.py`, `entropy_regions.py`, `region_strings.py`, `region_strings2.py`, `region1d_profile.py`, `region1d_detail.py`, `strings_scan.py`, `version_strings.py`, `key_areas.py`, `key2.py`, `sigscan.py`, `checksums.py`, `cut_test.py`, `cmp_region_test.py` |
| Modules, payloads, option ROMs, PE | `payload_scan.py`, `payload_summary.py`, `payload_deep.py`, `deep_modules.py`, `pe_meta.py`, `ppminit_head.py`, `module_id.py`, `rom_parse.py`, `ctx_check.py`, `testbin_profile.py`, `testbin_str.py` |
| Boot block, reset flow, microcode | `bb_structs.py`, `bb_disasm1.py`, `bb_disasm2.py`, `bb_disasm3.py`, `bb_disasm4.py`, `bb_ucode_loader.py`, `microcode_parse.py` |
| ACPI | `acpi_parse.py`, `acpi_valid.py`, `verify_acpi.py` |
| EXTBIOS and EFI strings | `extbios_art.py`, `extbios_blocks.py`, `extbios_detail.py`, `extbios_focus.py`, `extbios_head.py`, `extbios_ref_cmp.py`, `extbios_ref_detail.py`, `extbios_ref_struct.py`, `extbios_struct.py`, `extbios_trydec.py`, `efi_strings.py`, `efi_strings2.py` |

Overlaps in the table reflect scripts that serve more than one purpose (for example, `verify_acpi.py` is canonical and appears under ACPI and canonical verification). The count of unique files is 70.

---

## 7. Known limitations of the tools and outputs

- **[CONFIRMED]** No dedicated UEFI parser (`UEFITool`), disassembler/decompiler framework (`Ghidra`, IDA, radare2), or `binwalk` was available; all parsing/disassembly was custom or Capstone-based. This is appropriate for the Award LHA/legacy BIOS image but limits decompiler-quality analysis of the PE helpers and boot-block code.
- **[CONFIRMED]** No decoder for `22 EXTBIOS.BIN` was identified. The high-entropy payload's encoding/compression/encryption, entry point, and runtime behavior remain unknown; the public reference copy is corrupted/mostly `0x7E` and cannot substitute for a decoder.
- **[CONFIRMED]** `lhafile 0.4.1` was not used for final extraction; `bsdtar` `3.8.9` plus `lzhlib` CRC-16 form the extraction/verification chain. Because the `-lh0-` blocks violate standard header/CRC expectations, standard tools legitimately warn or fail even though coherent PE32 files result.
- **[CONFIRMED]** The `extbios`/`lh0` and other exploratory scripts are environment-specific one-off analyses; they depend on local paths (`X58AUD7.F9A`, extracted files, and for the reference comparison an external temp file). Only the canonical scripts and extraction workflow in Section 4 are required to reproduce the report facts.
- **[UNKNOWN]** Cross-machine reproducibility has not been tested. In particular, behavior may vary with a different `tar.exe`/libarchive build, a different `lzhlib` binary, or a different effective Capstone runtime. For any future rebuild, record the actual runtime versions and avoid assuming `pip` metadata equals the imported library version.

---

## 8. Safety, dependency, and reproducibility recommendations

1. **Keep the original read-only.** Before and after any rerun, verify `X58AUD7.F9A` SHA-256 equals `16E49E955AD65EAF2D2435099F5B264B8B3D4A9D5AAC3658FF3E255A90B85399`; never use the project directory as a flash source.
2. **Pin and record the environment for any future analysis.** A future phase should create an isolated virtual environment or container and record exact runtime versions (especially `capstone.__version__`, `cs_version()`, `lzhlib` file hash, and bsdtar version) rather than relying on global packages.
3. **Do not repair or normalize anomalies during extraction.** Preserve the two `-lh0-` headers/blocks, `-lh0-` CRC mismatches, 3-byte gaps, `1F 80 00 FF`, `B8 AB`, the dword table, the zero region, and ACPI zero entries. They are findings, not extraction bugs to fix.
4. **Do not treat exploratory outputs as authoritative.** Use the precedence table in Section 5; regenerate canonical outputs with the commands in Section 4 if any doubt exists.
5. **No flashing or firmware modification.** None of the tools or scripts in this report authorize hardware writing, image patching, or flashing. Any future experimental image must be kept separate from `X58AUD7.F9A` and requires explicit Phase 1 review/authorization.

---

## Confirmed findings

1. Analysis environment: Python `3.13.15` at `C:\Users\nemo\AppData\Local\Programs\Python\Python313\python.exe`; Windows `Windows-11-10.0.26300-SP0`; PowerShell `7.7.0`; bsdtar/libarchive `3.8.9`; NanaZip 7z `7.0` version `2610.2` x64; Git `2.55.0.windows.5`.
2. Capstone is inconsistent: `pip` metadata `5.0.9`, imported `capstone.__version__` `5.0.7`, `cs_version()` `(5, 0, 1280)`.
3. `numpy 2.5.5` is installed but not imported by any `analysis/*.py`; `lhafile 0.4.1` has no `__version__` and was not used for final extraction; `lzhlib` is a native `.pyd` with no version attributes and SHA-256 `BCC148FFD93F67CB0D9D2BCAC8E02161D04E322931FBE153D408E96A90211C35`.
4. `analysis/` contains 70 Python scripts and no separate `requirements.txt`/lockfile was present.
5. `extract_all.py` extracts 24 LHA slices using `tar.exe`; bsdtar returns exit code `1` for `-lh0-` modules `csimemrc.bin` and `crcinit.bin` while still writing coherent payloads; 22 modules extract with exit code `0` and valid CRC-16.
6. `manifest.json` `out_file` paths are stale because files were renamed to flat `extracted/lha/payload/NN_<name>` after manifest path capture; canonical payloads are the 24 flat files.
7. Known superseded outputs include `checksums.py`/`final_regions.txt` (inconsistent/inclusive bounds), `acpi_parse_out.txt` (false signature hits), `module_id.txt` (misparsed classes), `bb_disasm3.txt` (unreliable `F000:0000` block and stale file-offset comments), and `final_lha.txt` `crc_mz_slice` values for `-lh0-` payloads.
8. `Ghidra`, `Binwalk`, `UEFITool`, `IDA`, `radare2`, `CBROM`, `UMOD`, and related tools were not found via `Get-Command` and were not used.
9. No firmware was modified, generated, or flashed; no flashing utility was executed; original SHA-256 remains `16E49E955AD65EAF2D2435099F5B264B8B3D4A9D5AAC3658FF3E255A90B85399`.

## Reasonable hypotheses

1. The capstone metadata/runtime version mismatch is due to how the package was installed or updated in the user-global Python environment; disassembly output should be tied to the loaded runtime version `5.0.7`.
2. The `-lh0-` header/CRC failures and bsdtar exit code `1` are consequences of the documented non-standard `-lh0-` block construction (invalid header checksum, 11/12-byte prefixes, stored CRC mismatch, two-byte overrun), not necessarily a bsdtar extraction defect.
3. `lhafile`'s `BadLhafile` errors are likely related to the same `-lh0-` anomalies and/or format variations in this Award LHA stream, but this was not proven.
4. Reproducing analysis on another machine will require an equivalent libarchive/bsdtar build with LHA support and the same `lzhlib` native module for CRC-16; a generic `tar` or pure-Python alternative may behave differently.

## Unknowns requiring further investigation

1. Provenance, build configuration, and version of the installed `lzhlib.cp313-win_amd64.pyd` binary.
2. Exact cause of `lhafile` `BadLhafile` failures and whether a different LHA implementation would handle the `-lh0-` anomalies identically.
3. Whether Capstone runtime `5.0.7` versus another runtime changes any disassembly output relevant to boot-block interpretation; a byte-for-byte cross-version comparison was not performed.
4. Whether dedicated tools (Ghidra/Binwalk/UEFITool) could add material evidence for `EXTBIOS.BIN` if later installed and authorized; none were available in this environment.
5. Cross-machine reproducibility of bsdtar extraction, manifest generation, and canonical verification outputs; not yet tested in a second environment.
6. Whether Phase 1 reports should be regenerated with a pinned virtual environment before any future firmware-modification phase; not yet decided.

---

## Evidence artifacts and reproducibility references

| Artifact | Purpose |
|---|---|
| `reports/BIOS_ANALYSIS.md` | Phase 1 primary analysis report and external-source context |
| `reports/FIRMWARE_STRUCTURE.md` | Canonical image layout, modules, boot flow, anomalies |
| `reports/UEFI_FEASIBILITY.md`, `reports/HARDWARE_COMPATIBILITY.md`, `reports/SECURITY_AND_RECOVERY.md` | Feasibility, compatibility, and security/recovery reports |
| `analysis/verify_canonical.py`, `.txt` | Canonical identity/checksum/region/PE/microcode verification |
| `analysis/verify_bootflow.py`, `.txt` | Reset flow, markers, dword table, `B8 AB`, microcode checks |
| `analysis/verify_acpi.py`, `.txt` | Canonical ACPI verification |
| `analysis/extract_all.py`, `extracted/lha/manifest.json` | Reproducible extraction workflow and payload metadata |
| `analysis/final_lha.py`, `final_lha.txt` | LHA header/gap/anomaly audit |
| `analysis/rom_parse.py`, `rom_parse.txt` | Option-ROM `PCIR` parse and `EXTBIOS` block hashes |
