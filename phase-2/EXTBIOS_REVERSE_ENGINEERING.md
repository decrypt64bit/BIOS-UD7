# EXTBIOS.BIN Reverse Engineering Report — Phase 2A

**Target:** `D:\Projects\BIOS_UD7\extracted\lha\payload\22_EXTBIOS.BIN`  
**Canonical BIOS:** `D:\Projects\BIOS_UD7\X58AUD7.F9A` (Gigabyte GA-X58A-UD7 Rev 1.0, Award BIOS F9A)  
**Date:** 2026-12-25  
**Scope:** Phase 2A read-only static analysis. No firmware modification, no decoded-binary or flashable-image generation, no flashing, no hardware testing, and no commit/push were performed.

**Evidence conventions used in this report:**

- **[CONFIRMED]** Directly observed in the canonical files or reproduced from them by the Phase 2A scripts.
- **[HYPOTHESIS]** Supported by multiple constraints but not directly observed, or not proven from the available image.
- **[UNKNOWN]** Not established by Phase 2A; requires further static tracing, source comparison, or later authorized testing.
- File offsets such as `0x1330` are offsets in the named file. `z` means the 471,040-byte decoded output of the reversible transform in Section 4. Physical addresses such as `0x22000` are hypotheses unless stated otherwise.

**Reproducible evidence map:**

| Script (under `phase-2/scripts/`) | Evidence artifact (under `phase-2/artifacts/`) | Primary content |
|---|---|---|
| `verify_inputs.py` | `integrity_check.json` | Input hashes, path discrepancies, LHA entry 22, external-reference comparison |
| `analyze_format.py` | `format_analysis.json` | Entropy, transform, decoded `z`, chunk chain, periodic region, page table, layout hypothesis |
| `parse_components.py` | `components_analysis.json` | PE parsing, relocations, strings, FV/FFS and nested PE parsing |
| `analyze_code.py` | `code_analysis.json`, `stub_disassembly.txt` | Wrapper/stub disassembly, descriptor reads, call graph, DxeIpl-like handoff |
| `scan_award_evidence.py` | `award_evidence_scan.json` | Award signature scan, EFI-related modules, `0x73000` investigation |
| `compare_variants.py` | `variant_comparison.json` | Optional F8/F9d/reference comparisons and FV module diff |

The canonical parsers and Tiano decompressor in `phase-2/scripts/extbios_lib.py` are pure Python standard library. Capstone 5.0.7 is used only for disassembly evidence; Python 3.13.15 was used for all scripts. External sources and comparison samples are contextual only and are not treated as canonical inputs.

## 1. Executive summary

**[CONFIRMED]** `EXTBIOS.BIN` is not a raw PE image, a raw FV image, or a directly executable binary. It is a 471,040-byte obfuscated firmware container. A reversible two-layer per-dword transform (a 128-byte XOR/rotate keystream, not cryptographic encryption) produces `z`, a 471,040-byte decoded image. `z` contains x86-64 code and data arranged as a partial DUET/EfiLdr-style boot-and-DXE image: an EfiLoader-style wrapper and Tiano decompressor, three 8-byte-header Tiano compressed records, a 156,888-byte zero gap, and a valid six-page x86-64 page table. The three records decompress to an EDK2 DxeIpl-like PE32+ image, an EDK2 DxeCore PE32+ image, and a 1 MiB FFS2 DXE firmware volume containing 45 CRC32-valid AMD64 DXE modules. Components are real UEFI PI/EDK2 DXE code and data, not string artifacts.

**[CONFIRMED]** The decoded `z` starts in the middle of an earlier function and the wrapper calls five external targets at negative offsets relative to `z` (physical `0x22560`–`0x22b68` under the layout hypothesis). It also reads absolute low-memory EFILDR descriptor fields at `0x22054/58`, `0x22094/98`, and `0x220d4/d8` whose table is absent from the file. Therefore `z` is not a standalone complete executable; it is consistent with the suffix of a larger combined boot image loaded at physical `0x20000`, with a missing `0x3000`-byte prefix.

**[CONFIRMED]** No direct code path, call, jump, or data reference in the raw BIOS boot block or extracted Award payloads was found that names `EXTBIOS.BIN`, supplies the missing prefix, or hands control to this code. EFI-related setup strings and GPT/EFI boot-path code exist in other Award modules, but no evidence in the available image connects those paths to module 22 specifically. Public Gigabyte Hybrid EFI descriptions are consistent with this feature set, and adjacent F8/F9d samples show the same architecture; this supports a Hybrid-EFI attribution hypothesis, not a proven claim.

### Direct answers to the six required questions

1. **Is `EXTBIOS.BIN` executable code, compressed data, encrypted data, a firmware container, or something else?**  
   **[CONFIRMED]** It is an **obfuscated composite firmware container**. The raw file is not directly executable and is not encrypted; its outer layer is a reversible per-dword XOR/rotate transform producing 471,040 bytes of `z`. Inside `z` are x86-64 executable code (wrapper, decompressor, DxeIpl-like PE, DxeCore PE), Tiano-compressed records, an FFS2 DXE firmware volume, a zero-filled gap, and a page table. The raw file itself contains no valid MZ/PE or `_FVH` image before decoding. The decoded code is real and executable in form, but `z` is not a complete standalone executable because the entry/prologue, loader head, and EFILDR descriptor table are missing.

2. **Is there evidence that the Award BIOS actually loads or executes it?**  
   **[UNKNOWN / NOT PROVEN]** The module is physically embedded in the BIOS as LHA entry 22 and the BIOS contains EFI-related setup and boot-path logic, but no direct Award-side loader reference, module-index reference, decompression call, or handoff into `EXTBIOS.BIN` was found in the available image. The only raw-BIOS occurrence of `EXTBIOS.BIN` is the LHA header name field at `0x143cca`. The `0x73000` and `0x89124000` values that initially looked promising in the Award code are unrelated chipset-MMIO/code immediates. Award-side loading and execution remain unproven.

3. **Is there evidence that it implements part of UEFI?**  
   **[CONFIRMED at component level]** Yes. The decoded payload contains a DxeIpl-like PE with HOB/NV-storage setup and a DxeCore handoff transition (`CR3`, stack switch, jump to DxeCore entry), a full EDK2 DxeCore PE with boot/runtime service strings, and a valid 1 MiB FFS2 DXE firmware volume with 45 AMD64 DXE driver modules, valid FV checksum, and 45/45 valid CRC32-guided sections. This is a genuine UEFI PI/EDK2 DXE implementation. It is not proven bootable or functionally successful on the target hardware; no hardware test was performed.

4. **Is there evidence that it is the basis of Gigabyte Hybrid EFI?**  
   **[HYPOTHESIS, strongly supported by context; not proven]** The decoded architecture matches the documented concept of a legacy Award BIOS augmented with a TianoCore/DUET-style EFI/DXE environment for GPT/3TB+ boot, and the BIOS contains matching setup help text about EFI CD boot and >2.2 TB HDD support. The code is also structurally close to Clover/OpenCore legacy DUET lineage. However, no `Hybrid` marker exists in the raw BIOS or extracted payloads, no direct Award-to-EXTBIOS handoff is proven, and exact source/version provenance of this Gigabyte build is not established. It is more accurate to say `EXTBIOS.BIN` is a **candidate Hybrid-EFI implementation component** than to declare it the proven basis.

5. **Can the implementation potentially be extended while preserving the Award BIOS?**  
   **[HYPOTHESIS / conditionally plausible]** Architecturally, the decoded payload keeps the Award legacy path separate from a modular EFI chain; extending or replacing the EFI-side DxeIpl/DxeCore/DXE FV is conceptually possible without redesigning Award POST, but this is not demonstrated. It depends on first resolving the Award loader handoff and the missing `0x3000` prefix, understanding runtime memory use and the page-table requirement, and fitting any replacement within the 2 MiB BIOS image and its compression/LHA/checksum constraints. The decoded zero gap and FV trailing `0xFF` space are not established as usable free space. No modification or flashing is authorized.

6. **What is the single most valuable next step?**  
   **Recover and verify the missing `0x3000`-byte prefix and the Award-side loader/handoff that supplies it.** The prefix contains the boot loader, EFILDR header/descriptors, and the head of `EfiLoaderRebased.efi`; locating it (in another BIOS region/module, in a matching full image, or in runtime placement) and tracing Award's module-22 load path is the gating step for proving execution and for any later extension work.

## 2. Input-file integrity verification

**[CONFIRMED]** Inputs were verified by `phase-2/scripts/verify_inputs.py`; results are in `phase-2/artifacts/integrity_check.json`.

| Input | Path | Size | SHA-256 |
|---|---|---:|---|
| Canonical BIOS | `D:\Projects\BIOS_UD7\X58AUD7.F9A` | 2,097,152 | `16E49E955AD65EAF2D2435099F5B264B8B3D4A9D5AAC3658FF3E255A90B85399` |
| Canonical module 22 | `D:\Projects\BIOS_UD7\extracted\lha\payload\22_EXTBIOS.BIN` | 471,040 | `AD939FE3E564B32EBB53812CF9317C56C5F8D99A870EA1D87134D9F43FD09ECC` |
| LHA slice | `D:\Projects\BIOS_UD7\extracted\lha\slices\22_EXTBIOS.BIN.lha` | 724,604 | `C311E85D18366C406AA0762DFB927117CA8C509F3B2BB3E599196545F496B143` |
| Phase 1 manifest (unmodified) | `D:\Projects\BIOS_UD7\extracted\lha\manifest.json` | 13,904 | `0AF8BCE31500D410A2774852478BAFD0E141D1CEAB1FBC112AE6CCD931D50656` |

Additional hashes recorded for the canonical BIOS: MD5 `81BCC362E938D7E19B1F65FD076AA98E`, SHA-1 `BA7D8F6FD1528E9003CFB62758D9BDB9C4FC134C`. For module 22: MD5 `3D3A4C8A9560F70A5987219A481BDB1F`, SHA-1 `56DE66684F26C80F23769A62A4A94F017C1564A7`. The canonical BIOS is 2 MiB (`0x200000`) and begins with sixteen `0xFF` bytes; module 22 is exactly `0x73000` bytes.

### Path and manifest discrepancy

- The prompt originally referred to `original/X58AUD7.F9A`; that path does not exist in this workspace. The verified original is at the project root: `X58AUD7.F9A`.
- `extracted/lha/manifest.json` entry 22 names the module `EXTBIOS.BIN`, records `header_off=0x143cb4`, `header_size=36`, `data_off=0x143cd8`, packed size `295204`, original size `471040`, LHA CRC `0xd3f1`, `crc_ok=true`, and `sha256=ad939fe3...`.
- The manifest's `out_file` is `payload/22/EXTBIOS.BIN`, which is stale and does not exist. The canonical extracted file is `extracted/lha/payload/22_EXTBIOS.BIN`, and its size and SHA-256 match the manifest's recorded values. The stale manifest entry was preserved and **not edited**. The Phase 1 manifest hash above confirms it remains unchanged.

### LHA container details

**[CONFIRMED]** `award_evidence_scan.json` independently inspected the LHA Level-1 header at `0x143cb4` in the canonical BIOS. Its bytes begin `24 d1 2d 6c 68 35 2d ...`: method `-lh5-`, packed size `295204` (`0x48124`), original size `471040` (`0x73000`) at header field offset `0x143cbf` (bytes `00 30 07 00`), name `EXTBIOS.BIN` at `0x143cca`, CRC16 bytes `f1 d3`. The extracted payload passes the manifest's CRC check (`out_crc16 = lha_crc = 0xd3f1`).

### External reference and variant samples (comparison only)

- **External reference** (`C:\Users\nemo\AppData\Local\Temp\EXTBIOS_ref_dropbox.bin`, SHA-256 `3A58451F7B209990207E9D28D2D0AFF9FC6AFBAC9104F2419870373977F49A0C`, size 471,040): shares the first **47,842 bytes (`0xBAE2`)** with the canonical file; first difference is at offset 47,842 (canonical `0xb4`, reference `0x51`); 397,264 bytes differ in the overlapping region. The 423,198 post-prefix bytes are dominated by `0x7E` (202,090) and `0x00` (123,654). It is not decodable with the canonical transform and is **not** used as a decoded baseline or canonical evidence. It is recorded only as a comparison sample with partial erasure.
- **F8 sample** (local comparison sample, not canonical): `EXTBIOS.BIN` is byte-identical to canonical F9A module 22 (`ad939fe3...`). Raw F8 BIOS SHA-256: `f6080a0f7388faa512bd6e33311b17de67d4c1df6bd5a06e499c8119b0e024a8`.
- **F9d sample** (comparison-only): `EXTBIOS.BIN` SHA-256 `d2f4325681564ae5222ff1a4fb82b5a86e1fd2d52a5f2b37b704d45112df7279`, same size 471,040, raw common prefix with canonical `0x1331`, 317,036 differing raw bytes; decoded `z` SHA-256 `b7d329fdf8344e5a27a46c72247859e2a0f4a4f0fe2b9d95b4bcaa129b8cee8b`, common decoded prefix `0x1330`, page table equal. Raw F9d BIOS SHA-256: `99540a79300002c830c6e19c2e4dbe4770e07ae2d0ab95d02c14c1de6e3e8bb6`.

No original artifact was modified during Phase 2A; all generated scripts and artifacts are under `phase-2/`.

## 3. Internal structure and format findings

### Raw file characteristics

**[CONFIRMED]** (`format_analysis.json`)

- File size: 471,040 bytes (`0x73000`); all 256 byte values occur; raw byte entropy is **7.222406 bits/byte**.
- Raw file does not start with `MZ` or `PE\0\0`, and contains no `_FVH` signature; neither raw EXTBIOS nor the raw BIOS contains `_FVH` or `EFIL` marker strings.
- Four incidental `MZ` byte pairs occur in raw EXTBIOS at `0x14037`, `0x168f1`, `0x2cee3`, and `0x3f488`; there is no `PE\0\0` at all (`PE00=0`). They are transformed-data coincidences, not PE headers.
- Raw entropy by the decoded layout regions:

| Raw range | Length | Entropy (bits/byte) |
|---|---:|---:|
| `[0x0, 0x1330)` | 4,912 | 7.418742 |
| `[0x1330, 0x46b28)` | 284,664 | 7.998912 |
| `[0x46b28, 0x6d000)` | 156,888 | 3.924793 |
| `[0x6d000, 0x73000)` | 24,576 | 5.145370 |

After the reversible transform of Section 4, the decoded image `z` has SHA-256 `f0fd3c89414314853d36a8b17c2ece4728e8855fae88f2e1c8b79a2d997ffe81` and length 471,040. Its decoded region entropies are 5.844480, 7.997165, 0.000000 (`-0.0` reported), and 2.029119 bits/byte respectively.

### Decoded `z` layout

**[CONFIRMED]** for file offsets and byte ranges (`format_analysis.json`, `code_analysis.json`, `components_analysis.json`). Ranges are half-open `[start, end)`.

| `z` range | Length | Content |
|---|---:|---|
| `[0x0, 0xd7)` | 215 | Tail of a function whose entry/prologue lies before `z+0`; ends with `ret` at `0xd6`; includes a direct call at `0x4b` to `z-0x700`. |
| `[0xd8, 0x499)` | 961 | EfiLoader-style wrapper code; 14 direct/indirect call sites; reads absolute EFILDR descriptor fields; prepares a handoff structure and calls the loaded DxeIpl entry; post-call infinite loop. |
| `[0x499, 0x4a0)` | 7 | `0xCC` (`int3`) padding. |
| `[0x4a0, 0xf50)` | 2,736 | Helper and Tiano decompressor code: CopyMem-like helper, shift/multiply/divide helpers, ZeroMem-like helper, bit-buffer fill, Huffman table construction, pre-tree/main-tree/block readers, `UefiDecompressGetInfo`, `UefiDecompress`, thunks, and memset-byte helper. |
| `[0xf50, 0x1060)` | 272 | Unwind/pdata-style data; 234 nonzero bytes; not executed in normal flow. |
| `[0x1060, 0x1330)` | 720 | Zero-initialized runtime data/BSS region; all bytes zero. |
| `[0x1330, 0x4881)` | 13,649 | Tiano record 0: 8-byte header at `0x1330`, packed stream to `0x4880`. Decompresses to the DxeIpl-like PE image. |
| `[0x4881, 0xbae3)` | 29,282 | Tiano record 1: 8-byte header at `0x4881`, packed stream. Decompresses to the DxeCore PE image. |
| `[0xbae3, 0x46b28)` | 241,733 | Tiano record 2: 8-byte header at `0xbae3`, packed stream. Decompresses to the 1 MiB DXE FFS FV. |
| `[0x46b28, 0x6d000)` | 156,888 | Decoded all-zero gap. |
| `[0x6d000, 0x73000)` | 24,576 | Valid x86-64 page table (six 4 KiB pages). |

**[CONFIRMED]** The three-record Tiano chain starts at `0x1330` and ends exactly at `0x46b28` (`chain_end_matches=true`). Each record consists of a little-endian 8-byte header (packed length field then original/uncompressed length field) followed by the packed stream. The decompressor's GetInfo helper reads the original size from `src[4..7]`, and the wrapper calls GetInfo/Decompress for each descriptor.

Record sizes and decompressed hashes:

| Record | Header offset | Packed length | Uncompressed length | Record end | Packed SHA-256 | Decompressed SHA-256 |
|---|---:|---:|---:|---:|---|---|
| 0 | `0x1330` | 13,641 (`0x3549`) | 31,840 (`0x7c60`) | `0x4881` | `6b9f891c...` | `f2bc769642c78253820a4033f6f855e73514569e6f08c6b8ac6de87ce962902b` |
| 1 | `0x4881` | 29,274 (`0x725a`) | 65,632 (`0x10060`) | `0xbae3` | `b9f2f8ce...` | `88c99c23631d24d9b79fe029597bd17b3b16aa0308b760d23eab5e497be54246` |
| 2 | `0xbae3` | 241,725 (`0x3b03d`) | 1,048,576 (`0x100000`) | `0x46b28` | `df5f0907...` | `92e169295efdacd7fe33a7cba29e441c4e9a1bf4d0ffbdb6ab166716337f8678` |

### Page table

**[CONFIRMED]** The region `[0x6d000, 0x73000)` is a valid four-level x86-64 page table (`format_analysis.json`, `page_table_physical_consistency`):

- PML4 at `z+0x6d000` has one nonzero entry: index 0 = `0x91003`.
- PDPT at `z+0x6e000` (physical `0x91000` under the layout hypothesis) has entries 0–3 = `0x92003`, `0x93003`, `0x94003`, `0x95003`.
- Four PD pages at `z+0x6f000` through `z+0x72000` (physical `0x92000`–`0x95000`) contain 2,048 PDEs. Every PDE is present, writable, and uses a 2 MiB page (`0x83` flags for the first, then `0x200083`, `0x400083`, …, up to `0xffe00083`), identity-mapping physical `0x00000000`–`0xFFFFFFFF` (4 GiB).
- The PML4/PDPT/PD self-consistency check passes: the physical addresses encoded in the table match where the table itself would sit under the layout hypothesis (`PML4=0x90000`, `PDPT=0x91000`, PD pages `0x92000..0x95000`).

### Layout hypothesis (missing prefix and descriptors)

**[HYPOTHESIS — corroborated by multiple constraints, not directly observed]** The decoded `z` is the suffix of a combined boot + EFILDR image loaded at physical `0x20000` (`format_analysis.json`, `layout_hypothesis`; `code_analysis.json`, `stub`).

| Hypothesized physical range | Length | Component |
|---|---:|---|
| `0x20000..0x21fff` | `0x2000` | Legacy boot-sector / Start64H+efi64 loader code |
| `0x22000..0x2210f` | `0x110` | EFILDR header + four 64-byte EFILDR_IMAGE descriptors |
| `0x22110..0x22fff` | `0xef0` | Head of `EfiLoaderRebased.efi` PE image (absent from `z`) |
| `0x23000..0x95fff` | `0x73000` | `z` as found in `EXTBIOS.BIN` (including its page table) |

Under this hypothesis the EFILDR header is at `0x22000`, the descriptor table is at `0x22010..0x22110`, and `z` starts at physical `0x23000`, i.e. at PE offset `0xef0` inside descriptor 0. This explains all three independent constraints: (a) the absolute descriptor field addresses read by the wrapper (`0x22054/58`, `0x22094/98`, `0x220d4/d8`), (b) the negative call targets in `z` that fall inside a missing EfiLoader PE head (`0x22110..0x22fff`), and (c) the page table's encoded physical addresses at `0x90000..0x95000`.

Inferred descriptor layout (not observed in the file):

| Index | Identity | Offset relative to `0x22000` | Length | Physical start..end | Corresponding `z` offset |
|---:|---|---:|---:|---|---|
| 0 | `EfiLoaderRebased.efi` PE32+ x86-64 loader | `0x110` | `0x2220` | `0x22110..0x24330` | `z` starts at PE offset `0xef0` |
| 1 | DxeIpl Tiano record (record 0) | `0x2330` | `0x3551` | `0x24330..0x27881` | `0x1330` |
| 2 | DxeCore Tiano record (record 1) | `0x5881` | `0x7262` | `0x27881..0x2eae3` | `0x4881` |
| 3 | BFV / DUETEFIMAINFV Tiano record (record 2) | `0xcae3` | `0x3b045` | `0x2eae3..0x69b28` | `0xbae3` |

Additional constraints and caveats:

- The descriptor lengths equal the complete record lengths (`packed_len + 8`), so descriptor 1's `0x3551` is exactly record 0's 13,649 bytes, descriptor 2's `0x7262` is exactly record 1's 29,282 bytes, and descriptor 3's `0x3b045` is exactly record 2's 241,733 bytes. The physical starts line up contiguously with the `z` offsets under the hypothesis.
- The actual EFILDR header `FileLength` field is **not observed** because the header is absent. The EfiLdrImage algorithm value would be `0x47b28` (`0x110 + 0x2220 + 0x3551 + 0x7262 + 0x3b045` relative to the header), but this is an inference, not a read value.
- The header-to-page-table-end span is `0x74000` (`0x90000 + 0x6000 - 0x22000`), and the combined span from load base `0x20000` is `0x76000`.
- The page table's physical location `0x90000` corresponds to offset `0x70000` from load base `0x20000`. This matches the fixed default Clover `GenPage` placement (`0x70000`). The OpenCore dynamic `build_duet.tool` formula `(EL_SIZE + 0x2000 + 0xFFF) & ~0xFFF` gives `0x4a000` offset and `0x6a000` physical, which does **not** match the observed page-table location. This is source-lineage evidence favoring a Clover/fixed-placement ancestor, not proof of exact source version.
- The missing `0x3000` bytes are not present in `EXTBIOS.BIN`. Its uncompressed length `0x73000` equals `z`'s length exactly; it does not include the prefix. How Award supplies or constructs the prefix is unknown.

## 4. Compression/encoding investigation

### Outer layer: reversible two-layer per-dword transform, not encryption

**[CONFIRMED]** (`format_analysis.json`, `obfuscation_layer`). For each 32-bit little-endian dword index `k`:

- Layer 1: `x_dword[k] = raw_dword[k] XOR ROTL32(0x89124000, k mod 32)`
- Layer 2: `z_dword[k] = ROTR32(x_dword[k], k mod 32)`
- Combined: `z_dword[k] = ROTR32(raw_dword[k], k mod 32) XOR 0x89124000`
- Equivalent form used for decoding: `z_dword[k] = ROTR32(raw_dword[k] XOR ROTL32(0x89124000, k mod 32), k mod 32)`

The two combined forms were verified equivalent for all 117,760 dwords of the 471,040-byte file. This is a deterministic, fully reversible obfuscation layer with a 128-byte period, not cryptography: there is no key schedule, no ciphertext expansion, and no secret; the constant and rotation schedule are directly observable. It is also not the compression layer—the actual compression is the Tiano Huffman/LZ77 layer inside `z`.

### Inner layer: Tiano/EDK2 `UefiDecompress`-style LZ77 + Huffman

**[CONFIRMED]** by decoder implementation in `phase-2/scripts/extbios_lib.py` and verification against all three records (`format_analysis.json`, `decoded_z.chunks`; `components_analysis.json`, `verification`):

- Bits are read MSB-first from the packed stream.
- Each block begins with a 16-bit remaining-output count, followed by the 19-symbol pre-tree code lengths, main-tree code lengths, and 31-symbol distance-table code lengths.
- Pre-tree lengths: 5-bit symbol count and 3-bit code lengths; escape symbol 7 followed by 2 bits encodes zero runs; index 3 uses the special 2-bit zero-run rule.
- Main-tree lengths (510 symbols: 256 literals + 254 length symbols): 9-bit count using pre-tree symbols for zero runs.
- Distance table: 31 symbols, 5-bit count.
- A main symbol `<256` is a literal byte; otherwise length = `symbol - 253`.
- Distance decoding: read `dcode`; `pos = dcode` if `dcode <= 1`, else `(1 << (dcode - 1)) + read(dcode - 1)`; copy from `output_position - pos - 1`.
- The three packed streams contain 2, 3, and 24 blocks respectively. The compressed-bit cursor finished at byte 13,640 of 13,641, byte 29,273 of 29,274, and byte 241,724 of 241,725 (one trailing byte per record). Decompressed lengths and SHA-256 match for all three outputs; no unused or malformed blocks were encountered.

**[CONFIRMED]** The outer obfuscation explains why raw EXTBIOS has no file signatures: the PE, FV, and code signatures only appear after both the reversible transform and Tiano decompression. The decoded zero gap `[0x46b28, 0x6d000)` is all zero (Section 6), while the page table at `[0x6d000, 0x73000)` is uncompressed data in `z`.

## 5. Executable-code identification

### Summary of executable content

**[CONFIRMED]** The decoded `z` contains genuine x86-64 machine code and PE32+ AMD64 images, not merely embedded strings or compressed blobs:

- A wrapper and a Tiano decompression implementation occupy `z[0x0, 0x1330)`.
- Record 0 decompresses to a 31,840-byte PE32+ AMD64 DxeIpl-like image (entry RVA `0x3e20`).
- Record 1 decompresses to a 65,632-byte PE32+ AMD64 EDK2 DxeCore image (entry RVA `0x19c8`).
- Record 2 decompresses to a 1 MiB FFS2 firmware volume containing 45 modules, all with AMD64 PE32+ images.
- `z` itself is **not** a complete standalone executable: it begins mid-function at offset 0, has unresolved negative call targets into the missing EfiLoader PE head, and expects an EFILDR header/descriptor table in low memory that is absent from the file. It is best described as executable code plus data embedded in a partial combined loader image.

### Wrapper and decompressor (`z[0x0, 0x1330)`)

**[CONFIRMED]** (`code_analysis.json`, `stub`; full disassembly in `stub_disassembly.txt`).

- `z[0x0, 0xd7)` is the tail of a function whose entry is before `z+0`; it contains a direct call at `0x4b` with relative target `-0x700` (`0xfffffffffffff900`) and ends with `ret` at `0xd6`. Under the layout hypothesis this target is physical `0x22900`, inside the missing EfiLoader head.
- `z[0xd8, 0x499)` is the EfiLoader-style wrapper. It has a normal prologue (`push` registers, `sub rsp, 0xa48`) and a post-call infinite loop at `0x477..0x487`; the epilogue ending in `ret` at `0x498` is not reached in normal flow.
- The wrapper contains 14 call sites. Five of those direct call sites target four unique locations outside `z` in the missing prefix; two of the five (`0x2f7` and `0x3cb`) invoke the same external helper at `-0x498`. Including the entry-tail call at `0x4b`, there are six external direct call sites to five unique targets:

| Call site in `z` | Target relative to `z` | Target physical under layout hypothesis | Resolution |
|---:|---:|---:|---|
| `0x4b` (entry tail) | `-0x700` | `0x22900` | Missing EfiLoader PE head |
| `0xeb` | `-0x738` | `0x228c8` | Missing EfiLoader PE head |
| `0x106` | `-0x924` | `0x226dc` | Missing EfiLoader PE head |
| `0x1fd` | `-0xaa0` | `0x22560` | Missing EfiLoader PE head |
| `0x2f7` | `-0x498` | `0x22b68` | Missing EfiLoader PE head |
| `0x3cb` | `-0x498` | `0x22b68` | Missing EfiLoader PE head |

- Internal direct calls target `0xec4` (GetInfo-style thunk at `0x13c`, `0x269`, `0x33d`), `0xee0` (Decompress thunk at `0x1a7`, `0x2c4`, `0x398`), `0x520` (ZeroMem-like at `0x226`), and `0x4a0` (CopyMem-like at `0x239`). At `0x475` the wrapper calls `rdx`, loaded from `z+0x10f8` (the DxeIpl image context's entry point).
- The wrapper performs 12 absolute reads of descriptor fields: `[0x220d4]` at `0x10b` and `0x165`; `[0x220d8]` at `0x113` and `0x19a`; `[0x22054]` at `0x23e` and `0x28d`; `[0x22058]` at `0x246` and `0x2ba`; `[0x22094]` at `0x313` and `0x361`; `[0x22098]` at `0x31a` and `0x38e`. These are grouped as descriptor 3 (`0x220d4/d8`), descriptor 1 (`0x22054/58`), and descriptor 2 (`0x22094/98`), consistent with `EFILDR_IMAGE` entries at `0x22010 + index*64` with `Offset` at `+4` and `Length` at `+8` under the layout hypothesis. The descriptor table itself is not in `EXTBIOS.BIN`.
- The wrapper and decompressor layout is: `0x499..0x49f` `int3` padding; `0x4a0..0x4e2` CopyMem-like; `0x4e4..0x51f` shift/multiply/divide helpers; `0x520..0x53a` ZeroMem-like; `0x53c..0xf4f` Tiano bit-buffer/Huffman/decompression functions; `0xf50..0x105f` unwind/pdata-style data (234 nonzero bytes); `0x1060..0x132f` all-zero BSS/globals.
- Reconstructed instruction-level workflow (behavior from disassembly; names such as GenMemoryMap, PE loader, `EFILDRHANDOFF` are source-lineage-consistent interpretations, not proven symbol names):

| Stage | Sites | Observed behavior / interpretation |
|---:|---|---|
| 1 | `0xe8`, `0xeb` | Saves incoming `ecx` argument in `r8d` and calls external helper at `-0x738`. |
| 2 | `0x106` | Calls external helper with pointers to stack output count/size and a descriptor buffer; consistent with `GenMemoryMap`, target absent. |
| 3 | `0x10b..0x1fd` | Reads descriptor 3 (`0x220d4/d8`); calls GetInfo (`0xec4`) and Decompress (`0xee0`) to scratch buffer `0x600000`; computes page count; calls external helper at `-0xaa0`; ZeroMem/CopyMem into returned base. |
| 4 | `0x23e..0x2f7` | Reads descriptor 1 (`0x22054/58`); decompresses to `0x600000`; calls external PE-loader-style helper at `-0x498` with image context at `z+0x10d0`. |
| 5 | `0x313..0x3cb` | Reads descriptor 2 (`0x22094/98`); decompresses to `0x600000`; calls helper at `-0x498` with image context at `z+0x11b0`. |
| 6 | `0x3e7..0x475` | Loads DxeIpl entry from `z+0x10f8`; fills `z+0x1070..0x10b0` from stack/BFV/image contexts; passes `rcx = z+0x1070` and calls the DxeIpl entry via `rdx`. The 18 handoff/image-context references include fields at `z+0x1070`, `0x1078`, `0x1080`, `0x1088`, `0x1090`, `0x1098`, `0x10a0`, `0x10a8`, `0x10b0` and image contexts `0x10d0`, `0x11b0`. |
| 7 | `0x477..0x498` | Stores 1 at `[rsp+0xa90]` and loops forever on a nonzero test; epilogue is normally unreachable. |

### Chunk 0: DxeIpl-like PE32+ image

**[CONFIRMED PE facts and strings]** (`components_analysis.json`, `chunk0_dxe_ipl_like`; `code_analysis.json`, `chunk0_dxe_ipl_like`):

- File size 31,840 bytes (`0x7c60`), SHA-256 `f2bc769642c78253820a4033f6f855e73514569e6f08c6b8ac6de87ce962902b`; `e_lfanew=0xc8`; machine `0x8664` (AMD64); PE32+ (`0x020b`); subsystem 11; image base 0; entry RVA `0x3e20`; size of image `0x7c60`; 4 sections (`.text` at RVA `0x280`, unnamed section at `0x74a0`, `text` at `0x7660`, `.reloc` at `0x7840`); base relocation directory at RVA `0x7840`, size `0x410`; 507 `DIR64` type-10 relocations; no import or export directory.
- Entry `0x3e20` makes 14 direct calls to RVAs `0x44f0`, `0x4258`, `0x3fc0`, `0x42d8`, `0x41b4`, `0x4ad8`, `0x41ec`, `0x4474`, `0x4290`, `0x4930`, `0x458c`, `0x4534`, `0x3f28`, and `0x3f10`. The transition stub at `0x3f10` is exactly: `mov cr3, r9; sub rcx, 0x20; mov rsp, rcx; mov rcx, r8; push 0; jmp rdx`, followed by `jmp 0x3f22` (`eb fe`). The call at `0x3ee0` transfers to this stub after loading `r8` from RVA `0x1380`, `rdx` from `[rsi+0x40]` (handoff DxeCore entry field), `r9` from the value returned by `0x4ad8` (used as CR3), and `rcx` from the value returned by `0x41b4`. The post-transition path `0x3ee5..0x3ef3` is a dead loop, with the epilogue at `0x3ef5`.
- RVA `0x1380` initially holds qword `0x290` and has a type-10 `DIR64` relocation. After relocation it becomes `image_base + 0x290`, and bytes at RVA `0x290` begin with a HOB-template-like structure (`01 00 38 00 00 00 00 00 09 00 00 00 ...`). This supports the interpretation that the image passes a HOB/handoff pointer to DxeCore, but the exact structure definition is not proven from the image alone.
- UTF-16LE strings include `\Efivar.bin` at `0x7ac` and `0xa10`, and `<null string>` at `0x3be0`. ASCII strings include `Error: Size of Efivar.bin should be 16k!` at `0x33c0`, `PEI_ASSERT!: %a (%d): %a` at `0x3b69`, and `_FVH6` at `0x13c8` (the `_FVH` signature at `0x13c8` followed by adjacent byte `0x36`).
- The NV-storage FV template at `0x13a0` has a standard FV header shape: 16-byte zero vector, filesystem GUID `fff12b8d-7696-4c8b-a985-2747075b4f50`, length `0x10000`, `_FVH` signature, attributes `0x00000836`, header length `0x48`, stored checksum `0x0000`, block map entry 0 = 1 block of `0x10000`. However, bytes at template `+0x40` are `f8 03 08 01 00 00 00 00`—adjacent static data, not a confirmed zero block-map terminator—and the checksum field is zero. It is therefore a **template**, not a standalone valid FV image (`standalone_fv_header_valid=false`); runtime fix-up is inferred from behavior/source lineage, not directly observed.
- Code references VGA text-buffer addresses `0xb80a0` (`0x3f28`) and `0xb8000` (`0x3f97`), and absolute low-memory addresses `[0x19000]`/`[0x19004]` at `0x42e9`, `0x42ff`, `0x430c`, and `0x433a` (reads dword at `0x19000`, tests byte at `0x19004` against 2/0). This parallels OpenCore/Clover legacy DxeIpl `HobGeneration.c` `PrepareHobNvStorage` behavior around `NV_STORAGE_STATE` and its size-error flag; it is not a byte-for-byte source match.

### Chunk 1: EDK2 DxeCore PE32+ image

**[CONFIRMED]** (`components_analysis.json`, `chunk1_dxe_core`):

- File size 65,632 bytes (`0x10060`), SHA-256 `88c99c23631d24d9b79fe029597bd17b3b16aa0308b760d23eab5e497be54246`; `e_lfanew=0xc8`; machine `0x8664` (AMD64); PE32+ (`0x020b`); subsystem 11; image base 0; entry RVA `0x19c8`; size of image `0x10060`; 4 sections; base relocation RVA `0xff20`, size `0x140`; 151 `DIR64` type-10 relocations; no import/export directory.
- 969 ASCII and 9 UTF-16LE strings. UTF-16LE strings include `CoreDispatcher`, `CoreInitializeDispatcher`, `DxeMain`, `DriverBinding:Start`, `Load Failed`, `CoreLoadImage`, `LoadImage`, `StartImage`, and `SHELL`. ASCII strings include `BOOTSERV`, `DXE_SERV`, `RUNTSERV`, `IBI SYST`, and diagnostics `Exit Boot Services Returned with Success`, `Exit Boot Services Returned with Failure`, and `Exit Boot Services Invocation`. This is a full DXE core with boot-services and runtime-services identification strings.

### Chunk 2: 1 MiB FFS2 DXE firmware volume

**[CONFIRMED]** (`components_analysis.json`, `chunk2_dxe_ffs_fv`):

- Decompressed FV SHA-256 `92e169295efdacd7fe33a7cba29e441c4e9a1bf4d0ffbdb6ab166716337f8678`, length `0x100000` (1,048,576 bytes).
- FV header at offset 0: 16-byte zero vector, filesystem GUID `8c8ce578-8a3d-4f1c-9935-896185c32dd3`, `_FVH` signature, length `0x100000`, attributes `0x0003fe7f`, header length `0x48`, stored checksum `0x7720` (**valid**), extended header offset 0, reserved 0, revision 2, block map `32` blocks × `0x8000` = `0x100000` (matches FV length).
- 45 files from offset `0x48` to last-file-end `0xa1954` (`next_offset_after_files=0xa1958`). Trailing region `[0xa1958, 0x100000)` is 386,728 bytes (`0x5e6a8`) of all `0xFF`, SHA-256 `567457c1700c5d6153e3583b3c38755eff24374dd161d698eb1569a845b56418`. This is unused FV space in the container sense; it is **not** assumed usable for arbitrary modification.
- Section counts across the 45 files: 45 `GUID_DEFINED`, 23 `DXE_DEPEX`, 45 `PE32`, 45 `USER_INTERFACE`. All 45 nested PE images are AMD64. 45/45 CRC32-guided sections are valid (stored CRC equals calculated CRC).
- Module names in FV order: `Crc32SectionExtract`, `WatchDogTimer`, `Runtime`, `MonotonicCounter`, `EmuVariable`, `SecurityStub`, `Bds`, `StatusCode`, `CapsuleRuntime`, `ConPlatform`, `HiiDatabase`, `SetupBrowser`, `BootManager`, `PlatformDriOverride`, `PlatOverMngr`, `DataHub`, `DataHubGen`, `DevicePathDriver`, `CpuIo`, `Cpu`, `Timer`, `KbcReset`, `Metronome`, `RealTimeClock`, `Legacy8259`, `PcatPciRootBridge`, `PciBusNe`, `LegacyBiosThunk`, `BiosVideo`, `ConSplitter`, `GraphicsConsole`, `VgaClass`, `Terminal`, `IdeController`, `IdeBus`, `AhciBusi`, `IsaAcpi`, `IsaBus`, `LegacyFloppy`, `IsaSerial`, `Ps2Keyboard`, `DiskIo`, `English`, `Partition`, `Fat`.

## 6. Analysis of the 128-byte periodic region

**[CONFIRMED]** (`format_analysis.json`, `raw_periodicity`, `obfuscation_layer`; `code_analysis.json`).

- The raw region `raw[0x46b28, 0x6d000)` (length 156,888 bytes) is exactly 128-byte periodic. Its aligned repeat region `raw[0x46b80, 0x6d000)` is an exact repetition of the 128-byte pattern `P`.
- `P` is defined per dword: `P_dword[k] = ROTL32(0x89124000, k mod 32)` for `k = 0..31`. Its SHA-1 is `6b86b15cb3877f7817491497cb2498a0e326ab44`. It matches `raw[0x48000, 0x48080)`, `raw[0x46c00, 0x46c80)`, and `raw[0x6c000, 0x6c080)`.
- `P` occurs 1,294 times in raw EXTBIOS and has **zero** hits in the raw BIOS image. Probe points `0x46c00`, `0x48000`, `0x6c000` each match `P` and equal the following 128 bytes.
- All nine 16 KiB blocks covering `[0x48000, 0x6c000)` have identical SHA-1 `fc9cc0934870c8036a349adf0c6484295d5ae321`.
- This region is the raw encoding of decoded zero bytes: when `z` is zero, the combined transform reduces to `raw_dword[k] = ROTL32(0x89124000, k mod 32)`, so the raw bytes are a deterministic periodic keystream rather than a repeated program or a random encrypted block.
- After decoding, `z[0x46b28, 0x6d000)` is all zero (156,888 bytes), which accounts for the raw region's lower entropy (3.924793 vs 0.0 decoded). The region ends exactly where the page table begins at `0x6d000`.
- **Interpretation / caution:** The raw periodicity is fully explained as the obfuscation layer applied to zero-filled decoded space. It is **not** evidence of free space, nor is it an Award loader signature. Whether this 156,888-byte zero area is BSS, scratch, reserved, or usable at runtime is **[UNKNOWN]** and must not be assumed free. The raw `00 40 12 89` occurrences (2,595 hits) are mostly this keystream and are not Award code references.

## 7. Matching Gigabyte firmware research

### Public Hybrid EFI context (secondary sources only)

- Gigabyte's "GIGABYTE Hybrid EFI Technology" post (Gigabyte Tech Daily, 25 January 2011) states that P67/H67 motherboards ship with Hybrid EFI Technology and that Gigabyte had begun porting it to other chipsets, with the stated goal of making it available across shipping motherboards; the associated feature image is titled "DualBIOS 3TB+ HDD Support (Hybrid EFI Technology)". This establishes the public existence and positioning of Hybrid EFI as a BIOS-side technology for 3TB+ HDD support, not that the X58A-UD7 F9A image contains a particular binary.
- Rod Smith's "Gigabyte's Hybrid EFI" (2012) examines Gigabyte's Hybrid EFI, and Rod Smith's "A BIOS to UEFI Transformation" describes UEFI DUET as a way to run UEFI on top of a standard BIOS-based computer. These sources provide technical context for a DUET/TianoCore-lineage EFI layer coexisting with a legacy BIOS; they are explanatory context, not evidence about the specific bytes of `X58AUD7.F9A`.
- The local Win-RAID community thread consulted during Phase 1/2A is secondary community context only; no technical finding in this report depends on it.

### How the decoded evidence compares

**[CONFIRMED]** The firmware itself contains matching user-facing feature text in Award module `10__EN_CODE.BIN`: `EFI CD/DVD Boot Option`, `NON-EFI`, `EFI    `, and a 197-byte help string stating that the option chooses whether to boot a CD via the EFI interface such as a 64-bit Windows 7 installation CD, that EFI is essential to support >2.2 TB HDD, and that Non-EFI CD boot may be chosen if no >2.2 TB HDD is installed. This aligns with the public Hybrid EFI/3TB+ description, but those strings are in an Award setup module, not in `EXTBIOS.BIN` and not proof of which binary implements the option.

**[HYPOTHESIS]** The decoded structure matches a TianoCore/DUET-style "BIOS boots EFI loader" architecture:

- The wrapper/decompressor and EfiLoader-style image correspond to the `EfiLoaderRebased.efi` + EFILDR header/descriptor pattern used by DUET/Clover/OpenCore-style BIOS-to-UEFI loaders.
- The DxeIpl-like image prepares a HOB/handoff and transitions to a full EDK2 DxeCore, which then consumes a 1 MiB DXE FV containing `Bds`, `BootManager`, `SetupBrowser`, `Fat`, `Partition`, `BiosVideo`, `GraphicsConsole`, and related drivers.
- The page table placement matches Clover's fixed default `GenPage` offset `0x70000` from a `0x20000` load base, while the OpenCore dynamic `build_duet.tool` formula does not match (`0x4a000` offset vs observed `0x70000`). The DxeIpl-like image's `\Efivar.bin` 16 KiB check and `[0x19000]/[0x19004]` accesses parallel OpenCore/Clover legacy DxeIpl `HobGeneration.c` `PrepareHobNvStorage` behavior. These are strong structural/behavioral lineage indicators, **not** proof of exact source release or byte identity.

**[CONFIRMED comparison evidence]** Variant comparisons (`variant_comparison.json`) strengthen attribution without proving it:

- The F8 sample's `EXTBIOS.BIN` is byte-identical to canonical F9A module 22 (`ad939fe3...`).
- The F9d sample is not identical: raw common prefix `0x1331`, decoded `z` common prefix `0x1330`, page table equal; DxeIpl-like record 0 changes from 31,840 to 32,000 bytes, entry RVA `0x3e20` to `0x3e90`, size `0x7c60` to `0x7d00`, and adds two ASCII strings (`Please contact your vendor for the correct UEFI OS Loader Image. ` at `0x33c0` and `This is for Intel Platform only. ` at `0x3408`; the Efivar error string moves from `0x33c0` to `0x3430`). DxeCore record 1 is decompressed-identical (`88c99c23...`). The FV changes from 45 to 50 files: `AhciBusi` is replaced/renamed as `AhciBus`, and `Uhci`, `UsbBus`, `UsbKb`, `UsbMassStorage`, `Ehci` are added, while `PcatPciRootBridge`, `LegacyBiosThunk`, and `IdeBus` change and 41 common modules are unchanged. The F9d FV header/checksum remains valid, 50/50 CRC32 sections are valid, and trailing `0xFF` shrinks from 386,728 to 294,048 bytes.
- The F9d comparison shows the EFI payload is a maintained, module-evolving component across adjacent Gigabyte BIOS releases rather than inert padding. Slot reordering is consistent with a rename plus USB-module additions, but slot comparison alone does not prove derivation or release ordering.

### Attribution conclusion

Phase 1 reports remain unchanged and are not contradicted by this analysis; the public Hybrid EFI citations already recorded in `reports/UEFI_FEASIBILITY.md` were rechecked against the decoded evidence. The public Hybrid EFI context, the matching Award setup feature text, the genuine EDK2 DXE implementation, the TianoCore/DUET/Clover/OpenCore lineage indicators, and the F8/F9d evolution evidence together support the hypothesis that `EXTBIOS.BIN` is the Hybrid EFI implementation component embedded in this Award BIOS. They do **not** prove that attribution: no `Hybrid` marker appears in the raw BIOS or extracted payloads, the exact source tree/release is unidentified, the Award-side loader/handoff is unproven, and no hardware execution has been demonstrated.

## 8. Award loader investigation

### LHA catalog evidence in the raw BIOS

**[CONFIRMED]** (`award_evidence_scan.json`, `extbios_lha_catalog_reference`; `integrity_check.json`):

- The only raw-BIOS occurrence of the ASCII name `EXTBIOS.BIN` is the LHA Level-1 header name field at `0x143cca` (module 22 header at `0x143cb4`, data at `0x143cd8`, method `-lh5-`, packed `295204`, original `471040`, CRC `0xd3f1`).
- The raw-BIOS byte sequence `00 30 07 00` appears at `0x143cbf` as the LHA original-size field (`0x73000 = 471,040`), and at four top-boot-block instruction sites (`0x1f3481`, `0x1f35ec`, `0x1f3741`, `0x1f3d1e`) discussed below. Neither is a code reference to the module payload.
- No `EFILDR`, `DxeIpl`, `DxeCore`, `Hybrid`, `EFIL`, `_FVH`, `UEFI`, `EFI ` (with space), or `$DBF` strings occur in the raw BIOS. Raw BIOS has 16 `MZ` hits and two `PE\0\0` hits (`0xba430`, `0x1f4c20`), both in uncompressed legacy payload modules; Phase 1 identified only 32-bit legacy PE images in payloads 11, 17, and 23.

### Signature and module scan across the 24 extracted payloads

**[CONFIRMED]** Nonzero hits found by `scan_award_evidence.py` (`award_evidence_scan.json`, `signature_scan.extracted_payload_nonzero_hits`):

| Payload | Relevant hits |
|---|---|
| `04_ffgroup.bin` | `$DBF` at `0x492a`; EFI boot-path strings at `0x4956..0x49b0` |
| `10__EN_CODE.BIN` | `EFI ` at `0x310d`, `0x312c`, `0x3165`, `0x319c`, `0x31fd` |
| `11_csimemrc.bin` | `MZ` at `0x0` (and incidental later hits), `PE\0\0` at `0xc0` (legacy 32-bit PE per Phase 1) |
| `15_rtegrom.lom` | `MZ` at `0xc922` |
| `17_PPMINIT.ROM` | `PE\0\0` at `0xc0` (legacy 32-bit PE per Phase 1) |
| `18_SBF.BIN` | `$DBF` at `0x0`; `EFI ` at `0xd8d` and `0xf3b` |
| `22_EXTBIOS.BIN` | four incidental raw `MZ` pairs at `0x14037`, `0x168f1`, `0x2cee3`, `0x3f488`; no `PE00` |
| `23_crcinit.bin` | `MZ` at `0x0`, `PE\0\0` at `0xc0` (legacy 32-bit PE per Phase 1) |

No other extracted payload contains `EFILDR`, `DxeIpl`, `DxeCore`, `Hybrid`, `EFIL`, `_FVH`, `EXTBIOS`, or `UEFI`.

### EFI-related logic actually present in Award modules

**[CONFIRMED]** (`award_evidence_scan.json`, `award_payload_evidence`):

- **`10__EN_CODE.BIN`**: NUL-terminated setup strings at `0x310d` (`EFI CD/DVD Boot Option`, 22 bytes), `0x3124` (`NON-EFI`), `0x312c` (`EFI    `), and a 197-byte help text at `0x3144..0x3209` using `0x0b` separators: *"To choose whether to boot CD via EFI interface such as 64bit Window 7 installation CD. EFI is essential to support >2.2TB HDD. If there is no >2.2TB HDD installed, You may choose Non-EFI CD boot."* These establish an EFI CD boot setup option in the Award UI; they do not name `EXTBIOS.BIN` or identify the implementing binary.
- **`04_ffgroup.bin`**: routine `0x4911..0x493d` checks `dword ptr [si] == 0x46424424` (`"$DBF"`) at `0x4927` and `word ptr [si+4] >= AX` at `0x4930`, returning CF clear on match or CF set otherwise. `$DBF` bytes occur at `0x492a`. Following strings at `0x4956..0x49b0`: `BOOT\BOOT*`, `MICROS*\BOOT\BOOTMGFW`, `MICROS*\WINNT50\IA64LDR`, `REDHAT\ELILO`, `SUSE\ELILO`, `HPUX\HPUX`. This is EFI boot-path/partition-related logic, but no reference to `EXTBIOS.BIN` or its components was found.
- **`18_SBF.BIN`**: payload begins with `$DBF` tag bytes (`24 44 42 46 23 02 50 00`) at offset 0. Code at `0xd8a`/`0xd93` compares `[di]` with `0x20494645` (`"EFI "`) and `[di+4]` with `0x54524150` (`"PART"`)—the 8-byte GPT header signature `"EFI PART"`—and code at `0xe87` checks `eax == 0x49464500` after `shl eax,8` (low three bytes `"EFI"`), while `0xf39` compares against `0x20494645` (`"EFI "`). This proves GPT/EFI partition/name scanning exists in Award firmware, but again does not connect to `EXTBIOS.BIN`.

### Investigation of the `0x73000` value in the top boot block

**[CONFIRMED]** (`award_evidence_scan.json`, `boot_block_0x73000_investigation`):

- Raw BIOS offsets `0x1F0000..0x1FFFFF` are the 64 KiB architectural reset segment `F000:0000..FFFF` executed in 16-bit real mode. At the reset vector `0x1ffff0`, bytes `e9 ea fa` are a 16-bit near jump to IP `0xFADD` (raw offset `0x1ffadd`), confirming 64 KiB IP-wrap semantics. Capstone's linear relative-call target one 64 KiB below is corrected by `+0x10000` when it falls below `0x1F0000`.
- Three instructions load `0x73000` into `EDI`: `0x1f347f`, `0x1f35ea`, and `0x1f373f` (`66 bf 00 30 07 00`). Each calls `0x1f2afc` (adds a PCI-config-derived base to `EDI`), then sets `AX` to `0x338` (first site) or `0x390` (second and third sites), calls `0x1f31b1` (`and edi, 0xfffff000; or di, ax`), and performs a 32-bit read-modify-write at `ES:[EDI]`. The paired `0x72000` sites follow the same pattern.
- Helper `0x1f2afc` calls `0x1f2ae5`, which sets `CX=0x150`, calls the PCI-config helper at **`0x1ff71c`** (Capstone's linear target `0x1ef71c` wraps via 16-bit IP to `0x1ff71c`; `0x1ef71c` is all `0xFF`, while `0x1ff71c` is valid PCI-config code using ports `0xCF8`/`0xCFC`), reads `IN EAX,DX`, masks with `0xFC000000`, and returns the base in `EAX`. `0x1f2afc` adds `EAX` to `EDI`. Therefore the `ES:[EDI]` accesses target a PCI-configured chipset MMIO base plus register offset, not raw BIOS offset `0x73000`.
- The loop at `0x1f3ceb..0x1f3d24` initializes `EDI=0x70000`, increments by `0x1000`, uses `AX=0x3ec` with `0x1f31b1`, performs an `and 0xc03fffff` / `or 0x2a800000` read-modify-write at `ES:[EDI]`, and compares `EDI` with `0x73000` using `jbe` (`edi <= 0x73000`) as an inclusive loop bound for pages `0x70000..0x73000`. It is MMIO page-RMW code, not a firmware-image offset or loader loop.
- `07_tgroup.bin` contains an 8-record, 14-byte chipset register table starting at `0x47dd`, terminated by `0xFF` at `0x484d`, applied by routine `0x484e..0x48a2`. Record 2 has base `0x00073000` and offset word `0x0390`, giving effective register address `0x00073390`—another low-MMIO register address, not a payload offset.

**Conclusion:** the top-boot-block `0x73000` occurrences do not reference `EXTBIOS.BIN`, the hypothesized `0x23000` physical base, the EFILDR header, or any UEFI loader. No read, decompression, load, or jump to those structures was found in these instructions.

### Coincidental `0x89124000` values in Award modules

**[CONFIRMED]** (`award_evidence_scan.json`, `award_module_coincidences`):

- `05_y2group.bin` at `0x3b0a` contains `mov dword ptr fs:[0xff5c], 0x89124000` (instruction starts `0x3b04`), an ordinary Award immediate store adjacent to a segment/pop sequence.
- `07_tgroup.bin` at `0x4d5c` contains `mov eax, 0x89124000` (instruction starts `0x4d5a`), followed by unrelated comparison/immediate setup code.
- These are the only Award-module occurrences of the byte pattern `00 40 12 89`. They are unrelated to the EXTBIOS transform, whose constant was identified from the deterministic periodic keystream and verified across all dwords. Raw EXTBIOS `00 40 12 89` count of 2,595 is dominated by that keystream and is not evidence of Award code.

### Award loader assessment

**[CONFIRMED absence within scope]** `handoff_assessment.direct_award_to_extbios_loader_reference_proven = false`. No code path, call, jump, or data reference in the raw BIOS boot block or the extracted Award payloads was found that names `EXTBIOS.BIN`, identifies its decoded EFILDR layout, or hands control to it. The EFI setup/GPT/boot-path evidence proves EFI-related functionality in Award firmware, not that module 22 implements it or how it is invoked.

**[UNKNOWN]** Which Award code decompresses the LHA stream; where module 22 is placed in memory; in which CPU mode it is entered; whether the missing `0x3000` prefix is stored in another region/module, generated at runtime, or absent because the layout hypothesis differs; and how the Award EFI CD boot option reaches this code.

## 9. EFI implementation evidence

### What is proven at the component level

**[CONFIRMED]** The decoded payload is a genuine UEFI PI/EDK2 DXE implementation stack, not just EFI-related strings:

| Component | Confirmed evidence | UEFI/PI role it demonstrates | Limits |
|---|---|---|---|
| EfiLoader-style wrapper + Tiano decompressor (`z[0x0, 0x1330)`) | 14 call sites; 12 absolute descriptor reads; GetInfo/Decompress calls; decompression of all three records verified by length/hash and structure | Loads and decompresses EFILDR-listed DXE components, prepares handoff, and transfers to DxeIpl | EfiLoader head/descriptors absent; exact source/symbol names not proven |
| DxeIpl-like PE (record 0) | PE32+ AMD64 entry `0x3e20`; 14 calls; HOB-like structure at RVA `0x290`; NV FV template; `\Efivar.bin` check; `[0x19000]/[0x19004]` access; transition stub `mov cr3,r9; ...; jmp rdx` | PI DXE Initial Program Load: memory/NV preparation, DxeCore loading context, transition to DxeCore with CR3/stack/argument | Not identified as a SEC/PEI module; exact HOB/handoff structure and runtime behavior not directly observed |
| EDK2 DxeCore PE (record 1) | PE32+ AMD64 entry `0x19c8`; strings `DxeMain`, `CoreInitializeDispatcher`, `CoreLoadImage`, `StartImage`, `BOOTSERV`, `DXE_SERV`, `RUNTSERV`, `Exit Boot Services ...`; 151 DIR64 relocations | DXE core, boot services, runtime services, image loading, event/dispatcher infrastructure | No import table; exact EDK2 version and build configuration unknown |
| 1 MiB FFS2 DXE FV (record 2) | Valid FV header checksum `0x7720`; 45 files; 45/45 CRC32-guided sections valid; all 45 nested PEs AMD64; modules include `Bds`, `BootManager`, `SetupBrowser`, `Runtime`, `MonotonicCounter`, `CapsuleRuntime`, `ConSplitter`, `GraphicsConsole`, `BiosVideo`, `IdeController`, `AhciBusi`, `DiskIo`, `Partition`, `Fat`, etc. | DXE driver execution environment, console/boot manager/UI, storage stack, partition and FAT filesystem support | No hardware execution; GOP/Secure Boot and OS boot support not proven |
| Page table (`z[0x6d000, 0x73000)`) | PML4→PDPT→4 PDs; 2,048 present+RW+PS PDEs identity-mapping 0–4 GiB with 2 MiB pages | 64-bit identity mapping required for the DxeIpl-to-DxeCore CR3 switch | Location is consistent with the layout hypothesis; not observed executing |

### UEFI functions not established

- **SEC/PEI**: No separate SEC or PEI firmware volume is present in decoded `z`; the missing prefix includes boot loader/EfiLoader code and EfiLoader head, but its exact phase/function content is unobserved. Do not claim a complete PI SEC/PEI implementation is present in `EXTBIOS.BIN`.
- **Graphics / GOP**: The DXE FV contains `BiosVideo`, `VgaClass`, `GraphicsConsole`, `ConSplitter`, and `Terminal`, and DxeIpl-like code contains VGA text-buffer debug references. No explicit GOP driver module (for example a named GraphicsOutput/GOP driver) was identified among the 45 module names, and the report makes no claim about GOP or RX 5500 XT graphics output. `BiosVideo`/`VgaClass` names alone do not establish UEFI GOP support.
- **Secure Boot**: `SecurityStub` is present as a DXE driver module, but Phase 2A did not establish Secure Boot policy, key databases, authenticated-variable support, or enforcement. Secure Boot remains a future objective, not a confirmed capability.
- **Runtime services**: Runtime-related modules (`Runtime`, `MonotonicCounter`, `CapsuleRuntime`, `EmuVariable`, `StatusCode`) and runtime-service strings are present in the DXE core/FV, but runtime execution, variable persistence, and OS handoff were not tested.
- **Boot success**: `Bds`, `BootManager`, `DiskIo`, `Partition`, and `Fat` indicate boot-manager/filesystem capability inside the DXE FV, but no Windows/Linux UEFI boot, GPT boot, or hardware POST test was performed. No claim of successful UEFI support is made.

### Relation to Award EFI feature code

The Award modules contain EFI CD/DVD boot setup text (`10__EN_CODE.BIN`), `$DBF`-tagged boot-path logic (`04_ffgroup.bin`), and GPT `EFI PART`/`EFI` scanning (`18_SBF.BIN`). These are consistent with an Award user-facing path that could invoke an embedded EFI implementation for EFI CD/DVD or GPT/3TB+ boot. The link from those Award paths to `EXTBIOS.BIN` is **[HYPOTHESIS]**, not confirmed.

## 10. Confirmed findings

The following are directly supported by the canonical inputs and the Phase 2A artifacts (`integrity_check.json`, `format_analysis.json`, `components_analysis.json`, `code_analysis.json`, `award_evidence_scan.json`, `variant_comparison.json`):

- **Inputs and hashes.** Canonical BIOS `X58AUD7.F9A` is 2,097,152 bytes, SHA-256 `16E49E955AD65EAF2D2435099F5B264B8B3D4A9D5AAC3658FF3E255A90B85399`. Canonical `extracted/lha/payload/22_EXTBIOS.BIN` is 471,040 bytes, SHA-256 `AD939FE3E564B32EBB53812CF9317C56C5F8D99A870EA1D87134D9F43FD09ECC`. The LHA slice and Phase 1 manifest hashes match `integrity_check.json`.
- **Path discrepancy preserved.** The prompt's `original/X58AUD7.F9A` and the manifest's `out_file=payload/22/EXTBIOS.BIN` do not exist; the verified original is at the project root and module 22 is at `extracted/lha/payload/22_EXTBIOS.BIN`. Manifest entry 22 has `orig=471040`, `out_len=471040`, CRC `0xd3f1`, `crc_ok=true`, and matching SHA-256; the manifest was not edited.
- **LHA metadata.** Raw BIOS LHA header at `0x143cb4`, method `-lh5-`, packed size 295,204, original size 471,040 (`0x73000`), name `EXTBIOS.BIN` at `0x143cca`, CRC16 `0xd3f1` at bytes `f1 d3`; `EXTBIOS.BIN` occurs only there in the raw BIOS.
- **External reference is not canonical.** Reference `3A58451F...` shares only the first `0xBAE2` (47,842) bytes, differs at 47,842 (`0xb4` vs `0x51`), has 397,264 differing overlap bytes, is dominated post-prefix by `0x7E`/`0x00`, and is not decodable with the canonical transform. It was used for comparison only.
- **Outer transform.** `z_dword[k] = ROTR32(raw_dword[k], k mod 32) XOR 0x89124000` (equivalently with layer-1 XOR) was verified for all 117,760 dwords. Decoded `z` length is 471,040 bytes, SHA-256 `f0fd3c89414314853d36a8b17c2ece4728e8855fae88f2e1c8b79a2d997ffe81`. Raw entropy is 7.222406 bits/byte.
- **128-byte periodic region.** Raw `[0x46b28, 0x6d000)` is 156,888 bytes with exact 128-byte periodicity; aligned `P` repeat occurs at `[0x46b80, 0x6d000)`. `P` has SHA-1 `6b86b15cb3877f7817491497cb2498a0e326ab44` and occurs 1,294 times in raw EXTBIOS with zero raw-BIOS hits. Decoded `z[0x46b28, 0x6d000)` is all zero. Nine 16 KiB blocks from `0x48000` to `0x6c000` have identical SHA-1 `fc9cc0934870c8036a349adf0c6484295d5ae321`.
- **Chunk chain.** Tiano records start at `0x1330` and end exactly at `0x46b28`. Record 0 at `0x1330`: packed 13,641, original 31,840, end `0x4881`, decompressed SHA-256 `f2bc7696...`. Record 1 at `0x4881`: packed 29,274, original 65,632, end `0xbae3`, decompressed SHA-256 `88c99c23...`. Record 2 at `0xbae3`: packed 241,725, original 1,048,576, end `0x46b28`, decompressed SHA-256 `92e16929...`. All three decompressed by the stdlib Tiano decoder with lengths and hashes matching.
- **Page table.** `z[0x6d000, 0x73000)` is a valid 6-page x86-64 page table: PML4 `0x90000`→PDPT `0x91000`, PDPT entries 0–3→PD pages `0x92000..0x95000`, 2,048 PDEs (`0x83`, `0x200083`, …, `0xffe00083`) identity-mapping 0–4 GiB using 2 MiB pages.
- **Wrapper and missing prefix evidence.** `z[0x0,0xd7)` is a function tail whose prologue lies before `z+0`, ending in `ret` at `0xd6`, with a call at `0x4b` to `-0x700`. `z[0xd8,0x499)` is an EfiLoader-style wrapper with 14 call sites, five direct calls to four negative targets (`-0x700`, `-0x738`, `-0x924`, `-0xaa0`, `-0x498`), 12 absolute reads of descriptor fields at `0x22054/58`, `0x22094/98`, `0x220d4/d8`, 18 handoff/image-context references, and a post-call dead loop. `z[0x499,0x1330)` contains helpers, Tiano decompressor code, 272 bytes of unwind/pdata-style data (234 nonzero), and 720 bytes of all-zero BSS/globals. The descriptor table and call targets are absent from `EXTBIOS.BIN`.
- **DxeIpl-like PE (record 0).** 31,840 bytes; PE32+ AMD64; `e_lfanew=0xc8`; entry RVA `0x3e20`; image base 0; size of image `0x7c60`; 4 sections; relocation RVA `0x7840`/size `0x410`; 507 DIR64 relocations; 351 ASCII/3 UTF-16LE strings. Contains `\Efivar.bin` at `0x7ac`/`0xa10`, `Error: Size of Efivar.bin should be 16k!` at `0x33c0`, `_FVH` at `0x13c8` (`_FVH6` string), NV FV template at `0x13a0` (declared `0x10000`, attrs `0x00000836`, header length `0x48`, checksum 0, block map 1×`0x10000`, bytes at `+0x40` `f8 03 08 01 00 00 00 00`; template, not standalone valid FV), VGA references `0xb8000`/`0xb80a0`, and `[0x19000]`/`[0x19004]` accesses. Entry calls `0x3f10` at `0x3ee0`; stub is `mov cr3,r9; sub rcx,0x20; mov rsp,rcx; mov rcx,r8; push 0; jmp rdx`; RVA `0x1380` qword `0x290` has a DIR64 relocation and points to HOB-template-like bytes at RVA `0x290`.
- **DxeCore PE (record 1).** 65,632 bytes; PE32+ AMD64; `e_lfanew=0xc8`; entry RVA `0x19c8`; image base 0; size of image `0x10060`; 4 sections; relocation RVA `0xff20`/size `0x140`; 151 DIR64 relocations; 969 ASCII/9 UTF-16LE strings including `CoreDispatcher`, `CoreInitializeDispatcher`, `DxeMain`, `LoadImage`, `StartImage`, `SHELL`, `BOOTSERV`, `DXE_SERV`, `RUNTSERV`, `IBI SYST`, and `Exit Boot Services ...` diagnostics.
- **DXE FV (record 2).** 1 MiB FFS2 FV with filesystem GUID `8c8ce578-8a3d-4f1c-9935-896185c32dd3`, `_FVH` signature, attributes `0x0003fe7f`, header length `0x48`, valid checksum `0x7720`, block map 32×`0x8000`; 45 files from `0x48` to end `0xa1954` (next `0xa1958`); trailing 386,728 bytes (`0x5e6a8`) all `0xFF`; 45/45 CRC32-guided sections valid; section counts 45 GUID_DEFINED, 23 DXE_DEPEX, 45 PE32, 45 USER_INTERFACE; all 45 nested PEs AMD64; the 45 module names are listed in Section 5.
- **Award-side EFI logic.** `10__EN_CODE.BIN` contains EFI CD/DVD boot setup strings and the 197-byte >2.2 TB help text; `04_ffgroup.bin` checks `$DBF` in routine `0x4911..0x493d` and contains EFI boot-path strings at `0x4956..0x49b0`; `18_SBF.BIN` checks GPT `EFI PART` at `0xd8a/0xd93` and EFI fields at `0xe87`/`0xf39`. None names `EXTBIOS.BIN`.
- **`0x73000` is MMIO, not a loader reference.** Top-boot-block sites `0x1f347f`, `0x1f35ea`, `0x1f373f` load `0x73000`, add a PCI-config base via `0x1f2afc`/`0x1f2ae5` (PCI helper at corrected `0x1ff71c`, ports `0xCF8`/`0xCFC`), align/OR an offset via `0x1f31b1`, and read-modify-write `ES:[EDI]`. Loop `0x1f3ceb..0x1f3d24` runs `0x70000..0x73000` step `0x1000` as an inclusive MMIO loop bound. `07_tgroup.bin` record 2 at `0x47f9` uses base `0x73000`/word `0x0390` → effective `0x73390` in its chipset table (`0x47dd..0x484c`, terminator `0xFF` at `0x484d`, routine `0x484e..0x48a2`).
- **`0x89124000` Award coincidences are unrelated.** `05_y2group.bin:0x3b0a` (`mov dword ptr fs:[0xff5c],0x89124000`) and `07_tgroup.bin:0x4d5c` (`mov eax,0x89124000`) are ordinary immediates; they do not reference the EXTBIOS transform.
- **No direct Award handoff proven.** `direct_award_to_extbios_loader_reference_proven=false`; no raw BIOS or extracted payload reference identifies module 22's decoded layout or hands control to it.
- **Variant comparisons.** F8 EXTBIOS is byte-identical to canonical (`ad939fe3...`). F9d EXTBIOS SHA-256 `d2f43256...`, same 471,040 size, raw common prefix `0x1331`, decoded `z` common prefix `0x1330`, page table equal; DxeIpl-like record 0 changed to 32,000 bytes (`0x7d00`), entry RVA `0x3e90`, with two added strings; DxeCore record 1 decompressed-identical (`88c99c23...`); FV changes to 50 files (adds `Uhci`, `UsbBus`, `UsbKb`, `UsbMassStorage`, `Ehci`, replaces `AhciBusi` with `AhciBus`, changes `PcatPciRootBridge`, `LegacyBiosThunk`, `IdeBus`, keeps 41 common modules unchanged), valid 50/50 CRC32 and trailing `0xFF` 294,048 bytes.
- **Safety state.** No original file was modified; all new work is under `phase-2/`; no decoded image or flashable image was written; no flashing, hardware test, commit, or push occurred.

## 11. Hypotheses

These are interpretations supported by evidence but not directly proven. Confidence labels are analytical judgments, not test results.

| ID | Hypothesis | Supporting evidence | Caveats / confidence |
|---|---|---|---|
| H1 | `z` is the suffix of a combined boot+EFILDR image loaded at physical `0x20000`, with a missing `0x3000`-byte prefix (boot-sector loader `0x2000`, EFILDR header/descriptors `0x110`, EfiLoader PE head `0xef0`). | Absolute descriptor reads fit `0x22054/58`, `0x22094/98`, `0x220d4/d8`; negative calls fit EfiLoader PE head; descriptor lengths equal complete Tiano record lengths and line up contiguously; page table physical addresses fit `0x90000`; page-table offset matches fixed `0x70000` layout. | **Strong.** Prefix and EFILDR header are not observed; other memory layouts cannot be excluded without Award loader tracing. |
| H2 | The wrapper and decompressor are part of an EfiLoaderRebased/DUET/Clover/OpenCore-lineage loader; negative call targets are loader helper functions in the missing EfiLoader head. | Wrapper layout, EFILDR descriptor access pattern, Tiano decompressor, handoff preparation, `z` starting at PE offset `0xef0` inside descriptor 0; source-lineage behaviors. | **Moderate-strong.** Exact source version and symbol names not proven; no byte-identical source match established. |
| H3 | Chunk 0 is an OpenCore/Clover legacy DxeIpl derivative (`HobGeneration.c`-style NV storage preparation, `\Efivar.bin` 16 KiB check, VGA/status debug). | `\Efivar.bin` strings and error text; template at `0x13a0`; `[0x19000]/[0x19004]` access pattern; 507 DIR64 relocations and HOB-like handoff. | **Moderate.** Behavior parallels known source, but exact version/derivation and runtime fix-up are unproven. |
| H4 | `EXTBIOS.BIN` is the implementation component underlying Gigabyte Hybrid EFI in this X58A-UD7 F9A BIOS. | Public Hybrid EFI/3TB+ context; Award setup help text matching EFI CD and >2.2 TB; genuine EDK2 DXE stack; DUET/Clover/OpenCore lineage; F8 identity and F9d module evolution. | **Moderate-strong, unproven.** No `Hybrid` marker; no Award-to-module-22 linkage; exact firmware provenance unknown. |
| H5 | The Award EFI CD/DVD boot option / GPT boot logic is the user-facing path that triggers loading module 22. | EFI setup strings in `10__EN_CODE.BIN`; `$DBF` and EFI boot-path logic in `04_ffgroup.bin`; GPT `EFI PART` scanning in `18_SBF.BIN`. | **Weak-moderate.** No cross-reference to module 22; could be independent legacy EFI/GPT support code. |
| H6 | The page table's `0x90000` physical location reflects a fixed Clover-style `GenPage` offset `0x70000`, not OpenCore's dynamic `build_duet.tool` placement. | Observed offset `0x70000` matches fixed default; OpenCore formula yields `0x4a000`/physical `0x6a000` and does not match. | **Moderate.** Depends on H1; a different loader could also choose fixed `0x70000`. |
| H7 | F9d and F9A `EXTBIOS.BIN` derive from a shared code base, with F9d adding USB modules and changing three drivers/DxeIpl strings. | Decoded `z` common prefix `0x1330`, identical DxeCore, equal page table, 44 common FV modules, 41 unchanged, contiguous descriptor layout. | **Moderate for shared ancestry; direction/ordering not proven.** Slot comparison alone is not derivation proof. |
| H8 | The EFI-side implementation can potentially be extended/replaced while preserving the Award legacy BIOS. | Modular wrapper/DxeIpl/DxeCore/DXE FV architecture; Award legacy modules are separate; the EFI payload is compressed within one LHA module. | **Conditional / low-moderate.** Requires resolving missing prefix, handoff, runtime memory, page table, 2 MiB image and compression constraints; zero testing. |
| H9 | The decoded zero gap `[0x46b28, 0x6d000)` is BSS, scratch, reserved, or otherwise not meaningful payload data. | It is all zero after decode and sits between the chunks and the page table, matching BSS/unused image padding expectations. | **Plausible but unproven.** Must not be assumed free space or safe to overwrite until runtime semantics and loader placement are known. |
| H10 | The DXE FV and Award-side GPT/EFI logic together could support GPT/3TB+ boot and runtime services. | Presence of `Partition`, `Fat`, `DiskIo`, `Bds`, `BootManager`, runtime-service modules, DxeCore runtime strings; Award help text and GPT scanning. | **Architecturally plausible, untested.** No GPT/UEFI OS boot or runtime-service execution was tested; GOP and Secure Boot not established. |
| H11 | The wrapper and its negative call targets are code inside the rebased EfiLoader PE image (descriptor 0), executed from the combined boot image. | Under H1, negative call targets land inside descriptor-0's missing head at physical `0x22560`–`0x22b68`; `z` begins at PE offset `0xef0`, so the wrapper lies inside the EfiLoader PE image; DUET/Clover/OpenCore build conventions rebase EfiLoader (for example `-b 0x10000`). | **Moderate, source-hypothesis-dependent.** Exact PE base, build flags, entry state, and rebasing of this binary are not confirmed. |

## 12. Unresolved questions

### Award loading and handoff

- Which Award component reads LHA module 22 from the BIOS image, where does it load it, and in which CPU mode (16-bit real mode, 32-bit protected mode, or 64-bit long mode) is it entered?
- Is there any Award code path that consumes module 22 for the EFI CD/DVD boot option, or is the EFI stack reached by another mechanism? No direct reference was found in Phase 2A.
- How is the LHA stream decompressed at runtime, and is the decoded `0x73000`-byte payload placed contiguously with a separately supplied prefix at physical `0x20000`?
- What do the Award `$DBF` tag/payload logic and the boot-path scanning routines do with EFI partitions in relation to this EFI stack?

### Missing prefix and EFILDR structures

- Where are the missing `0x3000` bytes—boot loader code (`0x2000`), the `0x110` EFILDR header/descriptor table, and the `0xef0` EfiLoaderRebased.efi PE head? Are they in another BIOS module/region, generated at runtime, or absent because the layout hypothesis is wrong?
- What are the actual EFILDR header fields (`FileLength`, checksums, dates, names) and the four descriptor values? The inferred layout is not directly observed, and `FileLength=0x47b28` is an inferred algorithm value, not a read value.
- What are the functions at the five missing-prefix call targets (`0x22560`, `0x226dc`, `0x228c8`, `0x22b68`, `0x22900`), and what exact `EFILDRHANDOFF`/HOB structure does the wrapper construct at `z+0x1070`?
- Does the missing EfiLoader head contain additional executable code, data, or another boilerplate layer not represented in `z`?

### Runtime behavior and hardware

- Has this F9A BIOS ever executed the EFI stack on real GA-X58A-UD7 Rev 1.0 hardware? No hardware testing was authorized or performed in Phase 2A.
- What memory map does Award/driver code supply to the EFI chain? Do the hypothesized physical addresses (`0x20000` image, `0x600000` scratch, `0x90000` page table, `0x19000` NV state, `0x22000` header) conflict with Award allocations, chipset/TSEG reservations, or PCI MMIO?
- Does the page table at `z+0x6d000` get used as-is at runtime, and does the 4 GiB identity map remain valid through the DxeIpl→DxeCore transition?
- What is the runtime content and persistence behavior of `[0x19000]`/`[0x19004]`, and how does the `\Efivar.bin` 16 KiB check interact with the template at chunk0 `0x13a0`?
- What are the runtime effects of the wrapper's scratch-buffer copy at `0x600000` and its cleanup/free calls in the missing prefix?

### UEFI capability and platform support

- Which EDK2/TianoCore version and build configuration produced the DxeIpl-like and DxeCore images and the 45-module DXE FV? What compiler/toolchain and build flags were used?
- Is GOP graphics output available for the Sapphire Pulse Radeon RX 5500 XT 8GB in this environment, or only legacy VGA text/graphics paths? No explicit GOP driver module was identified in the 45-module DXE FV.
- Are runtime services, variable services, and boot-manager/FAT/GPT boot paths functional on this board? Can Windows or Linux UEFI boot loaders run? None of this has been tested.
- What is the status of Secure Boot design and authenticated variables? `SecurityStub` is present, but Secure Boot is not established and remains a future objective.
- Are a SEC/PEI phase implementation and related platform initialization present elsewhere, or is the DxeIpl-like image expected to start from a non-standard Award-provided state?

### Provenance, variants, and safety

- What is the exact source lineage of the wrapper, decompressor, DxeIpl-like code, DxeCore, and DXE modules—Clover, OpenCore, TianoCore EDK2, or another DUET derivative—and what version/release do they correspond to?
- Is the F9d sample a later or earlier Gigabyte release, and what functional changes caused the added USB modules, driver size changes, and two added DxeIpl strings? Its provenance is a local comparison sample, not part of the canonical input.
- What is the origin of the partially erased external reference (`3A58451F...`), and why does it match only the first `0xBAE2` bytes before being dominated by `0x7E`/`0x00`? It cannot serve as a full baseline.
- What is the actual runtime meaning of the decoded zero gap `[0x46b28, 0x6d000)` and FV trailing `0xFF` space, and what are the firmware update/integrity/DualBIOS implications of modifying or extending any part of module 22? These must not be assumed safe.

## 13. Recommended next investigation steps

**Single most valuable next step (highest priority):** **Recover and verify the missing `0x3000`-byte prefix and identify the Award-side loader/handoff mechanism that supplies it.** Without the prefix and a proven Award handoff, execution of the decoded UEFI chain cannot be established, and extension feasibility cannot be meaningfully assessed. This is a static-analysis/data-acquisition task only; no firmware modification or flashing is involved.

Recommended sequence, subject to Phase 2A report review and explicit approval before any Phase 2B work:

1. **Locate the missing prefix and Award module-22 load/handoff path.**
   - Trace all Award boot-block and extracted-module code that parses the BIOS module catalogue/LHA archive or references entry 22, its packed header offset `0x143cb4`, its name `EXTBIOS.BIN`, or its original size `0x73000`. Follow 16-bit real-mode call targets with correct IP-wrap handling (as done for `0x1ff71c`) and map any module-loading/relocation routines.
   - Search the rest of the BIOS image, extracted payloads, F8/F9d raw BIOSes, and any available complete Gigabyte firmware package/dump for the hypothesized prefix: a `0x2000`-byte boot-stage loader, an EFILDR header/descriptor table with four 64-byte entries, and the `0xef0`-byte EfiLoader PE head containing the call targets at physical `0x22560`, `0x226dc`, `0x228c8`, `0x22b68`, and `0x22900`.
   - Reconstruct or locate a matching `EfiLoaderRebased.efi`/DUET build and compare its PE head, EFILDR descriptors, and wrapper references (`0x22054/58`, `0x22094/98`, `0x220d4/d8`) against the inferred layout. If a matching full image is found, verify whether its suffix hashes match `z` (`f0fd3c89...`) and its individual records match the three chunk hashes.
   - **Acceptance criterion:** either identify exact bytes/source for all `0x3000` prefix bytes and a concrete Award code path/handoff, or document why the layout hypothesis cannot be completed from available materials. Do not assume unexplained regions are free or construct a flashable image.

2. **Trace the Award EFI boot feature end-to-end.**
   - Disassemble `10__EN_CODE.BIN` EFI strings to locate setup-variable/option consumers; trace `04_ffgroup.bin` `$DBF`/boot-path routines and `18_SBF.BIN` GPT/EFI scanning routines to their callers and data structures. Determine whether they invoke a module loader, a legacy EFI loader, or another path, and whether module 22 is referenced indirectly by module index/table entry.
   - Recheck candidate values only with evidence: `0x73000`/`0x70000` are already shown to be chipset MMIO/loop values in the boot block; do not treat them as payload addresses.

3. **Establish the runtime execution model through static reconstruction (and only later approved emulation/testing).**
   - Model the expected memory map at `0x20000` (combined image), `0x600000` (scratch), `0x90000` (page table), `0x19000` (NV state), and Award/chipset-reserved regions; verify whether the wrapper's copy/zero operations, DxeIpl handoff fields (`z+0x1070..0x10b0`), and DxeCore entry assumptions are internally consistent with the missing-prefix layout.
   - If useful, build a non-flashing synthetic emulation harness from the decoded components plus a validated prefix, with strict separation from original firmware and no hardware/flash path. Any hardware memory capture or runtime tracing would require separate explicit authorization and safety planning.

4. **Fingerprint source lineage and complete the UEFI capability inventory.**
   - Compare DxeIpl-like code, DxeCore, and all 45 FV modules against known EDK2/Clover/OpenCore source/version behavior (not just string matches) to identify likely release/toolchain. Confirm the `EFILDR_IMAGE`/handoff structure layouts and the meaning of all 18 handoff/image-context references.
   - Inventory the 45 modules for GOP/graphics, runtime services, variable persistence, boot manager, FAT/GPT, and Secure Boot prerequisites; explicitly separate present code from tested capability. Assess what would be needed for RX 5500 XT graphics output and future Secure Boot work.

5. **Prepare an extension feasibility study (design only, no implementation).**
   - Once the prefix/handoff is resolved, quantify constraints for replacing/adding EFI-side modules: the 2 MiB BIOS image limit, LHA packed-size impact, the exact `0x73000` module budget, FV trailing `0xFF` space, record-length/header fields, checksums, and DualBIOS update/recovery requirements.
   - Document whether a minimal extension (for example additional DXE driver/module support) can preserve original Award POST/setup/overclocking paths; identify required hardware validation and recovery gates. No firmware change or flashing is to be proposed as executable until a separate phase is explicitly approved.

6. **Analyze additional official firmware samples for evolution and validation.**
   - Obtain and compare additional X58A-UD7 BIOS releases (and any full, non-erased EXTBIOS samples) to extend the F8/F9A/F9d comparison, confirm which modules change across versions, and test whether prefix/handoff patterns recur. Keep all external samples clearly separated and comparison-only; preserve canonical hashes and do not edit Phase 1 manifests.

7. **Maintain Phase 2A integrity before handoff.**
   - Re-run `phase-2/scripts/verify_inputs.py` and confirm `X58AUD7.F9A` SHA-256 `16E49E95...` and `22_EXTBIOS.BIN` SHA-256 `AD939FE3...` remain unchanged. Keep all new outputs under `phase-2/`; do not commit, push, modify original binaries, write decoded/flashable images, flash hardware, or begin Phase 2B until this report is reviewed and explicitly approved.

