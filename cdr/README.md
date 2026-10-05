# DocShield CDR (Content Disarm and Reconstruction)

[![Java 21](https://img.shields.io/badge/Java-21-blue.svg)](https://openjdk.org/projects/jdk/21/)
[![Build](https://github.com/Pardhu-26/docshield_cdr/actions/workflows/build.yml/badge.svg)](https://github.com/Pardhu-26/docshield_cdr/actions/workflows/build.yml)
[![Tests](https://img.shields.io/badge/Tests-121%20Passed-brightgreen.svg)]()
[![License](https://img.shields.io/badge/License-Proprietary-red.svg)]()

DocShield is a high-assurance **Content Disarm and Reconstruction (CDR)** engine engineered to protect enterprise boundaries from file-borne malware, weaponized document exploits, malicious macros, script execution chains, external data exfiltration pipes, and recursive archive-layer evasion techniques.

---

## 1. What is DocShield CDR?

Traditional Antivirus (AV) and Endpoint Detection & Response (EDR) solutions rely predominantly on signature matching, heuristic emulation, or known Indicators of Compromise (IoCs). Attackers routinely bypass these defenses through polymorphic macros, VBA stomping, novel shellcode encodings, zero-day parser exploits, and fragmented XML instructions.

**Content Disarm and Reconstruction (CDR)** operates on a fundamentally different security paradigm:
- **Zero Trust File Ingestion**: All incoming files are treated as hostile, regardless of origin.
- **Capability-Based Threat Detection**: Rather than searching for transient malware family names (e.g., *Emotet*, *Qakbot*), DocShield detects **dangerous operational capabilities** (e.g., dynamic DDE command execution, XLM macro sheets, embedded native executables, external template hijacking, unverified OLE storages, PDF JavaScript engines, interactive PowerPoint action triggers, and dangerous URI protocols).
- **Deep Decomposition & Sanitization**: Documents and archives are unpacked into structured in-memory object graphs. Threat-bearing parts, relationship references, and malicious XML/COS tags are surgically removed while preserving benign text, formatting, images, tables, layout, and visual presentation.
- **Strict Reconstruction & Verification**: The document is reconstructed from sanitized components into a fresh container. It is then re-read from disk and subjected to mandatory post-reconstruction security re-analysis and structural integrity validation before release.
- **Fail-Closed Security**: If a document or archive contains uninspectable, malformed, or unremovable threats, or if post-reconstruction verification fails, DocShield terminates release, securely deletes any partial outputs, and safely isolates the original file into an encrypted/timestamped quarantine vault.

---

## 2. Supported File Formats

| Format | Extension | Processing Category | Architecture Pipeline | Release Status |
|---|---|---|---|---|
| **Portable Document Format** | `.pdf` | Modern Native | Multi-Pass PDFBox Ingest → Graph Disarm → Isolated Serialization → Post-CDR COS/XRef Verification | **Implemented & Verified** |
| **Word Document (OpenXML)** | `.docx` | Modern Native | Secure ZIP Reader → OPC Graph & Word Field Disarm → In-Memory Recursive CDR → Package Writer → Re-Read Verification | **Implemented & Verified** |
| **PowerPoint Presentation (OpenXML)** | `.pptx` | Modern Native | Secure ZIP Reader → Action/SVG/OLE Disarm → In-Memory Recursive CDR → Package Writer → Re-Read Verification | **Implemented & Verified** |
| **Excel Workbook (OpenXML)** | `.xlsx` | Modern Native | Secure ZIP Reader → XLM/DDE/Formula Disarm → In-Memory Recursive CDR → Package Writer → Re-Read Verification | **Implemented & Verified** |
| **Rich Text Format** | `.rtf` | Modern Text / Native RTF | RTF Structural Analysis → Capability Disarm → In-Memory Reconstruction → Multi-Pass Integrity/Security Verification | **Implemented & Verified** |
| **Word 97-2003 Binary Document** | `.doc` | Legacy Binary | Pre-Conversion OLE Analysis → Isolated Sandboxed LibreOffice Conversion → Modern DOCX CDR → Final Verification | **Implemented & Verified** |
| **PowerPoint 97-2003 Presentation** | `.ppt` | Legacy Binary | Pre-Conversion OLE/Atom Analysis → Isolated Sandboxed LibreOffice Conversion → Modern PPTX CDR → Final Verification | **Implemented & Verified** |
| **Excel 97-2003 Binary Workbook** | `.xls` | Legacy Binary | Pre-Conversion BIFF8/XLM Analysis → Isolated Sandboxed LibreOffice Conversion → Modern XLSX CDR → Final Verification | **Implemented & Verified** |
| **ZIP Archive Container** | `.zip` | Recursive Container | Multi-Level Archive Tree Inspection → Recursive Inner CDR Delegation → Native Executable/Bomb Defense → Reconstructed Tree Verification | **Implemented & Verified** |

---

## 3. High-Level Processing Architecture

### Modern Document Pipeline (`DOCX`, `PPTX`, `XLSX`, `PDF`, `RTF`)

```mermaid
flowchart TD
    A[Input File] --> B[Format Identification & Anti-Spoofing]
    B --> C{Supported & Valid Extension?}
    C -- No --> Q[Quarantine & Exit 2]
    C -- Yes --> D[Secure Parsing into In-Memory Model]
    D --> E[Deep Threat & Capability Analysis]
    E --> F{Blocking Finding Present?}
    F -- No --> G[Byte-for-Byte Original Copy with SHA-256 Identity Check]
    G --> R[Release Output & Exit 0]
    F -- Yes --> H[Targeted Sanitization & Disarming]
    H --> I[Deep Recursive Embedded Package CDR]
    I --> J[Reconstruction / File Serialization]
    J --> K[Re-Read Output File from Disk]
    K --> L[Structural Integrity Validation]
    L --> M{Integrity Passed?}
    M -- No --> SQ[Safe Delete Output + Quarantine & Exit 2]
    M -- Yes --> N[Security Re-analysis & Security Surface Verifier]
    N --> P{Residual Blocking Threats?}
    P -- Yes (Pass < 3) --> H
    P -- Yes (Pass = 3) --> SQ
    P -- No --> AR[Generate Audit Report]
    AR --> R
```

### Legacy Office Workflow (`DOC`, `PPT`, `XLS`)

```mermaid
flowchart TD
    L1[Legacy Binary File: DOC / PPT / XLS] --> L2[1. Pre-Conversion Legacy Threat Analysis]
    L2 --> L3[Record OLE Streams, Macros, BIFF8 Records, and Action Atoms]
    L3 --> L4[2. Sandboxed LibreOffice Conversion in Ephemeral Workspace]
    L4 --> L5{Conversion Successful?}
    L5 -- No / Timeout / Resource Limit Exceeded --> LQ[Destroy Workspace + Quarantine & Exit 2]
    L5 -- Yes --> L6[Emit Converted Modern OOXML: DOCX / PPTX / XLSX]
    L6 --> L7[3. Execute Modern OOXML CDR Pipeline]
    L7 --> L8[4. Post-Reconstruction Verification & Integrity Gate]
    L8 --> L9{Modern Verification Passed?}
    L9 -- No --> LQ
    L9 -- Yes --> L10[5. Merge Pre-Conversion Legacy Findings into Audit Log]
    L10 --> L11[6. Securely Purge Temporary Conversion Directory]
    L11 --> LR[Release Modernized & Sanitized OOXML Output & Exit 0]
```

### Recursive ZIP Archive Workflow (`ZIP`)

```mermaid
flowchart TD
    Z1[Untrusted ZIP Archive] --> Z2[Archive Header & Anti-Spoofing Check]
    Z2 --> Z3[Global Resource Budget Enforcement]
    Z3 --> Z4[Recursive Entry Traversal (Depth <= 5)]
    Z4 --> Z5{Entry Type}
    Z5 -- Nested ZIP --> Z6[Recursive inspectZip (Depth + 1)]
    Z5 -- Supported Doc: PDF/DOCX/etc. --> Z7[Delegate to Format CDRProcessor]
    Z5 -- Passive File: TXT/JSON/etc. --> Z8[Bounded Inspection & Retain]
    Z5 -- Native Executable / EICAR --> Z9[Surgical Removal from Archive]
    Z5 -- Path Traversal / Duplicates --> Z10[Sanitize / Strip Unsafe Entry]
    Z5 -- Unsupported Active / Malformed --> Z11[Fail-Closed Quarantine]
    Z6 & Z7 & Z9 & Z10 --> Z12{Any Entry Sanitized / Changed?}
    Z12 -- No Changes --> Z13[Byte-for-Byte Original Copy & SHA-256 Identity Check]
    Z12 -- Changed --> Z14[Reconstruct Clean ZIP Container]
    Z14 --> Z15[Recursive Structural Validation of Entire Output Tree]
    Z15 -- Passed --> Z16[Emit ZIP Audit Report & Release Exit 0]
    Z15 -- Failed --> Z11
```

---

## 4. Format Identification & Anti-Spoofing

Before any parser or document library is invoked, DocShield inspects the raw file using [`FileIdentifier`](src/main/java/identification/FileIdentifier.java):
- **Magic Byte Inspection**:
  - **PDF**: `%PDF-` signature.
  - **RTF**: `{\rtf` header with optional UTF-8 BOM (`\xEF\xBB\xBF`) and whitespace tolerance.
  - **OLE2 Binary (DOC, PPT, XLS)**: `\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1` header. Extension is verified against detected binary type.
  - **ZIP / OOXML**: `PK\x03\x04`, `PK\x05\x06`, or `PK\x07\x08`. Probes for `[Content_Types].xml` and format root parts (`word/document.xml` -> DOCX, `ppt/presentation.xml` -> PPTX, `xl/workbook.xml` -> XLSX). If not OOXML, checks for `.zip` extension to route to `ZipCDRProcessor`.
- **Anti-Spoofing Gate**: If the detected format disagrees with the file extension (e.g. an executable or script disguised as `.pdf` or `.docx`), the file is immediately quarantined without opening it in document parsers.

---

## 5. Threat Detection & Coverage Matrix

| Threat / Attack Surface | Detection Subsystem | Evidence & Capabilities Checked | Classification | Sanitization Action |
|---|---|---|---|---|
| **VBA Macro Projects** | `OOXMLThreatAnalyzer`, `DOCXThreatAnalyzer`, `PPTXThreatAnalyzer`, `XLSXThreatAnalyzer` | `vbaProject.bin`, `vbaData.xml`, macro relationships, macro content types | `THREAT` | Physical binary part removed, relationship severed, `[Content_Types].xml` pruned |
| **ActiveX Controls** | `OOXMLThreatAnalyzer` | `activeX*.xml`, `activeX*.bin`, `ctrlProps/` parts | `THREAT` | Control parts and incoming relationships deleted |
| **OLE Compound Objects** | `OLEAnalyzer`, `Ole10NativeAnalyzer` | OLE header `D0 CF 11 E0 A1 B1 1A E1`, directory entries, `\x01Ole10Native` streams | `THREAT` / `OBSERVATION` | Unsafe OLE parts removed; nested OOXML recursively disarmed |
| **PE Executables** | `OLEAnalyzer`, `PayloadIdentifier`, `ZipCDRProcessor` | `MZ` header and verified `PE\0\0` signature at DWORD `e_lfanew` (offset `0x3C`) | `THREAT` | Part/entry deleted; relationships stripped |
| **ELF Executables** | `PayloadIdentifier`, `ZipCDRProcessor` | `\x7FELF` magic bytes | `THREAT` | Part/entry deleted; relationships stripped |
| **Mach-O Executables** | `PayloadIdentifier`, `ZipCDRProcessor` | `0xFEEDFACE`, `0xFEEDFACF`, `0xCEFAEDFE`, `0xCFFAEDFE` | `THREAT` | Part/entry deleted; relationships stripped |
| **Script Payloads** | `PayloadIdentifier`, `ZipCDRProcessor` | Shebang `#!`, PowerShell tokens, batch markers (`@echo off`), VBScript, HTML/JS | `THREAT` | Part/entry deleted; relationships stripped |
| **EICAR Test Signatures** | `PayloadIdentifier`, `PDFStreamThreatInspector`, `ZipCDRProcessor` | Standard EICAR antivirus test string | `THREAT` | Part/stream/entry sanitized or removed |
| **Dynamic Data Exchange (DDE)** | `DOCXThreatAnalyzer`, `XLSXThreatAnalyzer`, `RTFThreatAnalyzer` | Fragmented `w:instrText` DDE tokens, Excel `cmd\|/C ...!A0` formulas, RTF `\field` DDE | `THREAT` | Word/RTF field instructions stripped (cached text kept); Excel formulas and `<v>` cached values purged |
| **XLM (Excel 4.0) Macros** | `XLSXThreatAnalyzer` | `xl/macrosheets/sheet*.xml`, macro sheet content types | `THREAT` | Macro sheet part removed, workbook sheet reference deleted |
| **Active Excel Formulas** | `XLSXThreatAnalyzer` | `RTD(`, `CALL(`, `REGISTER.ID(`, `EXEC(`, `RUN(`, `GET.CELL(`, `WEBSERVICE(`, `FILTERXML(` | `POLICY_VIOLATION` / `THREAT` | Formula `<f>` stripped from cells and `<definedName>`; cached `<v>` result preserved |
| **External Workbook Links** | `XLSXThreatAnalyzer` | `xl/externalLinks/`, formulas referencing `[Book.xlsx]Sheet!A1` | `POLICY_VIOLATION` | Dedicated link parts removed, external formulas stripped (cached values kept) |
| **External Data Connections** | `XLSXThreatAnalyzer`, `DOCXThreatAnalyzer` | `xl/connections.xml`, `xl/queryTables/`, Word `<w:mailMerge>` blocks | `POLICY_VIOLATION` | Dedicated connection parts and mail merge blocks stripped |
| **Dangerous URI Protocols** | `OOXMLThreatAnalyzer`, `PDFThreatAnalyzer`, `RTFThreatAnalyzer` | `file:`, `javascript:`, `vbscript:`, `data:`, `ms-app:`, `shell:`, `mk:`, UNC `\\server\share` | `THREAT` / `POLICY_VIOLATION` | Dangerous relationships severed / PDF actions stripped; benign `http:`, `https:`, `mailto:` preserved |
| **External Word Fields** | `DOCXThreatAnalyzer` | `INCLUDE`, `INCLUDETEXT`, `INCLUDEPICTURE`, `LINK`, `IMPORT` | `POLICY_VIOLATION` | Field instruction stripped; cached display runs preserved |
| **Attached Templates** | `DOCXThreatAnalyzer`, `RTFThreatAnalyzer` | Remote attached template relationships (`word/settings.xml`, `\template`) | `POLICY_VIOLATION` | Attached template relationship severed, template reference removed |
| **Alternative Chunks (`altChunk`)** | `DOCXThreatAnalyzer` | `http://schemas.openxmlformats.org/officeDocument/2006/relationships/aFChunk` | `POLICY_VIOLATION` | Part and relationship removed |
| **PowerPoint Interactive Actions** | `PPTXThreatAnalyzer` | `<a:hlinkClick>`/`<a:hlinkHover>` with `ppaction://program`, `ppaction://macro`, `ppaction://ole` | `THREAT` | Action elements, attributes, and action relationships deleted |
| **Suspicious SVG Active Content** | `PPTXThreatAnalyzer` | SVG parts containing `<script>` or event handlers (`onload`, `onclick`) | `THREAT` | SVG part and image relationship deleted |
| **PDF JavaScript** | `PDFThreatAnalyzer`, `PDFSecuritySurfaceVerifier` | `/Names -> /JavaScript`, `/S /JavaScript` actions | `THREAT` | JavaScript name tree and action dictionaries deleted |
| **PDF Launch & Unsafe Actions** | `PDFThreatAnalyzer` | `/S /Launch`, `/GoToR`, `/GoToE`, `/SubmitForm`, `/ImportData`, `/RichMediaExecute` | `THREAT` | Action entries removed from catalog and page annotations |
| **PDF Embedded Files** | `PDFThreatAnalyzer`, `PDFEmbeddedPayloadInspector` | `/Names -> /EmbeddedFiles`, `/Subtype /FileAttachment` annotations | `POLICY_VIOLATION` / `THREAT` | Embedded file name trees and annotation dictionaries deleted |
| **PDF RichMedia & 3D Objects** | `PDFThreatAnalyzer` | `/Subtype /RichMedia`, `/Subtype /3D`, `/Subtype /Movie`, `/Subtype /Sound` | `POLICY_VIOLATION` | Multimedia annotations deleted from page annotation arrays |
| **PDF XFA Dynamic Forms** | `PDFThreatAnalyzer` | `Catalog -> /AcroForm -> /XFA` | `POLICY_VIOLATION` | `/XFA` dictionary entry deleted; static AcroForm fields retained |
| **PDF Stream Payloads** | `PDFStreamThreatInspector` | Stream decoders inspect for uncompressed/compressed PE, ELF, Mach-O, scripts, EICAR | `THREAT` | Detected stream triggers fail-closed quarantine |
| **Malformed / Malicious XML** | `OOXMLThreatAnalyzer`, `SecureXmlFactory` | `<!DOCTYPE>` declarations, external `<!ENTITY>` definitions, billion laughs | `THREAT` | `<!DOCTYPE>` and entity blocks stripped; custom entity references pruned |
| **ZIP Slip / Path Traversal** | `PathSandbox`, `ZipCDRProcessor`, `OOXMLPackageReader` | ZIP entry paths containing `..`, leading `/`, drive prefixes `C:`, null bytes `\0` | `THREAT` | Sanitized / stripped from archives or input quarantined |
| **Duplicate ZIP Entries** | `ZipCDRProcessor`, `OOXMLPackageReader` | Duplicate entry names after path normalization | `THREAT` | Duplicate stripped during ZIP reconstruction or input quarantined |
| **Compression Bombs & Ratio Attacks**| `ZipCDRProcessor`, `OOXMLPackageReader` | Entries exceeding compression ratio 100:1, decompressed budget limits | `THREAT` | Fail-closed quarantine |

---

## 6. Hardened Recursive ZIP Processing

DocShield provides full Content Disarm and Reconstruction for ZIP archives via [`ZipCDRProcessor`](src/main/java/processing/zip/ZipCDRProcessor.java). ZIP archives are treated as untrusted, recursive containers rather than single-level files.

### ZIP Inspection & Disarming Lifecycle
1. **Recursive Inspection**: Evaluates all archive levels down through nested ZIPs up to the configured nesting limit.
2. **Path Traversal & Integrity**: Normalizes entry names and neutralizes directory traversal (`..`), leading slashes, and duplicate entry names.
3. **Native Executable Stripping**: Scans decoded entry headers for Windows PE/MZ, Linux ELF, Mach-O, and EICAR test signatures regardless of file extension, removing malicious entries.
4. **Inner Document CDR**: When an archive entry is a supported document (`.pdf`, `.doc`, `.docx`, `.ppt`, `.pptx`, `.xls`, `.xlsx`, `.rtf`), it is passed to that format's dedicated CDR processor in quiet mode. Sanitized outputs replace the original entries. If inner threats cannot be safely disarmed, the entire archive fails closed and is quarantined.
5. **Passive Content Retention**: Known safe passive formats (`.txt`, `.csv`, `.log`, `.json`, `.yaml`, `.yml`, `.md`, `.ini`, `.cfg`, `.conf`) are retained after bounded inspection.
6. **Unknown Content Policy**: Unknown or active formats that cannot be safely inspected or sanitized trigger fail-closed quarantine.
7. **Clean Preservation**: If all archive levels are clean and no modifications were needed, the original ZIP is copied byte-for-byte with cryptographic SHA-256 identity verification.
8. **Reconstruction & Tree Validation**: If sanitization was performed, a fresh ZIP archive is reconstructed, and the entire output tree is recursively re-validated (`validateZipTree`) before release.

### Enforced ZIP Security Limits (From Source)

The following limits are strictly enforced globally across the complete ZIP processing tree:

| Security Limit | Enforced Value | Source Constant | Purpose |
|---|---|---|---|
| **Maximum Nesting Depth** | **5 levels** | `MAX_NESTING_DEPTH` | Prevents deeply nested archive recursion exhaustion |
| **Maximum Archive Count** | **1,000 archives** | `MAX_ARCHIVE_COUNT` | Caps total sub-archives inspected across tree |
| **Maximum Total Entries** | **10,000 entries** | `MAX_TOTAL_ENTRIES` | Guards against archive inflation attacks |
| **Maximum Input/Archive File Size** | **512 MB** (536,870,912 bytes) | `MAX_ARCHIVE_FILE_BYTES` | Caps maximum archive file on disk |
| **Maximum Single Decoded Entry** | **100 MB** (104,857,600 bytes) | `MAX_ENTRY_BYTES` | Caps single uncompressed entry memory/disk size |
| **Maximum Total Decoded Data** | **500 MB** (524,288,000 bytes) | `MAX_TOTAL_UNCOMPRESSED_BYTES` | Global decompressed-byte budget across all entries |
| **Maximum Total Compressed Data** | **500 MB** (524,288,000 bytes) | `MAX_TOTAL_COMPRESSED_BYTES` | Global compressed-byte budget |
| **Maximum Single Compressed Entry**| **200 MB** (209,715,200 bytes) | `MAX_ENTRY_COMPRESSED_BYTES` | Caps single entry compressed stream size |
| **Maximum Temporary Working Storage**| **750 MB** (786,432,000 bytes) | `MAX_WORKING_BYTES` | Bounds total disk/RAM consumption during disarming |
| **Maximum Compression Ratio** | **100:1** (for entries >= 1 MB) | `MAX_COMPRESSION_RATIO` | Defeats ZIP decompression bombs |
| **Maximum Entry Name Length** | **4 KB** (4,096 bytes UTF-8) | `MAX_ENTRY_NAME_BYTES` | Guards against memory exhaustion in filename parsing |
| **Maximum Entry Comment Size** | **64 KB** (65,536 bytes) | `MAX_COMMENT_BYTES` | Bounds entry metadata comments |
| **Maximum Entry Extra Field Size** | **64 KB** (65,536 bytes) | `MAX_EXTRA_BYTES` | Bounds ZIP extra-field metadata |

---

## 7. Legacy Office Processing (`DOC`, `PPT`, `XLS`)

Legacy binary formats cannot be parsed safely in-process. DocShield handles legacy Office documents through a multi-stage isolation architecture:

```
Legacy Binary Input (.doc, .ppt, .xls)
               │
               ▼
1. Pre-Conversion Threat Inspection
   (DOCThreatAnalyzer / PPTThreatAnalyzer / XLSThreatAnalyzer)
   • Inspects raw OLE2 directory nodes and BIFF8 / PowerPoint atom structures.
   • Catalogs VBA project streams, DDE formula pipes, and action atoms before conversion.
               │
               ▼
2. Isolated Sandboxed LibreOffice Conversion
   (LegacyOfficeConverter + SubprocessSandbox)
   • Headless LibreOffice executed in an ephemeral workspace with unique profile directory.
   • Airgapped with Bubblewrap (`bwrap --unshare-all`) on Linux / isolated process on Windows.
   • Monitored every 250ms with a 60-second timeout and 200 MB output size cap.
               │
               ▼
3. Modern OOXML CDR Pipeline
   (DOCXCDRProcessor / PPTXCDRProcessor / XLSXCDRProcessor)
   • Converted DOCX / PPTX / XLSX undergoes full capability disarming, relationship pruning,
     recursive embedded package CDR, and XML sanitization.
               │
               ▼
4. Post-Reconstruction Verification & Cleanup
   • Re-read from disk and validated by OOXMLIntegrityValidator.
   • Pre-conversion legacy findings are aggregated into the disarming audit report.
   • Ephemeral conversion workspace is securely purged.
   • Modernized, disarmed OOXML output is emitted.
```

---

## 8. CLI Summary vs Detailed Audit Report

DocShield maintains a clear operational distinction between the concise terminal CLI output and the comprehensive audit report generated on disk.

### CLI Console Output (Concise Operational Summary)
The command-line interface provides operators with a clean, high-level processing status without flooding the terminal with detailed forensic evidence or extensive lists of URLs/objects:

```text
PDF Analyzer findings : 2
PDF Final findings : 0

==============================================
              DOCSHIELD CDR
==============================================
Input        : /path/to/sample.pdf
Output       : /path/to/clean.pdf
Threat       : YES
Findings     : 2
Severity     : CRITICAL
Action       : SANITIZED
Output status: CLEAN
Integrity    : PASS
Input SHA-256 : e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Output SHA-256: 4a6f9872e45cfb2a3c75d4a123e4567890abcdef1234567890abcdef12345678
SHA changed   : true
Report       : output/reports/sample.pdf_CDR_Report.txt
==============================================
```

- When legacy conversion takes place, operational milestone messages (e.g. `DocShield: DOC → DOCX conversion successful.`) are printed.
- For recursive ZIP processing, inner processors run in quiet mode, emitting a compact finding count summary when findings exist.

### Detailed Audit Report (`output/reports/<filename>_CDR_Report.txt`)
Detailed security findings, evidence traces, and structural telemetry belong in the generated text report, which includes:
1. **File Information & Cryptographic Hashes**: Filename, size, MIME type, format validity, Input SHA-256, Output SHA-256, and SHA identity status.
2. **Document Metadata & Semantic IR**: Extracted text blocks, images, structure elements, hyperlinks, and embedded object catalog.
3. **Security Findings**: Complete inventory of every detected threat (Classification, Threat Type, Severity, Part Name, Source Part, Relationship ID, raw Evidence string, Description, Recommended Action).
4. **Post-CDR Final Findings**: Residual findings check confirming 0 remaining blocking threats.
5. **Sanitization Actions**: Granular log of every disarming operation performed (parts deleted, relationships severed, XML elements stripped, formula values cleared).
6. **Reconstruction & Integrity Status**: Serialization outcome and structural integrity validation results.
7. **ZIP Archive Breakdown** (for ZIP inputs): Full count of inspected archives, entries, decoded/compressed/working byte tallies, and max observed nesting depth.

---

## 9. Error Handling & Quarantine Behavior

DocShield enforces strict fail-closed handling across all operations:

### Exit Codes
- **`0` (Success)**: Clean input copied unchanged (exact SHA-256), or threat-bearing input successfully sanitized, reconstructed, and verified.
- **`1` (Operator / CLI Error)**: Missing arguments, identical input/output paths, unreadable input, or non-writable destination directory. The input file is **not** quarantined for operator mistakes.
- **`2` (Security Failure / Quarantine)**: Empty file, unknown/unsupported format, extension spoofing, malformed container, parser exception, resource limit exceeded, reconstruction failure, integrity failure, or residual unremoved threat.

### Quarantine Process
When exit code 2 is triggered:
1. Any partially created output file is immediately deleted via `safeDelete` to prevent accidental execution of unverified outputs.
2. The original input file is copied to `output/quarantine/<timestamp>_<safeName>.quarantined` via [`QuarantineManager`](src/main/java/security/QuarantineManager.java).
3. A companion metadata note `<timestamp>_<safeName>.quarantined.txt` is created recording the original file path, SHA-256 checksum, and exact quarantine reason.
4. User-friendly terminal messages are generated via [`UserFacingError`](src/main/java/application/UserFacingError.java), explaining the failure without exposing raw internal stack traces.

---

## 10. Cryptographic SHA-256 Behavior

| Processing Scenario | Output Nature | Input vs Output SHA-256 | Identity Explanation |
|---|---|---|---|
| **Clean Native Document** (`DOCX`, `PPTX`, `XLSX`, `PDF`, `RTF`, `ZIP`) | Exact original byte copy (`CDRFileUtil.copyOriginal`) | **IDENTICAL** (`cleanCopy = true`) | Optimization preserving byte-for-byte cryptographic identity when zero actionable threats exist. |
| **Threat-Bearing Document** | Sanitized & Reconstructed Artifact | **DIFFERENT** (`cleanCopy = false`) | Threat parts removed, relationship tables rebuilt, and fresh container serialized. |
| **Legacy Office File** (`DOC`, `PPT`, `XLS`) | Modernized OOXML Artifact | **DIFFERENT** (`cleanCopy = false`) | Converted from binary OLE2 into modern OPC XML package; output format is fundamentally new. |

---

## 11. Security Sandbox Subsystem

DocShield isolates external subprocesses and constrains file system access through layered defenses:

| Component | Class / Script | Isolation Mechanism |
|---|---|---|
| **Subprocess Sandbox** | [`SubprocessSandbox.java`](src/main/java/security/sandbox/SubprocessSandbox.java) | Process supervisor enforcing 60s execution timeout, 200 MB output directory limit polling (250ms interval), bounded 64 KB stdout/stderr buffers, and full process tree termination (`ProcessHandle.descendants()`). |
| **Path Sandbox** | [`PathSandbox.java`](src/main/java/security/sandbox/PathSandbox.java) | Validates filesystem boundaries, preventing directory traversal (`..`), drive injection, null-byte poisoning, and Zip Slip entry attacks. |
| **Secure XML Factory** | [`SecureXmlFactory.java`](src/main/java/security/sandbox/SecureXmlFactory.java) | Configures DOM/SAX factories with `FEATURE_SECURE_PROCESSING`, `disallow-doctype-decl`, and external general/parameter entities disabled to eliminate XXE attacks. |
| **Linux/WSL2 Bubblewrap** | [`scripts/sandbox-run.sh`](scripts/sandbox-run.sh) | Rootless unprivileged kernel jail using Bubblewrap (`bwrap --unshare-all`) with read-only root (`/`), ephemeral tmpfs, and zero outbound network access. |
| **Docker Sandbox** | [`scripts/run-docker-sandbox.sh`](scripts/run-docker-sandbox.sh) / [`.ps1`](scripts/run-docker-sandbox.ps1) | Hardened Docker container (`--network none`, `--read-only`, `--cap-drop=ALL`, `--user 1000:1000`, 2 GB RAM limit, 2 CPU cap). |
| **Windows Dispatcher** | [`scripts/sandbox-run.ps1`](scripts/sandbox-run.ps1) / [`.bat`](scripts/sandbox-run.bat) | Hierarchical runner: auto-detects WSL2 Bubblewrap → Docker container → Java process isolation fallback. |

---

## 12. Project Structure

```
cdr/
├── pom.xml                        # Maven project descriptor (Java 21, POI 5.2.3, PDFBox 3.0.6, JUnit 5)
├── README.md                      # Master module documentation (this file)
├── docs/                          # Subsystem architecture & security documentation
│   ├── ARCHITECTURE.md            # System architecture specification
│   ├── BENCHMARKS.md              # Benchmark methodology
│   ├── CDR_CONSOLE_AND_REPORT_FLOW.md # Console summary and reporting contracts
│   ├── CDR_THREAT_MATRIX.md       # Capability threat detection matrix
│   ├── DEPLOYMENT.md              # Deployment guidelines
│   ├── ERROR_HANDLING.md          # Operator error messages and quarantine guide
│   ├── LEGACY_OFFICE_CDR_FLOW.md  # Legacy Office conversion flow
│   ├── LIMITATIONS.md             # Documented system boundaries
│   ├── SANITIZATION.md            # Sanitization design
│   ├── SECURITY_MODEL.md          # Security principles & Zero Trust model
│   ├── TESTING.md                 # Automated test inventory & verification
│   ├── THREAT_MODEL.md            # Threat model & attack vectors
│   └── ZIP_SECURITY_MODEL.md      # Hardened ZIP recursive security model
├── scripts/                       # Sandbox execution scripts
│   ├── sandbox-run.sh             # Linux / WSL2 Bubblewrap container launcher
│   ├── sandbox-run.ps1            # Windows PowerShell sandbox dispatcher
│   ├── sandbox-run.bat            # Windows batch wrapper
│   ├── run-docker-sandbox.sh      # Linux / macOS Docker sandbox launcher
│   └── run-docker-sandbox.ps1     # Windows PowerShell Docker launcher
├── samples/                       # Sample test files
│   └── test_samples/              # Synthetic fixtures and EICAR test suite
└── src/
    ├── main/java/
    │   ├── Main.java              # Application CLI entry point and security gatekeeper
    │   ├── application/           # UserFacingError mapping
    │   ├── identification/        # FileIdentifier (magic bytes & anti-spoofing)
    │   ├── model/                 # OPC physical models & semantic IR
    │   ├── parsing/               # OOXMLPackageReader, semantic parsers, LegacyOfficeConverter
    │   ├── threat/                # Threat analyzers (DOCX, PPTX, XLSX, PDF, RTF, DOC, PPT, XLS, OOXML)
    │   ├── sanitization/          # Format sanitizers & RecursiveOOXMLSanitizer
    │   ├── reconstruction/        # OOXMLPackageWriter (fresh container serialization)
    │   ├── validation/            # OOXMLIntegrityValidator, PDFIntegrityValidator, RTFIntegrityValidator
    │   ├── processing/            # CDR processors (PDF, DOCX, PPTX, XLSX, RTF, DOC, PPT, XLS, ZIP)
    │   ├── reporting/             # ReportWriter audit log generator
    │   └── security/              # QuarantineManager & security.sandbox (SubprocessSandbox, PathSandbox, SecureXmlFactory)
    └── test/java/                 # Automated test suite (62 test files, 121 tests passing)
```

---

## 13. Build & Test Instructions

### Prerequisites
- **JDK 21** (e.g. Eclipse Temurin 21)
- **Apache Maven 3.9+**
- **LibreOffice** (optional on host if processing legacy `.doc`, `.ppt`, `.xls` files; required in CI)
- **Bubblewrap (`bwrap`)** (optional for Linux / WSL2 sandboxing; required in CI)

### Build & Run Tests
```bash
# Run the complete test suite (121 tests, 0 failures, 0 errors)
mvn clean test

# Compile without running tests
mvn clean compile

# Build the executable JAR
mvn clean package -DskipTests
```

---

## 14. Usage & Execution Examples

### Executing via Sandbox Scripts (Recommended)

#### Linux / WSL2 (Bubblewrap Airgap)
```bash
./scripts/sandbox-run.sh input.docx output/clean.docx
```

#### Windows PowerShell (Auto-Dispatching Sandbox)
```powershell
.\scripts\sandbox-run.ps1 input.xlsx output\clean.xlsx
```

#### Docker Container Sandbox
```bash
./scripts/run-docker-sandbox.sh input.pdf output/clean.pdf
```

### Direct Java Execution
```bash
java -Djava.awt.headless=true -cp "target/classes:target/dependency/*" Main input.zip output/clean.zip
```

---

## 15. Known System Boundaries & Considerations

- **Legacy Conversion Engine**: Processing legacy binary formats (`DOC`, `PPT`, `XLS`) requires LibreOffice installed in the environment. Modern formats (`DOCX`, `PPTX`, `XLSX`, `PDF`, `RTF`, `ZIP`) have zero external tool dependencies and execute entirely in native Java.
- **Arbitrary OLE Compound Rewriting**: Legacy OLE compound files containing complex binary streams are secured by disarming the container or converting them via sandboxed LibreOffice into modern OOXML.
- **Platform Sandbox Isolation**: On Linux / WSL2, Bubblewrap provides kernel-level namespace and filesystem airgapping (`--unshare-all`). On native Windows without WSL2 or Docker, execution relies on Java-level `SubprocessSandbox` process monitoring, timeout enforcement, and `PathSandbox` containment.
