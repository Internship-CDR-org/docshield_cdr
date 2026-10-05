# ZIP Processing Subsystem (`processing.zip`)

This package contains the hardened Content Disarm and Reconstruction processor for ZIP archives.

---

## 1. Architectural Purpose

[`ZipCDRProcessor.java`](ZipCDRProcessor.java) treats ZIP archives as recursive, untrusted containers. Rather than inspecting only the top-level central directory, it traverses the complete archive hierarchy down to nested archives, disarms embedded documents using their native CDR processors, strips native executable and EICAR payloads, neutralizes directory traversal and duplicate entries, and reconstructs a verified clean container.

---

## 2. Processing Lifecycle

1. **Archive Size & Pre-Flight Validation**: Asserts input file is within the maximum archive size (512 MB).
2. **Recursive Traversal**: Evaluates entries level-by-level up to nesting depth 5.
3. **Path Traversal & Collision Defense**: Normalizes backslashes to forward slashes; rejects paths with `..`, leading slashes, or Windows drive prefixes (`C:/`); eliminates case-insensitive duplicate entries.
4. **Declared vs Decoded Size Verification**: Rejects size mismatches where declared entry size disagrees with actual decompressed bytes.
5. **Native Executable & EICAR Detection**: Scans entry headers for PE/MZ, ELF, and Mach-O executables, as well as the standard EICAR string, removing them from the archive.
6. **Inner Document CDR**: Identifies inner document formats (`.pdf`, `.doc`, `.docx`, `.ppt`, `.pptx`, `.xls`, `.xlsx`, `.rtf`) and delegates them to their corresponding format `CDRProcessor` running in quiet mode (`CDRConsoleReporter.runQuietly`). If an inner document cannot be safely sanitized, the entire ZIP archive fails closed and is quarantined.
7. **Passive Content Retention**: Retains known passive formats (`.txt`, `.csv`, `.log`, `.json`, `.yaml`, `.yml`, `.md`, `.ini`, `.cfg`, `.conf`) after bounded content inspection.
8. **Clean Copy Optimization**: If all levels of the ZIP tree are clean, copies the original archive byte-for-byte with SHA-256 identity verification.
9. **Reconstruction & Tree Validation**: If threats were removed, serializes a fresh ZIP archive and runs recursive tree validation (`validateZipTree`) on the final artifact before release.

---

## 3. Configured Resource Limits (Fail-Closed)

The following limits are strictly enforced globally across the complete ZIP processing tree:

| Parameter | Limit Value | Description |
|---|---|---|
| `MAX_NESTING_DEPTH` | 5 levels | Maximum depth of nested archives |
| `MAX_ARCHIVE_COUNT` | 1,000 archives | Total archive count across tree |
| `MAX_TOTAL_ENTRIES` | 10,000 entries | Maximum cumulative entries in tree |
| `MAX_ARCHIVE_FILE_BYTES` | 512 MB | Maximum single archive file size on disk |
| `MAX_ENTRY_BYTES` | 100 MB | Maximum uncompressed size of a single entry |
| `MAX_TOTAL_UNCOMPRESSED_BYTES` | 500 MB | Maximum cumulative decompressed bytes budget |
| `MAX_TOTAL_COMPRESSED_BYTES` | 500 MB | Maximum cumulative compressed bytes budget |
| `MAX_ENTRY_COMPRESSED_BYTES` | 200 MB | Maximum compressed size of a single entry |
| `MAX_WORKING_BYTES` | 750 MB | Maximum temporary working storage budget |
| `MAX_COMPRESSION_RATIO` | 100.0:1 | Compression bomb ratio threshold (for entries >= 1 MB) |
| `MAX_ENTRY_NAME_BYTES` | 4,096 bytes | Maximum UTF-8 length for entry names |
| `MAX_COMMENT_BYTES` | 64 KB | Maximum entry comment metadata size |
| `MAX_EXTRA_BYTES` | 64 KB | Maximum entry extra-field metadata size |

---

## 4. Key Classes

- [`ZipCDRProcessor`](ZipCDRProcessor.java): Primary processor implementing the `CDRProcessor` interface.
- `ZipBudget`: Tracks global entry counts, decompressed bytes, compressed bytes, working storage, and nesting depth.
- `ZipInspection`: Internal record holding sanitization state and path to temporary reconstructed archives.
- `ZipResourceLimitException`: Dedicated `IOException` subclass signaling resource boundary exhaustion triggering fail-closed quarantine.
