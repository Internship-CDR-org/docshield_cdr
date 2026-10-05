# File Identification Subsystem (`identification`)

This package is responsible for safely detecting document formats and extracting basic metadata from files before any parsing is attempted.

---

## 1. Purpose
The purpose of the `identification` package is to inspect input files, verify their format using binary magic numbers (signatures) rather than relying solely on file extensions, calculate cryptographic hashes (SHA-256), and determine if the extension matches the actual binary content. This prevents extension-spoofing attacks.

---

## 2. Files in this Directory
| File | Responsibility | Important Classes/Interfaces/Enums |
| :--- | :--- | :--- |
| [`Format.java`](Format.java) | Defines the supported document and archive formats in DocShield (`PDF`, `DOC`, `DOCX`, `PPT`, `PPTX`, `XLS`, `XLSX`, `RTF`, `ZIP`, `UNKNOWN`). | `Format` (enum) |
| [`FileInfo.java`](FileInfo.java) | Read-only container storing filename, size, extension, MIME type, SHA-256 hash, detected `Format`, validity status, and extension mismatch flags. | `FileInfo` |
| [`FileIdentifier.java`](FileIdentifier.java) | Implements signature checking (magic bytes) and checks ZIP archives internally to distinguish DOCX, PPTX, XLSX, and generic ZIP formats. | `FileIdentifier` |

---

## 3. How the Directory Fits into DocShield
This is the first step in the DocShield CDR pipeline. `Main` invokes `FileIdentifier` to determine the format. The resulting `FileInfo` object is then used to select the parser and CDR processor.

```
Input File Path
       │
       ▼
FileIdentifier.identify()
       │
       ├─► Read header bytes (verify magic signature)
       ├─► Inspect OOXML ZIP structures (Content_Types.xml, main XML parts)
       ├─► Fall back to Format.ZIP if non-OOXML archive has .zip extension
       ├─► Calculate SHA-256 hash
       │
       ▼
FileInfo (Format, validity status, extension match, etc.)
       │
       ▼
Main (Routes to corresponding CDRProcessor)
```

---

## 4. Format Detection Rules
### `FileIdentifier`
- **Signature Detection**: Probes the beginning of the file to match magic headers:
  - `%PDF-` -> `PDF`
  - `{\rtf` (with optional UTF-8 BOM `\xEF\xBB\xBF`) -> `RTF`
  - `D0 CF 11 E0 A1 B1 1A E1` -> OLE compound binary files (DOC, PPT, XLS). Subformat is verified via extension.
  - `PK\x03\x04`, `PK\x05\x06`, or `PK\x07\x08` -> ZIP container. Scanned deeper for OOXML structure:
    - `[Content_Types].xml` + `word/document.xml` -> `DOCX`
    - `[Content_Types].xml` + `ppt/presentation.xml` -> `PPTX`
    - `[Content_Types].xml` + `xl/workbook.xml` -> `XLSX`
    - If not OOXML, verifies `.zip` extension -> `ZIP`.
- **Anti-Spoofing Verification**: The system checks if the detected magic-number format matches the file extension. If there is a mismatch (e.g., an executable or script renamed to `.docx` or `.pdf`), the file is marked as invalid (`valid = false`, `extensionMatch = false`), triggering fail-closed quarantine.
