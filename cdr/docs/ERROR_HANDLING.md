# DocShield Error Handling Guide

DocShield is fail-closed: an input is never released merely because an error occurred. Processing failures remove any partial output and route the original input to quarantine when the application can do so safely.

---

## 1. Exit Codes

| Code | Meaning | Typical Cause | Quarantine Triggered? |
|---:|---|---|---|
| **0** | **Success** | Clean input copied unchanged, or threat-bearing input sanitized, reconstructed, and verified. | No |
| **1** | **Operator / Input-Path Error** | Invalid arguments, same input/output path, unreadable input, or non-writable destination directory. | **No** (Input is not quarantined for operator error) |
| **2** | **Security / Processing Failure** | Unknown or spoofed format, parser failure, conversion failure, integrity failure, residual threat, unsupported/uninspectable content, resource limit exceeded, or quarantine decision. | **Yes** (Input is quarantined to `output/quarantine/`) |

---

## 2. Common User-Facing Messages & Actions

### File doesn't exist
- **Message:** `File doesn't exist: <path>`
- **Meaning:** The supplied input path does not point to an existing file.
- **Action:** Check the path and filename. Do not rename a suspicious file just to make it pass identification.

### Permission denied
- **Message:** `Permission denied while accessing the file. Check the file permissions and try again.`
- **Meaning:** DocShield could not read the input or write the requested output.
- **Action:** Verify file and directory permissions. On Windows, check whether another application has the file locked.

### Unknown or unsupported file format
- **Message:** `Unknown or unsupported file format.`
- **Meaning:** The bytes could not be confidently mapped to a supported document or archive format.
- **Action:** Keep the original isolated in quarantine. Verify that the file is complete and not corrupted.

### File type mismatch (Anti-Spoofing)
- **Message:** `File extension does not match the detected file format.`
- **Meaning:** The extension does not agree with the detected binary magic bytes (e.g. an executable renamed to `.pdf`).
- **Action:** Treat this as a security attack. Keep the quarantined file isolated.

### ZIP Nesting Depth Exceeded
- **Message:** `ZIP nesting depth exceeded the safe inspection limit. Maximum allowed depth: 5.`
- **Meaning:** The archive hierarchy exceeded the recursive nesting depth limit of 5 levels.
- **Action:** Keep the archive quarantined. Deep nesting is an evasion or resource-exhaustion technique.

### ZIP Archive Count Exceeded
- **Message:** `ZIP archive count exceeded the safe inspection limit. Maximum allowed archives: 1000.`
- **Meaning:** The cumulative count of nested archives in the tree exceeded 1,000.
- **Action:** Keep the archive quarantined.

### ZIP Entry Count Exceeded
- **Message:** `ZIP entry count exceeded the safe inspection limit.`
- **Meaning:** The cumulative count of entries in the ZIP tree exceeded 10,000.
- **Action:** Keep the archive quarantined. Protects against archive inflation attacks.

### ZIP Decompressed Data Exceeded
- **Message:** `ZIP decompressed data exceeded the safe inspection limit.`
- **Meaning:** Global decompressed data budget (500 MB) or single entry budget (100 MB) was exceeded.
- **Action:** Keep the archive quarantined. Protects against decompression bombs.

### ZIP Working-Storage Usage Exceeded
- **Message:** `ZIP working-storage usage exceeded the safe inspection limit.`
- **Meaning:** Temporary disk/memory consumption during disarming exceeded the 750 MB working storage limit.
- **Action:** Keep the archive quarantined.

### Damaged or Invalid ZIP
- **Message:** `The file is damaged, incomplete, or is not a valid ZIP package.`
- **Meaning:** Central directory, end-of-central-directory header, or archive structure is corrupted.
- **Action:** Keep the file isolated in quarantine.

### Unsafe package path / path traversal
- **Message:** `The file contains an unsafe package path and cannot be processed safely.`
- **Meaning:** An entry path contains `..`, leading slashes, Windows drive colons, or null bytes.
- **Action:** DocShield quarantines the file and prevents Zip Slip directory traversal.

### Duplicate package entries
- **Message:** `The file contains duplicate package entries and cannot be processed safely.`
- **Meaning:** The archive contains duplicate entry paths after case-insensitive normalization.
- **Action:** Treat the package as untrusted.

### LibreOffice conversion failed
- **Message:** `LibreOffice conversion failed.` / `LibreOffice <format> conversion timed out after 60 seconds.`
- **Meaning:** A legacy DOC/PPT/XLS conversion subprocess returned an error, timed out, or exceeded resource limits.
- **Action:** Check LibreOffice installation on the host or container environment.

### Threat could not be removed
- **Message:** `A detected threat could not be completely removed.`
- **Meaning:** A blocking security finding remained after sanitization/reconstruction passes.
- **Action:** Output is deleted, and the input is quarantined.

### Integrity validation failed
- **Message:** `Post-reconstruction integrity validation failed.`
- **Meaning:** The reconstructed file could not be proven structurally valid.
- **Action:** Output is deleted, and the input is quarantined.

---

## 3. Quarantine Behavior

When a security failure occurs:
1. Any partial output file is deleted immediately via `safeDelete`.
2. The original input is stored in `output/quarantine/<timestamp>_<safeName>.quarantined` via [`QuarantineManager`](../src/main/java/security/QuarantineManager.java).
3. A companion note `<timestamp>_<safeName>.quarantined.txt` is created recording the original path, SHA-256 hash, and reason.
4. The process exits with code 2.
