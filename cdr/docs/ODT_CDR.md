# ODT Content Disarm and Reconstruction (CDR)

## 1. Overview

DocShield provides Content Disarm and Reconstruction (CDR) processing for OpenDocument Text (ODT) files.

An ODT document is a ZIP-based package containing XML document content, metadata, styles, manifest information and potentially embedded resources.

The ODT CDR implementation validates the package, analyzes its contents, identifies suspicious or dangerous elements, sanitizes documents containing blocking findings and verifies reconstructed output.

## 2. Main Components

| Component | Responsibility |
|---|---|
| ODTParser | Extracts document text and package structure |
| ODTIntegrityValidator | Validates ZIP structure, MIME type and XML integrity |
| ODTThreatAnalyzer | Detects suspicious and potentially dangerous content |
| ODTThreatSanitizer | Coordinates sanitization and reconstruction |
| ODTReconstructionWriter | Reconstructs the sanitized ODT package |
| ODTCDRProcessor | Controls the complete CDR workflow |

## 3. Processing Workflow

1. Validate the input file.
2. Validate ODT package integrity.
3. Calculate the original SHA-256 hash.
4. Analyze the original document.
5. Identify blocking security findings.
6. Copy clean documents without modification.
7. Sanitize and reconstruct documents containing blocking findings.
8. Validate the reconstructed output.
9. Perform post-reconstruction threat analysis.
10. Calculate the output SHA-256 hash.

The processor performs up to three post-reconstruction verification passes.

## 4. Package Integrity Validation

ODTIntegrityValidator checks:

- Required mimetype entry.
- Correct ODT MIME type.
- Mimetype as the first ZIP entry.
- Uncompressed mimetype entry.
- Required content.xml.
- Required META-INF/manifest.xml.
- XML validity using secure XML parsing.
- Duplicate ZIP entry names.
- Unsafe paths and directory traversal.
- Maximum 1,000 ZIP entries.
- Maximum 20 MB per entry.
- Maximum 100 MB total uncompressed size.

Secure XML parsing disables DTD declarations and external entity access.

## 5. Threat Analysis

ODTThreatAnalyzer examines package entries and supported XML components.

It identifies:

- Script and macro resources.
- Script and event-listener XML elements.
- Dangerous event attributes.
- Dangerous URI schemes.
- Embedded objects.
- Potentially executable binary resources.
- Path traversal entries.
- Suspicious or malformed XML.
- Excessive package entries and sizes.

Dangerous URI schemes include:

- javascript:
- vbscript:
- data:
- file:
- macro:
- vnd.sun.star.script:

Ordinary HTTP, HTTPS and FTP hyperlinks are reported as informational observations rather than automatically classified as malicious.

## 6. Sanitization and Reconstruction

ODTThreatSanitizer coordinates the reconstruction process through ODTReconstructionWriter.

The reconstruction process:

- Creates a new ZIP package.
- Restores the correct ODT mimetype as the first uncompressed entry.
- Removes unsafe package paths.
- Removes script and macro resources.
- Removes embedded object resources.
- Removes unsupported executable resources.
- Securely parses and rewrites supported XML components.
- Removes dangerous XML elements.
- Removes unsafe event attributes.
- Removes dangerous URI attributes.
- Removes corresponding active-resource manifest references.

Ordinary external hyperlinks are retained by the reconstruction policy.

## 7. Clean Document Handling

When the analyzer finds no blocking findings, the processor preserves the original document without reconstruction.

It calculates SHA-256 hashes before and after copying and verifies that they match.

## 8. Post-Reconstruction Verification

For reconstructed documents, DocShield checks:

- Output file existence.
- Output file size.
- ODT package integrity.
- XML validity.
- Final threat findings.
- Threat-removal status.

Verification can be repeated up to three passes.

The processor reports whether output reconstruction, integrity validation and threat removal succeeded.

## 9. Security and Resource Limits

The implementation includes:

- Secure XML parser configuration.
- ZIP entry-count restrictions.
- Per-entry size restrictions.
- Total package size restrictions.
- ZIP path traversal checks.
- Secure temporary-file handling.
- SHA-256 integrity verification.

## 10. Testing

ODT-related tests include:

- ODTCDRProcessorTest
- ODTIntegrityValidatorTest
- ODTThreatAnalyzerTest

The project-wide Maven test suite previously completed with 166 tests passing, zero failures and zero errors.

## 11. Conclusion

The DocShield ODT module validates, analyzes, sanitizes and reconstructs OpenDocument Text packages.

It combines package integrity validation, threat analysis, XML sanitization, reconstruction and post-processing verification to provide an ODT CDR workflow.
