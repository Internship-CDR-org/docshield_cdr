# CDR Console and Report Finding Flow

Every implemented CDR processor exposes the same two security snapshots:

1. **Analyzer Findings** — findings discovered before sanitization/reconstruction.
2. **Final Findings** — findings discovered by re-opening the reconstructed output and running the applicable security analyzer again.

The final snapshot is the post-CDR verification result. A zero-count final snapshot means no remaining blocking finding was detected by the applicable analyzer. The `threatsRemoved` result is still evaluated using the processor's format-specific and recursive safety checks.

## Console format

The console is intentionally a **summary view**, not a dump of forensic evidence.

For a top-level processor, the common reporter prints compact counts:

```text
PDF Analyzer findings : 17
PDF Final findings : 0
```

Individual finding descriptions, URLs, object names, evidence and other detailed information are kept out of the console and remain available in the CDR report.

### Nested CDR processing

ZIP entries may contain supported document formats that are processed recursively. Nested processors use the console reporter's quiet mode so their detailed analyzer/final snapshots do not flood the terminal.

Instead, after a nested processor completes, the reporter emits only a compact format-level summary when findings exist:

```text
PDF findings : 17
PDF remaining findings : 1
```

A clean nested document with zero analyzer findings produces no redundant `... findings : 0` line.

This means a PDF containing many external links, for example, does not print every URL to the terminal. The CLI communicates the important fact that findings were present and how many were found; the report contains the individual evidence and descriptions.

Operational status messages printed directly by a processor remain visible. This is intentional for useful lifecycle information such as legacy Office conversion:

```text
DocShield: DOC → DOCX conversion successful.
DocShield: Converted DOCX is ready for CDR sanitization and reconstruction.
```

These messages describe an important processing boundary rather than individual security findings.

## Reports

`CDRResult` stores the two snapshots separately. The report contains:

- `SECURITY FINDINGS` — original/pre-CDR findings
- `POST-CDR FINAL FINDINGS` — findings remaining after reconstruction and re-analysis
- `SANITIZATION` — actions performed, including legacy-format disarming performed by the conversion boundary when applicable
- `RECONSTRUCTION` — reconstruction and integrity status

This distinction is important for legacy formats because a conversion engine may remove active content before the modern-format analyzer runs. For DOC, the legacy binary document is inspected first so a macro is not incorrectly reported as absent merely because LibreOffice removed it.
