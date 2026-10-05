# CDR Processing Subsystem (`processing`)

The `processing` package orchestrates the end-to-end Content Disarm and Reconstruction (CDR) lifecycle across all supported document and archive formats.

---

## 1. Architectural Purpose

The processing layer translates raw input files into safe, verified output artifacts. It coordinates:
1. Pre-sanitization threat analysis.
2. Capability disarming and sanitization.
3. Physical reconstruction and serialization into clean containers.
4. Bounded post-reconstruction hardening loops (up to 3 passes).
5. Structural integrity validation and security re-analysis.
6. Recursive container traversal and delegation for ZIP archives.
7. Clean copy optimization with SHA-256 byte-for-byte identity preservation when inputs are verified clean.

---

## 2. Directory Structure and Subsystem Map

```
processing/
├── README.md                      # This architectural document
├── common/                        # Shared contracts, result models, console reporting, and file utilities
│   ├── README.md
│   ├── CDRProcessor.java          # Core execution interface
│   ├── CDRResult.java             # Immutable outcome and telemetry model
│   ├── CDRConsoleReporter.java    # Standardized concise console logging
│   └── CDRFileUtil.java           # SHA-256 calculation and clean-copy utilities
├── docx/                          # DOCX pipeline orchestrator
│   └── DOCXCDRProcessor.java
├── pptx/                          # PPTX pipeline orchestrator
│   └── PPTXCDRProcessor.java
├── xlsx/                          # XLSX pipeline orchestrator
│   └── XLSXCDRProcessor.java
├── doc/                           # Legacy DOC -> sandboxed conversion -> DOCX CDR
│   └── DOCCDRProcessor.java
├── ppt/                           # Legacy PPT -> sandboxed conversion -> PPTX CDR
│   └── PPTCDRProcessor.java
├── xls/                           # Legacy XLS -> sandboxed conversion -> XLSX CDR
│   └── XLSCDRProcessor.java
├── rtf/                           # RTF dedicated CDR pipeline orchestrator
│   └── RTFCDRProcessor.java
├── pdf/                           # Multi-pass PDF disarmer & verifier
│   └── PDFCDRProcessor.java
└── zip/                           # Hardened recursive ZIP container processor
    ├── README.md
    └── ZipCDRProcessor.java
```

---

## 3. High-Level Processing Lifecycle

```
                    Input File Path
                          │
                          ▼
            Format Identification & Routing
                          │
         ┌────────────────┼────────────────┐
         ▼                ▼                ▼
   Modern Documents  Legacy Office   ZIP Archive
(DOCX,PPTX,XLSX,PDF,RTF) (DOC,PPT,XLS)    (ZIP)
         │                │                │
         │         1. Pre-Conversion       │
         │            Analysis (OLE)       │
         │                │                │
         │         2. Sandboxed Convert    │
         │            (LibreOffice)        │
         │                │                │
         ▼                ▼                ▼
   Threat Analysis ◄── Converted OOXML  Recursive Tree Traversal
         │                                 │
         ├─► Clean? ──► Byte Copy (SHA-256 Identity) ──► PASS
         │
         ▼ (Actionable Findings)
   Sanitization & Disarming
         │
   Reconstruction / Container Serialization
         │
   Post-Reconstruction Loop (Up to 3 passes / Tree Validation)
         │
         ├─► Structural Integrity Validation (validation.*)
         ├─► Security Re-analysis (threat.*)
         └─► Embedded Content Inspection
         │
         ▼
   Final Gate: Both Passed?
         ├── YES ──► Output Released (exit 0)
         └── NO  ──► Output Deleted + Quarantine (exit 2)
```
