# Legacy DOC Threat Analysis (`threat.doc`)

This package provides pre-conversion threat analysis for legacy binary Word (`.doc`) files.

---

## 1. Architectural Purpose

[`DOCThreatAnalyzer.java`](DOCThreatAnalyzer.java) inspects the raw OLE2 Compound File Binary Format (CFBF) of legacy Microsoft Word 97-2003 `.doc` files before any conversion to modern OpenXML (`.docx`) takes place.

Because external conversion tools (such as LibreOffice) can silently strip, discard, or fail on malicious macros without logging what was removed, pre-conversion inspection catalogs:
- VBA project storage trees (`vba`, `macros`, `_vba_project`).
- VBA macro streams (`dir`, `project`, `projectwm`).

All discovered findings are classified as `THREAT` (`ThreatType.VBA_PROJECT`) and aggregated into the final CDR report.
