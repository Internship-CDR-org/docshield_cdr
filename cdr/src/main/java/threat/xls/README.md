# Legacy XLS Threat Analysis (`threat.xls`)

This package provides pre-conversion threat analysis for legacy binary Excel (`.xls`) workbooks.

---

## 1. Architectural Purpose

[`XLSThreatAnalyzer.java`](XLSThreatAnalyzer.java) inspects legacy Microsoft Excel 97-2003 `.xls` binary workbooks before conversion to modern `.xlsx`.

It detects:
- OLE2 storage trees and VBA macro streams (`ThreatType.VBA_PROJECT`).
- Legacy BIFF8 workbook formulas containing Dynamic Data Exchange (DDE) command execution pipelines (e.g. `cmd|'/C ...'!A0`, `powershell|...`) (`ThreatType.DDE`).
- Embedded command strings and script markers (`ThreatType.EXECUTABLE_PAYLOAD`).
