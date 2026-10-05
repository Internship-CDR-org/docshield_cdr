# Legacy PPT Threat Analysis (`threat.ppt`)

This package provides pre-conversion threat analysis for legacy binary PowerPoint (`.ppt`) presentations.

---

## 1. Architectural Purpose

[`PPTThreatAnalyzer.java`](PPTThreatAnalyzer.java) delegates to [`LegacyOfficeThreatAnalyzer`](../legacy/LegacyOfficeThreatAnalyzer.java) to inspect legacy binary PowerPoint 97-2003 `.ppt` files prior to sandboxed LibreOffice conversion.

It detects:
- OLE2 storage trees and VBA macro streams (`ThreatType.VBA_PROJECT`).
- Binary presentation `InteractiveInfoAtom` records (`0x0FF3`) containing interactive action triggers capable of launching macros or external programs (`ThreatType.DANGEROUS_ACTION`).
- Command and script execution strings (`powershell.exe`, `-encodedcommand`, `wscript.shell`).
