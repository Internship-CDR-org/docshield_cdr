# ZIP CDR Security Model

## Scope

DocShield treats ZIP as an untrusted recursive container. ZIP CDR does not stop at the first archive level: every nested ZIP is inspected until the configured recursion/resource budget is reached.

## Recursive processing

For each non-directory entry:

1. Validate the entry name and metadata.
2. Enforce declared compressed/uncompressed size and compression-ratio limits.
3. Decode the entry through a bounded stream into temporary storage.
4. Detect high-confidence EICAR/native executable signatures without trusting the filename.
5. Identify the actual format.
6. If the entry is ZIP, recursively inspect it.
7. If the entry is a supported document format, invoke that format's existing CDR processor.
8. If the inner CDR produces a safe sanitized artifact, replace the original entry with it.
9. If an entry is a known passive format (for example TXT/CSV/JSON), retain it after bounded inspection.
10. Unknown, active, malformed, or uninspectable content fails closed and causes the containing ZIP to be quarantined.

## Resource limits

The limits are global across the complete ZIP tree unless stated otherwise:

| Limit | Value | Action when exceeded |
|---|---:|---|
| Maximum nested ZIP depth | 5 | Quarantine original input |
| Maximum ZIP archives | 1,000 | Quarantine original input |
| Maximum total entries | 10,000 | Quarantine original input |
| Maximum input/archive size | 512 MiB | Quarantine original input |
| Maximum single decoded entry | 100 MiB | Quarantine original input |
| Maximum total decoded bytes | 500 MiB | Quarantine original input |
| Maximum total compressed bytes | 500 MiB | Quarantine original input |
| Maximum single compressed entry | 200 MiB | Quarantine original input |
| Maximum compression ratio | 100:1 for entries >= 1 MiB | Quarantine original input |
| Maximum entry-name length | 4 KiB UTF-8 | Quarantine original input |
| Maximum entry comment | 64 KiB UTF-8 | Quarantine original input |
| Maximum extra-field bytes | 64 KiB | Quarantine original input |
| Maximum temporary working bytes | 750 MiB | Quarantine original input |
| Stream buffer | 8 KiB | Prevents whole-entry memory allocation |

These limits are deliberately fail-closed. A resource-limit violation is not converted into an ordinary removable finding because continuing to process the archive could leave an incompletely inspected attack surface. The top-level `Main` gatekeeper catches the processing failure and quarantines the original ZIP.

## Sanitization vs quarantine

### Sanitized

A known, removable threat such as EICAR, a native executable entry, path traversal, or a threat successfully removed by a supported inner CDR processor causes ZIP reconstruction. The output is recursively validated before release.

### Quarantined

The complete input ZIP is quarantined when DocShield cannot safely complete inspection, including:

- maximum recursion depth exceeded;
- archive/entry/decoded-byte/working-storage limits exceeded;
- malformed or undecodable ZIP data;
- unsupported or unknown active content that cannot be safely classified;
- a supported inner CDR processor fails;
- an inner CDR reports blocking content but cannot produce a verified sanitized replacement;
- reconstructed output fails recursive validation.

## Important guarantee

A ZIP is never reported as clean merely because its outer central directory is valid. A clean release requires completion of the configured recursive inspection budget and successful validation of the reconstructed tree.

The implementation does **not** claim that arbitrary malware can be detected by signatures alone. Unsupported content is therefore fail-closed rather than silently declared safe.
