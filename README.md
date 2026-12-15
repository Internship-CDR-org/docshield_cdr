# DocShield CDR

DocShield is a Java command-line tool for **Content Disarm and Reconstruction (CDR)**. It inspects documents and ZIP archives, removes risky content where possible, then checks the resulting file before releasing it.

For example, a PDF can contain JavaScript alongside the text a reader needs. DocShield can remove the script, rebuild the PDF and check it again. If it cannot verify the result, it withholds the output and records the failure.

[Quick start](#quick-start) · [Supported formats](#supported-formats) · [Technical guide](cdr/README.md) · [Limitations](cdr/docs/LIMITATIONS.md)

## Quick start

Use Linux or WSL2 with **JDK 21**, **Maven 3.9+** and **Bubblewrap** (`bwrap`). Install LibreOffice for legacy Word, Excel and PowerPoint files.

```bash
git clone https://github.com/Internship-CDR-org/docshield_cdr.git
cd docshield_cdr/cdr

printf 'DocShield sample\n' > sample.txt
bash scripts/sandbox-run.sh sample.txt output/verified.txt
cmp sample.txt output/verified.txt
```

The launcher compiles the project and resolves Maven dependencies before starting the isolated Java process. The first build may need network access. The file processing step runs with networking disabled.

For this sample, DocShield validates the text encoding and copies the file unchanged. If the files match, `cmp` prints nothing and exits with status 0.

### Process a document

From the same `cdr/` directory, place a test PDF named `sample.pdf` there and run the command for your platform.

**Linux or WSL2**

```bash
bash scripts/sandbox-run.sh sample.pdf output/clean.pdf
```

**Windows PowerShell**

```powershell
.\scripts\sandbox-run.ps1 sample.pdf output\clean.pdf
```

Use a separate output path to keep the original intact. See the [deployment guide](cdr/docs/DEPLOYMENT.md) for sandbox options. Native Windows process isolation differs from Bubblewrap on Linux.

## Reading the result

The console summarizes what DocShield found in the input, what it changed and whether the output passed verification. For example, these fields can appear together in a successful run.

```text
Threat       : YES
Action       : SANITIZED
Output status: CLEAN
Integrity    : PASS
```

Here, `Threat` describes the **input**. The last two fields describe the **output**. Review the [audit report](cdr/docs/CDR_CONSOLE_AND_REPORT_FLOW.md) for individual findings and SHA-256 hashes.

| Location relative to `cdr/` | Contents |
| --- | --- |
| `output/clean.pdf` | Requested output for the PDF example, if released |
| `output/reports/` | Detailed processing reports |
| `output/quarantine/` | Quarantine records and withheld files |

A clean result means the file passed the checks implemented for its format. It does not guarantee that every possible threat is absent. Keep quarantined files separate from released output.

## Supported formats

| Input | Processing |
| --- | --- |
| PDF (`.pdf`) | Inspects PDF objects and actions, removes risky content such as JavaScript and checks the rebuilt file. |
| Word, Excel and PowerPoint (`.docx`, `.xlsx`, `.pptx`) | Examines package relationships, embedded objects and format-specific features such as spreadsheet formulas and slide actions. |
| Legacy Office (`.doc`, `.xls`, `.ppt`) | Inspects the original, converts it with LibreOffice and processes the resulting `.docx`, `.xlsx` or `.pptx` file. |
| Rich Text Format (`.rtf`) | Inspects RTF structures and verifies the reconstructed document. |
| [OpenDocument Text](cdr/docs/ODT_CDR.md) (`.odt`) | Checks the package, XML and manifest, then rebuilds the document if required. |
| [Plain text](cdr/docs/TEXT_CDR.md) (`.txt`) | Validates encoding and uses SHA-256 to verify a byte-for-byte copy. |
| [ZIP archives](cdr/docs/ZIP_SECURITY_MODEL.md) (`.zip`) | Recursively inspects supported entries within size and depth limits, then verifies the resulting archive. |

Removing active content can change document behavior. Legacy Office conversion also changes the file format, so a different output hash is expected. See [legacy format hash behavior](cdr/docs/LEGACY_FORMAT_SHA256_BEHAVIOR.md).

## Development

Run the test suite from `cdr/`, the directory containing [pom.xml](cdr/pom.xml).

```bash
mvn clean test
```

- [Architecture](cdr/docs/ARCHITECTURE.md) explains how files move through the processing pipeline.
- [Threat matrix](cdr/docs/CDR_THREAT_MATRIX.md) lists the content each processor checks.
- [Security model](cdr/docs/SECURITY_MODEL.md) describes isolation and verification boundaries.
- [Testing guide](cdr/docs/TESTING.md) covers the test suite and its requirements.
- [Error handling](cdr/docs/ERROR_HANDLING.md) explains how to investigate failed runs.
