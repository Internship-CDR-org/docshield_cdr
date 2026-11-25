# Plain Text (TXT) Processing in DocShield

## 1. Overview

DocShield supports plain-text file identification, parsing, validation and processing.

Unlike structured Office documents, plain-text files do not contain embedded document structures such as macros, scripts, worksheets or embedded objects.

The TXT processor validates the input encoding, preserves the original content and verifies the output using SHA-256.

## 2. Main Components

| Component | Responsibility |
|---|---|
| FileIdentifier | Identifies and validates the input format |
| TextParser | Decodes text using supported character encodings |
| TextCDRProcessor | Controls TXT validation, copying and integrity verification |
| CDRFileUtil | Provides file-copying and SHA-256 functionality |
| DocumentModel | Stores extracted text content and text components |

## 3. Processing Workflow

1. Validate that the input exists and is a regular file.
2. Identify the actual file format.
3. Confirm that the identified format is TEXT.
4. Parse the file to validate its character encoding.
5. Calculate the original SHA-256 hash.
6. Copy the original text file to the output location.
7. Calculate the output SHA-256 hash.
8. Compare the original and output hashes.
9. Return the CDR processing result.

If the SHA-256 hashes do not match, the output file is deleted and an integrity error is reported.

## 4. Supported Character Encodings

TextParser supports:

- UTF-8
- UTF-8 with BOM
- UTF-16 Little Endian with BOM
- UTF-16 Big Endian with BOM

The parser uses a strict character decoder.

Malformed input and unmappable characters are reported as decoding errors rather than silently replaced.

## 5. Text Parsing

TextParser:

- Checks that the input exists.
- Confirms that the input is a regular file.
- Enforces a maximum file size of 10 MB.
- Reads the file content.
- Detects supported byte-order marks.
- Decodes the content using the appropriate character encoding.
- Creates a DocumentModel.
- Stores the extracted text as content and a TextComponent.

## 6. Content Disarm and Reconstruction Approach

Plain-text documents do not contain active Office structures such as macros, embedded objects or document scripts.

Therefore, the current TXT processor uses a validation-and-preservation approach rather than reconstructing the document.

After successful format identification and encoding validation, the original text is copied without modification.

## 7. Integrity Verification

The processor calculates:

- Original input SHA-256.
- Output file SHA-256.

Both hashes must match.

If verification fails, the output is deleted and processing stops with an IOException.

## 8. Error Handling

The processor rejects:

- Missing input files.
- Non-regular input files.
- Invalid plain-text formats.
- Unsupported or invalid character encoding.
- Files exceeding the 10 MB parsing limit.
- Output files that fail SHA-256 integrity verification.

## 9. Security Considerations

The implementation includes:

- File-format identification.
- Strict character decoding.
- Maximum input-size enforcement.
- SHA-256 integrity verification.
- Output deletion when integrity verification fails.

The TXT module validates and preserves plain text; it does not perform semantic malware detection or remove suspicious textual content.

## 10. Testing

TXT-related tests include:

- TextParserTest
- TextCDRProcessorTest
- FileIdentifierTextTest

The tests cover text parsing, supported encoding behavior, large-file handling and processor output integrity.

The project-wide Maven test suite previously completed with 166 tests passing, zero failures and zero errors.

## 11. Conclusion

The DocShield TXT module identifies, validates, parses and preserves plain-text documents.

It uses strict encoding validation, input-size restrictions and SHA-256 verification to ensure that successfully processed text files retain their original content.
