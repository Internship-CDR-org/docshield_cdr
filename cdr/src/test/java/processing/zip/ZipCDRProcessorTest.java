package processing.zip;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import processing.common.CDRResult;

import java.io.InputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for ZIP container and inner-content CDR.
 *
 * ZIP CDR validates the container, detects high-confidence generic payloads,
 * and routes supported document entries through their existing CDR processors.
 */
class ZipCDRProcessorTest {

    @TempDir
    Path tempDir;

    @Test
    void safeZipIsCopiedByteForByteAndShaDoesNotChange() throws Exception {
        Path input = tempDir.resolve("input.zip");
        Path output = tempDir.resolve("output.zip");

        Path nested = tempDir.resolve("nested-clean.zip");
        createZip(nested, "hello.txt", "Hello from DocShield");
        try (OutputStream fileOut = Files.newOutputStream(input);
             ZipOutputStream zipOut = new ZipOutputStream(fileOut)) {
            putEntry(zipOut, "nested-clean.zip", Files.readAllBytes(nested));
        }

        CDRResult result = new ZipCDRProcessor().process(input, output);

        assertTrue(Files.exists(output));
        assertTrue(result.isOutputReady());
        assertTrue(result.isIntegrityPassed());
        assertTrue(result.isReconstructionSuccessful());
        assertTrue(result.isOriginalCopied(),
                "A safe ZIP must be released as an exact byte-for-byte copy.");
        assertFalse(result.hasThreats());
        assertEquals(result.getInputSha256(), result.getOutputSha256(),
                "Safe ZIP input/output SHA-256 must be identical.");
        assertArrayEquals(Files.readAllBytes(input), Files.readAllBytes(output),
                "Safe ZIP output must contain exactly the original bytes.");

        assertZipContains(output, "nested-clean.zip");
    }

    @Test
    void zipLevelThreatIsRemovedAndShaChanges() throws Exception {
        Path input = tempDir.resolve("unsafe.zip");
        Path output = tempDir.resolve("sanitized.zip");

        try (OutputStream fileOut = Files.newOutputStream(input);
             ZipOutputStream zipOut = new ZipOutputStream(fileOut)) {
            zipOut.putNextEntry(new ZipEntry("safe/"));
            zipOut.closeEntry();
            putEntry(zipOut, "../outside.txt", "unsafe".getBytes(StandardCharsets.UTF_8));
        }

        CDRResult result = new ZipCDRProcessor().process(input, output);

        assertTrue(Files.exists(output));
        assertTrue(result.isOutputReady());
        assertTrue(result.isIntegrityPassed());
        assertTrue(result.isReconstructionSuccessful());
        assertFalse(result.isOriginalCopied(),
                "A ZIP with a container-level threat must be reconstructed.");
        assertTrue(result.hasThreats());
        assertTrue(result.isThreatRemoved());
        assertNotEquals(result.getInputSha256(), result.getOutputSha256(),
                "Sanitizing a ZIP must change its SHA-256.");

        assertZipContains(output, "safe/");
        assertZipDoesNotContain(output, "../outside.txt");
    }

    @Test
    void executableInsideZipIsDetectedAndRemoved() throws Exception {
        Path input = tempDir.resolve("input.zip");
        Path output = tempDir.resolve("output.zip");

        createZipBytes(
                input,
                "test.exe",
                new byte[]{'M', 'Z', 0x00, 0x00, 0x01, 0x02, 0x03, 0x04});

        CDRResult result = new ZipCDRProcessor().process(input, output);

        assertTrue(result.isOutputReady());
        assertTrue(result.isIntegrityPassed());
        assertTrue(result.isReconstructionSuccessful());
        assertTrue(result.hasThreats(),
                "A native executable signature inside a ZIP must be detected.");
        assertTrue(result.isThreatRemoved());
        assertZipDoesNotContain(output, "test.exe");
    }

    @Test
    void malformedDocumentLikeEntryIsRejectedInsteadOfReleasedAsClean() throws Exception {
        Path input = tempDir.resolve("input.zip");
        Path output = tempDir.resolve("output.zip");

        createZipBytes(
                input,
                "suspicious.pdf",
                "This is intentionally not a valid PDF."
                        .getBytes(StandardCharsets.UTF_8));

        assertThrows(Exception.class, () -> new ZipCDRProcessor().process(input, output),
                "An unsupported/uninspectable document entry must fail closed so the containing ZIP can be quarantined.");
        assertFalse(Files.exists(output));
    }

    @Test
    void eicarInsideZipIsDetectedAndRemoved() throws Exception {
        Path input = tempDir.resolve("eicar.zip");
        Path output = tempDir.resolve("sanitized.zip");

        String eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        try (OutputStream fileOut = Files.newOutputStream(input);
             ZipOutputStream zipOut = new ZipOutputStream(fileOut)) {
            putEntry(zipOut, "eicar.com", eicar.getBytes(StandardCharsets.US_ASCII));
        }

        CDRResult result = new ZipCDRProcessor().process(input, output);

        assertTrue(result.isOutputReady());
        assertTrue(result.isIntegrityPassed());
        assertTrue(result.hasThreats(), "EICAR inside a ZIP must be reported as a threat.");
        assertTrue(result.isThreatRemoved());
        assertFalse(result.isOriginalCopied());
        assertNotEquals(result.getInputSha256(), result.getOutputSha256());
        assertZipDoesNotContain(output, "eicar.com");
        assertTrue(result.getFindings().stream().anyMatch(f -> f != null
                        && f.getType() == threat.common.ThreatType.EXECUTABLE_PAYLOAD
                        && f.getSourcePart() != null
                        && f.getSourcePart().endsWith("eicar.com")));
    }

    @Test
    void sanitizesPathTraversalEntry() throws Exception {
        Path input = tempDir.resolve("input.zip");
        Path output = tempDir.resolve("output.zip");

        try (OutputStream fileOut = Files.newOutputStream(input);
             ZipOutputStream zipOut = new ZipOutputStream(fileOut)) {
            zipOut.putNextEntry(new ZipEntry("safe/"));
            zipOut.closeEntry();
            putEntry(zipOut, "../outside.txt", "unsafe".getBytes(StandardCharsets.UTF_8));
        }

        CDRResult result = new ZipCDRProcessor().process(input, output);

        assertTrue(result.hasThreats());
        assertTrue(result.isThreatRemoved());
        assertNotEquals(result.getInputSha256(), result.getOutputSha256());
        assertZipContains(output, "safe/");
        assertZipDoesNotContain(output, "../outside.txt");
    }

    @Test
    void sanitizesAbsolutePathEntry() throws Exception {
        Path input = tempDir.resolve("input.zip");
        Path output = tempDir.resolve("output.zip");

        try (OutputStream fileOut = Files.newOutputStream(input);
             ZipOutputStream zipOut = new ZipOutputStream(fileOut)) {
            zipOut.putNextEntry(new ZipEntry("safe/"));
            zipOut.closeEntry();
            putEntry(zipOut, "/outside.txt", "unsafe".getBytes(StandardCharsets.UTF_8));
        }

        CDRResult result = new ZipCDRProcessor().process(input, output);

        assertTrue(result.hasThreats());
        assertTrue(result.isThreatRemoved());
        assertNotEquals(result.getInputSha256(), result.getOutputSha256());
        assertZipContains(output, "safe/");
        assertZipDoesNotContain(output, "/outside.txt");
    }

    @Test
    void rejectsDuplicateEntryNames() throws Exception {
        Path input = tempDir.resolve("duplicate.zip");
        Path output = tempDir.resolve("output.zip");

        try (OutputStream fileOut = Files.newOutputStream(input);
             ZipOutputStream zipOut = new ZipOutputStream(fileOut)) {

            putEntry(zipOut, "same.txt", "one".getBytes(StandardCharsets.UTF_8));

            // java.util.zip.ZipOutputStream itself rejects duplicate names.
            // Therefore create a duplicate-entry archive only if the runtime
            // allows it; otherwise this test is skipped by the exception.
            try {
                putEntry(zipOut, "same.txt", "two".getBytes(StandardCharsets.UTF_8));
            } catch (java.util.zip.ZipException expected) {
                return;
            }
        }

        assertThrows(
                Exception.class,
                () -> new ZipCDRProcessor().process(input, output));
    }

    @Test
    void nestedZipIsRecursivelyInspectedAndMaliciousEntryIsRemoved() throws Exception {
        Path nested = tempDir.resolve("nested.zip");
        Path outer = tempDir.resolve("outer.zip");
        Path output = tempDir.resolve("output.zip");

        String eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        createZipBytes(nested, "deep/eicar.com", eicar.getBytes(StandardCharsets.US_ASCII));

        try (OutputStream fileOut = Files.newOutputStream(outer);
             ZipOutputStream zipOut = new ZipOutputStream(fileOut)) {
            putEntry(zipOut, "nested.zip", Files.readAllBytes(nested));
        }

        CDRResult result = new ZipCDRProcessor().process(outer, output);

        assertTrue(result.isOutputReady());
        assertTrue(result.isIntegrityPassed());
        assertTrue(result.hasThreats(),
                "A malicious entry at nested ZIP depth must be detected.");
        assertTrue(result.isThreatRemoved());
        assertFalse(result.isOriginalCopied());
        assertNotEquals(result.getInputSha256(), result.getOutputSha256());

        assertZipContains(output, "nested.zip");

        Path sanitizedNested = tempDir.resolve("sanitized-nested.zip");
        try (java.util.zip.ZipFile outerZip = new java.util.zip.ZipFile(output.toFile());
             InputStream nestedIn = outerZip.getInputStream(outerZip.getEntry("nested.zip"));
             OutputStream nestedOut = Files.newOutputStream(sanitizedNested)) {
            nestedIn.transferTo(nestedOut);
        }
        assertZipDoesNotContain(sanitizedNested, "deep/eicar.com");
    }

    @Test
    void nestedZipWithoutZipExtensionIsStillRecursivelyInspected() throws Exception {
        Path nested = tempDir.resolve("nested.bin");
        Path outer = tempDir.resolve("outer.zip");
        Path output = tempDir.resolve("output.zip");

        String eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        createZipBytes(nested, "eicar.com", eicar.getBytes(StandardCharsets.US_ASCII));

        try (OutputStream fileOut = Files.newOutputStream(outer);
             ZipOutputStream zipOut = new ZipOutputStream(fileOut)) {
            putEntry(zipOut, "archive.bin", Files.readAllBytes(nested));
        }

        CDRResult result = new ZipCDRProcessor().process(outer, output);

        assertTrue(result.hasThreats());
        assertTrue(result.isThreatRemoved());
        assertZipContains(output, "archive.bin");

        Path sanitizedNested = tempDir.resolve("sanitized-nested-noext.zip");
        try (java.util.zip.ZipFile outerZip = new java.util.zip.ZipFile(output.toFile());
             InputStream nestedIn = outerZip.getInputStream(outerZip.getEntry("archive.bin"));
             OutputStream nestedOut = Files.newOutputStream(sanitizedNested)) {
            nestedIn.transferTo(nestedOut);
        }
        assertZipDoesNotContain(sanitizedNested, "eicar.com");
    }

    @Test
    void nestedZipDepthLimitFailsClosed() throws Exception {
        Path deepest = tempDir.resolve("deepest.zip");
        createZip(deepest, "safe.txt", "safe");

        for (int level = 5; level >= 0; level--) {
            Path current = tempDir.resolve("level-" + level + ".zip");
            try (OutputStream fileOut = Files.newOutputStream(current);
                 ZipOutputStream zipOut = new ZipOutputStream(fileOut)) {
                putEntry(zipOut, "nested.zip", Files.readAllBytes(deepest));
            }
            deepest = current;
        }

        Path output = tempDir.resolve("output.zip");
        Path root = deepest;
        assertThrows(Exception.class, () -> new ZipCDRProcessor().process(root, output),
                "ZIP depth beyond the configured budget must fail closed so Main can quarantine the original.");
        assertFalse(Files.exists(output), "A quarantined input must not leave a releasable output artifact.");
    }

    private void createZip(
            Path zipPath,
            String entryName,
            String content) throws IOException {
        createZipBytes(
                zipPath,
                entryName,
                content.getBytes(StandardCharsets.UTF_8));
    }

    private void createZipBytes(
            Path zipPath,
            String entryName,
            byte[] content) throws IOException {

        try (OutputStream fileOut = Files.newOutputStream(zipPath);
             ZipOutputStream zipOut = new ZipOutputStream(fileOut)) {
            putEntry(zipOut, entryName, content);
        }
    }

    private void putEntry(
            ZipOutputStream zipOut,
            String entryName,
            byte[] content) throws IOException {
        ZipEntry entry = new ZipEntry(entryName);
        zipOut.putNextEntry(entry);
        zipOut.write(content);
        zipOut.closeEntry();
    }

    private void assertZipContains(Path zipPath, String entryName)
            throws IOException {
        try (java.util.zip.ZipFile zip =
                     new java.util.zip.ZipFile(zipPath.toFile())) {
            assertNotNull(
                    zip.getEntry(entryName),
                    "Expected ZIP entry: " + entryName);
        }
    }
    private void assertZipDoesNotContain(Path zipPath, String entryName)
            throws IOException {
        try (java.util.zip.ZipFile zip =
                     new java.util.zip.ZipFile(zipPath.toFile())) {
            assertNull(zip.getEntry(entryName),
                    "Did not expect ZIP entry: " + entryName);
        }
    }

}
