package processing.odt;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import processing.common.CDRResult;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class ODTCDRProcessorTest {

    @TempDir
    Path tempDir;

    private final ODTCDRProcessor processor =
            new ODTCDRProcessor();

    private static final String MIME =
            "application/vnd.oasis.opendocument.text";

    private static final String CONTENT =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
            "<office:document-content " +
            "xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" " +
            "xmlns:text=\"urn:oasis:names:tc:opendocument:xmlns:text:1.0\">" +
            "<office:body><office:text>" +
            "<text:p>DocShield ODT processor test.</text:p>" +
            "</office:text></office:body>" +
            "</office:document-content>";

    private static final String MANIFEST =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
            "<manifest:manifest " +
            "xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\">" +
            "<manifest:file-entry manifest:full-path=\"/\" " +
            "manifest:media-type=\"" + MIME + "\"/>" +
            "</manifest:manifest>";

    @Test
    void cleanODTIsCopiedUnchangedWithSHA256Match() throws Exception {

        Path input = tempDir.resolve("clean.odt");
        Path output = tempDir.resolve("clean-output.odt");

        createODT(input, false);

        CDRResult result =
                processor.process(input, output, false);

        assertTrue(result.isOutputReady());
        assertTrue(result.isOriginalCopied());
        assertFalse(result.isReconstructionSuccessful());
        assertTrue(result.isIntegrityPassed());
        assertTrue(result.isThreatRemoved());

        assertNotNull(result.getInputSha256());
        assertEquals(
                result.getInputSha256(),
                result.getOutputSha256()
        );

        assertEquals(
                Files.size(input),
                Files.size(output)
        );

        assertArrayEquals(
                Files.readAllBytes(input),
                Files.readAllBytes(output)
        );
    }

    @Test
    void scriptResourceIsSanitizedAndReconstructed() throws Exception {

        Path input = tempDir.resolve("script-test.odt");
        Path output = tempDir.resolve("sanitized-output.odt");

        createODT(input, true);

        CDRResult result =
                processor.process(input, output, false);

        assertTrue(result.isOutputReady());
        assertTrue(result.isReconstructionSuccessful());
        assertFalse(result.isOriginalCopied());
        assertTrue(result.isIntegrityPassed());
        assertTrue(result.isThreatRemoved());

        assertTrue(result.hasThreats());
        assertTrue(result.getFinalFindings().isEmpty());

        assertNotNull(result.getInputSha256());
        assertNotNull(result.getOutputSha256());
        assertNotEquals(
                result.getInputSha256(),
                result.getOutputSha256()
        );

        try (var zip = new java.util.zip.ZipFile(output.toFile())) {

            assertNotNull(zip.getEntry("content.xml"));
            assertNotNull(zip.getEntry("META-INF/manifest.xml"));

            assertNull(
                    zip.getEntry("Scripts/test.js"),
                    "Script resource should be removed."
            );
        }
    }

    @Test
    void invalidODTStructureIsRejected() throws Exception {

        Path input = tempDir.resolve("invalid.odt");
        Path output = tempDir.resolve("invalid-output.odt");

        try (ZipOutputStream zip =
                     new ZipOutputStream(Files.newOutputStream(input))) {

            zip.putNextEntry(new ZipEntry("notes.txt"));
            zip.write("Not a valid ODT package".getBytes());
            zip.closeEntry();
        }

        assertThrows(
                IOException.class,
                () -> processor.process(input, output, false)
        );

        assertFalse(Files.exists(output));
    }

    private void createODT(
            Path path,
            boolean includeScript) throws Exception {

        try (ZipOutputStream zip =
                     new ZipOutputStream(Files.newOutputStream(path))) {

            addStoredEntry(zip, "mimetype", MIME);

            addEntry(zip, "content.xml", CONTENT);
            addEntry(zip, "META-INF/manifest.xml", MANIFEST);

            if (includeScript) {
                addEntry(
                        zip,
                        "Scripts/test.js",
                        "This is a harmless script test fixture."
                );
            }
        }
    }

    private void addStoredEntry(
            ZipOutputStream zip,
            String name,
            String content) throws Exception {

        byte[] data = content.getBytes(
                java.nio.charset.StandardCharsets.UTF_8
        );

        CRC32 crc = new CRC32();
        crc.update(data);

        ZipEntry entry = new ZipEntry(name);
        entry.setMethod(ZipEntry.STORED);
        entry.setSize(data.length);
        entry.setCompressedSize(data.length);
        entry.setCrc(crc.getValue());

        zip.putNextEntry(entry);
        zip.write(data);
        zip.closeEntry();
    }

    private void addEntry(
            ZipOutputStream zip,
            String name,
            String content) throws Exception {

        zip.putNextEntry(new ZipEntry(name));
        zip.write(
                content.getBytes(
                        java.nio.charset.StandardCharsets.UTF_8
                )
        );
        zip.closeEntry();
    }
}
