package processing.odt;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class ODTIntegrityValidatorTest {

    @TempDir
    Path tempDir;

    private static final String MIME =
            "application/vnd.oasis.opendocument.text";

    private static final String CONTENT_XML = """
            <?xml version="1.0" encoding="UTF-8"?>
            <office:document-content
                xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0">
                <office:body/>
            </office:document-content>
            """;

    private static final String MANIFEST_XML = """
            <?xml version="1.0" encoding="UTF-8"?>
            <manifest:manifest
                xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"/>
            """;

    private void addStoredEntry(
            ZipOutputStream zip,
            String name,
            String value) throws Exception {

        byte[] data = value.getBytes(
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
            String value) throws Exception {

        zip.putNextEntry(new ZipEntry(name));
        zip.write(value.getBytes(
                java.nio.charset.StandardCharsets.UTF_8
        ));
        zip.closeEntry();
    }

    private Path createValidODT() throws Exception {

        Path file = tempDir.resolve("valid.odt");

        try (ZipOutputStream zip =
                     new ZipOutputStream(Files.newOutputStream(file))) {

            addStoredEntry(zip, "mimetype", MIME);
            addEntry(zip, "content.xml", CONTENT_XML);
            addEntry(zip, "META-INF/manifest.xml", MANIFEST_XML);
        }

        return file;
    }

    @Test
    void acceptsValidODTPackage() throws Exception {

        Path file = createValidODT();

        assertTrue(new ODTIntegrityValidator().validate(file));
    }

    @Test
    void rejectsMissingManifest() throws Exception {

        Path file = tempDir.resolve("missing-manifest.odt");

        try (ZipOutputStream zip =
                     new ZipOutputStream(Files.newOutputStream(file))) {

            addStoredEntry(zip, "mimetype", MIME);
            addEntry(zip, "content.xml", CONTENT_XML);
        }

        assertFalse(new ODTIntegrityValidator().validate(file));
    }

    @Test
    void rejectsMimetypeNotFirst() throws Exception {

        Path file = tempDir.resolve("wrong-order.odt");

        try (ZipOutputStream zip =
                     new ZipOutputStream(Files.newOutputStream(file))) {

            addEntry(zip, "content.xml", CONTENT_XML);
            addStoredEntry(zip, "mimetype", MIME);
            addEntry(zip, "META-INF/manifest.xml", MANIFEST_XML);
        }

        assertFalse(new ODTIntegrityValidator().validate(file));
    }

    @Test
    void rejectsMalformedContentXml() throws Exception {

        Path file = tempDir.resolve("malformed.odt");

        try (ZipOutputStream zip =
                     new ZipOutputStream(Files.newOutputStream(file))) {

            addStoredEntry(zip, "mimetype", MIME);
            addEntry(zip, "content.xml", "<broken-xml>");
            addEntry(zip, "META-INF/manifest.xml", MANIFEST_XML);
        }

        assertFalse(new ODTIntegrityValidator().validate(file));
    }

    @Test
    void rejectsDirectoryTraversalEntry() throws Exception {

        Path file = tempDir.resolve("traversal.odt");

        try (ZipOutputStream zip =
                     new ZipOutputStream(Files.newOutputStream(file))) {

            addStoredEntry(zip, "mimetype", MIME);
            addEntry(zip, "content.xml", CONTENT_XML);
            addEntry(zip, "META-INF/manifest.xml", MANIFEST_XML);
            addEntry(zip, "../outside.txt", "unsafe");
        }

        assertFalse(new ODTIntegrityValidator().validate(file));
    }

    @Test
    void rejectsNonexistentFile() {

        Path file = tempDir.resolve("does-not-exist.odt");

        assertFalse(new ODTIntegrityValidator().validate(file));
    }
}
