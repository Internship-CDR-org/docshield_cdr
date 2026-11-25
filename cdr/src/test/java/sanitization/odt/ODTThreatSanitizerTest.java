package sanitization.odt;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import threat.common.SecurityFinding;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class ODTThreatSanitizerTest {

    @TempDir
    Path tempDir;

    private final ODTThreatSanitizer sanitizer =
            new ODTThreatSanitizer();

    private static final String MIME =
            "application/vnd.oasis.opendocument.text";

    private static final String CONTENT =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
            "<office:document-content " +
            "xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" " +
            "xmlns:text=\"urn:oasis:names:tc:opendocument:xmlns:text:1.0\">" +
            "<office:body><office:text>" +
            "<text:p>Safe paragraph preserved by DocShield.</text:p>" +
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
    void removesScriptResourceAndReconstructsODT() throws Exception {

        Path input = tempDir.resolve("input.odt");
        Path output = tempDir.resolve("sanitized.odt");

        createODT(input, true);

        List<String> actions =
                sanitizer.sanitize(input, output, List.of());

        assertTrue(Files.exists(output));
        assertTrue(Files.size(output) > 0);

        assertTrue(actions.contains("ODT sanitization started."));
        assertTrue(actions.contains(
                "ODT sanitization and reconstruction completed."
        ));

        try (ZipFile zip = new ZipFile(output.toFile())) {

            assertNotNull(zip.getEntry("mimetype"));
            assertNotNull(zip.getEntry("content.xml"));
            assertNotNull(zip.getEntry("META-INF/manifest.xml"));

            assertNull(
                    zip.getEntry("Scripts/test.js"),
                    "Script resource must be removed."
            );

            ZipEntry first = zip.entries().nextElement();

            assertEquals("mimetype", first.getName());
            assertEquals(ZipEntry.STORED, first.getMethod());

            String content = new String(
                    zip.getInputStream(
                            zip.getEntry("content.xml")
                    ).readAllBytes(),
                    StandardCharsets.UTF_8
            );

            assertTrue(content.contains(
                    "Safe paragraph preserved by DocShield."
            ));
        }
    }

    @Test
    void rejectsNullInputPath() {

        Path output = tempDir.resolve("output.odt");

        assertThrows(
                IOException.class,
                () -> sanitizer.sanitize(
                        null, output, List.of()
                )
        );
    }

    @Test
    void rejectsNullFindingsList() throws Exception {

        Path input = tempDir.resolve("input.odt");
        Path output = tempDir.resolve("output.odt");

        createODT(input, false);

        assertThrows(
                IOException.class,
                () -> sanitizer.sanitize(
                        input, output, null
                )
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
                        "Harmless script fixture."
                );
            }
        }
    }

    private void addStoredEntry(
            ZipOutputStream zip,
            String name,
            String content) throws Exception {

        byte[] data = content.getBytes(StandardCharsets.UTF_8);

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
        zip.write(content.getBytes(StandardCharsets.UTF_8));
        zip.closeEntry();
    }
}
