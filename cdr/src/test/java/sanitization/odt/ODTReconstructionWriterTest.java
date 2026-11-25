package sanitization.odt;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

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

class ODTReconstructionWriterTest {

    @TempDir
    Path tempDir;

    private final ODTReconstructionWriter writer =
            new ODTReconstructionWriter();

    private static final String MIME =
            "application/vnd.oasis.opendocument.text";

    private static final String MANIFEST =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
            "<manifest:manifest " +
            "xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\">" +
            "<manifest:file-entry manifest:full-path=\"/\" " +
            "manifest:media-type=\"" + MIME + "\"/>" +
            "<manifest:file-entry manifest:full-path=\"Scripts/test.js\" " +
            "manifest:media-type=\"text/javascript\"/>" +
            "</manifest:manifest>";

    private static final String CONTENT =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
            "<office:document-content " +
            "xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" " +
            "xmlns:text=\"urn:oasis:names:tc:opendocument:xmlns:text:1.0\" " +
            "xmlns:xlink=\"http://www.w3.org/1999/xlink\">" +
            "<office:body><office:text>" +
            "<text:p>Safe document paragraph.</text:p>" +
            "<text:p xlink:href=\"https://example.com\">Safe website</text:p>" +
            "<text:p xlink:href=\"javascript:alert(1)\">Unsafe website</text:p>" +
            "<text:script>Unsafe script element</text:script>" +
            "</office:text></office:body>" +
            "</office:document-content>";

    @Test
    void removesScriptResourcesAndManifestReferences() throws Exception {

        Path input = tempDir.resolve("script-input.odt");
        Path output = tempDir.resolve("script-output.odt");

        createODT(input, CONTENT, true);

        List<String> actions =
                writer.reconstruct(input, output);

        assertTrue(Files.exists(output));
        assertTrue(Files.size(output) > 0);

        assertTrue(actions.stream().anyMatch(
                action -> action.contains("Removed active or embedded resource")
        ));

        try (ZipFile zip = new ZipFile(output.toFile())) {

            assertNull(zip.getEntry("Scripts/test.js"));

            String manifest = readEntry(zip, "META-INF/manifest.xml");

            assertFalse(manifest.contains("Scripts/test.js"));
        }
    }

    @Test
    void removesDangerousElementsAndJavaScriptHyperlinks() throws Exception {

        Path input = tempDir.resolve("unsafe-input.odt");
        Path output = tempDir.resolve("unsafe-output.odt");

        createODT(input, CONTENT, false);

        writer.reconstruct(input, output);

        try (ZipFile zip = new ZipFile(output.toFile())) {

            String content = readEntry(zip, "content.xml");

            assertFalse(content.contains("javascript:"));
            assertFalse(content.contains("Unsafe script element"));
            assertFalse(content.contains("<text:script"));
            assertTrue(content.contains("Unsafe website"));
        }
    }

    @Test
    void preservesSafeTextAndHttpsHyperlinks() throws Exception {

        Path input = tempDir.resolve("safe-input.odt");
        Path output = tempDir.resolve("safe-output.odt");

        createODT(input, CONTENT, false);

        writer.reconstruct(input, output);

        try (ZipFile zip = new ZipFile(output.toFile())) {

            String content = readEntry(zip, "content.xml");

            assertTrue(content.contains("Safe document paragraph."));
            assertTrue(content.contains("https://example.com"));
            assertTrue(content.contains("Safe website"));
        }
    }

    @Test
    void rejectsInvalidInputFile() {

        Path missing = tempDir.resolve("missing.odt");
        Path output = tempDir.resolve("output.odt");

        assertThrows(
                IOException.class,
                () -> writer.reconstruct(missing, output)
        );

        assertFalse(Files.exists(output));
    }

    private void createODT(
            Path path,
            String content,
            boolean includeScript) throws Exception {

        try (ZipOutputStream zip =
                     new ZipOutputStream(Files.newOutputStream(path))) {

            addStoredEntry(zip, "mimetype", MIME);
            addEntry(zip, "content.xml", content);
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

    private String readEntry(
            ZipFile zip,
            String name) throws Exception {

        try (var input = zip.getInputStream(zip.getEntry(name))) {
            return new String(
                    input.readAllBytes(),
                    StandardCharsets.UTF_8
            );
        }
    }
}
