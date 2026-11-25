package parsing.odt;

import model.common.DocumentModel;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class ODTParserTest {

    @TempDir
    Path tempDir;

    private Path createODT(String contentXml) throws Exception {

        Path file = tempDir.resolve("sample.odt");

        try (ZipOutputStream zip =
                     new ZipOutputStream(Files.newOutputStream(file))) {

            zip.putNextEntry(new ZipEntry("mimetype"));
            zip.write("application/vnd.oasis.opendocument.text"
                    .getBytes());
            zip.closeEntry();

            zip.putNextEntry(new ZipEntry("content.xml"));
            zip.write(contentXml.getBytes());
            zip.closeEntry();
        }

        return file;
    }

    @Test
    void parsesParagraphsAndHeadings() throws Exception {

        String xml = """
                <?xml version="1.0" encoding="UTF-8"?>
                <office:document-content
                    xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                    xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
                    <office:body>
                        <office:text>
                            <text:h>ODT Test Heading</text:h>
                            <text:p>First test paragraph.</text:p>
                            <text:p>Second test paragraph.</text:p>
                        </office:text>
                    </office:body>
                </office:document-content>
                """;

        Path input = createODT(xml);

        DocumentModel model = new ODTParser().parse(input);

        assertNotNull(model);
        assertEquals(3, model.getTextComponents().size());

        assertTrue(model.getContent().contains("First test paragraph."));
        assertTrue(model.getContent().contains("Second test paragraph."));
        assertTrue(model.getContent().contains("ODT Test Heading"));

        assertTrue(model.getStructure().contains("content.xml"));
    }

    @Test
    void rejectsOdtWithoutContentXml() throws Exception {

        Path input = tempDir.resolve("invalid.odt");

        try (ZipOutputStream zip =
                     new ZipOutputStream(Files.newOutputStream(input))) {

            zip.putNextEntry(new ZipEntry("mimetype"));
            zip.write("application/vnd.oasis.opendocument.text"
                    .getBytes());
            zip.closeEntry();
        }

        assertThrows(
                java.io.IOException.class,
                () -> new ODTParser().parse(input)
        );
    }
}
