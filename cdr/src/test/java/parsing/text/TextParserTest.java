package parsing.text;

import model.common.DocumentModel;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class TextParserTest {

    @TempDir
    Path tempDir;

    private final TextParser parser = new TextParser();

    @Test
    void parsesUtf8Text() throws Exception {

        String content = "DocShield plain text test";

        Path file = tempDir.resolve("sample.txt");

        Files.writeString(
                file,
                content,
                StandardCharsets.UTF_8
        );

        DocumentModel model = parser.parse(file);

        assertNotNull(model);
        assertTrue(model.getContent().contains(content));
        assertEquals(1, model.getTextComponents().size());
        assertEquals(
                content,
                model.getTextComponents().get(0).getText()
        );
    }

    @Test
    void parsesUtf8BomText() throws Exception {

        byte[] bom = {
                (byte) 0xEF, (byte) 0xBB, (byte) 0xBF
        };

        byte[] content = "UTF-8 BOM test"
                .getBytes(StandardCharsets.UTF_8);

        byte[] data = new byte[bom.length + content.length];

        System.arraycopy(bom, 0, data, 0, bom.length);
        System.arraycopy(content, 0, data, bom.length, content.length);

        Path file = tempDir.resolve("bom.txt");
        Files.write(file, data);

        DocumentModel model = parser.parse(file);

        assertEquals(
                "UTF-8 BOM test",
                model.getTextComponents().get(0).getText()
        );
    }

    @Test
    void parsesUtf16LeText() throws Exception {

        byte[] bom = {(byte) 0xFF, (byte) 0xFE};

        byte[] content = "UTF-16 LE test"
                .getBytes(StandardCharsets.UTF_16LE);

        byte[] data = new byte[bom.length + content.length];

        System.arraycopy(bom, 0, data, 0, bom.length);
        System.arraycopy(content, 0, data, bom.length, content.length);

        Path file = tempDir.resolve("utf16le.txt");
        Files.write(file, data);

        DocumentModel model = parser.parse(file);

        assertEquals(
                "UTF-16 LE test",
                model.getTextComponents().get(0).getText()
        );
    }

    @Test
    void parsesUtf16BeText() throws Exception {

        byte[] bom = {(byte) 0xFE, (byte) 0xFF};

        byte[] content = "UTF-16 BE test"
                .getBytes(StandardCharsets.UTF_16BE);

        byte[] data = new byte[bom.length + content.length];

        System.arraycopy(bom, 0, data, 0, bom.length);
        System.arraycopy(content, 0, data, bom.length, content.length);

        Path file = tempDir.resolve("utf16be.txt");
        Files.write(file, data);

        DocumentModel model = parser.parse(file);

        assertEquals(
                "UTF-16 BE test",
                model.getTextComponents().get(0).getText()
        );
    }

    @Test
    void rejectsInvalidUtf8() throws Exception {

        Path file = tempDir.resolve("invalid.txt");

        Files.write(file, new byte[]{
                (byte) 0xC3, 0x28
        });

        assertThrows(
                java.io.IOException.class,
                () -> parser.parse(file)
        );
    }

    @Test
    void rejectsOversizedText() throws Exception {

        Path file = tempDir.resolve("large.txt");

        Files.write(file, new byte[10 * 1024 * 1024 + 1]);

        assertThrows(
                java.io.IOException.class,
                () -> parser.parse(file)
        );
    }

    @Test
    void rejectsMissingFile() {

        Path file = tempDir.resolve("missing.txt");

        assertThrows(
                java.io.IOException.class,
                () -> parser.parse(file)
        );
    }
}
