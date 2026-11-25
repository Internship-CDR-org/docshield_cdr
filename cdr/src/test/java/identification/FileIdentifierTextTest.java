package identification;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class FileIdentifierTextTest {

    @TempDir
    Path tempDir;

    private final FileIdentifier identifier =
            new FileIdentifier();

    @Test
    void identifiesValidUtf8Text() throws Exception {
        Path file = tempDir.resolve("sample.txt");

        Files.writeString(
                file,
                "DocShield plain text test",
                StandardCharsets.UTF_8
        );

        FileInfo info = identifier.identify(file);

        assertEquals(Format.TEXT, info.getFormat());
        assertTrue(info.isValid());
        assertTrue(info.isExtensionMatch());
    }

    @Test
    void identifiesUtf8BomText() throws Exception {
        Path file = tempDir.resolve("utf8.txt");

        byte[] bom = {
                (byte) 0xEF,
                (byte) 0xBB,
                (byte) 0xBF
        };

        byte[] content = "UTF-8 BOM test"
                .getBytes(StandardCharsets.UTF_8);

        byte[] data = new byte[bom.length + content.length];

        System.arraycopy(bom, 0, data, 0, bom.length);
        System.arraycopy(content, 0, data, bom.length, content.length);

        Files.write(file, data);

        FileInfo info = identifier.identify(file);

        assertEquals(Format.TEXT, info.getFormat());
        assertTrue(info.isValid());
    }

    @Test
    void identifiesUtf16LeText() throws Exception {
        Path file = tempDir.resolve("utf16le.txt");

        byte[] bom = {(byte) 0xFF, (byte) 0xFE};

        byte[] content = "UTF-16 LE test"
                .getBytes(StandardCharsets.UTF_16LE);

        byte[] data = new byte[bom.length + content.length];

        System.arraycopy(bom, 0, data, 0, bom.length);
        System.arraycopy(content, 0, data, bom.length, content.length);

        Files.write(file, data);

        FileInfo info = identifier.identify(file);

        assertEquals(Format.TEXT, info.getFormat());
        assertTrue(info.isValid());
    }

    @Test
    void identifiesUtf16BeText() throws Exception {
        Path file = tempDir.resolve("utf16be.txt");

        byte[] bom = {(byte) 0xFE, (byte) 0xFF};

        byte[] content = "UTF-16 BE test"
                .getBytes(StandardCharsets.UTF_16BE);

        byte[] data = new byte[bom.length + content.length];

        System.arraycopy(bom, 0, data, 0, bom.length);
        System.arraycopy(content, 0, data, bom.length, content.length);

        Files.write(file, data);

        FileInfo info = identifier.identify(file);

        assertEquals(Format.TEXT, info.getFormat());
        assertTrue(info.isValid());
    }

    @Test
    void rejectsInvalidUtf8Text() throws Exception {
        Path file = tempDir.resolve("invalid.txt");

        Files.write(file, new byte[]{(byte) 0xC3, 0x28});

        FileInfo info = identifier.identify(file);

        assertEquals(Format.UNKNOWN, info.getFormat());
        assertFalse(info.isValid());
    }

    @Test
    void rejectsBinaryContent() throws Exception {
        Path file = tempDir.resolve("binary.txt");

        Files.write(file, new byte[]{
                'H', 'e', 'l', 'l', 'o', 0, 'W'
        });

        FileInfo info = identifier.identify(file);

        assertEquals(Format.UNKNOWN, info.getFormat());
        assertFalse(info.isValid());
    }

    @Test
    void rejectsOversizedText() throws Exception {
        Path file = tempDir.resolve("large.txt");

        Files.write(file, new byte[10 * 1024 * 1024 + 1]);

        FileInfo info = identifier.identify(file);

        assertEquals(Format.UNKNOWN, info.getFormat());
        assertFalse(info.isValid());
    }
}
