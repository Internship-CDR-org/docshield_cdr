package processing.text;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import processing.common.CDRResult;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class TextCDRProcessorTest {

    @TempDir
    Path tempDir;

    private final TextCDRProcessor processor =
            new TextCDRProcessor();

    @Test
    void cleanTextIsCopiedUnchangedWithSHA256Match()
            throws Exception {

        Path input = tempDir.resolve("clean.txt");
        Path output = tempDir.resolve("clean-output.txt");

        String content = "DocShield plain text processor test.";

        Files.writeString(
                input,
                content,
                StandardCharsets.UTF_8
        );

        CDRResult result =
                processor.process(input, output);

        assertTrue(result.isOutputReady());
        assertTrue(result.isOriginalCopied());
        assertTrue(result.isIntegrityPassed());

        assertNotNull(result.getInputSha256());

        assertEquals(
                result.getInputSha256(),
                result.getOutputSha256()
        );

        assertArrayEquals(
                Files.readAllBytes(input),
                Files.readAllBytes(output)
        );
    }

    @Test
    void utf16TextIsCopiedUnchanged() throws Exception {

        Path input = tempDir.resolve("utf16.txt");
        Path output = tempDir.resolve("utf16-output.txt");

        byte[] bom = {(byte) 0xFF, (byte) 0xFE};

        byte[] content = "UTF-16 processor test"
                .getBytes(StandardCharsets.UTF_16LE);

        byte[] data = new byte[bom.length + content.length];

        System.arraycopy(bom, 0, data, 0, bom.length);
        System.arraycopy(content, 0, data, bom.length, content.length);

        Files.write(input, data);

        CDRResult result =
                processor.process(input, output);

        assertTrue(result.isOutputReady());
        assertTrue(result.isIntegrityPassed());

        assertArrayEquals(
                Files.readAllBytes(input),
                Files.readAllBytes(output)
        );
    }

    @Test
    void invalidEncodingIsRejected() throws Exception {

        Path input = tempDir.resolve("invalid.txt");
        Path output = tempDir.resolve("invalid-output.txt");

        Files.write(input, new byte[]{
                (byte) 0xC3, 0x28
        });

        assertThrows(
                IOException.class,
                () -> processor.process(input, output)
        );

        assertFalse(Files.exists(output));
    }

    @Test
    void binaryContentIsRejected() throws Exception {

        Path input = tempDir.resolve("binary.txt");
        Path output = tempDir.resolve("binary-output.txt");

        Files.write(input, new byte[]{
                'H', 'e', 'l', 'l', 'o', 0, 'W'
        });

        assertThrows(
                IOException.class,
                () -> processor.process(input, output)
        );

        assertFalse(Files.exists(output));
    }

    @Test
    void oversizedTextIsRejected() throws Exception {

        Path input = tempDir.resolve("large.txt");
        Path output = tempDir.resolve("large-output.txt");

        Files.write(
                input,
                new byte[10 * 1024 * 1024 + 1]
        );

        assertThrows(
                IOException.class,
                () -> processor.process(input, output)
        );

        assertFalse(Files.exists(output));
    }

    @Test
    void missingInputFileIsRejected() {

        Path input = tempDir.resolve("missing.txt");
        Path output = tempDir.resolve("missing-output.txt");

        assertThrows(
                IOException.class,
                () -> processor.process(input, output)
        );

        assertFalse(Files.exists(output));
    }
}
