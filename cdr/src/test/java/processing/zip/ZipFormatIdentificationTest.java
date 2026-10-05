package processing.zip;

import identification.FileIdentifier;
import identification.FileInfo;
import identification.Format;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class ZipFormatIdentificationTest {

    @TempDir
    Path tempDir;

    @Test
    void ordinaryZipIsIdentifiedAsZip() throws Exception {
        Path input = tempDir.resolve("archive.zip");
        try (OutputStream out = Files.newOutputStream(input);
             ZipOutputStream zip = new ZipOutputStream(out)) {
            zip.putNextEntry(new java.util.zip.ZipEntry("hello.txt"));
            zip.write("hello".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }

        FileInfo info = new FileIdentifier().identify(input);

        assertEquals(Format.ZIP, info.getFormat());
        assertTrue(info.isExtensionMatch());
        assertTrue(info.isValid());
    }

    @Test
    void emptyZipIsIdentifiedAsZip() throws Exception {
        Path input = tempDir.resolve("empty.zip");
        try (OutputStream out = Files.newOutputStream(input);
             ZipOutputStream ignored = new ZipOutputStream(out)) {
            // An empty ZIP starts with the end-of-central-directory signature.
        }

        FileInfo info = new FileIdentifier().identify(input);

        assertEquals(Format.ZIP, info.getFormat());
        assertTrue(info.isExtensionMatch());
        assertTrue(info.isValid());
    }

    @Test
    void ooxmlStillWinsOverGenericZip() throws Exception {
        Path input = tempDir.resolve("document.docx");
        try (OutputStream out = Files.newOutputStream(input);
             ZipOutputStream zip = new ZipOutputStream(out)) {
            put(zip, "[Content_Types].xml", "<Types/>".getBytes(StandardCharsets.UTF_8));
            put(zip, "word/document.xml", "<document/>".getBytes(StandardCharsets.UTF_8));
        }

        FileInfo info = new FileIdentifier().identify(input);

        assertEquals(Format.DOCX, info.getFormat());
    }

    private static void put(ZipOutputStream zip, String name, byte[] data) throws Exception {
        zip.putNextEntry(new java.util.zip.ZipEntry(name));
        zip.write(data);
        zip.closeEntry();
    }
}
