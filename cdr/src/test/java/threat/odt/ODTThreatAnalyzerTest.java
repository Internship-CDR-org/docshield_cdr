package threat.odt;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import threat.common.SecurityFinding;
import threat.common.ThreatType;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class ODTThreatAnalyzerTest {

    @TempDir
    Path tempDir;

    private static final String MIME =
            "application/vnd.oasis.opendocument.text";

    private static final String MANIFEST = """
            <?xml version="1.0" encoding="UTF-8"?>
            <manifest:manifest
                xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"/>
            """;

    private String content(String body) {
        return """
                <?xml version="1.0" encoding="UTF-8"?>
                <office:document-content
                    xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                    xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"
                    xmlns:xlink="http://www.w3.org/1999/xlink">
                    <office:body>
                        <office:text>
                            %s
                        </office:text>
                    </office:body>
                </office:document-content>
                """.formatted(body);
    }

    private void addStoredEntry(
            ZipOutputStream zip,
            String name,
            String value) throws Exception {

        byte[] data = value.getBytes(StandardCharsets.UTF_8);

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
        zip.write(value.getBytes(StandardCharsets.UTF_8));
        zip.closeEntry();
    }

    private Path createODT(
            String contentXml,
            String extraEntry,
            String extraValue) throws Exception {

        Path file = tempDir.resolve(
                "test-" + System.nanoTime() + ".odt"
        );

        try (ZipOutputStream zip =
                     new ZipOutputStream(Files.newOutputStream(file))) {

            addStoredEntry(zip, "mimetype", MIME);
            addEntry(zip, "content.xml", contentXml);
            addEntry(zip, "META-INF/manifest.xml", MANIFEST);

            if (extraEntry != null) {
                addEntry(zip, extraEntry, extraValue);
            }
        }

        return file;
    }

    private List<SecurityFinding> analyze(Path file) throws Exception {
        return new ODTThreatAnalyzer().analyze(file);
    }

    @Test
    void cleanDocumentHasNoFindings() throws Exception {

        Path file = createODT(
                content("<text:p>Safe document content</text:p>"),
                null,
                null
        );

        assertTrue(analyze(file).isEmpty());
    }

    @Test
    void detectsScriptResource() throws Exception {

        Path file = createODT(
                content("<text:p>Document text</text:p>"),
                "Scripts/test.js",
                "sample script resource"
        );

        List<SecurityFinding> findings = analyze(file);

        assertTrue(findings.stream().anyMatch(
                finding -> finding.getType()
                        == ThreatType.SCRIPT_CONTENT
        ));
    }

    @Test
    void detectsEmbeddedObject() throws Exception {

        Path file = createODT(
                content("<text:p>Document text</text:p>"),
                "Objects/object1/object.txt",
                "embedded object"
        );

        List<SecurityFinding> findings = analyze(file);

        assertTrue(findings.stream().anyMatch(
                finding -> finding.getType()
                        == ThreatType.EMBEDDED_OBJECT
        ));
    }

    @Test
    void detectsDangerousJavascriptUri() throws Exception {

        Path file = createODT(
                content("""
                        <text:p>
                            <text:a xlink:href="javascript:alert(1)">
                                Click here
                            </text:a>
                        </text:p>
                        """),
                null,
                null
        );

        List<SecurityFinding> findings = analyze(file);

        assertTrue(findings.stream().anyMatch(
                finding -> finding.getType()
                        == ThreatType.DANGEROUS_URI
        ));
    }

    @Test
    void treatsHttpsLinkAsObservation() throws Exception {

        Path file = createODT(
                content("""
                        <text:p>
                            <text:a xlink:href="https://example.com">
                                Example website
                            </text:a>
                        </text:p>
                        """),
                null,
                null
        );

        List<SecurityFinding> findings = analyze(file);

        assertFalse(findings.stream().anyMatch(
                finding -> finding.getType()
                        == ThreatType.DANGEROUS_URI
        ));

        assertTrue(findings.stream().anyMatch(
                finding -> finding.getType()
                        == ThreatType.EXTERNAL_HYPERLINK
        ));
    }

    @Test
    void detectsMalformedXml() throws Exception {

        Path file = createODT(
                "<broken-xml>",
                null,
                null
        );

        List<SecurityFinding> findings = analyze(file);

        assertTrue(findings.stream().anyMatch(
                finding -> finding.getType()
                        == ThreatType.SUSPICIOUS_XML
        ));
    }
}
