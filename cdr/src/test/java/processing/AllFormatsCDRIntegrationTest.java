package processing;

import org.apache.poi.xwpf.usermodel.XWPFDocument;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import processing.common.CDRProcessor;
import processing.common.CDRResult;
import processing.doc.DOCCDRProcessor;
import processing.docx.DOCXCDRProcessor;
import processing.ppt.PPTCDRProcessor;
import processing.pptx.PPTXCDRProcessor;
import processing.xls.XLSCDRProcessor;
import processing.xlsx.XLSXCDRProcessor;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

class AllFormatsCDRIntegrationTest {

    @Test
    void processesAllSixOfficeFormats(@TempDir Path tempDir) throws Exception {

        Path docx = tempDir.resolve("clean.docx");

        try (XWPFDocument document = new XWPFDocument()) {
            document.createParagraph()
                    .createRun()
                    .setText("DocShield harmless integration test document.");
            try (var output = Files.newOutputStream(docx)) {
                document.write(output);
            }
        }

        Path profile = tempDir.resolve("libreoffice-profile");
        Files.createDirectories(profile);

        Process conversion = new ProcessBuilder(
                "libreoffice",
                "--headless",
                "--nologo",
                "--nodefault",
                "--norestore",
                "--nolockcheck",
                "-env:UserInstallation=" + profile.toUri(),
                "--convert-to", "doc",
                "--outdir", tempDir.toString(),
                docx.toAbsolutePath().toString()
        ).redirectErrorStream(true).start();

        String diagnostics;
        try (var input = conversion.getInputStream()) {
            diagnostics = new String(input.readAllBytes());
        }

        assertEquals(0, conversion.waitFor(),
                "Could not generate the legacy DOC fixture: " + diagnostics);

        Path doc = tempDir.resolve("clean.doc");
        assertTrue(Files.isRegularFile(doc),
                "LibreOffice did not create the DOC fixture: " + diagnostics);

        Path samples = Path.of("samples");

        assertAll("DocShield Office format integration tests",

                () -> verify("DOC",
                        new DOCCDRProcessor(), doc,
                        tempDir.resolve("output.docx")),

                () -> verify("DOCX",
                        new DOCXCDRProcessor(), docx,
                        tempDir.resolve("output-docx.docx")),

                () -> verify("PPT",
                        new PPTCDRProcessor(),
                        samples.resolve("file_example_PPT_500kB.ppt"),
                        tempDir.resolve("output-ppt.pptx")),

                () -> verify("PPTX",
                        new PPTXCDRProcessor(),
                        samples.resolve("file_example_PPT_500kb.pptx"),
                        tempDir.resolve("output-pptx.pptx")),

                () -> verify("XLS",
                        new XLSCDRProcessor(),
                        samples.resolve("file_example_XLS_10.xls"),
                        tempDir.resolve("output-xls.xlsx")),

                () -> verify("XLSX",
                        new XLSXCDRProcessor(),
                        samples.resolve("file_example_XLS_10.xlsx"),
                        tempDir.resolve("output-xlsx.xlsx"))
        );
    }

    private static void verify(
            String format,
            CDRProcessor processor,
            Path input,
            Path output) throws Exception {

        assertTrue(Files.isRegularFile(input),
                format + " input fixture is missing: " + input);

        CDRResult result = processor.process(input, output);

        assertTrue(result.isOutputReady(),
                format + " output was not created.");

        assertTrue(result.isIntegrityPassed(),
                format + " integrity validation failed.");

        assertTrue(result.isThreatRemoved(),
                format + " did not pass the threat-removal status.");

        assertFalse(result.hasBlockingFindings(),
                format + " still has blocking findings.");
    }
}
