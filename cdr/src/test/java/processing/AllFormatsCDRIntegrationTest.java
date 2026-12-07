package processing;

import org.apache.poi.hslf.usermodel.HSLFSlideShow;
import org.apache.poi.hslf.usermodel.HSLFSlide;
import org.apache.poi.hslf.usermodel.HSLFTextBox;

import org.apache.poi.sl.usermodel.ShapeType;

import org.apache.poi.xslf.usermodel.XMLSlideShow;
import org.apache.poi.xslf.usermodel.XSLFSlide;
import org.apache.poi.xslf.usermodel.XSLFTextBox;

import org.apache.poi.hssf.usermodel.HSSFWorkbook;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Cell;

import org.apache.poi.xssf.usermodel.XSSFWorkbook;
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

import static org.junit.jupiter.api.Assertions.*;

class AllFormatsCDRIntegrationTest {

    @Test
    void processesAllSixOfficeFormats(@TempDir Path tempDir) throws Exception {

        // Generate DOCX
        Path docx = tempDir.resolve("clean.docx");

        try (XWPFDocument document = new XWPFDocument()) {
            document.createParagraph()
                    .createRun()
                    .setText("DocShield harmless integration test document.");

            try (var output = Files.newOutputStream(docx)) {
                document.write(output);
            }
        }

        // Convert DOCX to DOC using LibreOffice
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
                "Could not generate DOC fixture: " + diagnostics);

        Path doc = tempDir.resolve("clean.doc");

        assertTrue(Files.isRegularFile(doc),
                "LibreOffice did not create DOC fixture: " + diagnostics);

        // Generate PPT
        Path ppt = tempDir.resolve("clean.ppt");

        try (HSLFSlideShow presentation = new HSLFSlideShow()) {
            HSLFSlide slide = presentation.createSlide();
            HSLFTextBox textBox = new HSLFTextBox();
            textBox.setText("DocShield harmless PPT integration test.");
            slide.addShape(textBox);

            try (var output = Files.newOutputStream(ppt)) {
                presentation.write(output);
            }
        }

        // Generate PPTX
        Path pptx = tempDir.resolve("clean.pptx");

        try (XMLSlideShow presentation = new XMLSlideShow()) {
            XSLFSlide slide = presentation.createSlide();
            XSLFTextBox textBox = slide.createTextBox();
            textBox.setText("DocShield harmless PPTX integration test.");

            try (var output = Files.newOutputStream(pptx)) {
                presentation.write(output);
            }
        }

        // Generate XLS
        Path xls = tempDir.resolve("clean.xls");

        try (HSSFWorkbook workbook = new HSSFWorkbook()) {
            Sheet sheet = workbook.createSheet("Test Data");
            Row row = sheet.createRow(0);
            Cell cell = row.createCell(0);
            cell.setCellValue("DocShield harmless XLS integration test.");

            try (var output = Files.newOutputStream(xls)) {
                workbook.write(output);
            }
        }

        // Generate XLSX
        Path xlsx = tempDir.resolve("clean.xlsx");

        try (XSSFWorkbook workbook = new XSSFWorkbook()) {
            Sheet sheet = workbook.createSheet("Test Data");
            Row row = sheet.createRow(0);
            Cell cell = row.createCell(0);
            cell.setCellValue("DocShield harmless XLSX integration test.");

            try (var output = Files.newOutputStream(xlsx)) {
                workbook.write(output);
            }
        }

        // Verify all six Office formats
        assertAll("DocShield Office format integration tests",

                () -> verify("DOC",
                        new DOCCDRProcessor(), doc,
                        tempDir.resolve("output.docx")),

                () -> verify("DOCX",
                        new DOCXCDRProcessor(), docx,
                        tempDir.resolve("output-docx.docx")),

                () -> verify("PPT",
                        new PPTCDRProcessor(), ppt,
                        tempDir.resolve("output-ppt.pptx")),

                () -> verify("PPTX",
                        new PPTXCDRProcessor(), pptx,
                        tempDir.resolve("output-pptx.pptx")),

                () -> verify("XLS",
                        new XLSCDRProcessor(), xls,
                        tempDir.resolve("output-xls.xlsx")),

                () -> verify("XLSX",
                        new XLSXCDRProcessor(), xlsx,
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