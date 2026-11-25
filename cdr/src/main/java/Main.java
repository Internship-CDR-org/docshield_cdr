import identification.FileIdentifier;
import identification.FileInfo;
import identification.Format;

import model.common.DocumentModel;

import parsing.common.DocumentParser;
import parsing.common.ParserFactory;

import processing.common.CDRProcessor;
import processing.common.CDRResult;
import processing.doc.DOCCDRProcessor;
import processing.ppt.PPTCDRProcessor;
import processing.xls.XLSCDRProcessor;
import processing.docx.DOCXCDRProcessor;
import processing.pptx.PPTXCDRProcessor;
import processing.xlsx.XLSXCDRProcessor;
import processing.pdf.PDFCDRProcessor;
import processing.rtf.RTFCDRProcessor;
import processing.zip.ZipCDRProcessor;
import processing.odt.ODTCDRProcessor;
import processing.text.TextCDRProcessor;

import reporting.ReportWriter;
import application.UserFacingError;
import security.QuarantineManager;

import java.nio.file.Files;
import java.io.IOException;

import java.nio.file.Path;
import java.nio.file.Paths;

public class Main {

    public static void main(String[] args) {
        if (args.length != 2) {
            System.out.println("DocShield: Please provide an input file and an output file.");
            System.out.println("Usage: ./scripts/sandbox-run.sh <input-file> <output-file>");
            System.exit(1);
        }

        final Path inputFile;
        final Path outputFile;
        try {
            inputFile = Path.of(args[0]).toAbsolutePath().normalize();
            outputFile = Path.of(args[1]).toAbsolutePath().normalize();
        } catch (Exception e) {
            System.out.println("DocShield: The file path provided is invalid.");
            System.exit(1);
            return;
        }

        if (inputFile.equals(outputFile)) {
            System.out.println("DocShield: Input and output files must be different.");
            System.out.println("No changes were made to the input file.");
            System.exit(1);
        }

        if (!Files.exists(inputFile)) {
            System.out.println("DocShield: File doesn't exist: " + inputFile);
            System.exit(1);
        }
        if (!Files.isRegularFile(inputFile)) {
            System.out.println("DocShield: The input path is not a file.");
            System.exit(1);
        }
        if (!Files.isReadable(inputFile)) {
            System.out.println("DocShield: The input file cannot be read. Check its permissions.");
            System.exit(1);
        }
        try {
            if (Files.size(inputFile) == 0) {
                quarantineAndExit(inputFile, "The input file is empty.",
                        "The file is empty and has been quarantined.");
            }
        } catch (IOException e) {
            System.out.println("DocShield: The input file could not be read.");
            System.exit(1);
        }

        FileInfo fileInfo;
        try {
            fileInfo = new FileIdentifier().identify(inputFile);
        } catch (Exception e) {
            quarantineAndExit(inputFile,
                    UserFacingError.message(e, inputFile, outputFile),
                    "The file could not be safely identified and has been quarantined.");
            return;
        }

        if (fileInfo.getFormat() == Format.UNKNOWN) {
            quarantineAndExit(inputFile,
                    "Unknown or unsupported file format.",
                    "Unknown file type — file has been quarantined.");
            return;
        }

        if (!fileInfo.isExtensionMatch()) {
            quarantineAndExit(inputFile,
                    "File extension does not match the detected file format.",
                    "File type mismatch — file has been quarantined.");
            return;
        }

        try {
            CDRProcessor processor = createProcessor(fileInfo);

            if (processor != null) {
                // Output-path errors are operator errors, not input-file threats.
                // Do not quarantine a perfectly valid input merely because the
                // destination cannot be written.
                try {
                    ensureOutputCanBeUsed(outputFile);
                } catch (Exception outputError) {
                    System.out.println("DocShield: " + UserFacingError.outputMessage(outputError, outputFile));
                    System.exit(1);
                }

                CDRResult result;
                try {
                    result = processor.process(inputFile, outputFile);
                } catch (Exception processingError) {
                    safeDelete(outputFile);
                    quarantineAndExit(inputFile,
                            UserFacingError.message(processingError, inputFile, outputFile),
                            "The file could not be processed safely — file has been quarantined.");
                    return;
                }

                if (!result.isOutputReady()) {
                    safeDelete(outputFile);
                    quarantineAndExit(inputFile,
                            "Processing did not produce a valid output file.",
                            "The file could not be safely released — file has been quarantined.");
                    return;
                }

                if (!result.isIntegrityPassed()) {
                    safeDelete(outputFile);
                    quarantineAndExit(inputFile,
                            "Post-reconstruction integrity validation failed.",
                            "The reconstructed file failed integrity validation — file has been quarantined.");
                    return;
                }

                if (result.hasBlockingFindings() && !result.isThreatRemoved()) {
                    safeDelete(outputFile);
                    quarantineAndExit(inputFile,
                            "A detected threat could not be completely removed.",
                            "Threat could not be safely removed — file has been quarantined.");
                    return;
                }

                // ZIP is a container rather than a document model. Its CDR processor
                // performs recursive container/inner-content analysis and reconstruction,
                // so do not route the ZIP itself through ParserFactory.
                if (fileInfo.getFormat() == Format.ZIP) {
                    writeZipReport(inputFile, outputFile, fileInfo, result);
                    printSummary(inputFile, outputFile, result);
                    return;
                }

                // The reconstructed file has already passed CDR integrity checks.
                // A semantic-reporting failure must not destroy that valid output.
                try {
                    Format reportFormat = switch (fileInfo.getFormat()) {
                        case DOC -> Format.DOCX;
                        case PPT -> Format.PPTX;
                        case XLS -> Format.XLSX;
                        default -> fileInfo.getFormat();
                    };
                    DocumentParser parser = ParserFactory.getParser(reportFormat);
                    DocumentModel model = parser.parse(outputFile);
                    model.setFileInfo(fileInfo);
                    new ReportWriter().write(model, inputFile, result);
                } catch (Exception reportError) {
                    System.out.println("DocShield: The sanitized file was created successfully, but its detailed report could not be generated.");
                    System.out.println("Output: " + outputFile);
                    printSummary(inputFile, outputFile, result);
                    return;
                }

                printSummary(inputFile, outputFile, result);
                return;
            }

            // Non-OOXML formats retain the existing analysis path.
            DocumentParser parser = ParserFactory.getParser(fileInfo.getFormat());
            DocumentModel model = parser.parse(inputFile);
            model.setFileInfo(fileInfo);
            new ReportWriter().write(model, inputFile);
            System.out.println("DocShield: Analysis completed successfully.");
            System.out.println("Report: output/reports/" + inputFile.getFileName() + "_CDR_Report.txt");

        } catch (Exception e) {
            safeDelete(outputFile);
            String message = UserFacingError.message(e, inputFile, outputFile);
            quarantineAndExit(inputFile, message,
                    "Processing could not be completed safely — file has been quarantined.");
        }
    }

    private static void writeZipReport(
            Path inputFile,
            Path outputFile,
            FileInfo fileInfo,
            CDRResult result) {
        Path reportFile = Paths.get("output", "reports",
                inputFile.getFileName() + "_CDR_Report.txt");

        try {
            Files.createDirectories(reportFile.getParent());
            StringBuilder report = new StringBuilder();

            report.append("============================================================\n");
            report.append("                    DOCSHIELD CDR REPORT\n");
            report.append("============================================================\n\n");

            report.append("FILE INFORMATION\n");
            report.append("------------------------------------------------------------\n");
            report.append("Input file       : ").append(inputFile).append('\n');
            report.append("Output file      : ").append(outputFile).append('\n');
            report.append("File name        : ").append(fileInfo.getFileName()).append('\n');
            report.append("File size        : ").append(fileInfo.getFileSize()).append(" bytes\n");
            report.append("Extension        : ").append(fileInfo.getExtension()).append('\n');
            report.append("MIME type        : ").append(fileInfo.getMimeType()).append('\n');
            report.append("Detected format  : ").append(fileInfo.getFormat()).append('\n');
            report.append("Valid            : ").append(fileInfo.isValid()).append('\n');
            report.append("Extension match  : ").append(fileInfo.isExtensionMatch()).append('\n');
            report.append("Input SHA-256    : ").append(result.getInputSha256()).append('\n');
            report.append("Output SHA-256   : ").append(result.getOutputSha256()).append('\n');
            report.append("SHA changed      : ").append(!java.util.Objects.equals(result.getInputSha256(), result.getOutputSha256())).append('\n');
            report.append("Integrity        : ").append(result.isIntegrityPassed() ? "PASS" : "FAIL").append("\n\n");

            report.append("ZIP ANALYSIS\n");
            report.append("------------------------------------------------------------\n");
            if (result.getReportDetails().isEmpty()) {
                report.append("No ZIP analysis details available.\n");
            } else {
                for (String detail : result.getReportDetails()) {
                    report.append(detail).append('\n');
                }
            }
            report.append('\n');

            report.append("SECURITY FINDINGS\n");
            report.append("------------------------------------------------------------\n");
            report.append("Total findings detected: ").append(result.getFindings().size()).append("\n\n");
            if (result.getFindings().isEmpty()) {
                report.append("NONE\n");
            } else {
                int n = 1;
                for (threat.common.SecurityFinding finding : result.getFindings()) {
                    if (finding == null) continue;
                    report.append("Finding #").append(n++).append('\n');
                    report.append("  Classification : ").append(finding.getClassification()).append('\n');
                    report.append("  Type           : ").append(finding.getType()).append('\n');
                    report.append("  Severity       : ").append(finding.getSeverity()).append('\n');
                    report.append("  Part           : ").append(finding.getPartName()).append('\n');
                    report.append("  Source Part    : ").append(finding.getSourcePart()).append('\n');
                    report.append("  Relationship ID: ").append(finding.getRelationshipId()).append('\n');
                    report.append("  Evidence       : ").append(finding.getEvidence()).append('\n');
                    report.append("  Description    : ").append(finding.getDescription()).append('\n');
                    report.append("  Recommended    : ").append(finding.getRecommendedAction()).append("\n\n");
                }
            }

            report.append("POST-CDR FINDINGS\n");
            report.append("------------------------------------------------------------\n");
            report.append("Remaining findings: ").append(result.getFinalFindings().size()).append('\n');
            if (result.getFinalFindings().isEmpty()) {
                report.append("Output contains no remaining blocking findings.\n");
            } else {
                int n = 1;
                for (threat.common.SecurityFinding finding : result.getFinalFindings()) {
                    if (finding == null) continue;
                    report.append("Finding #").append(n++).append('\n');
                    report.append("  Classification : ").append(finding.getClassification()).append('\n');
                    report.append("  Type           : ").append(finding.getType()).append('\n');
                    report.append("  Severity       : ").append(finding.getSeverity()).append('\n');
                    report.append("  Source Part    : ").append(finding.getSourcePart()).append('\n');
                    report.append("  Evidence       : ").append(finding.getEvidence()).append('\n');
                    report.append("  Description    : ").append(finding.getDescription()).append('\n');
                    report.append("  Recommended    : ").append(finding.getRecommendedAction()).append("\n\n");
                }
            }

            report.append("SANITIZATION\n");
            report.append("------------------------------------------------------------\n");
            report.append("Action           : ").append(result.isOriginalCopied() ? "ORIGINAL COPIED" : "RECONSTRUCTED").append('\n');
            report.append("Threat removed   : ").append(result.isThreatRemoved() ? "YES" : "NO").append('\n');
            report.append("Reconstruction   : ").append(result.isReconstructionSuccessful() ? "SUCCESS" : "FAILED").append('\n');
            report.append("Output status    : ").append(result.isOutputReady() && result.isIntegrityPassed() ? "READY / CLEAN" : "NOT SAFE FOR RELEASE").append('\n');
            report.append("Highest severity  : ").append(result.getHighestSeverity()).append('\n');
            report.append("Total findings    : ").append(result.getFindings().size()).append('\n');
            report.append('\n');

            report.append("SANITIZATION ACTIONS\n");
            report.append("------------------------------------------------------------\n");
            if (result.getActions().isEmpty()) {
                report.append("NONE\n");
            } else {
                for (String action : result.getActions()) {
                    report.append("- ").append(action).append('\n');
                }
            }

            report.append("\n============================================================\n");
            report.append("Report complete.\n");
            report.append("============================================================\n");

            Files.writeString(reportFile, report.toString());
        } catch (IOException e) {
            System.out.println("DocShield: ZIP report could not be written: " + e.getMessage());
        }
    }

    private static void ensureOutputCanBeUsed(Path outputFile) throws IOException {
        if (outputFile.getParent() != null) {
            Files.createDirectories(outputFile.getParent());
        }
        if (Files.exists(outputFile) && !Files.isRegularFile(outputFile)) {
            throw new IOException("Output path is not a regular file.");
        }
        if (Files.exists(outputFile) && !Files.isWritable(outputFile)) {
            throw new IOException("Output file is not writable.");
        }
        Path parent = outputFile.getParent();
        if (parent != null && !Files.isWritable(parent)) {
            throw new IOException("Output directory is not writable.");
        }
    }

    private static void safeDelete(Path file) {
        try {
            if (file != null) Files.deleteIfExists(file);
        } catch (IOException cleanupError) {
            System.out.println("DocShield: A partial output file could not be removed. Please delete it manually: " + file);
            System.out.println("Cleanup reason: " + cleanupError.getMessage());
        }
    }

    private static void quarantineAndExit(Path inputFile, String reason, String resultMessage) {
        try {
            Path quarantined = QuarantineManager.quarantine(inputFile, reason);
            System.out.println("DocShield: " + resultMessage);
            System.out.println("Reason: " + reason);
            System.out.println("Quarantine: " + quarantined);
            System.exit(2);
        } catch (IOException quarantineError) {
            System.out.println("DocShield: " + resultMessage);
            System.out.println("Reason: " + reason);
            System.out.println("WARNING: The quarantine copy could not be created. Keep the original file isolated and do not open it.");
            System.exit(2);
        }
    }


    // =============================================================
    // PROCESSOR SELECTION
    // =============================================================

    private static CDRProcessor createProcessor(
            FileInfo fileInfo) {

        if (fileInfo == null ||
                fileInfo.getFormat() == null) {

            return null;
        }


        return switch (fileInfo.getFormat()) {

            case DOC ->
                    new DOCCDRProcessor();

            case DOCX ->
                    new DOCXCDRProcessor();

            case PPT ->
                    new PPTCDRProcessor();

            case PPTX ->
                    new PPTXCDRProcessor();

            case XLS ->
                    new XLSCDRProcessor();

            case XLSX ->
                    new XLSXCDRProcessor();

            case PDF ->
                    new PDFCDRProcessor();

            case RTF ->
                    new RTFCDRProcessor();

            case ODT ->
                    new ODTCDRProcessor();

            case ZIP ->
                    new ZipCDRProcessor();
            case TEXT ->
                    new TextCDRProcessor();

            default ->
                    null;
        };
    }


    // =============================================================
    // UNIVERSAL SUMMARY
    // =============================================================

    private static void printSummary(
            Path inputFile,
            Path outputFile,
            CDRResult result) {

        System.out.println();
        System.out.println("==============================================");
        System.out.println("              DOCSHIELD CDR");
        System.out.println("==============================================");
        System.out.println("Input        : " + inputFile);
        System.out.println("Output       : " + outputFile);
        System.out.println("Threat       : " + (result.hasThreats() ? "YES" : "NO"));
        System.out.println("Findings     : " + result.getFindings().size());
        System.out.println("Severity     : " + result.getHighestSeverity());
        System.out.println("Action       : " + (result.isOriginalCopied() ? "COPIED" :
                result.isReconstructionSuccessful() ? "SANITIZED" : "FAILED"));
        System.out.println("Output status: " + (result.isOutputReady() && result.isIntegrityPassed() ? "CLEAN" : "NOT SAFE"));
        System.out.println("Integrity    : " + (result.isIntegrityPassed() ? "PASS" : "FAIL"));
        System.out.println("Input SHA-256 : " + result.getInputSha256());
        System.out.println("Output SHA-256: " + result.getOutputSha256());
        System.out.println("SHA changed   : " +
                !java.util.Objects.equals(result.getInputSha256(), result.getOutputSha256()));
        System.out.println("Report       : output/reports/" +
                inputFile.getFileName() + "_CDR_Report.txt");
        System.out.println("==============================================");
    }

}
