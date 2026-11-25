package processing.odt;

import processing.common.CDRConsoleReporter;
import processing.common.CDRFileUtil;
import processing.common.CDRProcessor;
import processing.common.CDRResult;

import sanitization.odt.ODTThreatSanitizer;
import threat.common.FindingClassification;
import threat.common.SecurityFinding;
import threat.odt.ODTThreatAnalyzer;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;

/**
 * ODT Content Disarm and Reconstruction processor.
 *
 * Workflow:
 * 1. Validate the original ODT package.
 * 2. Analyze the original ODT.
 * 3. Preserve clean documents byte-for-byte.
 * 4. Sanitize documents containing blocking findings.
 * 5. Reconstruct the ODT package.
 * 6. Validate the reconstructed document.
 * 7. Perform post-reconstruction security analysis.
 */
public final class ODTCDRProcessor implements CDRProcessor {

    @Override
    public CDRResult process(
            Path inputFile,
            Path outputFile) throws Exception {

        return process(inputFile, outputFile, true);
    }

    public CDRResult process(
            Path inputFile,
            Path outputFile,
            boolean printConsoleFindings) throws Exception {

        if (inputFile == null
                || !Files.exists(inputFile)
                || !Files.isRegularFile(inputFile)) {

            throw new IOException(
                    "ODT input is not a readable regular file: "
                            + inputFile
            );
        }

        // STEP 1: Validate the original package BEFORE analysis
        // and before allowing the clean-document copy path.
        ODTIntegrityValidator validator =
                new ODTIntegrityValidator();

        if (!validator.validate(inputFile)) {
            throw new IOException(
                    "ODT package integrity validation failed due to invalid structure or unsafe entries."
            );
        }

        // STEP 2: Calculate original SHA-256
        final String inputSha256 =
                CDRFileUtil.sha256(inputFile);

        // STEP 3: Analyze original ODT
        ODTThreatAnalyzer analyzer =
                new ODTThreatAnalyzer();

        List<SecurityFinding> findings =
                analyzer.analyze(inputFile);

        if (printConsoleFindings) {
            CDRConsoleReporter.printAnalyzerFindings(
                    "ODT", findings
            );
        }

        // STEP 4: Clean document fast path
        if (!containsBlockingFinding(findings)) {

            CDRFileUtil.copyOriginal(
                    inputFile, outputFile
            );

            String outputSha256 =
                    CDRFileUtil.sha256(outputFile);

            if (!inputSha256.equals(outputSha256)) {
                throw new IOException(
                        "Clean ODT copy failed SHA-256 identity verification."
                );
            }

            List<String> actions =
                    new ArrayList<>();

            actions.add(
                    "Input package integrity validated; original ODT copied without modification."
            );

            return new CDRResult(
                    findings,
                    actions,
                    outputFile,
                    false,
                    true,
                    true,
                    new ArrayList<>(),
                    inputSha256,
                    outputSha256,
                    true
            );
        }

        // STEP 5: Threat detected - sanitize and reconstruct
        ODTThreatSanitizer sanitizer =
                new ODTThreatSanitizer();

        Path normalizedOutput =
                outputFile.toAbsolutePath().normalize();

        Path parent =
                normalizedOutput.getParent();

        if (parent != null) {
            Files.createDirectories(parent);
        }

        Path tempOutput = Files.createTempFile(
                parent == null ? Path.of(".") : parent,
                ".docshield-odt-",
                ".tmp"
        );

        List<String> actions =
                new ArrayList<>();

        try {

            actions.addAll(
                    sanitizer.sanitize(
                            inputFile,
                            tempOutput,
                            findings
                    )
            );

            if (!Files.exists(tempOutput)
                    || Files.size(tempOutput) == 0) {

                throw new IOException(
                        "ODT sanitization did not produce a valid output artifact."
                );
            }

            try {
                Files.move(
                        tempOutput,
                        normalizedOutput,
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE
                );

            } catch (Exception ex) {

                Files.move(
                        tempOutput,
                        normalizedOutput,
                        StandardCopyOption.REPLACE_EXISTING
                );
            }

        } finally {
            Files.deleteIfExists(tempOutput);
        }

        boolean reconstructed =
                Files.exists(outputFile)
                        && Files.isRegularFile(outputFile)
                        && Files.size(outputFile) > 0;

        boolean integrityPassed = false;
        boolean threatsRemoved = false;

        List<SecurityFinding> finalFindings =
                new ArrayList<>();

        // STEP 6: Post-reconstruction verification
        // Maximum 3 passes.
        for (int pass = 1;
             reconstructed && pass <= 3;
             pass++) {

            integrityPassed =
                    validator.validate(outputFile);

            finalFindings =
                    new ArrayList<>(
                            analyzer.analyze(outputFile)
                    );

            threatsRemoved =
                    integrityPassed
                            && !containsBlockingFinding(finalFindings);

            if (threatsRemoved) {
                break;
            }

            if (pass < 3
                    && containsBlockingFinding(finalFindings)) {

                Path retryTemp = Files.createTempFile(
                        parent == null ? Path.of(".") : parent,
                        ".docshield-odt-retry-",
                        ".tmp"
                );

                try {

                    List<String> retryActions =
                            sanitizer.sanitize(
                                    outputFile,
                                    retryTemp,
                                    finalFindings
                            );

                    actions.addAll(retryActions);

                    Files.move(
                            retryTemp,
                            normalizedOutput,
                            StandardCopyOption.REPLACE_EXISTING
                    );

                } finally {
                    Files.deleteIfExists(retryTemp);
                }
            }
        }

        if (printConsoleFindings) {

            CDRConsoleReporter.printFinalFindings(
                    "ODT",
                    finalFindings
            );
        }

        if (!threatsRemoved) {
            actions.add(
                    "Post-reconstruction verification could not confirm complete threat removal."
            );
        }

        String outputSha256 =
                reconstructed
                        ? CDRFileUtil.sha256(outputFile)
                        : null;

        return new CDRResult(
                findings,
                actions,
                outputFile,
                reconstructed,
                integrityPassed,
                threatsRemoved,
                finalFindings,
                inputSha256,
                outputSha256,
                false
        );
    }

    private boolean containsBlockingFinding(
            List<SecurityFinding> findings) {

        if (findings == null) {
            return false;
        }

        for (SecurityFinding finding : findings) {

            if (finding != null
                    && (
                    finding.getClassification()
                            == FindingClassification.THREAT

                    || finding.getClassification()
                            == FindingClassification.POLICY_VIOLATION

                    || finding.getClassification()
                            == FindingClassification.SUSPICIOUS
            )) {

                return true;
            }
        }

        return false;
    }
}