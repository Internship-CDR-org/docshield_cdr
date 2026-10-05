package processing.zip;

import identification.FileIdentifier;
import identification.FileInfo;
import identification.Format;
import processing.common.CDRFileUtil;
import processing.common.CDRConsoleReporter;
import processing.common.CDRProcessor;
import processing.common.CDRResult;
import processing.doc.DOCCDRProcessor;
import processing.docx.DOCXCDRProcessor;
import processing.pdf.PDFCDRProcessor;
import processing.ppt.PPTCDRProcessor;
import processing.pptx.PPTXCDRProcessor;
import processing.rtf.RTFCDRProcessor;
import processing.xls.XLSCDRProcessor;
import processing.xlsx.XLSXCDRProcessor;
import threat.common.FindingClassification;
import threat.common.SecurityFinding;
import threat.common.ThreatSeverity;
import threat.common.ThreatType;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * ZIP Content Disarm and Reconstruction processor.
 *
 * <p>ZIP is a recursive untrusted container. Every nested ZIP is inspected up
 * to the configured depth/resource budget. Supported document formats are
 * passed to their existing CDR processors. High-confidence native executable
 * and EICAR signatures are detected independently of the filename. Archive
 * resource-limit violations fail closed by throwing, allowing the application
 * gatekeeper to quarantine the original input.</p>
 *
 * <p>Important security policy:</p>
 * <ul>
 *   <li>Threats that can be safely removed are sanitized from the archive.</li>
 *   <li>Malformed/uninspectable content and resource-limit violations are
 *       fail-closed and cause the whole input archive to be quarantined.</li>
 *   <li>Nested ZIPs are recursively inspected; they are not automatically
 *       rejected merely because they are nested.</li>
 * </ul>
 */
public final class ZipCDRProcessor implements CDRProcessor {

    /* Container/resource budgets. These are deliberately global across the
       complete ZIP tree, not reset for every nested archive. */
    private static final int MAX_NESTING_DEPTH = 5;
    private static final long MAX_TOTAL_ENTRIES = 10_000L;
    private static final long MAX_ARCHIVE_COUNT = 1_000L;
    private static final long MAX_ARCHIVE_FILE_BYTES = 512L * 1024L * 1024L;
    private static final long MAX_ENTRY_BYTES = 100L * 1024L * 1024L;
    private static final long MAX_TOTAL_UNCOMPRESSED_BYTES = 500L * 1024L * 1024L;
    private static final long MAX_TOTAL_COMPRESSED_BYTES = 500L * 1024L * 1024L;
    private static final long MAX_ENTRY_COMPRESSED_BYTES = 200L * 1024L * 1024L;
    private static final long MAX_WORKING_BYTES = 750L * 1024L * 1024L;
    private static final long MIN_RATIO_CHECK_BYTES = 1L * 1024L * 1024L;
    private static final double MAX_COMPRESSION_RATIO = 100.0D;
    private static final int MAX_ENTRY_NAME_BYTES = 4_096;
    private static final int MAX_COMMENT_BYTES = 64 * 1024;
    private static final int MAX_EXTRA_BYTES = 64 * 1024;
    private static final int MAX_CONSOLE_FINDINGS = 5;
    private static final int BUFFER_SIZE = 8192;
    private static final int MAX_INNER_FINDINGS = 50;
    private static final byte[] EICAR_SIGNATURE =
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
                    .getBytes(StandardCharsets.US_ASCII);

    @Override
    public CDRResult process(Path inputFile, Path outputFile) throws Exception {
        if (inputFile == null || outputFile == null) {
            throw new IOException("ZIP input/output path cannot be null.");
        }

        Path input = inputFile.toAbsolutePath().normalize();
        Path output = outputFile.toAbsolutePath().normalize();
        if (!Files.isRegularFile(input)) {
            throw new IOException("ZIP input is not a readable regular file: " + input);
        }
        if (input.equals(output)) {
            throw new IOException("ZIP input and output paths must be different.");
        }
        if (Files.size(input) > MAX_ARCHIVE_FILE_BYTES) {
            throw new ZipResourceLimitException(
                    "ZIP input exceeds the maximum archive size of " + MAX_ARCHIVE_FILE_BYTES + " bytes; quarantine required.");
        }

        Path parent = output.getParent();
        if (parent != null) Files.createDirectories(parent);

        String inputSha256 = CDRFileUtil.sha256(input);
        List<SecurityFinding> findings = new ArrayList<>();
        List<String> actions = new ArrayList<>();
        List<Path> temporaryFiles = new ArrayList<>();
        ZipBudget budget = new ZipBudget();

        ZipInspection inspection;
        try {
            inspection = inspectZip(input, 0, budget, findings, actions, temporaryFiles);
        } catch (ZipResourceLimitException e) {
            cleanupTemporaryFiles(temporaryFiles);
            throw e;
        } catch (Exception e) {
            cleanupTemporaryFiles(temporaryFiles);
            throw e;
        }

        boolean sanitized = inspection.changed;
        Path sanitizedTree = inspection.sanitizedPath;
        try {
            if (!sanitized) {
                Files.copy(input, output, StandardCopyOption.REPLACE_EXISTING);
                actions.add("All ZIP levels were inspected and found releasable; original ZIP copied byte-for-byte.");
            } else {
                if (sanitizedTree == null || !Files.isRegularFile(sanitizedTree)) {
                    throw new IOException("ZIP sanitization did not produce a valid reconstructed archive.");
                }
                Files.move(sanitizedTree, output, StandardCopyOption.REPLACE_EXISTING);
                actions.add("ZIP tree sanitized and reconstructed successfully.");
            }

            // Final structural verification is recursive. This does not perform
            // CDR a second time; it verifies that no malformed/nested archive
            // escaped reconstruction and that all output entries stay bounded.
            validateZipTree(output, 0, new ZipBudget());

            String outputSha256 = CDRFileUtil.sha256(output);
            boolean integrityPassed = isValidZipTree(output);
            if (!integrityPassed) {
                Files.deleteIfExists(output);
                throw new IOException("Reconstructed ZIP tree failed recursive validation.");
            }

            boolean shaChanged = !inputSha256.equalsIgnoreCase(outputSha256);
            if (!sanitized && shaChanged) {
                Files.deleteIfExists(output);
                throw new IOException("Safe ZIP changed during processing; byte-preservation failed.");
            }
            if (sanitized && !shaChanged) {
                Files.deleteIfExists(output);
                throw new IOException("Sanitized ZIP did not change its SHA-256.");
            }

            actions.add("Input SHA-256: " + inputSha256);
            actions.add("Output SHA-256: " + outputSha256);
            actions.add("SHA changed: " + shaChanged);

            CDRResult result = new CDRResult(
                    findings,
                    actions,
                    output,
                    true,
                    integrityPassed,
                    sanitized,
                    new ArrayList<>(),
                    inputSha256,
                    outputSha256,
                    !sanitized);
            budget.maxDepthObserved = Math.max(budget.maxDepthObserved, 0);
            result.setReportDetails(buildReportDetails(budget, sanitized, shaChanged, integrityPassed));
            return result;
        } finally {
            cleanupTemporaryFiles(temporaryFiles);
        }
    }

    /** Recursively inspects one archive and returns a sanitized nested archive only when required. */
    private ZipInspection inspectZip(
            Path zipPath,
            int depth,
            ZipBudget budget,
            List<SecurityFinding> findings,
            List<String> actions,
            List<Path> temporaryFiles) throws Exception {

        budget.maxDepthObserved = Math.max(budget.maxDepthObserved, depth);
        if (depth > MAX_NESTING_DEPTH) {
            throw new ZipResourceLimitException(
                    "Maximum nested ZIP depth of " + MAX_NESTING_DEPTH + " exceeded; quarantine required.");
        }
        if (!Files.isRegularFile(zipPath)) {
            throw new IOException("ZIP entry is not a regular file and cannot be inspected safely.");
        }
        if (Files.size(zipPath) > MAX_ARCHIVE_FILE_BYTES) {
            throw new ZipResourceLimitException(
                    "Nested ZIP exceeds the maximum archive size; quarantine required.");
        }
        budget.archives++;
        if (budget.archives > MAX_ARCHIVE_COUNT) {
            budget.quarantineRequired = true;
            throw new ZipResourceLimitException(
                    "ZIP archive count exceeds the configured limit of " + MAX_ARCHIVE_COUNT + "; quarantine required.");
        }

        Map<String, Path> replacements = new HashMap<>();
        Set<String> removals = new HashSet<>();
        boolean changed = false;

        try (ZipFile zip = new ZipFile(zipPath.toFile())) {
            Set<String> names = new HashSet<>();
            var entries = zip.entries();

            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                budget.entries++;
                enforceEntryCount(budget, entry.getName());

                String name = normalizeEntryName(entry.getName());
                validateEntryMetadata(entry, name);

                if (!isSafeEntryName(name)) {
                    addFinding(findings, ThreatType.PATH_TRAVERSAL, ThreatSeverity.CRITICAL,
                            pathAtDepth(depth, name),
                            "ZIP entry contains an absolute or path-traversal path.",
                            "Remove unsafe ZIP entry.");
                    removals.add(name);
                    changed = true;
                    continue;
                }

                if (!names.add(name)) {
                    addFinding(findings, ThreatType.SUSPICIOUS_ARCHIVE, ThreatSeverity.CRITICAL,
                            pathAtDepth(depth, name),
                            "Duplicate ZIP entry name detected after path normalization.",
                            "Remove duplicate ZIP entry.");
                    removals.add(name);
                    changed = true;
                    continue;
                }

                if (entry.isDirectory()) continue;

                enforceDeclaredSizes(entry, name, budget);

                Path extracted = createInnerTempFile(name, temporaryFiles);
                long decoded = extractEntryBounded(zip, entry, extracted, MAX_ENTRY_BYTES, budget);

                if (entry.getSize() >= 0 && decoded != entry.getSize()) {
                    addFinding(findings, ThreatType.SUSPICIOUS_ARCHIVE, ThreatSeverity.CRITICAL,
                            pathAtDepth(depth, name),
                            "ZIP entry decoded size does not match its declared size.",
                            "Remove unsafe ZIP entry.");
                    removals.add(name);
                    changed = true;
                    continue;
                }

                if (isNativePayload(extracted)) {
                    addFinding(findings, ThreatType.EXECUTABLE_PAYLOAD, ThreatSeverity.CRITICAL,
                            pathAtDepth(depth, name),
                            "High-confidence EICAR or native executable signature detected in ZIP entry.",
                            "Remove malicious ZIP entry.");
                    removals.add(name);
                    changed = true;
                    continue;
                }

                FileInfo innerInfo;
                try {
                    innerInfo = new FileIdentifier().identify(extracted);
                } catch (Exception identificationFailure) {
                    addFinding(findings, ThreatType.UNSUPPORTED_CONTENT, ThreatSeverity.HIGH,
                            pathAtDepth(depth, name),
                            "ZIP entry could not be safely identified: " + safeMessage(identificationFailure),
                            "Remove uninspectable ZIP entry.");
                    removals.add(name);
                    changed = true;
                    continue;
                }

                Format format = innerInfo.getFormat();

                if (format == Format.UNKNOWN && looksLikeZip(extracted)) {
                    format = Format.ZIP;
                }

                if (format == Format.ZIP) {
                    // The extracted bytes are the nested archive. Inspect every
                    // depth recursively instead of treating nesting itself as a threat.
                    if (depth >= MAX_NESTING_DEPTH) {
                        throw new ZipResourceLimitException(
                                "Nested ZIP depth limit exceeded at entry " + name + "; quarantine required.");
                    }

                    ZipInspection nested = inspectZip(
                            extracted,
                            depth + 1,
                            budget,
                            findings,
                            actions,
                            temporaryFiles);

                    if (nested.changed) {
                        replacements.put(name, nested.sanitizedPath);
                        changed = true;
                        actions.add("Nested ZIP sanitized: " + pathAtDepth(depth, name));
                    }
                    continue;
                }

                CDRProcessor innerProcessor = createInnerProcessor(format);
                if (innerProcessor != null) {
                    Path innerOutput = Files.createTempFile(".docshield-zip-inner-out-", extensionSuffix(name));
                    temporaryFiles.add(innerOutput);
                    CDRResult innerResult;
                    try {
                        final CDRResult[] nestedResult = new CDRResult[1];

			CDRConsoleReporter.runQuietly(() -> {
			    nestedResult[0] =
			            innerProcessor.process(extracted, innerOutput);
			});

			innerResult = nestedResult[0];
                    } catch (Exception innerFailure) {
                        Files.deleteIfExists(innerOutput);
                        throw new IOException(
                                "Supported inner ZIP entry could not be safely processed at "
                                        + pathAtDepth(depth, name)
                                        + "; the archive must be quarantined.",
                                innerFailure);
                    }

                    appendInnerFindings(pathAtDepth(depth, name), innerResult, findings);

                    if (innerResult.hasBlockingFindings()) {
                        if (!innerResult.isThreatRemoved()
                                || !innerResult.isOutputReady()
                                || !innerResult.isIntegrityPassed()) {
                            addFinding(findings, ThreatType.UNSUPPORTED_CONTENT, ThreatSeverity.CRITICAL,
                                    pathAtDepth(depth, name),
                                    "Inner CDR produced blocking findings but no safely releasable output.",
                                    "Quarantine the containing ZIP archive.");
                            Files.deleteIfExists(innerOutput);
                            throw new IOException(
                                    "Inner threat could not be safely removed at "
                                            + pathAtDepth(depth, name)
                                            + "; quarantine required.");
                        } else {
                            replacements.put(name, innerOutput);
                            changed = true;
                            actions.add("Inner CDR sanitized ZIP entry: " + pathAtDepth(depth, name));
                        }
                    } else {
                        Files.deleteIfExists(innerOutput);
                    }
                } else if (format == Format.UNKNOWN) {
                    if (isKnownPassiveEntry(name)) {
                        actions.add("Passive ZIP entry retained after bounded content inspection: "
                                + pathAtDepth(depth, name));
                    } else {
                        addFinding(findings, ThreatType.UNSUPPORTED_CONTENT, ThreatSeverity.CRITICAL,
                                pathAtDepth(depth, name),
                                "ZIP entry format is unknown or unsupported; complete content sanitization cannot be guaranteed.",
                                "Quarantine the containing ZIP archive.");
                        throw new IOException(
                                "Unsupported ZIP entry at " + pathAtDepth(depth, name)
                                        + "; quarantine required.");
                    }
                }
            }
        } catch (ZipException e) {
            throw new IOException("ZIP structure could not be safely parsed at depth " + depth + ".", e);
        }

        if (!changed) {
            actions.add("ZIP archive inspected completely at depth " + depth + ": " + zipPath.getFileName());
            return new ZipInspection(false, null);
        }

        Path sanitized = Files.createTempFile(".docshield-zip-sanitized-", ".zip");
        temporaryFiles.add(sanitized);
        reconstructZip(zipPath, sanitized, removals, replacements, depth, budget);
        validateZipTree(sanitized, depth + 1, new ZipBudget());
        return new ZipInspection(true, sanitized);
    }

    private void reconstructZip(
            Path inputZip,
            Path outputZip,
            Set<String> removals,
            Map<String, Path> replacements,
            int depth,
            ZipBudget budget) throws Exception {

        if (depth > MAX_NESTING_DEPTH) {
            throw new ZipResourceLimitException("Maximum ZIP nesting depth exceeded during reconstruction; quarantine required.");
        }

        Set<String> names = new HashSet<>();
        try (ZipFile zip = new ZipFile(inputZip.toFile());
             OutputStream fileOut = Files.newOutputStream(outputZip);
             ZipOutputStream out = new ZipOutputStream(fileOut)) {

            var entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry source = entries.nextElement();
                String name = normalizeEntryName(source.getName());
                if (!names.add(name)) continue;
                if (removals.contains(name)) continue;
                if (!isSafeEntryName(name)) continue;

                if (source.isDirectory()) {
                    ZipEntry directory = new ZipEntry(name.endsWith("/") ? name : name + "/");
                    copySafeMetadata(source, directory);
                    out.putNextEntry(directory);
                    out.closeEntry();
                    continue;
                }

                ZipEntry destination = new ZipEntry(name);
                copySafeMetadata(source, destination);
                out.putNextEntry(destination);

                Path replacement = replacements.get(name);
                if (replacement != null) {
                    try (InputStream in = Files.newInputStream(replacement)) {
                        copyBounded(in, out, MAX_ENTRY_BYTES, null);
                    }
                } else {
                    try (InputStream in = zip.getInputStream(source)) {
                        copyBounded(in, out, MAX_ENTRY_BYTES, null);
                    }
                }
                out.closeEntry();
            }
        } catch (ZipException e) {
            throw new IOException("ZIP reconstruction encountered an invalid entry.", e);
        }
    }

    private void validateZipTree(Path zipPath, int depth, ZipBudget budget) throws Exception {
        if (depth > MAX_NESTING_DEPTH) {
            throw new ZipResourceLimitException("Reconstructed ZIP exceeds maximum depth; quarantine required.");
        }
        if (Files.size(zipPath) > MAX_ARCHIVE_FILE_BYTES) {
            throw new ZipResourceLimitException("Reconstructed ZIP exceeds maximum archive size; quarantine required.");
        }
        budget.archives++;
        if (budget.archives > MAX_ARCHIVE_COUNT) {
            throw new ZipResourceLimitException("Reconstructed ZIP exceeds archive-count limit; quarantine required.");
        }

        try (ZipFile zip = new ZipFile(zipPath.toFile())) {
            Set<String> names = new HashSet<>();
            var entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                budget.entries++;
                enforceEntryCount(budget, entry.getName());
                String name = normalizeEntryName(entry.getName());
                validateEntryMetadata(entry, name);
                if (!isSafeEntryName(name)) {
                    throw new IOException("Reconstructed ZIP contains unsafe path: " + name);
                }
                if (!names.add(name)) {
                    throw new IOException("Reconstructed ZIP contains duplicate entry: " + name);
                }
                if (entry.isDirectory()) continue;
                enforceDeclaredSizes(entry, name, budget);
                Path extracted = Files.createTempFile(".docshield-zip-validate-", ".bin");
                try {
                    extractEntryBounded(zip, entry, extracted, MAX_ENTRY_BYTES, budget);
                    if (looksLikeZip(extracted)) {
                        validateZipTree(extracted, depth + 1, budget);
                    }
                } finally {
                    Files.deleteIfExists(extracted);
                }
            }
        } catch (ZipException e) {
            throw new IOException("Reconstructed ZIP is invalid.", e);
        }
    }

    private boolean isValidZipTree(Path zipPath) {
        try {
            validateZipTree(zipPath, 0, new ZipBudget());
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private void enforceDeclaredSizes(ZipEntry entry, String name, ZipBudget budget) throws ZipResourceLimitException {
        long declared = entry.getSize();
        long compressed = entry.getCompressedSize();

        if (declared > MAX_ENTRY_BYTES) {
            throw new ZipResourceLimitException(
                    "ZIP entry " + name + " exceeds maximum uncompressed entry size; quarantine required.");
        }
        if (compressed > MAX_ENTRY_COMPRESSED_BYTES) {
            throw new ZipResourceLimitException(
                    "ZIP entry " + name + " exceeds maximum compressed entry size; quarantine required.");
        }
        if (declared >= 0) {
            if (budget.totalUncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES - declared) {
                throw new ZipResourceLimitException(
                        "ZIP total uncompressed budget exceeded at entry " + name + "; quarantine required.");
            }
        }
        if (compressed >= 0) {
            if (budget.totalCompressed > MAX_TOTAL_COMPRESSED_BYTES - compressed) {
                throw new ZipResourceLimitException(
                        "ZIP total compressed budget exceeded at entry " + name + "; quarantine required.");
            }
            budget.totalCompressed += compressed;
        }
        if (isCompressionBomb(compressed, declared)) {
            throw new ZipResourceLimitException(
                    "ZIP compression ratio exceeds " + MAX_COMPRESSION_RATIO + ":1 at entry " + name + "; quarantine required.");
        }
    }

    private void validateEntryMetadata(ZipEntry entry, String name) throws ZipResourceLimitException {
        if (name.getBytes(StandardCharsets.UTF_8).length > MAX_ENTRY_NAME_BYTES) {
            throw new ZipResourceLimitException(
                    "ZIP entry name exceeds " + MAX_ENTRY_NAME_BYTES + " bytes; quarantine required.");
        }
        if (entry.getComment() != null
                && entry.getComment().getBytes(StandardCharsets.UTF_8).length > MAX_COMMENT_BYTES) {
            throw new ZipResourceLimitException("ZIP entry comment exceeds configured limit; quarantine required.");
        }
        byte[] extra = entry.getExtra();
        if (extra != null && extra.length > MAX_EXTRA_BYTES) {
            throw new ZipResourceLimitException("ZIP entry extra data exceeds configured limit; quarantine required.");
        }
    }

    private void enforceEntryCount(ZipBudget budget, String name) throws ZipResourceLimitException {
        if (budget.entries > MAX_TOTAL_ENTRIES) {
            throw new ZipResourceLimitException(
                    "ZIP entry count exceeds " + MAX_TOTAL_ENTRIES + " at " + name + "; quarantine required.");
        }
    }

    private long extractEntryBounded(
            ZipFile zip,
            ZipEntry entry,
            Path destination,
            long maxBytes,
            ZipBudget budget) throws IOException {
        try (InputStream in = zip.getInputStream(entry);
             OutputStream out = Files.newOutputStream(destination)) {
            return copyBounded(in, out, maxBytes, budget);
        } catch (ZipException e) {
            throw new IOException("ZIP entry could not be safely decoded: " + entry.getName(), e);
        }
    }

    private long copyBounded(InputStream in, OutputStream out, long maxBytes, ZipBudget budget) throws IOException {
        long total = 0;
        byte[] buffer = new byte[BUFFER_SIZE];
        int read;
        while ((read = in.read(buffer)) != -1) {
            if (total > maxBytes - read) {
                throw new ZipResourceLimitException("ZIP entry exceeded maximum decoded size; quarantine required.");
            }
            total += read;
            if (budget != null) {
                if (budget.totalUncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES - read) {
                    throw new ZipResourceLimitException("ZIP global decompressed-byte budget exceeded; quarantine required.");
                }
                if (budget.workingBytes > MAX_WORKING_BYTES - read) {
                    throw new ZipResourceLimitException("ZIP working-storage budget exceeded; quarantine required.");
                }
                budget.totalUncompressed += read;
                budget.workingBytes += read;
            }
            out.write(buffer, 0, read);
        }
        return total;
    }

    private Path createInnerTempFile(String entryName, List<Path> temporaryFiles) throws IOException {
        Path file = Files.createTempFile(".docshield-zip-inner-", extensionSuffix(entryName));
        temporaryFiles.add(file);
        return file;
    }

    private String extensionSuffix(String name) {
        if (name == null) return ".bin";
        int slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\'));
        String base = slash >= 0 ? name.substring(slash + 1) : name;
        int dot = base.lastIndexOf('.');
        if (dot < 0 || dot == base.length() - 1) return ".bin";
        String ext = base.substring(dot);
        return ext.length() <= 20 ? ext : ".bin";
    }

    /** Detects EICAR and native executable signatures with bounded memory. */
    private boolean isNativePayload(Path file) throws IOException {
        byte[] header = readAtMost(file, 64);
        if (isValidPE(file, header)
                || isMZExecutable(header)
                || isELF(header)
                || isMachO(header)) {
            return true;
        }
        return containsStreaming(file, EICAR_SIGNATURE);
    }

    private boolean isMZExecutable(byte[] header) {
        // MZ is the DOS executable signature used by PE/Windows executables.
        // Treat even malformed/incomplete MZ payloads as executable content
        // so they are removed rather than released from the ZIP.
        return header.length >= 2
                && header[0] == 'M'
                && header[1] == 'Z';
    }

    private boolean isValidPE(Path file, byte[] header) throws IOException {
        if (header.length < 64 || header[0] != 'M' || header[1] != 'Z') return false;
        int peOffset = (header[0x3C] & 0xFF)
                | ((header[0x3D] & 0xFF) << 8)
                | ((header[0x3E] & 0xFF) << 16)
                | ((header[0x3F] & 0xFF) << 24);
        long size = Files.size(file);
        if (peOffset < 0 || peOffset > size - 4) return false;
        try (InputStream in = Files.newInputStream(file)) {
            long skipped = 0;
            while (skipped < peOffset) {
                long n = in.skip(peOffset - skipped);
                if (n <= 0) return false;
                skipped += n;
            }
            byte[] sig = in.readNBytes(4);
            return sig.length == 4 && sig[0] == 'P' && sig[1] == 'E' && sig[2] == 0 && sig[3] == 0;
        }
    }

    private boolean isELF(byte[] header) {
        return header.length >= 4 && (header[0] & 0xFF) == 0x7F
                && header[1] == 'E' && header[2] == 'L' && header[3] == 'F';
    }

    private boolean isMachO(byte[] data) {
        if (data.length < 4) return false;
        int m = ((data[0] & 0xFF) << 24) | ((data[1] & 0xFF) << 16)
                | ((data[2] & 0xFF) << 8) | (data[3] & 0xFF);
        return m == 0xFEEDFACE || m == 0xCEFAEDFE || m == 0xFEEDFACF || m == 0xCFFAEDFE;
    }

    private boolean containsStreaming(Path file, byte[] needle) throws IOException {
        if (needle.length == 0) return false;
        try (InputStream in = Files.newInputStream(file)) {
            int matched = 0;
            int b;
            while ((b = in.read()) != -1) {
                if ((byte) b == needle[matched]) {
                    matched++;
                    if (matched == needle.length) return true;
                } else {
                    matched = ((byte) b == needle[0]) ? 1 : 0;
                }
            }
        }
        return false;
    }

    private byte[] readAtMost(Path file, int max) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            return in.readNBytes(max);
        }
    }

    private boolean looksLikeZip(Path file) throws IOException {
        byte[] header = readAtMost(file, 4);
        return header.length == 4 && header[0] == 'P' && header[1] == 'K'
                && ((header[2] == 3 && header[3] == 4)
                || (header[2] == 5 && header[3] == 6)
                || (header[2] == 7 && header[3] == 8));
    }

    private boolean isCompressionBomb(long compressedSize, long uncompressedSize) {
        if (compressedSize <= 0 || uncompressedSize < MIN_RATIO_CHECK_BYTES) return false;
        return ((double) uncompressedSize / (double) compressedSize) > MAX_COMPRESSION_RATIO;
    }

    private String normalizeEntryName(String name) {
        return name == null ? "" : name.replace('\\', '/');
    }

    private boolean isSafeEntryName(String name) {
        if (name == null || name.isEmpty()) return false;
        boolean absolute = name.startsWith("/") || name.matches("^[A-Za-z]:/.*");
        String[] parts = name.split("/", -1);
        for (String part : parts) if (part.equals("..")) return false;
        return !absolute;
    }

    private boolean hasSupportedExtension(String name) {
        if (name == null) return false;
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.endsWith(".pdf") || lower.endsWith(".doc") || lower.endsWith(".docx")
                || lower.endsWith(".ppt") || lower.endsWith(".pptx") || lower.endsWith(".xls")
                || lower.endsWith(".xlsx") || lower.endsWith(".rtf");
    }

    private boolean isKnownPassiveEntry(String name) {
        String lower = name == null ? "" : name.toLowerCase(Locale.ROOT);
        return lower.endsWith(".txt")
                || lower.endsWith(".csv")
                || lower.endsWith(".log")
                || lower.endsWith(".json")
                || lower.endsWith(".yaml")
                || lower.endsWith(".yml")
                || lower.endsWith(".md")
                || lower.endsWith(".ini")
                || lower.endsWith(".cfg")
                || lower.endsWith(".conf");
    }

    private CDRProcessor createInnerProcessor(Format format) {
        return switch (format) {
            case DOC -> new DOCCDRProcessor();
            case DOCX -> new DOCXCDRProcessor();
            case PPT -> new PPTCDRProcessor();
            case PPTX -> new PPTXCDRProcessor();
            case XLS -> new XLSCDRProcessor();
            case XLSX -> new XLSXCDRProcessor();
            case PDF -> new PDFCDRProcessor();
            case RTF -> new RTFCDRProcessor();
            default -> null;
        };
    }

    private void appendInnerFindings(String entryName, CDRResult result, List<SecurityFinding> findings) {
        if (result == null) return;
        int added = 0;
        for (SecurityFinding original : result.getFindings()) {
            if (original == null || added >= MAX_INNER_FINDINGS) break;
            findings.add(wrapInnerFinding(entryName, original));
            added++;
        }
        for (SecurityFinding original : result.getFinalFindings()) {
            if (original == null || added >= MAX_INNER_FINDINGS) break;
            findings.add(wrapInnerFinding(entryName, original));
            added++;
        }
    }

    private SecurityFinding wrapInnerFinding(String entryName, SecurityFinding original) {
        String source = original.getSourcePart() == null ? "<inner>" : original.getSourcePart();
        return new SecurityFinding(
                original.getClassification(), original.getType(), original.getSeverity(), original.getPart(),
                entryName + "!" + source, original.getRelationshipId(), original.getEvidence(),
                original.getDescription(), original.getRecommendedAction());
    }

    private void copySafeMetadata(ZipEntry source, ZipEntry destination) {
        // Comments and extra fields are copied only after their size has already
        // been validated. Keeping them preserves benign metadata without allowing
        // oversized metadata to bypass the parser budget.
        if (source.getComment() != null) destination.setComment(source.getComment());
        if (source.getExtra() != null) destination.setExtra(source.getExtra());
        if (source.getTime() >= 0) destination.setTime(source.getTime());
    }

    private String pathAtDepth(int depth, String name) {
        return "depth=" + depth + "!" + name;
    }

    private String safeMessage(Exception e) {
        return e == null || e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
    }

    private void cleanupTemporaryFiles(List<Path> files) {
        for (Path file : files) {
            try { Files.deleteIfExists(file); } catch (IOException ignored) { }
        }
    }

    private void addFinding(List<SecurityFinding> findings, ThreatType type, ThreatSeverity severity,
                            String source, String evidence, String action) {
        findings.add(new SecurityFinding(
                FindingClassification.THREAT, type, severity, null, source, null, evidence,
                "ZIP entry was not released unchanged.", action));
    }

    private List<String> buildReportDetails(ZipBudget budget, boolean sanitized,
                                             boolean shaChanged, boolean integrityPassed) {
        List<String> details = new ArrayList<>();
        details.add("ZIP structure: VALID");
        details.add("Recursive analysis: COMPLETED");
        details.add("Archives inspected: " + budget.archives);
        details.add("Entries inspected: " + budget.entries);
        details.add("Decoded bytes: " + budget.totalUncompressed);
        details.add("Compressed bytes: " + budget.totalCompressed);
        details.add("Working bytes: " + budget.workingBytes);
        details.add("Maximum configured nesting depth: " + MAX_NESTING_DEPTH);
        details.add("Maximum observed nesting depth: " + budget.maxDepthObserved);
        details.add("Maximum archive count: " + MAX_ARCHIVE_COUNT);
        details.add("Maximum total entries: " + MAX_TOTAL_ENTRIES);
        details.add("Maximum archive size: " + MAX_ARCHIVE_FILE_BYTES + " bytes");
        details.add("Maximum entry size: " + MAX_ENTRY_BYTES + " bytes");
        details.add("Maximum total decompressed bytes: " + MAX_TOTAL_UNCOMPRESSED_BYTES);
        details.add("Maximum total compressed bytes: " + MAX_TOTAL_COMPRESSED_BYTES);
        details.add("Maximum compressed entry size: " + MAX_ENTRY_COMPRESSED_BYTES);
        details.add("Maximum working bytes: " + MAX_WORKING_BYTES);
        details.add("Compression-ratio limit: " + MAX_COMPRESSION_RATIO + ":1 for entries >= " + MIN_RATIO_CHECK_BYTES + " bytes");
        details.add("Maximum entry-name bytes: " + MAX_ENTRY_NAME_BYTES);
        details.add("Maximum comment bytes: " + MAX_COMMENT_BYTES);
        details.add("Maximum extra-field bytes: " + MAX_EXTRA_BYTES);
        details.add("Security status: " + (budget.quarantineRequired ? "QUARANTINE REQUIRED" : (sanitized ? "THREATS SANITIZED" : "SAFE")));
        details.add("Action: " + (sanitized ? "RECONSTRUCTED" : "ORIGINAL COPIED"));
        details.add("SHA changed: " + shaChanged);
        details.add("Integrity: " + (integrityPassed ? "PASS" : "FAIL"));
        return details;
    }

    private static final class ZipBudget {
        long entries;
        long archives;
        long totalUncompressed;
        long totalCompressed;
        long workingBytes;
        long maxDepthObserved;
        boolean quarantineRequired;
    }

    private static final class ZipInspection {
        final boolean changed;
        final Path sanitizedPath;
        ZipInspection(boolean changed, Path sanitizedPath) {
            this.changed = changed;
            this.sanitizedPath = sanitizedPath;
        }
    }

    /** Signals a resource/parser boundary that must quarantine the original input. */
    private static final class ZipResourceLimitException extends IOException {
        ZipResourceLimitException(String message) { super(message); }
    }
}
