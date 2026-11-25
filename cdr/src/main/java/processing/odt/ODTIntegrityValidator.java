package processing.odt;

import org.w3c.dom.Document;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public final class ODTIntegrityValidator {

    private static final String MIME_TYPE =
            "application/vnd.oasis.opendocument.text";

    private static final long MAX_ENTRY_SIZE =
            20L * 1024 * 1024;

    private static final long MAX_TOTAL_SIZE =
            100L * 1024 * 1024;

    private static final int MAX_ENTRIES = 1000;

    public boolean validate(Path file) {

        if (file == null
                || !Files.exists(file)
                || !Files.isRegularFile(file)) {
            return false;
        }

        try (ZipFile zip = new ZipFile(file.toFile())) {

            // Validate package structure before accessing named entries.
            if (!validatePackageEntries(zip)) {
                return false;
            }

            if (!validateMimetype(zip)) {
                return false;
            }

            if (!validateRequiredEntries(zip)) {
                return false;
            }

            if (!validateXml(zip, "content.xml")) {
                return false;
            }

            if (!validateXml(zip, "META-INF/manifest.xml")) {
                return false;
            }

            if (zip.getEntry("styles.xml") != null
                    && !validateXml(zip, "styles.xml")) {
                return false;
            }

            if (zip.getEntry("settings.xml") != null
                    && !validateXml(zip, "settings.xml")) {
                return false;
            }

            if (zip.getEntry("meta.xml") != null
                    && !validateXml(zip, "meta.xml")) {
                return false;
            }

            return true;

        } catch (Exception e) {
            return false;
        }
    }

    private boolean validateMimetype(ZipFile zip) throws Exception {

        ZipEntry entry = zip.getEntry("mimetype");

        if (entry == null || entry.isDirectory()) {
            return false;
        }

        // ODF requires mimetype to be the first ZIP entry.
        Enumeration<? extends ZipEntry> entries = zip.entries();

        if (!entries.hasMoreElements()) {
            return false;
        }

        ZipEntry first = entries.nextElement();

        if (!"mimetype".equals(first.getName())) {
            return false;
        }

        // ODF requires mimetype to be stored without compression.
        if (entry.getMethod() != ZipEntry.STORED) {
            return false;
        }

        if (entry.getSize() <= 0 || entry.getSize() > 1024) {
            return false;
        }

        try (InputStream input = zip.getInputStream(entry)) {

            byte[] data = input.readNBytes(1025);

            if (data.length > 1024) {
                return false;
            }

            String value = new String(data, StandardCharsets.UTF_8);

            return MIME_TYPE.equals(value);
        }
    }

    private boolean validateRequiredEntries(ZipFile zip) {

        ZipEntry content = zip.getEntry("content.xml");
        ZipEntry manifest =
                zip.getEntry("META-INF/manifest.xml");

        return content != null
                && !content.isDirectory()
                && manifest != null
                && !manifest.isDirectory();
    }

    private boolean validatePackageEntries(ZipFile zip) {

        Enumeration<? extends ZipEntry> entries = zip.entries();

        Set<String> entryNames = new HashSet<>();

        int count = 0;
        long totalSize = 0;

        while (entries.hasMoreElements()) {

            ZipEntry entry = entries.nextElement();

            count++;

            if (count > MAX_ENTRIES) {
                return false;
            }

            String name = entry.getName();

            if (name == null || name.isEmpty()) {
                return false;
            }

            String normalized = name.replace('\\', '/');

            // Reject duplicate ZIP entry names.
            if (!entryNames.add(normalized)) {
                return false;
            }

            // Reject absolute paths.
            if (normalized.startsWith("/")
                    || normalized.matches("^[A-Za-z]:.*")) {
                return false;
            }

            // Reject directory traversal.
            for (String part : normalized.split("/")) {
                if ("..".equals(part)) {
                    return false;
                }
            }

            if (!entry.isDirectory()) {

                long size = entry.getSize();

                if (size < 0 || size > MAX_ENTRY_SIZE) {
                    return false;
                }

                totalSize += size;

                if (totalSize > MAX_TOTAL_SIZE) {
                    return false;
                }
            }
        }

        return true;
    }

    private boolean validateXml(
            ZipFile zip,
            String entryName) throws Exception {

        ZipEntry entry = zip.getEntry(entryName);

        if (entry == null || entry.isDirectory()) {
            return false;
        }

        if (entry.getSize() < 0
                || entry.getSize() > MAX_ENTRY_SIZE) {
            return false;
        }

        try (InputStream input = zip.getInputStream(entry)) {

            DocumentBuilderFactory factory =
                    DocumentBuilderFactory.newInstance();

            factory.setNamespaceAware(true);

            factory.setFeature(
                    XMLConstants.FEATURE_SECURE_PROCESSING,
                    true
            );

            factory.setFeature(
                    "http://apache.org/xml/features/disallow-doctype-decl",
                    true
            );

            factory.setFeature(
                    "http://xml.org/sax/features/external-general-entities",
                    false
            );

            factory.setFeature(
                    "http://xml.org/sax/features/external-parameter-entities",
                    false
            );

            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);

            factory.setAttribute(
                    XMLConstants.ACCESS_EXTERNAL_DTD,
                    ""
            );

            factory.setAttribute(
                    XMLConstants.ACCESS_EXTERNAL_SCHEMA,
                    ""
            );

            Document document =
                    factory.newDocumentBuilder().parse(input);

            return document.getDocumentElement() != null;
        }
    }
}