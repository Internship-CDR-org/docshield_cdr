package threat.odt;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.Node;

import threat.common.FindingClassification;
import threat.common.SecurityFinding;
import threat.common.ThreatSeverity;
import threat.common.ThreatType;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public final class ODTThreatAnalyzer {

    private static final String ODT_MIME =
            "application/vnd.oasis.opendocument.text";

    private static final String ODF_SCRIPT_NAMESPACE =
            "urn:oasis:names:tc:opendocument:xmlns:script:1.0";

    private static final long MAX_ENTRY_SIZE = 20L * 1024 * 1024;
    private static final long MAX_TOTAL_SIZE = 100L * 1024 * 1024;
    private static final int MAX_ENTRIES = 1000;

    private static final Set<String> XML_PARTS = Set.of(
            "content.xml",
            "styles.xml",
            "settings.xml",
            "meta.xml",
            "META-INF/manifest.xml"
    );

    public List<SecurityFinding> analyze(Path file) throws IOException {

        if (file == null || !Files.exists(file)
                || !Files.isRegularFile(file)) {
            throw new IOException(
                    "ODT file does not exist or is not a regular file: " + file
            );
        }

        List<SecurityFinding> findings = new ArrayList<>();

        try (ZipFile zipFile = new ZipFile(file.toFile())) {

            inspectPackageStructure(zipFile, findings);
            inspectPackageEntries(zipFile, findings);
            inspectXmlParts(zipFile, findings);

        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException(
                    "Unable to analyze ODT package safely.", e
            );
        }

        return findings;
    }

    private void inspectPackageStructure(
            ZipFile zipFile,
            List<SecurityFinding> findings) throws IOException {

        ZipEntry mimetype = zipFile.getEntry("mimetype");

        if (mimetype == null || mimetype.isDirectory()) {

            addFinding(
                    findings,
                    FindingClassification.POLICY_VIOLATION,
                    ThreatType.SUSPICIOUS_ARCHIVE,
                    ThreatSeverity.HIGH,
                    "odt/package/mimetype",
                    "ODT mimetype entry is missing.",
                    "A valid ODT package must contain its required mimetype declaration.",
                    "Reconstruct the package with the correct ODT mimetype entry."
            );

        } else {

            String value = readEntryAsString(zipFile, mimetype, 1024)
                    .trim();

            if (!ODT_MIME.equals(value)) {

                addFinding(
                        findings,
                        FindingClassification.POLICY_VIOLATION,
                        ThreatType.SUSPICIOUS_ARCHIVE,
                        ThreatSeverity.HIGH,
                        "odt/package/mimetype",
                        "Unexpected ODT mimetype value.",
                        "The package does not declare the expected OpenDocument Text media type.",
                        "Restore the correct ODT mimetype during reconstruction."
                );
            }
        }

        if (zipFile.getEntry("content.xml") == null) {

            addFinding(
                    findings,
                    FindingClassification.POLICY_VIOLATION,
                    ThreatType.SUSPICIOUS_ARCHIVE,
                    ThreatSeverity.HIGH,
                    "odt/package/content.xml",
                    "Required content.xml file is missing.",
                    "The ODT package does not contain its main document content.",
                    "Quarantine the invalid package."
            );
        }

        if (zipFile.getEntry("META-INF/manifest.xml") == null) {

            addFinding(
                    findings,
                    FindingClassification.POLICY_VIOLATION,
                    ThreatType.SUSPICIOUS_ARCHIVE,
                    ThreatSeverity.HIGH,
                    "odt/package/manifest",
                    "ODT package manifest is missing.",
                    "The package is missing its required manifest information.",
                    "Quarantine or reconstruct the invalid package."
            );
        }
    }

    private void inspectPackageEntries(
            ZipFile zipFile,
            List<SecurityFinding> findings) {

        Enumeration<? extends ZipEntry> entries = zipFile.entries();

        int entryCount = 0;
        long totalSize = 0;

        while (entries.hasMoreElements()) {

            ZipEntry entry = entries.nextElement();
            entryCount++;

            String name = entry.getName();

            if (entryCount > MAX_ENTRIES) {

                addFinding(
                        findings,
                        FindingClassification.POLICY_VIOLATION,
                        ThreatType.SUSPICIOUS_ARCHIVE,
                        ThreatSeverity.HIGH,
                        "odt/package/entry_limit",
                        "ODT package contains too many entries.",
                        "The package exceeds the configured entry-count inspection limit.",
                        "Quarantine the package for further inspection."
                );

                return;
            }

            if (isPathTraversal(name)) {

                addFinding(
                        findings,
                        FindingClassification.THREAT,
                        ThreatType.PATH_TRAVERSAL,
                        ThreatSeverity.CRITICAL,
                        "odt/package/" + name,
                        "Package path traversal entry detected.",
                        "The ZIP entry contains a path that may escape the package extraction directory.",
                        "Remove the unsafe entry during reconstruction."
                );

                continue;
            }

            if (!entry.isDirectory()) {

                long size = entry.getSize();

                if (size < 0 || size > MAX_ENTRY_SIZE) {

                    addFinding(
                            findings,
                            FindingClassification.POLICY_VIOLATION,
                            ThreatType.SUSPICIOUS_ARCHIVE,
                            ThreatSeverity.HIGH,
                            "odt/package/" + name,
                            "ODT entry exceeds the permitted inspection size.",
                            "The entry has an unknown or excessive uncompressed size.",
                            "Quarantine the package rather than processing the oversized entry."
                    );

                    continue;
                }

                totalSize += size;

                if (totalSize > MAX_TOTAL_SIZE) {

                    addFinding(
                            findings,
                            FindingClassification.POLICY_VIOLATION,
                            ThreatType.SUSPICIOUS_ARCHIVE,
                            ThreatSeverity.HIGH,
                            "odt/package/total_size",
                            "ODT package exceeds the total uncompressed size limit.",
                            "The package exceeds the configured total expansion limit.",
                            "Quarantine the package for further inspection."
                    );

                    return;
                }
            }

            String lower = name.toLowerCase(Locale.ROOT);

            inspectSpecialEntry(name, lower, findings);
        }
    }

    private void inspectSpecialEntry(
            String name,
            String lower,
            List<SecurityFinding> findings) {

        if (lower.startsWith("basic/")
                || lower.startsWith("scripts/")
                || lower.contains("/basic/")
                || lower.contains("/scripts/")) {

            addFinding(
                    findings,
                    FindingClassification.THREAT,
                    ThreatType.SCRIPT_CONTENT,
                    ThreatSeverity.CRITICAL,
                    "odt/package/" + name,
                    "ODT script or macro resource detected.",
                    "The package contains a script-bearing resource that may introduce active behavior.",
                    "Remove the script resource and its manifest references during reconstruction."
            );
        }

        if (lower.startsWith("objects/")
                || lower.startsWith("objectreplacements/")
                || lower.contains("/objects/")
                || lower.contains("/objectreplacements/")) {

            addFinding(
                    findings,
                    FindingClassification.POLICY_VIOLATION,
                    ThreatType.EMBEDDED_OBJECT,
                    ThreatSeverity.MEDIUM,
                    "odt/package/" + name,
                    "Embedded ODT object detected.",
                    "Embedded objects may contain content or behavior outside the main document text.",
                    "Remove embedded objects according to the document sanitization policy."
            );
        }

        if (lower.endsWith(".bin")
                || lower.endsWith(".exe")
                || lower.endsWith(".dll")
                || lower.endsWith(".com")
                || lower.endsWith(".bat")
                || lower.endsWith(".cmd")
                || lower.endsWith(".sh")) {

            addFinding(
                    findings,
                    FindingClassification.SUSPICIOUS,
                    ThreatType.BINARY_RESOURCE,
                    ThreatSeverity.HIGH,
                    "odt/package/" + name,
                    "Potentially executable or binary resource detected.",
                    "The package contains a binary resource requiring further inspection.",
                    "Remove unsupported or unsafe binary resources during reconstruction."
            );
        }
    }

    private void inspectXmlParts(
            ZipFile zipFile,
            List<SecurityFinding> findings) throws IOException {

        for (String partName : XML_PARTS) {

            ZipEntry entry = zipFile.getEntry(partName);

            if (entry == null || entry.isDirectory()) {
                continue;
            }

            if (entry.getSize() < 0 || entry.getSize() > MAX_ENTRY_SIZE) {
                continue;
            }

            try (InputStream input = zipFile.getInputStream(entry)) {

                Document document = parseSecureXml(input);

                inspectXmlElement(
                        document.getDocumentElement(),
                        partName,
                        findings
                );

            } catch (Exception e) {

                addFinding(
                        findings,
                        FindingClassification.POLICY_VIOLATION,
                        ThreatType.SUSPICIOUS_XML,
                        ThreatSeverity.HIGH,
                        "odt/xml/" + partName,
                        "ODT XML part could not be safely parsed.",
                        "The XML part is malformed or violates the secure parsing requirements.",
                        "Quarantine the document or reconstruct it from validated content."
                );
            }
        }
    }

    private Document parseSecureXml(InputStream input) throws Exception {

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
                XMLConstants.ACCESS_EXTERNAL_DTD, ""
        );

        factory.setAttribute(
                XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""
        );

        return factory.newDocumentBuilder().parse(input);
    }

    private void inspectXmlElement(
            Element element,
            String partName,
            List<SecurityFinding> findings) {

        if (element == null) {
            return;
        }

        String tag = element.getLocalName();

        if (tag == null) {
            tag = element.getTagName();
        }

        String lowerTag = tag.toLowerCase(Locale.ROOT);

        if (lowerTag.equals("script")
                || lowerTag.equals("event-listener")) {

            addFinding(
                    findings,
                    FindingClassification.THREAT,
                    ThreatType.SCRIPT_CONTENT,
                    ThreatSeverity.CRITICAL,
                    "odt/xml/" + partName,
                    "Script or event-listener element detected.",
                    "The XML contains an element associated with active document behavior.",
                    "Remove the active element during ODT reconstruction."
            );
        }

        NamedNodeMap attributes = element.getAttributes();

        for (int i = 0; i < attributes.getLength(); i++) {

            Node attribute = attributes.item(i);

            String attributeName =
                    attribute.getLocalName() != null
                            ? attribute.getLocalName()
                            : attribute.getNodeName();

            String attributeValue = attribute.getNodeValue();

            if (attributeName == null || attributeValue == null) {
                continue;
            }

            String lowerAttribute =
                    attributeName.toLowerCase(Locale.ROOT);

            String value = attributeValue.trim();

            if (lowerAttribute.startsWith("on")
                    || lowerAttribute.contains("event-listener")
                    || isOdfScriptEventAttribute(attribute)) {

                addFinding(
                        findings,
                        FindingClassification.THREAT,
                        ThreatType.DANGEROUS_ACTION,
                        ThreatSeverity.CRITICAL,
                        "odt/xml/" + partName,
                        "Potential active event attribute detected.",
                        "The XML contains an attribute associated with event-driven behavior.",
                        "Remove the unsafe event attribute during reconstruction."
                );
            }

            if (lowerAttribute.equals("href")
                    || lowerAttribute.equals("src")
                    || lowerAttribute.equals("url")) {

                inspectUri(value, partName, findings);
            }
        }

        for (Node child = element.getFirstChild();
             child != null;
             child = child.getNextSibling()) {

            if (child instanceof Element) {
                inspectXmlElement(
                        (Element) child,
                        partName,
                        findings
                );
            }
        }
    }

    private boolean isOdfScriptEventAttribute(Node attribute) {

        String namespace = attribute.getNamespaceURI();
        String localName = attribute.getLocalName();

        if (!ODF_SCRIPT_NAMESPACE.equals(namespace)
                || localName == null) {
            return false;
        }

        String name = localName.toLowerCase(Locale.ROOT);

        return name.equals("event-name")
                || name.equals("language")
                || name.equals("macro-name");
    }

    private void inspectUri(
            String value,
            String partName,
            List<SecurityFinding> findings) {

        String lower = value.toLowerCase(Locale.ROOT);

        if (lower.startsWith("javascript:")
                || lower.startsWith("vbscript:")
                || lower.startsWith("data:")
                || lower.startsWith("file:")
                || lower.startsWith("macro:")
                || lower.startsWith("vnd.sun.star.script:")) {

            addFinding(
                    findings,
                    FindingClassification.THREAT,
                    ThreatType.DANGEROUS_URI,
                    ThreatSeverity.CRITICAL,
                    "odt/xml/" + partName,
                    "Dangerous URI scheme detected.",
                    "The document contains a URI scheme capable of referencing active content or local resources.",
                    "Remove or neutralize the dangerous URI during reconstruction."
            );

            return;
        }

        if (lower.startsWith("http://")
                || lower.startsWith("https://")
                || lower.startsWith("ftp://")) {

            addFinding(
                    findings,
                    FindingClassification.OBSERVATION,
                    ThreatType.EXTERNAL_HYPERLINK,
                    ThreatSeverity.INFO,
                    "odt/xml/" + partName,
                    "External hyperlink or resource reference detected.",
                    "The document references an external network location. This is not automatically malicious.",
                    "Retain ordinary hyperlinks according to the document security policy."
            );
        }
    }

    private boolean isPathTraversal(String name) {

        if (name == null || name.isEmpty()) {
            return true;
        }

        String normalized = name.replace('\\', '/');

        if (normalized.startsWith("/")
                || normalized.matches("^[A-Za-z]:.*")) {
            return true;
        }

        String[] parts = normalized.split("/");

        for (String part : parts) {
            if (part.equals("..")) {
                return true;
            }
        }

        return false;
    }

    private String readEntryAsString(
            ZipFile zipFile,
            ZipEntry entry,
            int maxBytes) throws IOException {

        try (InputStream input = zipFile.getInputStream(entry)) {

            byte[] buffer = new byte[maxBytes + 1];

            int total = 0;
            int read;

            while (total < buffer.length
                    && (read = input.read(
                            buffer, total, buffer.length - total
                    )) != -1) {

                total += read;
            }

            if (total > maxBytes) {
                throw new IOException(
                        "ODT mimetype entry exceeds permitted size."
                );
            }

            return new String(
                    buffer, 0, total,
                    java.nio.charset.StandardCharsets.UTF_8
            );
        }
    }

    private void addFinding(
            List<SecurityFinding> findings,
            FindingClassification classification,
            ThreatType type,
            ThreatSeverity severity,
            String location,
            String title,
            String description,
            String recommendation) {

        findings.add(new SecurityFinding(
                classification,
                type,
                severity,
                null,
                location,
                null,
                title,
                description,
                recommendation
        ));
    }
}