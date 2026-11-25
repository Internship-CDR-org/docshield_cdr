package sanitization.odt;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Reconstructs an ODT package using validated ZIP entries
 * and securely rewritten XML parts.
 */
public final class ODTReconstructionWriter {

    private static final String MIME_TYPE =
            "application/vnd.oasis.opendocument.text";

    private static final long MAX_ENTRY_SIZE =
            20L * 1024 * 1024;

    private static final long MAX_TOTAL_SIZE =
            100L * 1024 * 1024;

    private static final int MAX_ENTRIES = 1000;

    private static final Set<String> XML_PARTS = Set.of(
            "content.xml",
            "styles.xml",
            "settings.xml",
            "meta.xml",
            "META-INF/manifest.xml"
    );

    public List<String> reconstruct(
            Path inputFile,
            Path outputFile) throws IOException {

        List<String> actions = new ArrayList<>();

        if (inputFile == null
                || !Files.isRegularFile(inputFile)) {
            throw new IOException("Invalid ODT input file.");
        }

        if (outputFile == null) {
            throw new IOException("ODT output path is missing.");
        }

        Path parent = outputFile.toAbsolutePath().getParent();

        if (parent != null) {
            Files.createDirectories(parent);
        }

        Path temporary = Files.createTempFile(
                parent,
                ".odt-reconstruction-",
                ".tmp"
        );

        boolean successful = false;

        try (ZipFile inputZip =
                     new ZipFile(inputFile.toFile());

             OutputStream fileOutput =
                     Files.newOutputStream(temporary);

             ZipOutputStream outputZip =
                     new ZipOutputStream(fileOutput)) {

            ZipEntry mimetype = inputZip.getEntry("mimetype");

            if (mimetype == null) {
                throw new IOException("ODT mimetype is missing.");
            }

           String actualMime = new String(
        readSmallEntry(inputZip, mimetype, 1024),
        StandardCharsets.UTF_8
).trim();

            if (!MIME_TYPE.equals(actualMime)) {
                throw new IOException("Invalid ODT MIME type.");
            }

            validateInputPackage(inputZip);

            // ODF requires mimetype to be the first STORED entry.
            writeStoredEntry(
                    outputZip,
                    "mimetype",
                    MIME_TYPE.getBytes(StandardCharsets.UTF_8)
            );

            Enumeration<? extends ZipEntry> entries =
                    inputZip.entries();

            while (entries.hasMoreElements()) {

                ZipEntry entry = entries.nextElement();

                String name = entry.getName();

                if ("mimetype".equals(name)
                        || entry.isDirectory()) {
                    continue;
                }

                if (isUnsafePath(name)) {
                    actions.add(
                            "Removed unsafe package path: " + name
                    );
                    continue;
                }

                if (isActiveResource(name)) {
                    actions.add(
                            "Removed active or embedded resource: " + name
                    );
                    continue;
                }

                if (entry.getSize() < 0
                        || entry.getSize() > MAX_ENTRY_SIZE) {
                    throw new IOException(
                            "Entry exceeds reconstruction size limit: "
                                    + name
                    );
                }

                byte[] data = readEntry(
                        inputZip, entry, MAX_ENTRY_SIZE
                );

                if (XML_PARTS.contains(name)) {

                    data = sanitizeXml(name, data, actions);
                }

                ZipEntry newEntry = new ZipEntry(name);
                newEntry.setTime(0L);

                outputZip.putNextEntry(newEntry);
                outputZip.write(data);
                outputZip.closeEntry();
            }

            outputZip.finish();
            successful = true;

        } catch (Exception e) {

            throw new IOException(
                    "ODT reconstruction failed safely.", e
            );

        } finally {

            if (!successful) {
                Files.deleteIfExists(temporary);
            }
        }

        try {
            Files.move(
                    temporary,
                    outputFile,
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                    java.nio.file.StandardCopyOption.ATOMIC_MOVE
            );

        } catch (java.nio.file.AtomicMoveNotSupportedException e) {

            Files.move(
                    temporary,
                    outputFile,
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING
            );
        }

        actions.add(
                "ODT package reconstructed with a new ZIP structure."
        );

        actions.add(
                "ODT mimetype restored as the first uncompressed ZIP entry."
        );

        return actions;
    }

    private void validateInputPackage(
            ZipFile zip) throws IOException {

        Enumeration<? extends ZipEntry> entries =
                zip.entries();

        int count = 0;
        long totalSize = 0;

        while (entries.hasMoreElements()) {

            ZipEntry entry = entries.nextElement();

            if (++count > MAX_ENTRIES) {
                throw new IOException(
                        "ODT package exceeds entry-count limit."
                );
            }

            String name = entry.getName();

            if (isUnsafePath(name)) {
                throw new IOException(
                        "Unsafe ZIP path detected: " + name
                );
            }

            if (!entry.isDirectory()) {

                long size = entry.getSize();

                if (size < 0 || size > MAX_ENTRY_SIZE) {
                    throw new IOException(
                            "Invalid or excessive entry size: " + name
                    );
                }

                totalSize += size;

                if (totalSize > MAX_TOTAL_SIZE) {
                    throw new IOException(
                            "ODT package exceeds total size limit."
                    );
                }
            }
        }

        if (zip.getEntry("content.xml") == null
                || zip.getEntry("META-INF/manifest.xml") == null) {
            throw new IOException(
                    "Required ODT package entries are missing."
            );
        }
    }

    private byte[] sanitizeXml(
            String entryName,
            byte[] data,
            List<String> actions) throws Exception {

        Document document = parseSecureXml(data);

        removeUnsafeNodes(
                document.getDocumentElement(),
                actions
        );

        if ("META-INF/manifest.xml".equals(entryName)) {
            removeManifestReferences(
                    document.getDocumentElement(),
                    actions
            );
        }

        TransformerFactory factory =
                TransformerFactory.newInstance();

        factory.setFeature(
                XMLConstants.FEATURE_SECURE_PROCESSING,
                true
        );

        factory.setAttribute(
                XMLConstants.ACCESS_EXTERNAL_DTD,
                ""
        );

        factory.setAttribute(
                XMLConstants.ACCESS_EXTERNAL_STYLESHEET,
                ""
        );

        var transformer =
                factory.newTransformer();

        transformer.setOutputProperty(
                OutputKeys.ENCODING,
                "UTF-8"
        );

        transformer.setOutputProperty(
                OutputKeys.OMIT_XML_DECLARATION,
                "no"
        );

        ByteArrayOutputStream output =
                new ByteArrayOutputStream();

        transformer.transform(
                new DOMSource(document),
                new StreamResult(output)
        );

        actions.add(
                "Reconstructed XML part: " + entryName
        );

        return output.toByteArray();
    }

    private Document parseSecureXml(byte[] data)
            throws Exception {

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

        try (InputStream input =
                     new ByteArrayInputStream(data)) {

            return factory.newDocumentBuilder().parse(input);
        }
    }

    private void removeUnsafeNodes(
            Element element,
            List<String> actions) {

        if (element == null) {
            return;
        }

        List<Node> remove = new ArrayList<>();

        for (Node child = element.getFirstChild();
             child != null;
             child = child.getNextSibling()) {

            if (child instanceof Element childElement) {

                String local = childElement.getLocalName();

                if (local == null) {
                    local = childElement.getTagName();
                }

                String name = local.toLowerCase(Locale.ROOT);

                if (name.equals("script")
                        || name.equals("event-listener")
                        || name.equals("object")
                        || name.equals("object-ole")
                        || name.equals("object-embedded")
                        || name.equals("applet")
                        || name.equals("plugin")) {

                    remove.add(child);

                    actions.add(
                            "Removed active XML element: " + name
                    );

                    continue;
                }

                removeUnsafeNodes(childElement, actions);
            }
        }

        for (Node node : remove) {
            element.removeChild(node);
        }

        var attributes = element.getAttributes();

        List<Node> unsafeAttributes = new ArrayList<>();

        for (int i = 0; i < attributes.getLength(); i++) {

            Node attribute = attributes.item(i);

            String attributeName =
                    attribute.getLocalName() != null
                            ? attribute.getLocalName()
                            : attribute.getNodeName();

            String lowerName =
                    attributeName.toLowerCase(Locale.ROOT);

            String value = attribute.getNodeValue();

            if (lowerName.startsWith("on")
        || lowerName.contains("event-listener")
        || isOdfScriptEventAttribute(attribute)) {

                unsafeAttributes.add(attribute);
                continue;
            }

            if ((lowerName.equals("href")
                    || lowerName.equals("src")
                    || lowerName.equals("url"))
                    && isDangerousUri(value)) {

                unsafeAttributes.add(attribute);
            }
        }

        for (Node attribute : unsafeAttributes) {

            element.removeAttributeNode(
                    (org.w3c.dom.Attr) attribute
            );

            actions.add(
                    "Removed unsafe XML attribute: "
                            + attribute.getNodeName()
            );
        }
    }

    private void removeManifestReferences(
            Element root,
            List<String> actions) {

        List<Node> remove = new ArrayList<>();

        for (Node child = root.getFirstChild();
             child != null;
             child = child.getNextSibling()) {

            if (child instanceof Element element) {

                String local = element.getLocalName();

                if (local != null
                        && local.equals("file-entry")) {

                    String path = element.getAttributeNS(
                            "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0",
                            "full-path"
                    );

                    if (isActiveResource(path)) {
                        remove.add(child);
                    }
                }
            }
        }

        for (Node node : remove) {
            root.removeChild(node);
            actions.add(
                    "Removed manifest reference to active resource."
            );
        }
    }

    private boolean isDangerousUri(String value) {

        if (value == null) {
            return false;
        }

        String lower = value.trim().toLowerCase(Locale.ROOT);

        return lower.startsWith("javascript:")
                || lower.startsWith("vbscript:")
                || lower.startsWith("data:")
                || lower.startsWith("file:")
                || lower.startsWith("macro:")
                || lower.startsWith("vnd.sun.star.script:");
    }

    private boolean isActiveResource(String name) {

        if (name == null) {
            return false;
        }

        String lower = name.replace('\\', '/')
                .toLowerCase(Locale.ROOT);

        return lower.startsWith("basic/")
                || lower.startsWith("scripts/")
                || lower.startsWith("objects/")
                || lower.startsWith("objectreplacements/")
                || lower.contains("/basic/")
                || lower.contains("/scripts/")
                || lower.contains("/objects/")
                || lower.contains("/objectreplacements/")
                || lower.endsWith(".exe")
                || lower.endsWith(".dll")
                || lower.endsWith(".com")
                || lower.endsWith(".bat")
                || lower.endsWith(".cmd")
                || lower.endsWith(".sh");
    }

    private boolean isUnsafePath(String name) {

        if (name == null || name.isEmpty()) {
            return true;
        }

        String normalized = name.replace('\\', '/');

        if (normalized.startsWith("/")
                || normalized.matches("^[A-Za-z]:.*")) {
            return true;
        }

        for (String part : normalized.split("/")) {
            if ("..".equals(part)) {
                return true;
            }
        }

        return false;
    }

    private byte[] readEntry(
            ZipFile zip,
            ZipEntry entry,
            long limit) throws IOException {

        try (InputStream input =
                     zip.getInputStream(entry);
             ByteArrayOutputStream output =
                     new ByteArrayOutputStream()) {

            byte[] buffer = new byte[8192];

            long total = 0;
            int read;

            while ((read = input.read(buffer)) != -1) {

                total += read;

                if (total > limit) {
                    throw new IOException(
                            "Entry exceeds read limit: "
                                    + entry.getName()
                    );
                }

                output.write(buffer, 0, read);
            }

            return output.toByteArray();
        }
    }

    private byte[] readSmallEntry(
            ZipFile zip,
            ZipEntry entry,
            int limit) throws IOException {

        return readEntry(zip, entry, limit);
    }

    private void writeStoredEntry(
            ZipOutputStream zip,
            String name,
            byte[] data) throws IOException {

        CRC32 crc = new CRC32();
        crc.update(data);

        ZipEntry entry = new ZipEntry(name);

        entry.setMethod(ZipEntry.STORED);
        entry.setSize(data.length);
        entry.setCompressedSize(data.length);
        entry.setCrc(crc.getValue());
        entry.setTime(0L);

        zip.putNextEntry(entry);
        zip.write(data);
        zip.closeEntry();
    }
    private boolean isOdfScriptEventAttribute(Node attribute) {

    String namespace = attribute.getNamespaceURI();
    String localName = attribute.getLocalName();

    if (!"urn:oasis:names:tc:opendocument:xmlns:script:1.0"
            .equals(namespace) || localName == null) {
        return false;
    }

    String name = localName.toLowerCase(Locale.ROOT);

    return name.equals("event-name")
            || name.equals("language")
            || name.equals("macro-name");
}
}