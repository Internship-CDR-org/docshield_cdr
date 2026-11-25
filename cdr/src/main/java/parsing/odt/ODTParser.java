package parsing.odt;

import parsing.common.DocumentParser;
import model.common.DocumentModel;
import model.common.TextComponent;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

public class ODTParser implements DocumentParser {

    private static final long MAX_XML_SIZE = 20L * 1024 * 1024;

    private static final String TEXT_NS =
            "urn:oasis:names:tc:opendocument:xmlns:text:1.0";

    @Override
    public DocumentModel parse(Path file) throws IOException {

        DocumentModel model = new DocumentModel();

        try (ZipFile zipFile = new ZipFile(file.toFile())) {

            ZipEntry contentEntry =
                    zipFile.getEntry("content.xml");

            if (contentEntry == null
                    || contentEntry.isDirectory()) {
                throw new IOException(
                        "Invalid ODT: content.xml is missing."
                );
            }

            if (contentEntry.getSize() > MAX_XML_SIZE) {
                throw new IOException(
                        "ODT content.xml exceeds the size limit."
                );
            }

            Document document;

            try (InputStream input =
                         zipFile.getInputStream(contentEntry)) {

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

                document = factory
                        .newDocumentBuilder()
                        .parse(input);
            } catch (Exception e) {
                throw new IOException(
                        "Unable to parse ODT content.xml safely.",
                        e
                );
            }

            NodeList paragraphs =
                    document.getElementsByTagNameNS(
                            TEXT_NS, "p"
                    );

            NodeList headings =
                    document.getElementsByTagNameNS(
                            TEXT_NS, "h"
                    );

            extractText(paragraphs, model);
            extractText(headings, model);

            Enumeration<? extends ZipEntry> entries =
                    zipFile.entries();

            while (entries.hasMoreElements()) {

                ZipEntry entry = entries.nextElement();

                if (!entry.isDirectory()) {
                    model.addStructure(entry.getName());
                }
            }
        }

        return model;
    }

    private void extractText(
            NodeList nodes,
            DocumentModel model) {

        for (int i = 0; i < nodes.getLength(); i++) {

            Node node = nodes.item(i);

            String text = node.getTextContent().trim();

            if (!text.isEmpty()) {

                model.addContent(text);

                TextComponent component =
                        new TextComponent(text);

                component.setId("odt_text_" + i);

                model.addTextComponent(component);
            }
        }
    }
}