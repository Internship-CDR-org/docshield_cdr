package identification;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipFile;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.CharacterCodingException;
import java.nio.ByteBuffer;

public class FileIdentifier {

    public FileInfo identify(Path file) throws IOException {

        if (!Files.exists(file)) {
            throw new IOException("File does not exist: " + file);
        }

        if (!Files.isRegularFile(file)) {
            throw new IOException(
                    "Path is not a regular file: " + file
            );
        }

        String fileName = file.getFileName().toString();
        long fileSize = Files.size(file);
        String sha256 = calculateSha256(file);
        String extension = getExtension(fileName);
        String mimeType = Files.probeContentType(file);

        Format format = detectFormat(file);

        boolean extensionMatch =
                isExtensionMatch(extension, format);

        boolean valid =
                format != Format.UNKNOWN && extensionMatch;

        return new FileInfo(
                fileName,
                fileSize,
                extension,
                mimeType,
                sha256,
                format,
                valid,
                extensionMatch
        );
    }

    private boolean isExtensionMatch(
            String extension,
            Format format) {

        switch (format) {

            case PDF:
                return extension.equals("pdf");

            case DOC:
                return extension.equals("doc");

            case DOCX:
                return extension.equals("docx");

            case PPT:
                return extension.equals("ppt");

            case PPTX:
                return extension.equals("pptx");

            case XLS:
                return extension.equals("xls");

            case XLSX:
                return extension.equals("xlsx");

            case RTF:
                return extension.equals("rtf");

            case ODT:
                return extension.equals("odt");

            case ZIP:
                return extension.equals("zip");

            case TEXT:
                return extension.equals("txt");

            default:
                return false;
        }
    }

    private String calculateSha256(Path file)
            throws IOException {

        try {

            MessageDigest digest =
                    MessageDigest.getInstance("SHA-256");

            try (InputStream inputStream =
                         Files.newInputStream(file)) {

                byte[] buffer = new byte[8192];
                int bytesRead;

                while ((bytesRead =
                        inputStream.read(buffer)) != -1) {

                    digest.update(buffer, 0, bytesRead);
                }
            }

            byte[] hash = digest.digest();

            StringBuilder hexString = new StringBuilder();

            for (byte b : hash) {
                hexString.append(
                        String.format("%02x", b)
                );
            }

            return hexString.toString();

        } catch (NoSuchAlgorithmException e) {

            throw new IllegalStateException(
                    "SHA-256 algorithm not available",
                    e
            );
        }
    }

    private String getExtension(String fileName) {

        int lastDot = fileName.lastIndexOf('.');

        if (lastDot == -1) {
            return "";
        }

        return fileName.substring(lastDot + 1)
                .toLowerCase();
    }

    private boolean isPdf(byte[] header) {

        return header.length >= 5
                && header[0] == '%'
                && header[1] == 'P'
                && header[2] == 'D'
                && header[3] == 'F'
                && header[4] == '-';
    }

    private boolean isRtf(byte[] header) {

        if (header == null || header.length < 5) {
            return false;
        }

        int offset = 0;

        if (header.length >= 3
                && (header[0] & 0xFF) == 0xEF
                && (header[1] & 0xFF) == 0xBB
                && (header[2] & 0xFF) == 0xBF) {

            offset = 3;
        }

        while (offset < header.length
                && (header[offset] == ' '
                || header[offset] == '\t'
                || header[offset] == '\r'
                || header[offset] == '\n')) {

            offset++;
        }

        return header.length - offset >= 5
                && header[offset] == '{'
                && header[offset + 1] == '\\'
                && header[offset + 2] == 'r'
                && header[offset + 3] == 't'
                && header[offset + 4] == 'f';
    }

    private boolean isOle(byte[] header) {

        return header.length >= 8
                && (header[0] & 0xFF) == 0xD0
                && (header[1] & 0xFF) == 0xCF
                && (header[2] & 0xFF) == 0x11
                && (header[3] & 0xFF) == 0xE0
                && (header[4] & 0xFF) == 0xA1
                && (header[5] & 0xFF) == 0xB1
                && (header[6] & 0xFF) == 0x1A
                && (header[7] & 0xFF) == 0xE1;
    }

    // ODT format detection
    private Format detectODT(Path file)
            throws IOException {

        try (ZipFile zipFile =
                     new ZipFile(file.toFile())) {

            var mimetypeEntry =
                    zipFile.getEntry("mimetype");

            if (mimetypeEntry == null
                    || mimetypeEntry.isDirectory()
                    || mimetypeEntry.getSize() > 256) {

                return Format.UNKNOWN;
            }

            String mimeType;

            try (InputStream input =
                         zipFile.getInputStream(mimetypeEntry)) {

                mimeType = new String(
                        input.readNBytes(256),
                        StandardCharsets.US_ASCII
                ).trim();
            }

            boolean hasContent =
                    zipFile.getEntry("content.xml") != null;

            boolean hasManifest =
                    zipFile.getEntry(
                            "META-INF/manifest.xml"
                    ) != null;

            if (mimeType.equals(
                    "application/vnd.oasis.opendocument.text")
                    && hasContent
                    && hasManifest) {

                return Format.ODT;
            }

            return Format.UNKNOWN;
        }
    }

    // OOXML format detection
    private Format detectOOXML(Path file)
            throws IOException {

        try (ZipFile zipFile =
                     new ZipFile(file.toFile())) {

            boolean hasContentTypes =
                    zipFile.getEntry("[Content_Types].xml")
                            != null;

            if (!hasContentTypes) {
                return Format.UNKNOWN;
            }

            boolean hasWord =
                    zipFile.getEntry("word/document.xml")
                            != null;

            boolean hasPresentation =
                    zipFile.getEntry("ppt/presentation.xml")
                            != null;

            boolean hasWorkbook =
                    zipFile.getEntry("xl/workbook.xml")
                            != null;

            if (hasWord) {
                return Format.DOCX;
            }

            if (hasPresentation) {
                return Format.PPTX;
            }

            if (hasWorkbook) {
                return Format.XLSX;
            }

            return Format.UNKNOWN;
        }
    }

    // Plain-text validation
    private boolean isPlainText(Path file)
            throws IOException {

        // Maximum supported standalone text size: 10 MB
        if (Files.size(file) > 10L * 1024 * 1024) {
            return false;
        }

        byte[] data = Files.readAllBytes(file);

        Charset charset = StandardCharsets.UTF_8;
        int offset = 0;

        // UTF-8 BOM
        if (data.length >= 3
                && (data[0] & 0xFF) == 0xEF
                && (data[1] & 0xFF) == 0xBB
                && (data[2] & 0xFF) == 0xBF) {

            offset = 3;
        }

        // UTF-16 Little Endian BOM
        else if (data.length >= 2
                && (data[0] & 0xFF) == 0xFF
                && (data[1] & 0xFF) == 0xFE) {

            charset = StandardCharsets.UTF_16LE;
            offset = 2;
        }

        // UTF-16 Big Endian BOM
        else if (data.length >= 2
                && (data[0] & 0xFF) == 0xFE
                && (data[1] & 0xFF) == 0xFF) {

            charset = StandardCharsets.UTF_16BE;
            offset = 2;
        }

        try {

            String content = charset.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(
                            ByteBuffer.wrap(
                                    data,
                                    offset,
                                    data.length - offset
                            )
                    )
                    .toString();

            for (int i = 0; i < content.length(); i++) {

                char c = content.charAt(i);

                if (Character.isISOControl(c)
                        && c != '\t'
                        && c != '\n'
                        && c != '\r'
                        && c != '\f') {

                    return false;
                }
            }

            return true;

        } catch (CharacterCodingException e) {
            return false;
        }
    }

    // Main format detection
    private Format detectFormat(Path file)
            throws IOException {

        byte[] header = readHeader(file, 4096);

        if (isPdf(header)) {
            return Format.PDF;
        }

        if (isRtf(header)) {
            return Format.RTF;
        }

        if (isOle(header)) {

            String extension =
                    getExtension(file.getFileName().toString());

            switch (extension) {

                case "doc":
                    return Format.DOC;

                case "ppt":
                    return Format.PPT;

                case "xls":
                    return Format.XLS;

                default:
                    return Format.UNKNOWN;
            }
        }

        // ZIP-based format detection
        if (isZip(header)) {

            Format odt = detectODT(file);

            if (odt != Format.UNKNOWN) {
                return odt;
            }

            Format ooxml = detectOOXML(file);

            if (ooxml != Format.UNKNOWN) {
                return ooxml;
            }

            String extension =
                    getExtension(file.getFileName().toString());

            if (extension.equals("zip")) {
                return Format.ZIP;
            }

            return Format.UNKNOWN;
        }

        // Standalone plain-text detection
        String extension =
                getExtension(file.getFileName().toString());

        if (extension.equals("txt") && isPlainText(file)) {
            return Format.TEXT;
        }

        return Format.UNKNOWN;
    }

    private byte[] readHeader(
            Path file,
            int maxBytes) throws IOException {

        try (InputStream in =
                     Files.newInputStream(file)) {

            return in.readNBytes(maxBytes);
        }
    }

    private boolean isZip(byte[] header) {

        return header.length >= 4
                && header[0] == 'P'
                && header[1] == 'K'
                && ((header[2] == 3
                && header[3] == 4)
                || (header[2] == 5
                && header[3] == 6)
                || (header[2] == 7
                && header[3] == 8));
    }
}