package parsing.text;

import parsing.common.DocumentParser;
import model.common.DocumentModel;
import model.common.TextComponent;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.charset.CodingErrorAction;
import java.nio.file.Files;
import java.nio.file.Path;

public class TextParser implements DocumentParser {

    @Override
    public DocumentModel parse(Path file)
            throws IOException {

        if (!Files.exists(file)
                || !Files.isRegularFile(file)) {

            throw new IOException(
                    "Invalid text file: " + file
            );
        }

        if (Files.size(file) > 10L * 1024 * 1024) {
            throw new IOException(
                    "Text file exceeds maximum size of 10 MB"
            );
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

        // UTF-16 LE BOM
        else if (data.length >= 2
                && (data[0] & 0xFF) == 0xFF
                && (data[1] & 0xFF) == 0xFE) {

            charset = StandardCharsets.UTF_16LE;
            offset = 2;
        }

        // UTF-16 BE BOM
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

            DocumentModel model = new DocumentModel();

            model.addContent(content);

            TextComponent component =
                    new TextComponent();

            component.setId("text_content_1");
            component.setText(content);

            model.addTextComponent(component);

            return model;

        } catch (java.nio.charset.CharacterCodingException e) {

            throw new IOException(
                    "Unable to decode text file",
                    e
            );
        }
    }
}
