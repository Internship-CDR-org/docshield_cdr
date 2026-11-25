package processing.text;

import identification.FileIdentifier;
import identification.FileInfo;
import identification.Format;

import parsing.text.TextParser;

import processing.common.CDRProcessor;
import processing.common.CDRResult;
import processing.common.CDRFileUtil;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;

public class TextCDRProcessor implements CDRProcessor {

    private final FileIdentifier identifier =
            new FileIdentifier();

    private final TextParser parser =
            new TextParser();

    @Override
    public CDRResult process(
            Path inputFile,
            Path outputFile) throws Exception {

        if (inputFile == null
                || !Files.exists(inputFile)
                || !Files.isRegularFile(inputFile)) {

            throw new IOException("Invalid text input file");
        }

        // Identify and validate the actual format.
        FileInfo fileInfo =
                identifier.identify(inputFile);

        if (!fileInfo.isValid()
                || fileInfo.getFormat() != Format.TEXT) {

            throw new IOException(
                    "Input is not a valid plain-text file"
            );
        }

        // Parse text to verify that its encoding is valid.
        parser.parse(inputFile);

        // Calculate original SHA-256.
        String inputSha256 =
                CDRFileUtil.sha256(inputFile);

        // Plain text has no active document structures.
        // Preserve the original content after validation.
        CDRFileUtil.copyOriginal(
                inputFile,
                outputFile
        );

        // Verify output integrity.
        String outputSha256 =
                CDRFileUtil.sha256(outputFile);

        if (!inputSha256.equals(outputSha256)) {

            Files.deleteIfExists(outputFile);

            throw new IOException(
                    "TXT output integrity verification failed"
            );
        }

        ArrayList<String> actions =
                new ArrayList<>();

        actions.add(
                "Plain-text encoding and content validated."
        );

        actions.add(
                "No active document structures detected."
        );

        actions.add(
                "Original text preserved after validation."
        );

        return new CDRResult(
                Collections.emptyList(),
                actions,
                outputFile,
                false,
                true,
                true,
                Collections.emptyList(),
                inputSha256,
                outputSha256,
                true
        );
    }
}
