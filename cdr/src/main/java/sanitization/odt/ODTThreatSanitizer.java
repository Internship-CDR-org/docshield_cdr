package sanitization.odt;

import threat.common.SecurityFinding;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Coordinates ODT sanitization and package reconstruction.
 */
public final class ODTThreatSanitizer {

    private final ODTReconstructionWriter reconstructionWriter;

    public ODTThreatSanitizer() {
        this.reconstructionWriter =
                new ODTReconstructionWriter();
    }

    /**
     * Sanitizes an ODT document and reconstructs its package.
     *
     * @param inputFile original ODT document
     * @param outputFile sanitized ODT output
     * @param findings findings reported by the analyzer
     * @return sanitization actions performed
     */
    public List<String> sanitize(
            Path inputFile,
            Path outputFile,
            List<SecurityFinding> findings) throws IOException {

        if (inputFile == null || outputFile == null) {
            throw new IOException(
                    "ODT input or output path is missing."
            );
        }

        if (findings == null) {
            throw new IOException(
                    "ODT security findings are missing."
            );
        }

        List<String> actions = new ArrayList<>();

        actions.add(
                "ODT sanitization started."
        );

        actions.addAll(
                reconstructionWriter.reconstruct(
                        inputFile,
                        outputFile
                )
        );

        actions.add(
                "ODT sanitization and reconstruction completed."
        );

        return actions;
    }
}