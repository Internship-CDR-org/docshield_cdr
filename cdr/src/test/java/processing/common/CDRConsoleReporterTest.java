package processing.common;

import org.junit.jupiter.api.Test;
import threat.common.SecurityFinding;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CDRConsoleReporterTest {

    @Test
    void nestedProcessingPrintsCompactFindingSummaryAndKeepsStatusMessages() throws Exception {
        PrintStream originalOut = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();

        try {
            System.setOut(new PrintStream(captured));

            CDRConsoleReporter.runQuietly(() -> {
                System.out.println("DocShield: DOC → DOCX conversion successful.");
                CDRConsoleReporter.printAnalyzerFindings(
                        "PDF",
                     	dummyFindings(17));
                CDRConsoleReporter.printFinalFindings(
                        "PDF",
                        Collections.emptyList());
            });
        } finally {
            System.setOut(originalOut);
        }

        String output = captured.toString();

        assertTrue(output.contains("DocShield: DOC → DOCX conversion successful."));
        assertTrue(output.contains("PDF findings : 17"));
        assertFalse(output.contains("PDF Analyzer findings"));
        assertFalse(output.contains("PDF Final findings"));
    }

    @Test
    void nestedProcessingShowsRemainingFindingsWhenPresent() throws Exception {
        PrintStream originalOut = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();

        try {
            System.setOut(new PrintStream(captured));

            CDRConsoleReporter.runQuietly(() -> {
                CDRConsoleReporter.printAnalyzerFindings(
                        "PDF",
                        dummyFindings(3));
                CDRConsoleReporter.printFinalFindings(
                        "PDF",
                        dummyFindings(1));
            });
        } finally {
            System.setOut(originalOut);
        }

        String output = captured.toString();

        assertEquals(1, countOccurrences(output, "PDF findings : 3"));
        assertEquals(1, countOccurrences(output, "PDF remaining findings : 1"));
    }
	private static List<SecurityFinding> dummyFindings(int count) {
	    return java.util.stream.IntStream.range(0, count)
	            .mapToObj(i -> new SecurityFinding(
	                    null,
	                    null,
	                    null,
	                    null,
	                    "test-part-" + i,
	                    null,
	                    "test-evidence",
	                    "test finding",
	                    "test action"))
	            .toList();
	}

    private static int countOccurrences(String text, String needle) {
        int count = 0;
        int index = 0;

        while ((index = text.indexOf(needle, index)) >= 0) {
            count++;
            index += needle.length();
        }

        return count;
    }
}
