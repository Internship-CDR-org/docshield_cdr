package processing.common;

import threat.common.SecurityFinding;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Provides concise operator-facing console information for CDR processing.
 *
 * <p>Detailed findings belong in the CDR report. Nested CDR processing can
 * suppress individual processor finding output while still emitting a compact
 * per-format finding summary. This is implemented without redirecting
 * System.out/System.err.</p>
 */
public final class CDRConsoleReporter {

    private static final ThreadLocal<Boolean> QUIET =
            ThreadLocal.withInitial(() -> false);

    private static final ThreadLocal<NestedSummary> NESTED_SUMMARY =
            new ThreadLocal<>();

    private CDRConsoleReporter() {
    }

    public static void printAnalyzerFindings(
            String format,
            List<SecurityFinding> findings) {

        int count = findings == null ? 0 : findings.size();

        if (isQuiet()) {
            NestedSummary summary = NESTED_SUMMARY.get();
            if (summary != null) {
                summary.record(format, count, true);
            }
            return;
        }

        printCount(format, "Analyzer findings", count);
    }

    public static void printFinalFindings(
            String format,
            List<SecurityFinding> findings) {

        int count = findings == null ? 0 : findings.size();

        if (isQuiet()) {
            NestedSummary summary = NESTED_SUMMARY.get();
            if (summary != null) {
                summary.record(format, count, false);
            }
            return;
        }

        printCount(format, "Final findings", count);
    }

    public static boolean isQuiet() {
        return QUIET.get();
    }

    /**
     * Runs a nested CDR operation without printing its detailed finding
     * snapshots. A compact summary is emitted after the operation instead.
     *
     * <p>Operational messages printed directly by a processor, such as legacy
     * Office conversion-success messages, remain visible.</p>
     */
    public static void runQuietly(ThrowingRunnable operation)
            throws Exception {

        boolean previousQuiet = QUIET.get();
        NestedSummary previousSummary = NESTED_SUMMARY.get();

        QUIET.set(true);
        NestedSummary currentSummary = new NestedSummary();
        NESTED_SUMMARY.set(currentSummary);

        try {
            operation.run();
        } finally {
            NESTED_SUMMARY.set(previousSummary);
            QUIET.set(previousQuiet);
        }

        currentSummary.print();
    }

    /**
     * Runs a nested CDR operation that returns a value while applying the same
     * compact console-summary behavior as {@link #runQuietly(ThrowingRunnable)}.
     */
    public static <T> T callQuietly(
            ThrowingSupplier<T> operation) throws Exception {

        boolean previousQuiet = QUIET.get();
        NestedSummary previousSummary = NESTED_SUMMARY.get();

        QUIET.set(true);
        NestedSummary currentSummary = new NestedSummary();
        NESTED_SUMMARY.set(currentSummary);

        try {
            T result = operation.get();
            currentSummary.print();
            return result;
        } finally {
            NESTED_SUMMARY.set(previousSummary);
            QUIET.set(previousQuiet);
        }
    }

    private static void printCount(
            String format,
            String label,
            int count) {

        String safeFormat =
                format == null || format.isBlank()
                        ? "CDR"
                        : format.toUpperCase();

        System.out.println(
                safeFormat + " " + label + " : " + count);
    }

    private static final class NestedSummary {
        private final Map<String, Counts> counts = new LinkedHashMap<>();

        private void record(String format, int count, boolean analyzer) {
            String safeFormat =
                    format == null || format.isBlank()
                            ? "CDR"
                            : format.toUpperCase();

            Counts current = counts.computeIfAbsent(
                    safeFormat, ignored -> new Counts());

            if (analyzer) {
                current.analyzer = count;
            } else {
                current.finalFindings = count;
            }
        }

        private void print() {
            for (Map.Entry<String, Counts> entry : counts.entrySet()) {
                String format = entry.getKey();
                Counts count = entry.getValue();

                if (count.analyzer > 0) {
                    System.out.println(
                            format + " findings : " + count.analyzer);
                }

                if (count.finalFindings > 0) {
                    System.out.println(
                            format + " remaining findings : "
                                    + count.finalFindings);
                }
            }
        }
    }

    private static final class Counts {
        private int analyzer;
        private int finalFindings;
    }

    @FunctionalInterface
    public interface ThrowingRunnable {
        void run() throws Exception;
    }

    @FunctionalInterface
    public interface ThrowingSupplier<T> {
        T get() throws Exception;
    }
}
