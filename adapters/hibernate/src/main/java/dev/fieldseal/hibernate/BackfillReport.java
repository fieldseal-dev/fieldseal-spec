package dev.fieldseal.hibernate;

import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * What the tool prints (PROCEDURE.md §9), with Django's fields and wording.
 *
 * <p>These are requirements on output, not on documentation. Nothing here ever prints a plaintext
 * value, an envelope, an index value or key material: counts, codes, identifiers and the {@code
 * config} document only.
 */
final class BackfillReport {
    private BackfillReport() {}

    /** §9 text 1, verbatim. */
    static final String PREEXISTING_BACKUPS = """
            This table already holds data. Encrypting it now does not encrypt the copies
            that already exist: every backup, snapshot, replica and export made before this
            run still holds these values in plaintext, and destroying a key later will not
            erase them. Crypto-shredding claims are permanently void for every backup that
            predates this migration. NIST SP 800-88r2 section 3.2.2 allows cryptographic
            erase only where no sensitive data was previously stored in plaintext form.
            Re-run with --acknowledge-preexisting-backups to proceed.""";

    /** §9 text 6, verbatim. */
    static final String IN_PLACE_CONVERSION = """
            This run encrypts the columns listed below in place, from the values they
            store now. If the migration that changed a column's type converted its values,
            the conversion may have rewritten some of them without an error, and this run
            would encrypt and index the rewritten value. The original would not be
            recoverable from this table. Confirm that each column was converted by a route
            its adapter's documentation says keeps the value, then re-run with
            --acknowledge-in-place-conversion to proceed.""";

    /** §9 item 7, verbatim: the end of every {@code reindex} run's human-readable report. */
    static final String REINDEX_END = """
            This run is not proof that every row has the new index. Switch lookups to it
            only when this run recorded no failure in the column, every writer derived the
            index before this run started, and a new reindex run of it writes no value and
            records no failure. A sample check should find no mismatch first. Until the
            switch the old index serves every lookup; remove it only after the switch.""";

    static final String NOT_INDEXED = "The index is NOT complete: this run recorded failures. A "
            + "row it failed has no value in the target index, or, under STALE_INDEX, has one "
            + "where its column is NULL.";

    static final String NOT_CONVERTED =
            "The table is NOT fully converted: this run left values it did not encrypt.";

    static final String LAG = "replication-lag throttling: not active (this frontend does not "
            + "implement it; throttle with --rows-per-second)";

    /** §9 item 3: the run id, the job, new or resumed, {@code config}, the limits, lag throttling. */
    static List<String> startLines(BackfillState.Run run, boolean resumed, BackfillLimits limits,
            List<String> extra) {
        List<String> lines = new ArrayList<>();
        lines.add("run " + run.runId() + ": job " + run.job() + ", " + (resumed ? "resumed" : "new")
                + ", table " + run.tableName());
        lines.add("config: " + run.config());
        lines.add("limits: batch_size=" + limits.batchSize() + " rows_per_second="
                + g(limits.rowsPerSecond()) + " max_failures=" + limits.maxFailures()
                + " batch_seconds=" + g(limits.batchSeconds()));
        lines.add(LAG);
        lines.addAll(extra);
        return lines;
    }

    /** Python's {@code :g}: six significant digits, an exponent below 1e-4 and from 1e6. */
    static String g(double x) {
        if (x == 0 || !Double.isFinite(x)) {
            return x == 0 ? "0" : String.valueOf(x);
        }
        BigDecimal d = new BigDecimal(x).round(new MathContext(6, RoundingMode.HALF_EVEN));
        int e = d.precision() - d.scale() - 1;
        if (e < -4 || e >= 6) {
            BigDecimal mantissa = d.movePointLeft(e).stripTrailingZeros();
            String m = mantissa.toPlainString();
            return m + "e" + (e < 0 ? "-" : "+") + String.format("%02d", Math.abs(e));
        }
        String plain = d.stripTrailingZeros().toPlainString();
        return plain;
    }

    private static Double rate(long rows, double seconds) {
        return seconds > 0 ? Math.round(rows / seconds * 1000) / 1000.0 : null;
    }

    private static double round3(double x) {
        return Math.round(x * 1000) / 1000.0;
    }

    /** §9 item 4, as the JSON document. */
    static Map<String, Object> fin(BackfillRunner.Outcome o) {
        BackfillState.Run run = o.run();
        long runSeconds = Math.max(0, BackfillState.epochSeconds(run.updatedAt())
                - BackfillState.epochSeconds(run.startedAt()));
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("run_id", run.runId());
        doc.put("job", run.job());
        doc.put("status", run.status());
        doc.put("stopped_by_max_failures", o.stoppedByMaxFailures());
        doc.put("batch_seq", run.batchSeq());
        doc.put("rows_scanned", run.rowsScanned());
        doc.put("values_written", run.valuesWritten());
        doc.put("values_current", run.valuesCurrent());
        doc.put("values_null", run.valuesNull());
        doc.put("values_anomalous", run.valuesAnomalous());
        doc.put("values_failed", run.valuesFailed());
        doc.put("failures_by_code", new TreeMap<>(o.failuresByCode()));
        Map<String, Object> columns = new TreeMap<>();
        o.columnCounts().forEach((k, v) -> columns.put(k, v.doc()));
        doc.put("columns", columns);
        Map<String, Object> process = new LinkedHashMap<>();
        process.put("rows_scanned", o.processRows());
        process.put("seconds", round3(o.processSeconds()));
        process.put("rows_per_second", rate(o.processRows(), o.processSeconds()));
        process.put("batch_rows_min", o.batchRowsMin());
        process.put("batch_rows_max", o.batchRowsMax());
        process.put("max_batch_seconds", o.maxBatchSeconds() == null ? null
                : round3(o.maxBatchSeconds()));
        doc.put("process", process);
        Map<String, Object> whole = new LinkedHashMap<>();
        whole.put("seconds", runSeconds);
        whole.put("rows_per_second", rate(run.rowsScanned(), runSeconds));
        doc.put("run", whole);
        if (run.job().equals("reindex")) {
            // §9 item 4: for `reindex`, failures alone decide; an anomaly is a value `encrypt`
            // has not converted, reported as a count only.
            doc.put("index_complete", run.status().equals("complete") && run.valuesFailed() == 0);
        } else {
            doc.put("fully_converted", run.status().equals("complete") && run.valuesFailed() == 0
                    && run.valuesAnomalous() == 0);
        }
        return doc;
    }

    private static String num(Object v) {
        if (v == null) {
            return "n/a";
        }
        if (v instanceof Double d) {
            return BackfillJson.pythonFloat(d);
        }
        return String.valueOf(v);
    }

    /** §9 item 4, human-readable, then the same report as one JSON line. */
    @SuppressWarnings("unchecked")
    static List<String> finalLines(BackfillRunner.Outcome o) {
        Map<String, Object> doc = fin(o);
        List<String> lines = new ArrayList<>();
        BackfillState.Run run = o.run();
        boolean reindex = run.job().equals("reindex");
        if (reindex) {
            if (run.valuesFailed() > 0) {
                lines.add(NOT_INDEXED);
            }
        } else if (run.valuesFailed() > 0 || run.valuesAnomalous() > 0) {
            lines.add(NOT_CONVERTED);
        }
        if (o.stoppedByMaxFailures()) {
            lines.add("Stopped: --max-failures was reached. The run is still `running` and its "
                    + "cursor is past the rows that failed; resume it once the cause is fixed.");
        }
        lines.add("run " + run.runId() + ": status " + run.status() + ", " + run.batchSeq()
                + " batch(es)");
        lines.add("rows scanned " + run.rowsScanned() + "; values written " + run.valuesWritten()
                + ", current " + run.valuesCurrent() + ", null " + run.valuesNull()
                + ", anomalous " + run.valuesAnomalous() + ", failed " + run.valuesFailed());
        o.failuresByCode().forEach((code, k) -> lines.add("  failed with " + code + ": " + k));
        o.columnCounts().forEach((column, k) -> lines.add("  column " + column + ": written "
                + k.get(BackfillState.Counts.WRITTEN) + ", current "
                + k.get(BackfillState.Counts.CURRENT) + ", null " + k.get(BackfillState.Counts.NULL)
                + ", anomalous " + k.get(BackfillState.Counts.ANOMALOUS) + ", failed "
                + k.get(BackfillState.Counts.FAILED)));
        for (String label : List.of("process", "run")) {
            Map<String, Object> part = (Map<String, Object>) doc.get(label);
            lines.add(label + ": " + num(part.get("seconds")) + " s, "
                    + num(part.get("rows_per_second")) + " rows/s measured");
        }
        if (o.batchRowsMin() != null) {
            lines.add("batches this process: " + o.batchRowsMin() + " to " + o.batchRowsMax()
                    + " rows, longest hold " + num(round3(o.maxBatchSeconds())) + " s");
        }
        if (run.status().equals("complete")) {
            lines.add("`complete` means the cursor reached the end of the table, not "
                    + (reindex ? "that every row has the index." : "that every value was converted."));
        }
        // §9 item 7, at the end of every `reindex` run: the last of the human-readable report,
        // so that the JSON line stays the last line, as it is for every job.
        if (reindex) {
            lines.add(REINDEX_END);
        }
        lines.add(BackfillJson.python(doc));
        return lines;
    }
}
