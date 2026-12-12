package dev.fieldseal.hibernate;

import dev.fieldseal.core.Fieldseal;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.SplittableRandom;
import java.util.TreeMap;
import java.util.function.LongUnaryOperator;

/**
 * The sample check of a {@code reindex} target (PROCEDURE.md §13.5).
 *
 * <p>Reads only: no run row, no lock, no write, under any read mode. One keyset pass over the
 * table, rate-limited as a run is (§5.3), with the bucket granting one more row before each
 * comparison (§13.5, #437), keeps for each target a uniform random sample of {@code
 * N} rows among those whose value is an envelope and whose target index value is not NULL
 * (reservoir sampling, Algorithm R). For each sampled row, the target index is derived from the
 * envelope the pass read, by the run's own derivation ({@link BackfillRunner#derive}), under the
 * tenant the pass read beside it, and compared with the index value the pass read beside it.
 * Only counts leave this class: never a value, an envelope or an index value (§9 item 5).
 *
 * <p>The comparison uses the pass's own read, as §13.5 states it: the column, the index and the
 * tenant come from one row of one statement, so they are one snapshot of the row, and the read
 * and the derivation are the run's, from bytes, with no query of the adapter's. So there is no
 * second read, and no sampled row is {@code gone}: the count is kept, always 0, so that the report
 * has Django's and Prisma's shape (docs/29 §11.6). BF-66 tests a second read, and does not apply.
 *
 * <p>The random choice needs uniformity, not secrecy, so it is a {@link SplittableRandom}, which
 * the AD-1 boundary (no cryptographic package in this adapter's main code) allows.
 */
final class BackfillSample {
    private BackfillSample() {}

    /** §13.5's default {@code N}. */
    static final int DEFAULT_N = 1000;

    static final String METHOD = "reservoir sampling (Algorithm R) over one keyset pass of the "
            + "table, uniform among the rows whose value is an envelope and whose target index "
            + "value is not NULL";

    /** One target's counts (§13.5). */
    static final class TargetResult {
        final String column;
        final String indexId;
        /** Rows whose value is an envelope, seen in the pass, whatever their target index value. */
        long envelopes;
        /** Rows the sample could be drawn from, seen in the pass. */
        long eligible;
        long sampled;
        long matched;
        long mismatched;
        final Map<String, Long> failed = new TreeMap<>();
        /** Always 0 here: the comparison uses the pass's own read (see the class comment). */
        long gone;

        TargetResult(String column, String indexId) {
            this.column = column;
            this.indexId = indexId;
        }

        long failedTotal() {
            return failed.values().stream().mapToLong(Long::longValue).sum();
        }

        /** The column holds envelopes and the check compared none of its rows (§13.5). */
        boolean comparedNothing() {
            return envelopes > 0 && sampled == 0;
        }
    }

    record Result(int n, String method, long rowsScanned, List<TargetResult> targets) {}

    /** One sampled row of one target, as the pass read it. */
    private record Sampled(byte[] envelope, byte[] index, Object tenant) {}

    /**
     * Algorithm R: after {@code offer} has seen {@code seen} items, {@code items} holds {@code
     * min(n, seen)} of them, each item seen being in it with probability {@code n / seen}
     * (§13.5's "chosen uniformly at random"). {@code below} returns a uniform integer in {@code [0,
     * bound)}.
     */
    static final class Reservoir<T> {
        final List<T> items = new ArrayList<>();
        long seen;
        private final int n;
        private final LongUnaryOperator below;

        Reservoir(int n, LongUnaryOperator below) {
            this.n = n;
            this.below = below;
        }

        void offer(T item) {
            seen++;
            if (items.size() < n) {
                items.add(item);
                return;
            }
            long j = below.applyAsLong(seen);
            if (j < n) {
                items.set((int) j, item);
            }
        }
    }

    /** A uniform integer in {@code [0, bound)}: the default source of the sample's choices. */
    static LongUnaryOperator defaultRandom() {
        SplittableRandom r = new SplittableRandom();
        return r::nextLong;
    }

    /** §13.5 over {@code plan}, a {@code reindex} plan built with {@code check}. */
    static Result run(BackfillDb db, BackfillPlan plan, int n, BackfillLimits limits,
            BackfillLimits.Clock clock, BackfillLimits.Sleep sleep, LongUnaryOperator below) {
        if (!plan.reindex()) {
            throw new BackfillError("the sample check is a check of a reindex target.");
        }
        if (n < 1) {
            throw new BackfillError("--sample must be at least 1 (PROCEDURE §13.5).");
        }
        BackfillLimits.TokenBucket bucket = new BackfillLimits.TokenBucket(limits.rowsPerSecond(),
                limits.batchSize(), clock, sleep);
        Fieldseal client = plan.client;
        int m = plan.targets.size();
        List<TargetResult> results = new ArrayList<>();
        List<Reservoir<Sampled>> reservoirs = new ArrayList<>();
        for (BackfillPlan.Target t : plan.targets) {
            results.add(new TargetResult(t.spec().attribute, t.indexes().get(0).indexId));
            reservoirs.add(new Reservoir<>(n, below));
        }
        String sql = select(plan, false, limits.batchSize());
        String next = select(plan, true, limits.batchSize());
        long scanned = 0;
        List<String> after = null;
        for (;;) {
            bucket.take(limits.batchSize());
            List<String> from = after;
            // One statement per batch, in a transaction of its own that writes nothing: no lock,
            // and the column, the index and the tenant of a row come from one snapshot of it.
            int[] got = {0};
            List<String> last = db.inTransaction((c, s) -> {
                List<String> key = null;
                try (PreparedStatement ps = c.prepareStatement(from == null ? sql : next)) {
                    if (from != null) {
                        for (int i = 0; i < plan.key.size(); i++) {
                            BackfillRunner.bindKey(ps, i + 1, plan.key.get(i).kind(), from.get(i));
                        }
                    }
                    try (ResultSet rs = ps.executeQuery()) {
                        while (rs.next()) {
                            got[0]++;
                            key = new ArrayList<>();
                            for (int i = 0; i < plan.key.size(); i++) {
                                key.add(BackfillRunner.keyText(plan.key.get(i).kind(), rs, i + 1));
                            }
                            int at = plan.key.size();
                            Object tenant = plan.tenant == null ? null
                                    : rs.getObject(at + 2 * m + 1);
                            for (int i = 0; i < m; i++) {
                                Object t = rs.getObject(at + 2 * i + 1);
                                Object ix = rs.getObject(at + 2 * i + 2);
                                if (!(t instanceof byte[] b) || !client.isCiphertext(b)) {
                                    continue;
                                }
                                results.get(i).envelopes++;
                                if (ix == null) {
                                    continue;
                                }
                                results.get(i).eligible++;
                                reservoirs.get(i).offer(new Sampled(b, (byte[]) ix, tenant));
                            }
                        }
                    }
                }
                return key;
            });
            scanned += got[0];
            if (got[0] < limits.batchSize()) {
                break;
            }
            after = last;
        }

        for (int i = 0; i < m; i++) {
            BackfillPlan.Target t = plan.targets.get(i);
            TargetResult result = results.get(i);
            for (Sampled row : reservoirs.get(i).items) {
                // A comparison decrypts, derives and may fetch the tenant's key: the bucket
                // grants it one row, before it runs, as §13.5 (#437) and §5.3 say.
                bucket.take(1);
                result.sampled++;
                String outcome = compare(plan, t, row);
                switch (outcome) {
                    case "matched" -> result.matched++;
                    case "mismatched" -> result.mismatched++;
                    default -> result.failed.merge(outcome, 1L, Long::sum);
                }
            }
        }
        return new Result(n, METHOD, scanned, results);
    }

    /** {@code SELECT key, (column, index)..., tenant}, from the start or after a key. */
    private static String select(BackfillPlan plan, boolean after, long n) {
        List<String> cols = new ArrayList<>();
        plan.key.forEach(k -> cols.add(k.column()));
        for (BackfillPlan.Target t : plan.targets) {
            cols.add(t.column());
            cols.add(t.indexColumns().get(0));
        }
        if (plan.tenant != null) {
            cols.add(plan.tenant.column());
        }
        String keys = String.join(", ", plan.key.stream().map(BackfillPlan.KeyColumn::column)
                .toList());
        StringBuilder sql = new StringBuilder("SELECT ").append(String.join(", ", cols))
                .append(" FROM ").append(plan.table);
        if (after) {
            if (plan.key.size() == 1) {
                sql.append(" WHERE ").append(plan.key.get(0).column()).append(" > ?");
            } else {
                sql.append(" WHERE (").append(keys).append(") > (").append(String.join(", ",
                        plan.key.stream().map(k -> "?").toList())).append(")");
            }
        }
        return sql.append(" ORDER BY ").append(keys).append(" FETCH FIRST ").append(n)
                .append(" ROWS ONLY").toString();
    }

    /** {@code matched}, {@code mismatched}, or the failure's error code (§7.4). */
    private static String compare(BackfillPlan plan, BackfillPlan.Target t, Sampled row) {
        Object own = null;
        if (t.spec().tenantBound) {
            own = plan.tenant == null ? null : BackfillRunner.tenantArg(plan.tenant.kind(),
                    row.tenant());
            if (own == null) {
                return "CONTEXT_UNAVAILABLE";
            }
        }
        try {
            byte[] derived = BackfillRunner.derive(plan.client, t, row.envelope(), own);
            return Arrays.equals(derived, row.index()) ? "matched" : "mismatched";
        } catch (RuntimeException e) {
            return BackfillRunner.errorCode(e);
        }
    }

    /**
     * §13.5's exit status: the refusal a script gating §13.4's switch stops on, or null for a
     * pass. A mismatch, a failure, or a target whose column holds envelopes and that compared none,
     * is not a pass; a target whose column holds no envelope is one, since switching it loses no
     * lookup.
     */
    static String verdict(Result result) {
        long mismatched = result.targets().stream().mapToLong(t -> t.mismatched).sum();
        long failed = result.targets().stream().mapToLong(TargetResult::failedTotal).sum();
        if (mismatched > 0 || failed > 0) {
            return "the sample check found " + mismatched + " mismatch(es) and " + failed
                    + " failure(s); do not switch to the index.";
        }
        List<TargetResult> nothing = result.targets().stream()
                .filter(TargetResult::comparedNothing).toList();
        if (nothing.stream().anyMatch(t -> t.eligible == 0)) {
            return "the sample check found envelopes with no value in the target index, so it "
                    + "compared nothing and proves nothing; run reindex first, and do not switch to "
                    + "the index on it.";
        }
        if (!nothing.isEmpty()) {
            return "the sample check compared no row of a target that has eligible rows, every "
                    + "sampled row being gone, so it proves nothing; run the check again, and do "
                    + "not switch to the index on it.";
        }
        return null;
    }

    /** §13.5's report: per target, counts only, with the method and N. */
    static List<String> lines(Result result) {
        List<String> lines = new ArrayList<>();
        lines.add("sample check: N=" + result.n() + ", method: " + result.method());
        lines.add("rows scanned " + result.rowsScanned());
        List<Object> targets = new ArrayList<>();
        for (TargetResult t : result.targets()) {
            lines.add("  " + t.column + " -> " + t.indexId + ": sampled " + t.sampled + " of "
                    + t.eligible + " eligible, over " + t.envelopes + " envelope(s); matched "
                    + t.matched + ", mismatched " + t.mismatched + ", failed " + t.failedTotal()
                    + ", gone " + t.gone);
            t.failed.forEach((code, k) -> lines.add("    failed with " + code + ": " + k));
            if (t.envelopes == 0) {
                lines.add("    the column holds no envelope, so there is nothing to compare: "
                        + "switching it to the index loses no lookup.");
            } else if (t.eligible == 0) {
                lines.add("    the column holds envelopes and none has a value in " + t.indexId
                        + ", so nothing was sampled: this proves nothing about the index. Run "
                        + "reindex first.");
            }
            Map<String, Object> doc = new LinkedHashMap<>();
            doc.put("column", t.column);
            doc.put("index_id", t.indexId);
            doc.put("envelopes", t.envelopes);
            doc.put("eligible", t.eligible);
            doc.put("sampled", t.sampled);
            doc.put("matched", t.matched);
            doc.put("mismatched", t.mismatched);
            doc.put("failed_by_code", new TreeMap<>(t.failed));
            doc.put("gone", t.gone);
            targets.add(doc);
        }
        if (result.targets().stream().anyMatch(t -> t.mismatched > 0)) {
            lines.add("A mismatch is a row whose stored index value is not what the adapter derives "
                    + "now. Find the cause before the switch, then clear the target index column "
                    + "outside the tool and run reindex again, or declare the index again under "
                    + "another index_id (PROCEDURE §13.5).");
        }
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("n", (long) result.n());
        doc.put("method", result.method());
        doc.put("rows_scanned", result.rowsScanned());
        doc.put("targets", targets);
        lines.add(BackfillJson.python(doc));
        return lines;
    }
}
