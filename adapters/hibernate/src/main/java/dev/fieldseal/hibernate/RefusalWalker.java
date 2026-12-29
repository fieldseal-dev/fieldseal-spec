package dev.fieldseal.hibernate;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import org.hibernate.metamodel.model.domain.EntityDomainType;
import org.hibernate.query.sqm.ComparisonOperator;
import org.hibernate.query.sqm.SetOperator;
import org.hibernate.query.sqm.spi.BaseSemanticQueryWalker;
import org.hibernate.query.sqm.tree.cte.SqmCteStatement;
import org.hibernate.query.sqm.tree.domain.SqmBasicValuedSimplePath;
import org.hibernate.query.sqm.tree.domain.SqmPath;
import org.hibernate.query.sqm.tree.expression.SqmAliasedNodeRef;
import org.hibernate.query.sqm.tree.expression.SqmExpression;
import org.hibernate.query.sqm.tree.expression.SqmAggregateFunction;
import org.hibernate.query.sqm.tree.expression.SqmFunction;
import org.hibernate.query.sqm.tree.from.SqmFrom;
import org.hibernate.query.sqm.tree.insert.SqmConflictClause;
import org.hibernate.query.sqm.tree.insert.SqmInsertSelectStatement;
import org.hibernate.query.sqm.tree.insert.SqmInsertValuesStatement;
import org.hibernate.query.sqm.tree.predicate.SqmComparisonPredicate;
import org.hibernate.query.sqm.tree.predicate.SqmInListPredicate;
import org.hibernate.query.sqm.tree.predicate.SqmJunctionPredicate;
import org.hibernate.query.sqm.tree.predicate.SqmNegatedPredicate;
import org.hibernate.query.sqm.tree.predicate.SqmNullnessPredicate;
import org.hibernate.query.sqm.tree.select.SqmAliasedNode;
import org.hibernate.query.sqm.tree.select.SqmDynamicInstantiation;
import org.hibernate.query.sqm.tree.select.SqmJpaCompoundSelection;
import org.hibernate.query.sqm.tree.select.SqmQueryGroup;
import org.hibernate.query.sqm.tree.select.SqmQueryPart;
import org.hibernate.query.sqm.tree.select.SqmQuerySpec;
import org.hibernate.query.sqm.tree.select.SqmSelectClause;
import org.hibernate.query.sqm.tree.select.SqmSelectableNode;
import org.hibernate.query.sqm.tree.select.SqmSelection;
import org.hibernate.query.sqm.tree.select.SqmSortSpecification;
import org.hibernate.query.sqm.tree.update.SqmAssignment;

/**
 * The query-side refusals of docs/29 §3.3, over a statement's semantic tree, before SQL exists.
 *
 * <p><b>Default-deny.</b> An encrypted attribute {@code E} or an index attribute {@code I} is
 * refused wherever it appears, unless its <em>direct</em> parent is one of the few nodes that
 * allow it, and that parent checks the child itself instead of visiting it: a top-level,
 * non-distinct selection of a query that returns its rows, not of an {@code insert … select},
 * that no set operation but {@code union all} compares;
 * {@code is [not] null}; a plain {@code count(x)}; {@code order by I};
 * and, inside the finder's scope only, {@code I = ?} and {@code I in (…)} outside any negation.
 * Every other route to a path reaches {@link #visitBasicValuedPath} and is refused there, so an
 * expression kind this class does not know about is refused rather than let through, and a path
 * node the tree shares between two positions is judged at each.
 *
 * <p><b>References to a selection.</b> {@code order by s}, {@code group by s} and {@code order by
 * 1}, where {@code s} or {@code 1} names a select item, reach the tree as an {@link
 * SqmAliasedNodeRef}, whose {@code accept} always throws. Such a reference is resolved to the
 * select item it names and that item is judged as if it were written in its place (#487).
 */
final class RefusalWalker extends BaseSemanticQueryWalker {

    private enum Position { SELECT, NULLNESS, COUNT, ORDER, INDEX_MATCH, SET_OPERATION, INSERT_SOURCE,
        OTHER }

    private final FieldsealRuntime runtime;
    private final boolean finderScope;
    /** Nesting of query parts: 0 is the statement's own, above 0 a subquery or CTE. */
    private int depth = -1;
    private int negations;
    private boolean distinctSelect;
    /**
     * True while visiting the parts of a set operation that compares rows: {@code union},
     * {@code intersect} or {@code except}, with or without {@code all}, but not {@code union all}
     * (#473). It holds through nested groups, so {@code (a union all b) intersect c} compares
     * {@code a} and {@code b} too.
     */
    private boolean comparingSetOperation;
    /** Whether the query part being visited is one {@link #comparingSetOperation} compares. */
    private boolean selectCompared;
    /** True while visiting the query of an {@code insert … select}, whose rows go to a table. */
    private boolean insertSource;
    /** The query parts being walked, innermost first: the owner of an order or group by. */
    private final Deque<SqmQueryPart<?>> parts = new ArrayDeque<>();

    RefusalWalker(FieldsealRuntime runtime, boolean finderScope) {
        this.runtime = runtime;
        this.finderScope = finderScope;
    }

    // ---- positions that allow a direct child -----------------------------------------------

    @Override
    public Object visitQuerySpec(SqmQuerySpec<?> querySpec) {
        depth++;
        parts.push(querySpec);
        boolean outer = distinctSelect;
        boolean outerCompared = selectCompared;
        boolean outerSetOperation = comparingSetOperation;
        // This part's own selection is compared if it is a part of such a group; a subquery
        // inside it is not, unless it is a set operation of its own.
        selectCompared = comparingSetOperation;
        comparingSetOperation = false;
        try {
            return super.visitQuerySpec(querySpec);
        } finally {
            comparingSetOperation = outerSetOperation;
            selectCompared = outerCompared;
            distinctSelect = outer;
            parts.pop();
            depth--;
        }
    }

    /**
     * A CTE body is a subquery: its select items are judged above depth 0, as a {@code from
     * (subquery)} is, so the outer query cannot order, group or de-duplicate an encrypted column
     * through the CTE's own column (#487 review).
     */
    @Override
    public Object visitCteStatement(SqmCteStatement<?> cteStatement) {
        depth++;
        try {
            return super.visitCteStatement(cteStatement);
        } finally {
            depth--;
        }
    }

    /**
     * {@code union}, {@code intersect} and {@code except} deduplicate or match whole rows, so the
     * database compares every selected value, as it does for {@code select distinct}: envelope
     * bytes for an encrypted attribute, and unverified buckets for an index attribute (#473).
     * {@code union all} compares nothing, so its parts are judged as top-level selections.
     */
    @Override
    public Object visitQueryGroup(SqmQueryGroup<?> queryGroup) {
        parts.push(queryGroup);
        boolean outer = comparingSetOperation;
        comparingSetOperation = outer || queryGroup.getSetOperator() != SetOperator.UNION_ALL;
        try {
            return super.visitQueryGroup(queryGroup);
        } finally {
            comparingSetOperation = outer;
            parts.pop();
        }
    }

    @Override
    public Object visitSelectClause(SqmSelectClause selectClause) {
        distinctSelect = selectClause.isDistinct();
        return super.visitSelectClause(selectClause);
    }

    @Override
    public Object visitSelection(SqmSelection<?> selection) {
        if (!direct(selection.getSelectableNode(), selectPosition())) {
            selection.getSelectableNode().accept(this);
        }
        return selection;
    }

    @Override
    public Object visitDynamicInstantiation(SqmDynamicInstantiation<?> instantiation) {
        for (var argument : instantiation.getArguments()) {
            if (!direct(argument.getSelectableNode(), selectPosition())) {
                argument.getSelectableNode().accept(this);
            }
        }
        return instantiation;
    }

    private Position selectPosition() {
        if (selectCompared) {
            return Position.SET_OPERATION;
        }
        if (depth != 0 || distinctSelect) {
            return Position.OTHER;
        }
        return insertSource ? Position.INSERT_SOURCE : Position.SELECT;
    }

    @Override
    public Object visitIsNullPredicate(SqmNullnessPredicate predicate) {
        if (!direct(predicate.getExpression(), Position.NULLNESS)) {
            predicate.getExpression().accept(this);
        }
        return predicate;
    }

    @Override
    public Object visitFunction(SqmFunction<?> function) {
        boolean plainCount = function.getFunctionName().equalsIgnoreCase("count")
                && function.getArguments().size() == 1
                && function.getArguments().get(0) instanceof SqmBasicValuedSimplePath<?>;
        if (plainCount) {
            direct(function.getArguments().get(0), Position.COUNT);
            if (function instanceof SqmAggregateFunction<?> aggregate
                    && aggregate.getFilter() != null) {
                aggregate.getFilter().accept(this);
            }
            return function;
        }
        return super.visitFunction(function);
    }

    @Override
    public Object visitSortSpecification(SqmSortSpecification sort) {
        if (sort.getSortExpression() instanceof SqmAliasedNodeRef ref) {
            reference(ref, Position.ORDER);
        } else if (!direct(sort.getSortExpression(), Position.ORDER)) {
            sort.getSortExpression().accept(this);
        }
        return sort;
    }

    @Override
    public Object visitGroupByClause(List<SqmExpression<?>> expressions) {
        if (expressions != null) {
            for (SqmExpression<?> e : expressions) {
                if (e instanceof SqmAliasedNodeRef ref) {
                    reference(ref, Position.OTHER);
                } else {
                    e.accept(this);
                }
            }
        }
        return expressions;
    }

    // ---- references to a select item ---------------------------------------------------------

    /**
     * Judges the select item {@code ref} names at {@code position}, as if it were written there.
     * The position is Hibernate's: 1-based over the select items with each dynamic
     * instantiation's arguments in its place, as {@code BaseSqmToSqlAstConverter} counts them
     * when it resolves the reference to SQL. In a union, intersect or except it names a column
     * of every part, so the item at that position is judged in each. A reference this class
     * cannot resolve is refused, not passed.
     */
    private void reference(SqmAliasedNodeRef ref, Position position) {
        SqmQueryPart<?> owner = parts.peek();
        if (owner == null) {
            throw unresolved(ref);
        }
        List<SqmQuerySpec<?>> specs = new ArrayList<>();
        leaves(owner, specs);
        for (SqmQuerySpec<?> spec : specs) {
            List<SqmSelectableNode<?>> items = items(spec);
            int i = ref.getPosition() - 1;
            if (i < 0 || i >= items.size()) {
                throw unresolved(ref);
            }
            SqmSelectableNode<?> item = items.get(i);
            if (ref.getNavigablePath() != null) {
                // `order by attr` over a union of entity selections: an attribute of the item.
                if (!(item instanceof SqmFrom<?, ?> from && from.getReferencedPathSource()
                        .getPathType() instanceof EntityDomainType<?> entity)) {
                    throw unresolved(ref);
                }
                check(entity.getHibernateEntityName(), ref.getNavigablePath().getLocalName(),
                        position);
            } else if (!direct(item, position)) {
                item.accept(this);
            }
        }
    }

    private static void leaves(SqmQueryPart<?> part, List<SqmQuerySpec<?>> out) {
        if (part instanceof SqmQuerySpec<?> spec) {
            out.add(spec);
        } else if (part instanceof SqmQueryGroup<?> group) {
            for (SqmQueryPart<?> p : group.getQueryParts()) {
                leaves(p, out);
            }
        }
    }

    /** A query spec's select items in Hibernate's positional order. */
    private static List<SqmSelectableNode<?>> items(SqmQuerySpec<?> spec) {
        List<SqmSelectableNode<?>> out = new ArrayList<>();
        SqmSelectClause clause = spec.getSelectClause();
        if (clause == null || clause.getSelections().isEmpty()) {
            // `from E e order by 1`: the one root is the selection.
            if (spec.getFromClause().getRoots().size() == 1) {
                out.add(spec.getFromClause().getRoots().get(0));
            }
            return out;
        }
        flatten(clause.getSelections(), out);
        return out;
    }

    private static void flatten(List<? extends SqmAliasedNode<?>> nodes,
            List<SqmSelectableNode<?>> out) {
        for (SqmAliasedNode<?> node : nodes) {
            SqmSelectableNode<?> s = node.getSelectableNode();
            if (s instanceof SqmDynamicInstantiation<?> d) {
                flatten(d.getArguments(), out);
            } else if (s instanceof SqmJpaCompoundSelection<?> c) {
                for (SqmSelectableNode<?> item : c.getSelectionItems()) {
                    if (item instanceof SqmDynamicInstantiation<?> d) {
                        flatten(d.getArguments(), out);
                    } else {
                        out.add(item);
                    }
                }
            } else {
                out.add(s);
            }
        }
    }

    private static FieldsealNotSupportedException unresolved(SqmAliasedNodeRef ref) {
        return new FieldsealNotSupportedException("An order by or group by refers to select "
                + "item " + ref.getPosition() + " by alias or position, and the adapter could "
                + "not resolve which item that is, so it cannot tell whether the reference "
                + "reads an encrypted or index attribute. Refused rather than guessed; write the "
                + "expression in place of the reference (docs/29 §3.3, #487)");
    }

    @Override
    public Object visitComparisonPredicate(SqmComparisonPredicate predicate) {
        Position p = matchPosition(predicate.isNegated())
                && predicate.getSqmOperator() == ComparisonOperator.EQUAL
                ? Position.INDEX_MATCH : Position.OTHER;
        if (!direct(predicate.getLeftHandExpression(), p)) {
            predicate.getLeftHandExpression().accept(this);
        }
        if (!direct(predicate.getRightHandExpression(), p)) {
            predicate.getRightHandExpression().accept(this);
        }
        return predicate;
    }

    @Override
    public Object visitInListPredicate(SqmInListPredicate<?> predicate) {
        Position p = matchPosition(predicate.isNegated()) ? Position.INDEX_MATCH : Position.OTHER;
        if (!direct(predicate.getTestExpression(), p)) {
            predicate.getTestExpression().accept(this);
        }
        for (var e : predicate.getListExpressions()) {
            e.accept(this);
        }
        return predicate;
    }

    private boolean matchPosition(boolean negated) {
        return finderScope && negations == 0 && !negated;
    }

    @Override
    public Object visitNegatedPredicate(SqmNegatedPredicate predicate) {
        negations++;
        try {
            return super.visitNegatedPredicate(predicate);
        } finally {
            negations--;
        }
    }

    @Override
    public Object visitJunctionPredicate(SqmJunctionPredicate predicate) {
        boolean negated = predicate.isNegated();
        if (negated) {
            negations++;
        }
        try {
            return super.visitJunctionPredicate(predicate);
        } finally {
            if (negated) {
                negations--;
            }
        }
    }

    // ---- write targets -----------------------------------------------------------------------

    @Override
    public Object visitAssignment(SqmAssignment<?> assignment) {
        target(assignment.getTargetPath());
        assignment.getValue().accept(this);
        return assignment;
    }

    @Override
    public Object visitInsertValuesStatement(SqmInsertValuesStatement<?> statement) {
        statement.getInsertionTargetPaths().forEach(this::target);
        return super.visitInsertValuesStatement(statement);
    }

    @Override
    public Object visitInsertSelectStatement(SqmInsertSelectStatement<?> statement) {
        statement.getInsertionTargetPaths().forEach(this::target);
        boolean outer = insertSource;
        insertSource = true;
        try {
            return super.visitInsertSelectStatement(statement);
        } finally {
            insertSource = outer;
        }
    }

    @Override
    public Object visitConflictClause(SqmConflictClause<?> clause) {
        clause.getConstraintPaths().forEach(this::target);
        return super.visitConflictClause(clause);
    }

    private void target(SqmPath<?> path) {
        String[] where = locate(path);
        if (where == null) {
            return;
        }
        ColumnSpec e = runtime.column(where[0], where[1]);
        IndexSpec i = runtime.index(where[0], where[1]);
        String label = e != null ? e.label : i != null ? i.label : null;
        if (label != null) {
            throw new FieldsealNotSupportedException(label + " is the target of an HQL or "
                    + "Criteria update or insert. A bulk mutation runs in the database and "
                    + "bypasses the adapter's listener, which is the only place an envelope and "
                    + "its blind index are written together; even `= null` would leave the "
                    + "index sibling stale (spec §10.2's NULL invariant). Load the entities and "
                    + "change them, or use StatelessSession.update (docs/29 §3.3)");
        }
    }

    // ---- the check -------------------------------------------------------------------------

    /**
     * Judges {@code node} at {@code position} if it is a path to an attribute; returns false if
     * it is not a path at all, for the caller to visit it normally.
     */
    private boolean direct(Object node, Position position) {
        if (!(node instanceof SqmBasicValuedSimplePath<?> path)) {
            return false;
        }
        check(path, position);
        return true;
    }

    @Override
    public Object visitBasicValuedPath(SqmBasicValuedSimplePath<?> path) {
        check(path, Position.OTHER);
        return path;
    }

    private void check(SqmBasicValuedSimplePath<?> path, Position position) {
        String[] where = locate(path);
        if (where != null) {
            check(where[0], where[1], position);
        }
    }

    private void check(String entityName, String attribute, Position position) {
        String[] where = {entityName, attribute};
        ColumnSpec e = runtime.column(where[0], where[1]);
        if (e != null) {
            switch (position) {
                case SELECT, NULLNESS, COUNT -> {
                    return;
                }
                case ORDER -> throw refuse(e.label, "is ordered by. Ordering compares envelope "
                        + "bytes, a meaningless order that looks stable (spec §10.2, G20)");
                case SET_OPERATION -> throw refuse(e.label, "is selected in a union, intersect "
                        + "or except, which compares the selected values to deduplicate or "
                        + "match rows. The database would compare envelope bytes, and every "
                        + "envelope is randomized, so equal values never match: duplicates "
                        + "survive a union, an intersect drops them and an except keeps them. "
                        + "Only `union all` is served, since it compares nothing (spec §10.2)");
                case INSERT_SOURCE -> throw refuse(e.label, copied("its envelope"));
                default -> throw refuse(e.label, "is compared, computed on, grouped, selected "
                        + "distinct or selected in a subquery, all of which the database would "
                        + "do on envelope bytes. Every envelope is randomized, so a comparison "
                        + "matches nothing and a computation is meaningless. Only `is [not] "
                        + "null`, a plain count() and a top-level selection are served; to find "
                        + "rows by value, query its @BlindIndex through FieldsealQueries "
                        + "(spec §10.2, §7.10)");
            }
        }
        IndexSpec i = runtime.index(where[0], where[1]);
        if (i != null) {
            switch (position) {
                case SELECT, NULLNESS, COUNT, ORDER -> {
                    return;
                }
                case INDEX_MATCH -> {
                    // The finder refuses a building index before it builds a query; this is
                    // for a statement that reaches the walker with the finder's permission
                    // anyway (spec §7.8, docs/29 §2.3).
                    if (i.building) {
                        throw FieldsealQueries.building(i, runtime.plan(where[0]));
                    }
                    return;
                }
                case SET_OPERATION -> throw refuse(i.label, "is selected in a union, intersect "
                        + "or except, which matches rows by their selected values. A blind index "
                        + "value is a bucket, which includes values that collide under spec "
                        + "§7.4's truncation, and nothing re-verifies a match the database makes "
                        + "(spec §7.5). Only `union all` is served, since it compares nothing");
                case INSERT_SOURCE -> throw refuse(i.label, copied("its bytes"));
                default -> {
                    if (negations > 0) {
                        throw refuse(i.label, "is under a negation. A blind index match set is "
                                + "a bucket, and excluding a bucket drops rows whose value "
                                + "differs; they never reach the application, so spec §7.5 "
                                + "cannot put them back (spec §10.2, G24)");
                    }
                    throw refuse(i.label, "is queried outside FieldsealQueries. A blind index "
                            + "returns candidates, which include values that collide under "
                            + "spec §7.4's truncation, and only the finder re-verifies them "
                            + "(spec §7.5). Use FieldsealQueries.of(session, Entity.class)"
                            + ".whereIndex(\"" + i.attribute + "\", value)");
                }
            }
        }
    }

    private static String copied(String what) {
        return "is selected by an insert … select. The rows go from one table to the other "
                + "inside the database, so nothing decrypts them: the target column would "
                + "store " + what + " as its value. Load the rows, and persist the new "
                + "entities from them";
    }

    /** {@code {entityName, attribute}} for a path to an entity's basic attribute, or null. */
    private static String[] locate(SqmPath<?> path) {
        SqmPath<?> lhs = path.getLhs();
        if (lhs == null) {
            return null;
        }
        if (lhs.getReferencedPathSource().getPathType() instanceof EntityDomainType<?> owner) {
            return new String[] {owner.getHibernateEntityName(),
                    path.getReferencedPathSource().getPathName()};
        }
        return null;
    }

    private static FieldsealNotSupportedException refuse(String label, String why) {
        return new FieldsealNotSupportedException(label + " " + why + " (docs/29 §3.3)");
    }
}
