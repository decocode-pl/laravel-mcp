<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Tools;

use Decocode\LaravelMcp\Capabilities\Capability;
use Decocode\LaravelMcp\Security\ColumnMasker;
use Decocode\LaravelMcp\Security\MaskedPredicateGuard;
use Decocode\LaravelMcp\Security\QueryGuard;
use Decocode\LaravelMcp\Security\QueryGuardException;
use Decocode\LaravelMcp\Security\TableBlocklist;
use Decocode\LaravelMcp\Security\TrailRedactor;
use Illuminate\Contracts\JsonSchema\JsonSchema;
use Illuminate\Support\Facades\DB;
use Laravel\Mcp\Request;

/**
 * Ad-hoc read-only SQL against the SELECT-only `mcp_ro` connection. Every query
 * passes: QueryGuard (SELECT-only, single statement, forced LIMIT) →
 * projection guard (no aliasing, so masking cannot be evaded) → table blocklist
 * → oracle guard over the filter/sort tail → ColumnMasker (name-based +
 * nested-JSON scrubbing) → audit.
 *
 * The hard read-only guarantee is the DB grant, not this code; these layers are
 * defence-in-depth on top of it.
 *
 * MASKED COLUMNS IN THE TAIL (0.3.5). The tail is split in two, because its halves
 * leak differently. ORDER BY / GROUP BY / HAVING keeps the blanket refusal that has
 * applied since 0.3.3: ordering or grouping by a hidden value discloses that value's
 * order or cardinality across every row returned, which no per-column opt-in can make
 * safe. The WHERE clause may reference a column the project listed in
 * `masking.filterable`, vetted by the same MaskedPredicateGuard count_rows uses —
 * full-value equality against a literal the caller already holds, nothing searchable.
 *
 * What this tool adds over count_rows is the ROW: the operator holding a voucher code
 * from a customer's ticket gets the order it belongs to, not just how many rows carry
 * it. That is the point, and it is also the added disclosure — so the value is redacted
 * from the audit trail and the columns asked about are recorded as their own field.
 */
class ReadQueryTool extends AbstractDiagnosticTool
{
    protected string $name = 'read_query';

    protected string $description = 'Run a read-only SQL SELECT against the production database. '
        .'Only SELECT/SHOW/EXPLAIN are allowed, a LIMIT is enforced, blocked tables are refused, '
        .'and sensitive columns (and nested JSON) are masked. Column aliasing is not allowed. '
        .'ORDER BY / GROUP BY may never reference a masked column; a WHERE may reference one only if '
        .'the project marks it filterable, and then only as an equality against a value you already hold.';

    public function __construct(
        private QueryGuard $guard,
        private TableBlocklist $blocklist,
        private ColumnMasker $masker,
        private MaskedPredicateGuard $predicateGuard,
    ) {}

    public function schema(JsonSchema $schema): array
    {
        return [
            'sql' => $schema->string()->required()
                ->description('A single-table read-only statement: SELECT (no aliases/functions/CTEs/UNION/JOINs/subqueries/window functions/DISTINCT *), SHOW (TABLES, COLUMNS, INDEX, VARIABLES and others that describe the schema or the server) or EXPLAIN. FROM takes one table, `[schema.]table [alias]`, optionally with PARTITION (…) or USE / FORCE / IGNORE INDEX (…). Names may contain only ASCII letters, digits, `_` and `$`; `_rowid`, the schemas mysql, performance_schema and sys, and the system tables that hold values or statements (column_statistics, column_stats, processlist, innodb_*, optimizer_trace, slave_status, query_cache_info) are refused. Use \'single quotes\' for values and back-ticks for identifiers — a double quote outside a literal is refused, as is a backslash before a quote inside one (write \'\' instead). ORDER BY / GROUP BY may not reference a masked column and must name a column (not a position, also not written as `(2)` or `+2`). A WHERE may reference a masked column only if the project marks it filterable, and then only as `col = \'value\'`, `col IN (\'a\',\'b\')` or `col IS [NOT] NULL`, with no BETWEEN anywhere in that WHERE (write >= and <=) and no EXPLAIN — schema_describe reports which columns qualify.'),
            'max_rows' => $schema->integer()
                ->description('Optional row cap; clamped to the server maximum.'),
        ];
    }

    protected function capability(): string
    {
        return Capability::READ;
    }

    protected function channel(): string
    {
        return 'query';
    }

    /**
     * The trail for a statement a guard refused — every literal blanked, because at this
     * point nothing is known about which columns it touched, and a refused probe is where
     * the value is most worth protecting. See AbstractDiagnosticTool::safeStatement().
     */
    protected function rejectionAttempt(Request $request): array
    {
        $sql = $request->get('sql');

        if (! is_string($sql)) {
            return [];
        }

        // No identifier-level redaction any more: safeStatement() reduces the statement to a
        // SKELETON built from a closed set of keywords, so an identifier cannot carry a value
        // through it regardless of spelling. Seven rounds of the deny-list approach — each
        // closing one spelling and missing the next — is what bought that change.
        return self::safeStatement($sql);
    }

    protected function run(Request $request): array
    {
        $validated = $request->validate([
            // Capped since 0.3.5. The cap is NOT about the guards' own limits (a predicate on a
            // masked column carries MaskedPredicateGuard::MAX_LENGTH); it is about what a comment
            // now costs. Comments are blanked to spaces rather than removed, because the mask has
            // to stay byte-aligned with the statement — so a megabyte of comment stays a megabyte
            // of executed SQL and a megabyte of `mcp_audit_log`. Measured on this tree: 4 MB of
            // comment took the guard chain 4.3 s and produced a 4 MB audit row. 64 KB is far above
            // any honest diagnostic query (an IN list is bounded by MAX_VALUES = 50) and far below
            // where either cost matters.
            'sql' => ['required', 'string', 'max:65536'],
            'max_rows' => ['nullable', 'integer', 'min:1'],
        ]);

        $sql = (string) $validated['sql'];
        $max = $this->resolveMaxRows($validated['max_rows'] ?? null);

        // From here on a guard may refuse, and a refusal must leave a trail — see
        // rejectionAttempt() below for what that trail may contain.

        // Validate + strip comments + enforce LIMIT first, so the checks below
        // run on comment-free SQL (a comment cannot hide a blocked table).
        $safeSql = $this->guard->sanitize($sql, $max);

        // Reject aliasing/expressions that could rename a column past the masker.
        $this->guard->guardProjection($safeSql);

        // Best-effort blocklist in code; the DB REVOKE is the hard layer.
        if (($blocked = $this->blocklist->firstBlockedReference($safeSql)) !== null) {
            // The table name is NOT echoed into the trail. It is caller text, and a token that
            // matched the blocklist may itself be the value (`mcp_<secret>` matches `mcp_*`) —
            // the same shape as the projection and back-quote messages closed in rounds 6/7.
            // The caller still gets the name; the trail gets the blocklist PATTERN, in its own
            // field — a blocked table is not a masked column and must not be counted as one.
            throw QueryGuardException::forBlockedTable(
                "Reference to a blocked table [{$blocked}] is not allowed.",
                $this->blocklist->patternFor($blocked)
            );
        }

        // Table-qualified masking (0.3.0): a single-table SELECT gives maskRow the
        // source table, so per-table rules (e.g. customers.name) apply. guardProjection
        // has already refused any multi-table FROM, so this is non-null for every
        // SELECT that has a FROM.
        $table = $this->guard->singleTableFrom($safeSql);

        // Refuse any way a masked column could influence the result set beyond the
        // (masked) projection value — before the query reaches the database.
        $regions = $this->guard->filterRegions($safeSql);
        $maskedPredicate = $this->assertNoOracle($safeSql, $table, $regions);

        // A plan estimates how many rows match, and with a histogram or a prefix index on the
        // column the estimate follows the hidden values: `EXPLAIN … WHERE code IN ('a', 'z')` told
        // which part of the range holds one. Only the SELECT itself may ask about such a column.
        if ($maskedPredicate !== [] && ! str_starts_with(strtolower(ltrim($safeSql)), 'select')) {
            throw QueryGuardException::forMaskedColumns(
                "EXPLAIN / DESCRIBE is not allowed for a condition on the masked column [{$maskedPredicate[0]}]; run the SELECT itself.",
                $this->predicateGuard->maskingRulesFor($maskedPredicate, $table),
                'plan_of_predicate'
            );
        }

        $connection = (string) config('mcp.read.connection', 'mcp_ro');
        $this->prepareReadSession($connection);

        // A predicate on a masked column was vetted assuming standard quoting. The scanner
        // now refuses SQL whose literals are mode-dependent, so the guard no longer RESTS on
        // the pin — but a session that could not be pinned is still an environment nobody
        // established, so this one class of query is refused rather than run on it. An
        // ordinary SELECT is unaffected: there the blanket masked-column refusal applies.
        if ($maskedPredicate !== []) {
            $this->assertSqlModePinned();
        }

        // Built BEFORE the query runs. The redaction can itself refuse (its scanners are
        // regexes, and the statement reaching it is not length-capped the way a predicate
        // fragment is), and computing it afterwards meant that refusal landed AFTER the
        // query had already executed — the caller got an error, production got the query,
        // and the trail got nothing. Since the trail is the compensating control for the
        // whole `filterable` relaxation, "execute without a trace" is exactly the primitive
        // it must not offer. Failing here costs a refusal instead.
        //
        // Redacts the WHOLE statement, not just the clause that was vetted: the redactor's
        // last step drops any literal REPEATING a value a vetted term compared a masked
        // column against, and that step can only see the text it is given. Handed just the
        // WHERE clause, it left the value untouched wherever else it appeared
        // (`HAVING status = 'S'`), which is outside the WHERE region by construction.
        $audit = ['sql' => $maskedPredicate === []
            ? $safeSql
            : $this->predicateGuard->redactMaskedLiterals($safeSql, $maskedPredicate),
        ];

        // Recorded as its own field rather than left to be re-derived from the SQL text: with
        // a credential-shaped column the trail is worth more than the refusal we deliberately
        // did not make, so it has to be greppable without parsing SQL. Same field name as
        // count_rows writes, so one query over the audit log answers "who asked about this
        // column" across both tools. Added BEFORE the trail is declared — a failure path that
        // records the statement but not which masked column it asked about answers the wrong
        // half of the question.
        if ($maskedPredicate !== []) {
            // The config RULES, not the caller's tokens — see QueryGuardException::$maskedRules
            // for why. `redactMaskedLiterals()` above still gets the raw columns: it needs the
            // exact spelling to locate the values it cuts out of the statement.
            $audit['masked_predicate'] = TrailRedactor::rules(
                $this->predicateGuard->maskingRulesFor($maskedPredicate, $table)
            );
        }

        // Declared BEFORE the statement reaches the database, so a call that dies mid-flight
        // still leaves a trail. A predicate can be made to fail exactly when it MATCHES, and
        // without this the log recorded only the misses.
        $this->recordAttempt($audit);

        $rows = DB::connection($connection)->select($safeSql);

        $masked = array_map(
            fn ($row): array => $this->masker->maskRow((array) $row, $table),
            $rows
        );

        return [
            'payload' => [
                'row_count' => count($masked),
                'rows' => $masked,
            ],
            'row_count' => count($masked),
            'audit_params' => $audit,
        ];
    }

    /**
     * Refuse every path by which a masked column could shape the result set — its
     * ordering, grouping, dedup or the rows' existence — even though the column is
     * redacted in the projection. Masking hides the VALUE; these leak information
     * ABOUT it (bit-by-bit via an existence oracle, or as a cardinality/order signal).
     * Runs on $safeSql (post-sanitize) before execution, so no probe reaches the DB.
     * $table is the resolved single source table, so per-table masking is honoured.
     *
     * Returns the filterable masked columns the WHERE clause was allowed to reference, so
     * the caller can record them in the audit trail and redact their values.
     *
     * @param  array{where: ?array{offset: int, length: int, masked: string}, sort: string}  $regions
     * @return list<string>
     */
    private function assertNoOracle(string $safeSql, ?string $table, array $regions): array
    {
        // ORDER BY / GROUP BY / HAVING that names a masked column: an order or cardinality
        // oracle (`ORDER BY pesel` sorts every returned row by the hidden value). This half
        // of the tail takes NO exemption — `masking.filterable` says a column may be asked
        // ABOUT, one value at a time, which is an argument about equality on a high-entropy
        // value and says nothing about disclosing the ordering of a whole result set.
        if (($maskedRef = $this->masker->firstMaskedIdentifier($regions['sort'], $table)) !== null) {
            throw QueryGuardException::forMaskedColumns(
                "An ORDER BY / GROUP BY / HAVING clause may not reference the masked column "
                ."[{$maskedRef}] (it would order or group the rows by the hidden value). Sort or "
                .'group by non-masked columns (id, status, timestamps).',
                [$this->masker->maskingRuleFor($maskedRef, $table)],
                'sort_region'
            );
        }

        $maskedPredicate = [];

        // The WHERE clause is where a filterable column may appear — vetted by the same
        // single entry point count_rows uses, so the policy (shape, boolean context, value
        // cap, subqueries, injected clauses) cannot drift between the two tools. Consulted
        // only when the clause actually names a masked column, so an ordinary filter keeps
        // running exactly as before and does not inherit the predicate guard's own limits.
        if ($regions['where'] !== null
            && $this->masker->maskedIdentifiers($regions['where']['masked'], $table) !== []) {
            $maskedPredicate = $this->predicateGuard->assertPredicate(
                substr($safeSql, $regions['where']['offset'], $regions['where']['length']),
                $table
            );
        }

        // Positional ORDER BY / GROUP BY (`ORDER BY 2`) names no column, so the scan
        // above cannot see it — but MySQL still sorts by that (possibly masked)
        // projection column. Sort by an explicit column name instead.
        if ($this->guard->hasPositionalSort($safeSql)) {
            throw new QueryGuardException(
                'ORDER BY / GROUP BY by column position (e.g. `ORDER BY 2`) is not allowed — '
                .'it can sort by a masked column past the guard. Sort by an explicit column name.'
            );
        }

        // SELECT DISTINCT deduplicates by the REAL value before masking, so a masked
        // column in a DISTINCT projection leaks its cardinality via row_count (the
        // sister leak of GROUP BY).
        if (($distinctProjection = $this->guard->distinctProjection($safeSql)) !== null) {
            // `DISTINCT *` / `DISTINCT t.*` dedups on the whole row — masked columns
            // included — but `*` is not a scannable identifier, so name-matching can't
            // see it. Refuse it; list the specific non-masked columns instead.
            if (str_contains($distinctProjection, '*')) {
                throw new QueryGuardException(
                    'SELECT DISTINCT * is not allowed — it would deduplicate on masked column '
                    .'values (row_count would leak their cardinality). List the specific '
                    .'non-masked columns you need.'
                );
            }

            if (($maskedRef = $this->masker->firstMaskedIdentifier($distinctProjection, $table)) !== null) {
                throw QueryGuardException::forMaskedColumns(
                    "SELECT DISTINCT on the masked column [{$maskedRef}] is not allowed "
                    .'(row_count would reveal how many distinct values it has). Remove DISTINCT '
                    .'or select a non-masked column.',
                    [$this->masker->maskingRuleFor($maskedRef, $table)],
                    'distinct'
                );
            }
        }

        return $maskedPredicate;
    }

    private function resolveMaxRows(mixed $requested): int
    {
        $ceiling = (int) config('mcp.read.max_rows', 500);

        if ($requested === null) {
            return $ceiling;
        }

        return max(1, min((int) $requested, $ceiling));
    }
}
