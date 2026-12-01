<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Tools;

use Decocode\LaravelMcp\Capabilities\Capability;
use Decocode\LaravelMcp\Security\MaskedPredicateGuard;
use Decocode\LaravelMcp\Security\QueryGuard;
use Decocode\LaravelMcp\Security\QueryGuardException;
use Decocode\LaravelMcp\Security\SqlQuoteScanner;
use Decocode\LaravelMcp\Security\TableBlocklist;
use Decocode\LaravelMcp\Security\TrailRedactor;
use Illuminate\Contracts\JsonSchema\JsonSchema;
use Illuminate\Support\Facades\DB;
use Laravel\Mcp\Request;

/**
 * Aggregate row count for a table, optionally filtered. read_query cannot
 * project functions (that would rename PII past the masker), so counting lives
 * here instead: the projection is FIXED to `COUNT(*)` by us — the caller only
 * chooses the table and an optional WHERE fragment — so the result is always a
 * single integer and no column value is ever surfaced.
 *
 * Guards: the table must be a plain identifier and not blocklisted; the fully
 * assembled query passes QueryGuard::validate (SELECT-only, single statement,
 * no INTO OUTFILE, no comment injection) and the blocklist scan (so a blocked
 * table cannot be reached through the WHERE fragment either).
 *
 * To blunt the count-as-oracle risk on PII, the WHERE fragment may not
 * reference a masked column (`WHERE pesel LIKE '44%'` is refused) — so a
 * sensitive value cannot be extracted bit-by-bit through the count. Filtering
 * on ordinary columns (status, created_at, …) is unaffected.
 *
 * EXCEPTION (0.3.4): a column the project explicitly lists in
 * `masking.filterable` may be tested for EQUALITY here while staying masked in
 * output — `count_rows(gift_card_items, "voucher_code = 'a1b2c3d4e5'") → 2` answers
 * "did this code get issued twice" using a value the operator already holds from
 * the customer's ticket, and reveals nothing else (the projection is `COUNT(*)`;
 * no row data exists in the response to leak). This tool took the relaxation first
 * because its predicate is structurally the narrowest in the package: a pure boolean
 * WHERE with set operations, GROUP BY, ORDER BY, HAVING and subqueries already
 * refused, so the shape allow-list has a small, auditable surface. read_query joined
 * it in 0.3.5, through the same MaskedPredicateGuard, once its tail could be split
 * into a relaxable WHERE and an unrelaxable sort region. The columns used land in the
 * audit trail either way.
 */
class CountRowsTool extends AbstractDiagnosticTool
{
    protected string $name = 'count_rows';

    protected string $description = 'Count rows in a table, optionally filtered by a WHERE condition. '
        .'Masked columns may not be referenced, except those the project marks filterable — those accept '
        .'an equality test against a value you already hold. Returns only an aggregate integer — never row data.';

    public function __construct(
        private QueryGuard $guard,
        private TableBlocklist $blocklist,
        private MaskedPredicateGuard $predicateGuard,
    ) {}

    public function schema(JsonSchema $schema): array
    {
        return [
            'table' => $schema->string()->required()
                ->description('Table to count (a plain identifier).'),
            'where' => $schema->string()
                ->description('Optional SQL boolean condition, without the WHERE keyword. A masked column '
                    ."may appear only if the project marks it filterable, and then only as `col = 'value'`, "
                    ."`col IN ('a','b')` or `col IS [NOT] NULL` — the value must be QUOTED, the term must "
                    .'stand on its own (joined only by AND/OR/NOT), and at most '
                    .MaskedPredicateGuard::MAX_VALUES.' values may be tested per call. '
                    .'schema_describe reports which columns qualify.'),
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
     * The trail for a call a guard refused. The table name is a bare identifier by policy,
     * so it is recorded as given; the WHERE fragment goes through the same blanking as a
     * refused statement — it is the half that carries the values.
     */
    protected function rejectionAttempt(Request $request): array
    {
        $attempt = [];

        if (is_string($table = $request->get('table'))) {
            // Recorded even when it is not a valid identifier (that may be the refusal).
            // Through TrailRedactor rather than a local scrub: the first version repeated
            // the control-byte regex here and the two copies had already drifted — this one
            // wrote an EMPTY table name where the shared one writes `[unprintable]`.
            $attempt['table'] = TrailRedactor::identifier($table);
        }

        if (is_string($where = $request->get('where')) && $where !== '') {
            // Reduced to a skeleton by safeStatement() — see ReadQueryTool::rejectionAttempt().
            $attempt += self::safeStatement($where, 'where');
        }

        return $attempt;
    }

    protected function run(Request $request): array
    {
        $validated = $request->validate([
            'table' => ['required', 'string', 'max:255'],
            // Capped for the same reason `read_query` caps `sql` (0.3.5), and the gap was
            // only visible once refusals started leaving a trail (0.3.6): the predicate
            // guard's own MAX_LENGTH applies INSIDE assertPredicate, so a fragment that
            // never reaches it — refused earlier, or refused for being too long — used to
            // arrive at the trail writer at full size. Measured: a 2 MB `where` produced a
            // 2 MB row in `mcp_audit_log` without passing a single guard. The trail
            // redactor truncates too; this is the outer bound, so the cost is refused
            // before it is paid rather than after.
            'where' => ['nullable', 'string', 'max:65536'],
        ]);

        $table = (string) $validated['table'];
        $where = trim((string) ($validated['where'] ?? ''));

        // The table is interpolated (not a binding), so it must be a bare identifier.
        if (preg_match('/^[a-zA-Z0-9_]+$/', $table) !== 1) {
            throw new QueryGuardException('Table must be a plain identifier.');
        }

        if ($this->blocklist->isBlocked($table)) {
            // See ReadQueryTool: the trail records the blocklist PATTERN, not the caller's token.
            throw QueryGuardException::forBlockedTable(
                "Table [{$table}] is blocked from MCP access.",
                $this->blocklist->patternFor($table)
            );
        }

        // A count filtered on a masked column would be an existence oracle for that
        // PII (`WHERE pesel LIKE '44%'`), so a masked column is refused — EXCEPT the
        // ones the project listed in `masking.filterable` (0.3.4), which are held to a
        // full-value equality test instead. Table-qualified (0.3.0): the counted table
        // is known, so per-table masking is honoured too.
        //
        // The whole predicate policy lives behind ONE call on purpose — collapse
        // literals → refuse non-boolean shapes (set ops, injected clauses, subqueries) →
        // refuse non-filterable masked columns → vet shape and boolean context. The order
        // matters and read_query is expected to reuse it, so assembling the steps at each
        // call site would invite a copy that quietly skips one. An earlier cut left the
        // first two here and the guard's own docblock over-claimed as a result.
        //
        // read_query calls this same method (0.3.5) on the WHERE clause it isolates, so the
        // policy has exactly one implementation. What stays asymmetric is the RESPONSE: this
        // tool answers with an integer, read_query with rows — which is why its sort region
        // (ORDER BY / GROUP BY / HAVING) takes no exemption at all.
        $maskedPredicate = $this->predicateGuard->assertPredicate($where, $table);

        $sql = "SELECT COUNT(*) AS aggregate FROM `{$table}`"
            .($where !== '' ? " WHERE {$where}" : '');

        // Validate the assembled query (SELECT-only, single statement, no exfiltration).
        $this->guard->validate($sql);

        // What the blocklist reads and what runs must be one string: comments blanked, as
        // read_query does. TableBlocklist keeps its own literal regex, and an apostrophe in a
        // comment would otherwise hide a table name from it while the server ignores it.
        $sql = SqlQuoteScanner::stripComments($sql);

        if (($blocked = $this->blocklist->firstBlockedReference($sql)) !== null) {
            // Same treatment as the blocklist check above and as read_query's: the trail gets
            // the PATTERN, never the token. This is the second of the two blocklist sites in
            // this tool, and the round that closed the first one missed it — measured on the
            // fix itself: `where` arrived at the trail as `? IS NULL` while the token beside
            // it sat verbatim in `refusal`, which is the leak the skeleton exists to prevent.
            // Reachable from `where`, not only from `table`: the assembled statement is what
            // is scanned, so any identifier the caller writes into the predicate lands here.
            throw QueryGuardException::forBlockedTable(
                "Reference to a blocked table [{$blocked}] is not allowed.",
                $this->blocklist->patternFor($blocked)
            );
        }

        $connection = (string) config('mcp.read.connection', 'mcp_ro');
        $this->prepareReadSession($connection);

        // A predicate on a masked column was vetted assuming standard quoting. If the
        // session could not be pinned to it, that assumption is unverified — refuse this
        // one class of query rather than run it on a premise nobody established. An
        // ordinary count is unaffected: there the blanket masked-column refusal applies.
        if ($maskedPredicate !== []) {
            $this->assertSqlModePinned();
        }

        $audit = [
            'table' => $table,
            // The VALUE tested against a masked column is stripped before the trail is
            // written: a filterable column is credential-shaped, and the audit table is
            // persistent, so keeping the plaintext would make the trail itself another
            // place the secret lives. The column name and the kind of test survive, and
            // the call count on a column is what actually signals value-sweeping.
            'where' => $maskedPredicate === []
                ? $where
                : $this->predicateGuard->redactMaskedLiterals($where, $maskedPredicate),
        ];

        // Recorded as its own field rather than left to be re-derived from the WHERE
        // text: with a credential-shaped column the trail is worth more than the refusal
        // we deliberately did not make, so it has to be greppable without parsing SQL.
        if ($maskedPredicate !== []) {
            // The config RULES, not the caller's tokens — see QueryGuardException::$maskedRules
            // for why. `redactMaskedLiterals()` above still gets the raw columns: it needs the
            // exact spelling to locate the values it cuts out of the statement.
            $audit['masked_predicate'] = TrailRedactor::rules(
                $this->predicateGuard->maskingRulesFor($maskedPredicate, $table)
            );
        }

        // Same order as read_query: the trail is prepared, then declared, and only then does
        // the statement reach the database — so a call that dies mid-flight still leaves one.
        // Both tools share the predicate policy; they must also share when the trail is
        // committed, or the pair drifts exactly where the last three defects came from.
        $this->recordAttempt($audit);

        // Executes the comment-blanked statement from above: the guards read the comment-free
        // form, so a comment the server interprets (MariaDB's `/*M!…*/`, or any future
        // marker) never reaches it carrying SQL nobody inspected.
        $count = (int) (DB::connection($connection)->selectOne($sql)->aggregate ?? 0);

        return [
            'payload' => ['table' => $table, 'count' => $count],
            'row_count' => $count,
            'audit_params' => $audit,
        ];
    }
}
