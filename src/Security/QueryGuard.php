<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Security;

/**
 * Secondary, code-level read-only guard for raw queries. The PRIMARY guarantee
 * is the SELECT-only `mcp_ro` MySQL user; this layer rejects obviously-mutating
 * SQL early and enforces a LIMIT. It is intentionally conservative (deny on
 * doubt) rather than a full SQL parser.
 */
class QueryGuard
{
    /**
     * Single-word keywords matched on word boundaries (so "created_at" /
     * "deleted_at" columns do NOT trip them) plus multi-word phrases.
     *
     * INSERT/REPLACE/TRUNCATE are deliberately absent: they collide with the
     * legit MySQL functions INSERT()/REPLACE()/TRUNCATE() inside a SELECT, and
     * their statement forms are already rejected by the start-of-statement
     * anchor below (and by the mcp_ro SELECT-only grant).
     *
     * @var list<string>
     */
    private const FORBIDDEN = [
        'update', 'delete', 'drop', 'alter', 'create',
        'grant', 'revoke', 'call', 'rename', 'handler', 'attach',
        'into outfile', 'into dumpfile', 'load_file', 'load data',
        // 0.3.7. Neither has a place in a diagnostic read, and both move a value past the
        // masker without naming it in a projection the guards inspect:
        //  - `PROCEDURE ANALYSE()` (MariaDB; MySQL before 8.0) answers with every column's
        //    real min/max under result columns named `Min_value` / `Max_value`, which no
        //    masking rule keys on;
        //  - `INTO @var` stores a row instead of returning it, so it is never masked, and a
        //    later statement on the same connection can test the variable against literals.
        // Bare `into` subsumes the two phrases above; they stay for their clearer message.
        'procedure', 'into',
    ];

    /**
     * The keywords that can OPEN a query expression, i.e. what may follow the `(` of a
     * subquery. This is a closed set fixed by the grammar, not a list of spellings someone
     * thought of: in MySQL 8.4 a query expression is `[WITH …] query_primary`, a
     * query_primary is SELECT, TABLE (8.0.19+) or VALUES (8.0.19+), and anything else
     * after the paren is another paren, which the same pattern then reads. MariaDB adds
     * nothing outside this set (its table value constructor is also VALUES).
     */
    private const QUERY_EXPRESSION_STARTS = 'select|table|values|with';

    /**
     * @var list<string>
     */
    private const ALLOWED_STARTS = ['select', 'with', 'show', 'desc', 'explain'];

    /**
     * Statement prefixes that wrap a SELECT without changing which rows it selects.
     *
     * They must be stripped before ANY guard reads the statement, because every one of
     * those guards asks "is this a SELECT, and over which table" — and answered "no" for
     * `EXPLAIN SELECT …`, which quietly disabled the whole projection/oracle layer for it.
     * MySQL still runs the SELECT's WHERE during optimisation and reports what it found:
     * measured on 8.4.10, an exact hit plans as `type=const, rows=1` while a miss plans as
     * `Extra=no matching row in const table`, and `LIKE 'aa%'` vs `LIKE 'qq%'` estimate 100
     * rows vs 1. That is a boolean oracle and a prefix oracle over a column masked only
     * per-table — the same class as the WHERE oracle, reached through a keyword.
     *
     * @var list<string>
     */
    private const PLAN_PREFIXES = ['explain', 'describe', 'desc'];

    /**
     * Every keyword that ends a clause, as ONE alternation shared by the scanners that need
     * to know where a clause stops.
     *
     * There used to be two hand-written lists, and they disagreed: the clause split knew
     * `procedure` and `lock`, the positional-sort check did not — so
     * `ORDER BY 2 LOCK IN SHARE MODE` isolated a clause that ran past the end of the sort
     * and the bare `2` was no longer the last term, i.e. a positional sort went unseen. That
     * was survivable only because `enforceLimit()` appends `LIMIT n` AFTER the locking
     * clause, which MySQL rejects as a syntax error — a defence resting on the order two
     * unrelated methods happen to build a string in. One list cannot disagree with itself.
     */
    private const CLAUSE_KEYWORDS = 'where|having|group\s+by|order\s+by|limit|offset|procedure|into|for|lock|window';

    public function validate(string $sql): void
    {
        $this->assertNoExecutableComments($sql);

        $sql = trim($this->stripComments($sql));

        if ($sql === '') {
            throw new QueryGuardException('Empty query.');
        }

        if ($this->hasMultipleStatements($sql)) {
            throw new QueryGuardException('Only a single statement is allowed.');
        }

        // Literal content blanked (so a legit value like `WHERE action = 'delete'` does not
        // trip the keyword scan) and whitespace collapsed, so multi-word phrases like
        // "into  outfile" padded with extra spaces/tabs/newlines cannot slip past it.
        $lower = $this->normalize($sql);

        if (! $this->startsWithAllowed($lower)) {
            throw new QueryGuardException('Only read queries (SELECT/WITH/SHOW/DESCRIBE/EXPLAIN) are allowed.');
        }

        foreach (self::FORBIDDEN as $keyword) {
            if ($this->containsKeyword($lower, $keyword)) {
                throw new QueryGuardException("Forbidden keyword detected: {$keyword}");
            }
        }
    }

    /**
     * Produce a single, ready-to-execute SQL string: comments stripped,
     * validated (throws like validate()), and an outer LIMIT enforced on the
     * comment-free, normalized version. Callers should execute THIS, never the
     * raw input.
     */
    public function sanitize(string $sql, int $max): string
    {
        $this->assertNoExecutableComments($sql);

        $normalized = trim($this->stripComments($sql));

        $this->validate($normalized);

        return $this->enforceLimit($normalized, $max);
    }

    /**
     * Stricter guard for the raw `read_query` tool: reject anything in the
     * SELECT projection that could rename a column and so evade name-based
     * masking (`SELECT password AS x`, `SELECT password x`, expressions). This
     * is an allow-list — only `*`, `t.*`, bare `col` / `t.col` and numeric
     * literals are accepted; function calls, expressions and everything else are
     * denied on doubt (a function's MySQL auto-alias can be truncated or shaped
     * so its name no longer contains the source column, evading name masking).
     *
     * CTEs (`WITH …`), set operations and subqueries in FROM are rejected
     * outright — their projection cannot be isolated reliably without a full
     * parser. Curated domain tools, which own their projection, do not use this.
     */
    public function guardProjection(string $sql): void
    {
        $this->assertNoExecutableComments($sql);

        // An `EXPLAIN`/`DESCRIBE` wrapper is stripped so everything below inspects the
        // SELECT it wraps. Without this the method returned early on the "not a SELECT"
        // test and left the plan path unguarded (see PLAN_PREFIXES).
        $lower = $this->planStatement($this->normalize($sql));

        if (str_starts_with($lower, 'with ') || $lower === 'with') {
            throw new QueryGuardException('CTEs (WITH) are not supported by read_query; inline them as subqueries.');
        }

        // Set operations graft a second SELECT's columns under the FIRST SELECT's
        // (innocuous) names, evading name-based masking. Reject them (any depth).
        if (Pcre::matches('/\b(union|intersect|except)\b/', $lower)) {
            throw new QueryGuardException('Set operations (UNION/INTERSECT/EXCEPT) are not allowed in read_query.');
        }

        // JSON extraction/tabulation pulls values out of a JSON column past the
        // JsonScrubber (which only masks whole JSON payloads). Reject it.
        if (Pcre::matches('/\bjson_(extract|value|unquote|query|table)\b|->>?/', $lower)) {
            throw new QueryGuardException('JSON extraction (json_extract / json_table / -> / ->>) is not allowed in read_query.');
        }

        // Window functions (`… OVER (…)` / `OVER w`) and the named WINDOW clause let a
        // masked column drive row ordering/partitioning from a region the oracle guard
        // does NOT scan — it only reads the WHERE/ORDER-BY tail, but
        // `WINDOW w AS (PARTITION BY password) ORDER BY SUM(id) OVER w` orders the rows
        // by the masked value from inside the WINDOW clause. A window function can also
        // live in ORDER BY, which guardProjection does not inspect for functions.
        // read_query needs no window analytics: reject the whole family (deny-on-doubt).
        // `\b` on both sides so a column like `handover`/`window_start` is not tripped.
        if (Pcre::matches('/\bover\b|\bwindow\b/', $lower)) {
            throw new QueryGuardException('Window functions (OVER / WINDOW) are not allowed in read_query.');
        }

        // Any subquery is rejected — not just in FROM (see assertNoSubquery). count_rows
        // shares this guard: it accepts a user WHERE fragment that can carry the same
        // cross-table subquery oracle.
        $this->assertNoSubquery($sql);

        // Only SELECT has a user-controlled projection to worry about.
        if (! str_starts_with($lower, 'select')) {
            return;
        }

        $projection = trim($this->extractProjection($lower));

        // Strip a leading DISTINCT / ALL modifier before inspecting items.
        $projection = Pcre::replace('/^(distinct|all)\b\s*/', '', $projection);

        if ($projection === '') {
            throw new QueryGuardException('Empty projection.');
        }

        foreach ($this->splitTopLevel($projection) as $position => $item) {
            $item = trim($item);

            if (! $this->isSafeProjectionItem($item)) {
                // The item is NOT echoed back. It is caller text, and since 0.3.6 a refusal
                // is written to `mcp_audit_log` — so quoting it here put the projection into
                // the trail's `refusal` field verbatim, beside a `sql` field where the same
                // identifiers had just been redacted. Its position is enough to fix the query;
                // the caller wrote it and still has it.
                throw new QueryGuardException(
                    'Column aliasing / expressions are not allowed in read_query '
                    .'(masking keys on the result column name). Offending item is #'
                    .($position + 1).' in the projection.'
                );
            }
        }

        // read_query must resolve to EXACTLY ONE source table. A JOIN, a comma-join,
        // or an unparseable/ambiguous FROM (e.g. a first table named after a clause
        // keyword — `FROM `order` JOIN …`) leaves table-qualified masking
        // (table_patterns / table_allowlist) unable to attribute columns to a table,
        // so it silently falls back to name-based masking and a column masked only
        // per-table (e.g. customers.name) leaks. Deny on doubt: if there is a FROM
        // but singleTableFrom() cannot pin it to one table, refuse — do not guess.
        // This closes the whole class (JOIN/comma/reserved-word/unparseable) with a
        // single check instead of pattern-matching each shape. count_rows and
        // order_inspect own their SQL and never reach here. Checked AFTER the
        // projection loop, which has already rejected functions/aliasing.
        if (Pcre::matches('/\bfrom\b/', $lower) && $this->singleTableFrom($sql) === null) {
            throw new QueryGuardException(
                'read_query requires a single, unambiguous source table — JOINs, '
                .'comma-joins and multi-table FROM are not allowed (they evade '
                .'table-qualified masking). Query one table at a time, or use '
                .'count_rows / order_inspect.'
            );
        }
    }

    /**
     * Isolate the FROM clause of a normalized (comment/string-stripped, whitespace-
     * collapsed) lower-case SQL: the text after the first top-level FROM up to the
     * next clause keyword. Null when there is no FROM. Shared by guardProjection()'s
     * single-table check and singleTableFrom() so both read the same clause boundary.
     *
     * The clause-keyword split requires WHITESPACE before the keyword (`\s+`, not a
     * bare `\b`): otherwise a table named after a reserved word and back-ticked
     * (`FROM `order` JOIN …`) would split on the `order` INSIDE the back-ticks,
     * truncating the clause before the JOIN and hiding a multi-table FROM. With
     * `\s+`, a real clause keyword (always preceded by space) still ends the clause,
     * but a back-ticked table name does not.
     */
    private function fromClause(string $lower): ?string
    {
        if (preg_match('/\bfrom\s+(.+)$/s', $lower, $m) !== 1) {
            return null;
        }

        $parts = preg_split(
            '/\s+(where|group|having|order|limit|union|for|into|window)\b/',
            $m[1],
            2
        );

        // On failure preg_split returns false, and reading [0] off it yields null → '',
        // i.e. "this SELECT has no FROM clause" — which is how a single-table check stops
        // resolving the table its masking decisions depend on.
        Pcre::assertNoError();

        return (string) ($parts[0] ?? '');
    }

    /**
     * Reject any subquery anywhere in the SQL. A subquery in FROM carries its own
     * uninspected projection (`FROM (SELECT password AS x …) t` renames PII past the
     * masker); a subquery in a WHERE fragment queries ANOTHER table, but the oracle guard
     * resolves masking under the OUTER/counted table, so a per-table masked column
     * (`customers.name` inside a subquery over `orders`) slips past and the row count
     * becomes an oracle for it. Both read_query (via guardProjection) and count_rows
     * (whose user WHERE fragment could smuggle one) share this.
     *
     * A subquery is a `(` followed by a query expression — and since MySQL 8.0.19 that
     * need not start with SELECT. Until 0.3.7 this matched `(select` only, so
     * `(1,'a',…) < (TABLE histories ORDER BY id DESC LIMIT 1)` passed: `TABLE t` returns
     * EVERY column of `t` without naming one, so the masked-column scans had nothing to
     * find, and a row comparison against literals bisects the full value of a masked
     * column. Matching the closed set of keywords that can open a query expression (see
     * QUERY_EXPRESSION_STARTS) closes the class rather than the spelling.
     *
     * Reads the shared normal form: literal CONTENT blanked by SqlQuoteScanner (so a value
     * `'(table x)'` does not trip it), comments blanked and whitespace collapsed (so a
     * comment or a newline between the paren and `TABLE` reads as `( table`), lower-cased.
     * A statement the scanner cannot read unambiguously is refused there, and a regex
     * failure is refused by Pcre — there is no path on which doubt reads as "no subquery".
     * A back-quoted identifier is read by its bare name, so a column literally named
     * `` `table` `` in parentheses is refused too: the deny-on-doubt direction, and the same
     * trade `(select` always made.
     */
    public function assertNoSubquery(string $sql): void
    {
        if (Pcre::matches('/\(\s*('.self::QUERY_EXPRESSION_STARTS.')\b/', $this->normalize($sql))) {
            throw new QueryGuardException('Subqueries are not allowed; query one table at a time.');
        }
    }

    /**
     * Split a SELECT's filter/sort tail into the WHERE region and everything else.
     *
     * Until 0.3.5 this was ONE region — everything from the first WHERE/GROUP/HAVING/ORDER
     * keyword to the end — scanned with a single blanket rule: no masked column anywhere in
     * it. That rule cannot be relaxed as a whole, because the two halves leak differently.
     * A WHERE that tests a high-entropy value for equality discloses one bit the caller
     * already holds; `ORDER BY <masked>` or `GROUP BY <masked>` discloses the value's
     * ORDER or CARDINALITY across every row, which no per-column opt-in can make safe. So
     * the regions are separated first, and only the WHERE one is ever relaxed.
     *
     * Coverage is by CONSTRUCTION rather than by two independent patterns: the tail is cut
     * at clause keywords, each piece running from one keyword to the START of the next, so
     * the pieces tile the tail exactly and every byte lands in one region. Two patterns
     * written separately could each look right and still leave a gap between them — and a
     * gap in the scanned tail is precisely how an oracle guard switches itself off.
     *
     * MySQL requires no whitespace to delimit a clause keyword — it is a token on its own
     * however it abuts its neighbours. A naive `\s`-anchored match leaks whenever the
     * keyword touches a non-space separator:
     *   - after the keyword: `WHERE(email LIKE 'a%')` (paren, no space)
     *   - before it: `` `users`WHERE `` (closing back-tick), `USE INDEX(x)WHERE`,
     *     `PARTITION(p)WHERE` (closing paren of a FROM suffix)
     * So BOTH boundaries are word boundaries `\b`, not `\s`: `\b` matches the edge between
     * the keyword and ANY non-word char (space, `(`, `)`, `,`) or the string end, closing
     * the whole separator class in one rule rather than patching one character at a time.
     *
     * GROUP/ORDER require their `BY`, so a back-quoted table named after a clause keyword
     * (`` `order` ``) is not read as one. WHERE/HAVING have no BY; a table literally named
     * `where` would only add a spurious region boundary, which widens what is scanned
     * strictly (deny-on-doubt, never narrower) — and more than one WHERE region is refused
     * outright below.
     *
     * Offsets index the SQL the caller passed in, byte for byte, because SqlQuoteScanner's
     * mask is length-preserving. That is what lets read_query hand the RAW where-clause to
     * the predicate guard (which needs the real literals to vet and to redact) while the
     * scanning here happens on text where no literal can be mistaken for a keyword.
     *
     * `where` locates the WHERE clause BODY in $sql and carries its masked reading (null
     * when there is no WHERE); `sort` is the remaining tail, masked, for the blanket
     * masked-column scan.
     *
     * @return array{where: ?array{offset: int, length: int, masked: string}, sort: string}
     *
     * @throws QueryGuardException
     */
    public function filterRegions(string $sql): array
    {
        $mask = $this->maskPreservingOffsets($sql);

        $found = preg_match_all(
            '/\b('.self::CLAUSE_KEYWORDS.')\b/',
            $mask,
            $matches,
            PREG_OFFSET_CAPTURE
        );

        // An engine failure would report "no clauses at all", which reads as "this SELECT has
        // no filter/sort tail" — the oracle guard switching itself off on the query best able
        // to blow the engine up. Refuse instead.
        Pcre::assertNoError();

        if ($found === 0) {
            return ['where' => null, 'sort' => ''];
        }

        $tailStart = $matches[0][0][1];
        $whereRegions = [];
        $sortPieces = [];
        $covered = 0;

        foreach ($matches[0] as $index => [$keyword, $offset]) {
            // A clause runs to the start of the next clause keyword, or to the end.
            $end = $matches[0][$index + 1][1] ?? strlen($mask);
            $bodyStart = $offset + strlen($keyword);

            if ($matches[1][$index][0] === 'where') {
                $whereRegions[] = [
                    'offset' => $bodyStart,
                    'length' => $end - $bodyStart,
                    'masked' => substr($mask, $bodyStart, $end - $bodyStart),
                ];
            } else {
                // The keyword itself goes with the piece: `order by` must stay visible to
                // whoever reads this region, and dropping it would hide which clause a
                // masked column was found in.
                $sortPieces[] = substr($mask, $offset, $end - $offset);
            }

            $covered += $end - $offset;
        }

        // Backstop for a FUTURE edit to the loop above, not a live check: as written the
        // pieces tile the tail (each ends where the next begins), so this sum telescopes
        // and the condition cannot fire today — no test can reach it, and claiming
        // otherwise would be the kind of docblock this package keeps getting bitten by.
        // It earns its place only if someone later adds a branch that skips a piece.
        if ($covered !== strlen($mask) - $tailStart) {
            throw new QueryGuardException('The query could not be analysed and was refused.');
        }

        // A single SELECT has one WHERE. A second one means the tail did not parse the way
        // this method assumes (for instance a column back-quoted as `` `where` ``), and
        // vetting one predicate while another goes unvetted is exactly the shape of hole
        // this split has to avoid.
        if (count($whereRegions) > 1) {
            throw new QueryGuardException(
                'The query has more than one WHERE clause and was refused (it cannot be '
                .'analysed unambiguously).'
            );
        }

        return [
            'where' => $whereRegions[0] ?? null,
            'sort' => trim(implode(' ', $sortPieces)),
        ];
    }

    /**
     * The projection of a `SELECT DISTINCT …` (the DISTINCT modifier stripped), or
     * null when the query is not DISTINCT. DISTINCT deduplicates rows by the REAL
     * column value before masking, so a masked column in a DISTINCT projection is a
     * cardinality oracle: `SELECT DISTINCT password FROM users` returns one row per
     * distinct secret, so row_count leaks how many distinct values exist (and, filtered
     * by a non-masked WHERE, their distribution). This is the same leak that
     * `GROUP BY <masked>` already refuses via filterRegions — DISTINCT is the sister
     * path, so read_query scans this projection through the oracle guard too. A plain
     * (non-DISTINCT) projection is safe: row_count is the table size, independent of
     * the masked value, and each row is masked individually.
     */
    public function distinctProjection(string $sql): ?string
    {
        $lower = $this->planStatement($this->normalize($sql));

        if (! str_starts_with($lower, 'select ')) {
            return null;
        }

        $projection = trim($this->extractProjection($lower));

        // Pcre::matches, not `!== 1`: a failure here reads as "not a DISTINCT projection"
        // and skips the dedup-oracle scan entirely.
        if (! Pcre::matches('/^distinct\b\s*/', $projection)) {
            return null;
        }

        return Pcre::replace('/^distinct\b\s*/', '', $projection);
    }

    /**
     * True when an ORDER BY / GROUP BY sorts by a projection POSITION (`ORDER BY 2`)
     * instead of a column name. A positional reference names no column, so the
     * name-based oracle guard (firstMaskedIdentifier scans identifiers, not digits)
     * cannot see it — yet MySQL still orders/groups by the real, possibly masked
     * column, leaking its ordering. read_query refuses positional sorts
     * (deny-on-doubt); sort by an explicit column name, which the oracle guard can
     * vet. Operates on the same normal form as filterRegions(). Each ORDER/GROUP BY
     * clause is isolated up to the next clause keyword (so a `LIMIT 2` is never
     * mistaken for a position), split on commas, and any bare-integer term
     * (optionally ASC/DESC) trips it.
     */
    public function hasPositionalSort(string $sql): bool
    {
        $lower = $this->normalize($sql);

        $found = preg_match_all(
            '/\b(?:order|group)\s+by\s+(.+?)(?=\s+(?:'.self::CLAUSE_KEYWORDS.')\b|$)/',
            $lower,
            $clauses
        );

        // `false === 0` is false, so an engine failure used to fall THROUGH this early
        // return into an empty loop and answer "no positional sort" — the permissive
        // answer, from a check that exists to deny on doubt.
        Pcre::assertNoError();

        if ($found === 0) {
            return false;
        }

        foreach ($clauses[1] as $clause) {
            foreach (explode(',', $clause) as $term) {
                $term = trim(Pcre::replace('/\s+(asc|desc)$/', '', trim($term)));

                if ($term !== '' && ctype_digit($term)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Substring between the leading SELECT and the first top-level FROM
     * (paren depth 0). No FROM (e.g. `SELECT 1`) → everything after SELECT.
     */
    private function extractProjection(string $lower): string
    {
        $after = substr($lower, strlen('select'));
        $depth = 0;
        $length = strlen($after);

        for ($i = 0; $i < $length; $i++) {
            $char = $after[$i];

            if ($char === '(') {
                $depth++;
            } elseif ($char === ')') {
                $depth--;
            } elseif ($depth === 0 && substr($after, $i, 5) === ' from') {
                // Boundary after FROM: space (` from `) or paren (` from(subquery)`).
                $next = $after[$i + 5] ?? ' ';

                if ($next === ' ' || $next === '(') {
                    return substr($after, 0, $i);
                }
            }
        }

        return $after;
    }

    /**
     * Split on commas that sit at paren depth 0.
     *
     * @return list<string>
     */
    private function splitTopLevel(string $projection): array
    {
        $items = [];
        $depth = 0;
        $buffer = '';
        $length = strlen($projection);

        for ($i = 0; $i < $length; $i++) {
            $char = $projection[$i];

            if ($char === '(') {
                $depth++;
            } elseif ($char === ')') {
                $depth--;
            }

            if ($char === ',' && $depth === 0) {
                $items[] = $buffer;
                $buffer = '';

                continue;
            }

            $buffer .= $char;
        }

        $items[] = $buffer;

        return $items;
    }

    private function isSafeProjectionItem(string $item): bool
    {
        // ONLY `*`, `t.*`, bare `col` / `t.col` (optionally back-ticked), or a
        // numeric literal. Function calls and expressions are deliberately
        // rejected: their result column name need not contain the source column
        // (MySQL truncates the auto-alias to 256 chars, e.g. a padded
        // `if(length('aa…250×…'), password, null)` loses the "password"
        // substring; exact-match patterns don't survive wrapping either), which
        // would rename PII past name-based masking. So a result column name
        // always maps back to a real source column the masker can see.
        $ident = '`?[a-z_][a-z0-9_$]*`?';

        return preg_match('/^(\*|'.$ident.'(\.(\*|'.$ident.'))?|\d+(\.\d+)?)$/', $item) === 1;
    }

    /**
     * The single source table of a plain SELECT, for table-qualified masking
     * (0.3.0). Returns null — deny-on-doubt — for anything that is not
     * unambiguously one table: non-SELECT, a JOIN or comma-join (the flat result
     * mixes columns whose origin table we cannot tell apart), or an unparseable
     * FROM. A null result means masking falls back to the name-based layers,
     * i.e. exactly the pre-0.3.0 behaviour — never worse.
     *
     * Assumes guardProjection() has already run (read_query does), which rejects
     * CTEs, set operations and subqueries in FROM and restricts the projection to
     * bare identifiers / `*`, so the first top-level `from` is the real one and
     * no function like `substring(x FROM y)` can appear in the projection.
     *
     * A back-ticked table named after a clause keyword (`` `order` ``, `` `group` ``)
     * resolves correctly: fromClause() splits on a clause keyword only when it is
     * preceded by whitespace, so a back-ticked table name is not mistaken for the
     * clause it shares a name with (this closed PR-001, where such a name let a
     * JOIN slip past the single-table check). read_query's guardProjection() treats
     * a null here as deny-on-doubt and refuses the query rather than falling back.
     */
    public function singleTableFrom(string $sql): ?string
    {
        // The EXPLAIN wrapper is stripped first: the table a plan is built over is the one
        // whose per-table masking rules decide whether its WHERE is an oracle. Returning
        // null here (as it did before 0.3.5) meant `shouldMask()` was asked WITHOUT a table,
        // so a column masked only via `table_patterns` looked unmasked and the tail guard
        // waved the plan through.
        $lower = $this->planStatement($this->normalize($sql));

        // Only a plain SELECT surfaces row data that maskRow() will process.
        if (! str_starts_with($lower, 'select ')) {
            return null;
        }

        $clause = $this->fromClause($lower);

        if ($clause === null) {
            return null;
        }

        // A JOIN (every flavour spells `join`; `straight_join` hides it after an
        // underscore, so match it explicitly) or a comma-join means more than one
        // table — the flat result mixes columns we cannot attribute to one table →
        // null. read_query already rejects these in guardProjection(); this stays
        // as defence-in-depth for any other caller.
        if (Pcre::matches('/\bjoin\b|\bstraight_join\b/', $clause) || str_contains($clause, ',')) {
            return null;
        }

        // First identifier = the table (optionally `db.table`, optionally
        // back-ticked); a trailing token is an alias we ignore.
        if (preg_match('/^\s*`?([a-z_][a-z0-9_$]*)`?(?:\.`?([a-z_][a-z0-9_$]*)`?)?/', $clause, $t) !== 1) {
            return null;
        }

        // `db.table` → the table part; otherwise the sole identifier.
        return ($t[2] ?? '') !== '' ? $t[2] : $t[1];
    }

    public function enforceLimit(string $sql, int $max): string
    {
        $sql = rtrim(trim($sql), ';');

        if (Pcre::matches('/^\s*(show|desc|explain)/i', $sql)) {
            return $sql;
        }

        // Anchor to the END so a LIMIT inside a subquery does not suppress the
        // outer cap. Matches "LIMIT n", "LIMIT a, b" and "LIMIT n OFFSET m". A
        // present LIMIT is CLAMPED to $max (not accepted as-is) — otherwise
        // `LIMIT 100000` would defeat the row cap the tool promises.
        $pattern = '/\blimit\s+(\d+)(?:\s*,\s*(\d+))?(?:\s+offset\s+(\d+))?\s*$/i';

        if (preg_match($pattern, $sql, $m) === 1) {
            if (isset($m[2]) && $m[2] !== '') {
                // LIMIT offset, count
                $replacement = 'LIMIT '.((int) $m[1]).', '.min((int) $m[2], $max);
            } else {
                // LIMIT count [OFFSET n]
                $offset = isset($m[3]) && $m[3] !== '' ? ' OFFSET '.$m[3] : '';
                $replacement = 'LIMIT '.min((int) $m[1], $max).$offset;
            }

            return rtrim(Pcre::replace($pattern, '', $sql)).' '.$replacement;
        }

        return $sql.' LIMIT '.$max;
    }

    private function startsWithAllowed(string $lower): bool
    {
        foreach (self::ALLOWED_STARTS as $start) {
            if (str_starts_with($lower, $start)) {
                return true;
            }
        }

        return false;
    }

    private function containsKeyword(string $lowerSql, string $keyword): bool
    {
        if (str_contains($keyword, ' ')) {
            return str_contains($lowerSql, $keyword);
        }

        return Pcre::matches('/\b'.preg_quote($keyword, '/').'\b/', $lowerSql);
    }

    private function hasMultipleStatements(string $sql): bool
    {
        $withoutTrailing = rtrim($this->maskPreservingOffsets($sql), "; \t\n\r");

        return str_contains($withoutTrailing, ';');
    }

    /**
     * MySQL "executable comments" — opened with the bang marker (slash-star-bang,
     * optionally version-gated like `50000`) — are EXECUTED by the server but
     * silently removed by stripComments(), so a JOIN, a forbidden keyword or a set
     * operation hidden inside one would run while every downstream check sees clean,
     * single-table SQL. Example: `SELECT * FROM orders o` then a bang-comment holding
     * `JOIN customers c ON ...` reads as one table here, but MySQL joins customers and
     * leaks its PII past table-qualified masking. Reject the marker outright —
     * read_query never needs version-gated SQL. Scans the RAW bytes, before any parsing at
     * all — deliberately not through SqlQuoteScanner, even though that now refuses the
     * mode-dependent quoting this used to guard against on its own (SECURITY-002). The
     * marker is a directive to the SERVER, so the only reading that cannot be argued with
     * is "these three bytes are present anywhere". A legitimate value literally containing
     * it is vanishingly rare in diagnostic SELECTs, so deny-on-doubt is the safe trade.
     */
    private function assertNoExecutableComments(string $rawSql): void
    {
        // MariaDB executes `/*M!…*/` (and `/*M!######…*/`) the same way; the marker is
        // matched case-insensitively because the bytes, not a parser, decide here.
        if (str_contains($rawSql, '/*!') || stripos($rawSql, '/*m!') !== false) {
            throw new QueryGuardException('Executable comments (MySQL `/*!…*/`, MariaDB `/*M!…*/`) are not allowed.');
        }
    }

    /**
     * The shared normal form the clause/projection scanners read: comments and string
     * literal CONTENT blanked, back-quoted identifiers reduced to the bare names they
     * quote, whitespace collapsed to single spaces, lower-cased.
     *
     * Collapsing whitespace is what multi-word matching needs (`into  outfile`) and what
     * makes offsets meaningless, so anything that has to CUT the original reads
     * maskPreservingOffsets() instead. Both come from the same scanner, so the two cannot
     * disagree about where a literal is.
     */
    private function normalize(string $sql): string
    {
        return Pcre::replace('/\s+/', ' ', trim($this->maskPreservingOffsets($sql)));
    }

    /**
     * The statement an `EXPLAIN` / `DESCRIBE` wraps, or the input unchanged when there is
     * no such wrapper. Takes ALREADY-normalised SQL.
     *
     * What follows the wrapper is an ALLOW-LIST of two forms, and everything else is
     * refused. The first cut keyed the refusal on the word `select` being present but not
     * leading — which reads as "a modifier is in the way", and misses the whole family of
     * explainable statements that contain no SELECT at all. MySQL 8.0.19+ has
     * `TABLE t [ORDER BY c]`, so `EXPLAIN ANALYZE TABLE orders ORDER BY voucher_code`
     * carried no `select`, fell through unguarded, and skipped the projection guard, the
     * single-table check, the table resolution masking depends on, the blanket refusal on
     * `ORDER BY <masked>` and the forced LIMIT — for a statement `ANALYZE` actually
     * EXECUTES (verified on 8.4.10: the server runs all three variants). Naming what is
     * allowed cannot miss a keyword nobody thought of; naming what is refused already did.
     *
     * Allowed: `SELECT …` (unwrapped, then guarded exactly like a bare SELECT) and a plain
     * `DESCRIBE <table> [<column>]`, which carries no SELECT, discloses no row and is
     * covered by the blocklist. Refused: everything else — `ANALYZE` (executes),
     * `FORMAT=JSON`/`TREE` (report more of the plan than these checks read), `TABLE`,
     * `FOR CONNECTION`, and whatever a future MySQL adds.
     *
     * @throws QueryGuardException
     */
    private function planStatement(string $lower): string
    {
        foreach (self::PLAN_PREFIXES as $prefix) {
            if (! Pcre::matches('/^'.$prefix.'\b/', $lower)) {
                continue;
            }

            $statement = ltrim(substr($lower, strlen($prefix)));

            if (str_starts_with($statement, 'select ') || $statement === 'select') {
                return $statement;
            }

            // `DESCRIBE <table>`: ONE bare identifier and nothing else, so it cannot carry a
            // predicate, a sort or a projection. Deliberately not "one or two identifiers"
            // (which would also allow the column form): SQL keywords ARE identifiers to a
            // pattern, so `DESCRIBE TABLE customers` read as table `table`, column
            // `customers` — and `EXPLAIN TABLE t` is a different statement entirely, the one
            // this allow-list exists to keep out. One token cannot be a keyword plus an
            // argument. Column-level detail is what schema_describe is for.
            if (Pcre::matches('/^`?[a-z_][a-z0-9_$]*`?$/', $statement)) {
                return $statement;
            }

            throw new QueryGuardException(
                'Only `EXPLAIN SELECT …` and a plain `DESCRIBE <table>` are supported. '
                .'EXPLAIN ANALYZE runs the query, FORMAT=JSON/TREE report more of the plan than '
                .'the guards can check, and other explainable statements (TABLE …) bypass them '
                .'entirely. Explain the SELECT itself.'
            );
        }

        return $lower;
    }

    /**
     * The same reading, byte-for-byte aligned with the input: every transformation maps one
     * byte to one byte, so an offset here is the same offset in the caller's SQL. Used by
     * the clause split, which locates a region in the mask and hands the RAW text of it to
     * the predicate guard.
     */
    private function maskPreservingOffsets(string $sql): string
    {
        return strtolower(SqlQuoteScanner::mask($sql));
    }

    /**
     * Comments blanked to spaces, everything else — literals included — untouched, so the
     * result is still the caller's executable SQL at the caller's offsets.
     *
     * Delegated to the scanner rather than done with three regexes here: a comment cannot
     * be found before literals are, and stripping `#`/`--` first truncated an ordinary
     * value that contained one (`WHERE note = 'a#b'`), while reading `--` as a comment
     * regardless of what follows deleted a real column reference in `WHERE a = 1--b`.
     */
    private function stripComments(string $sql): string
    {
        return SqlQuoteScanner::stripComments($sql);
    }
}
