<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Security;

/**
 * Vets HOW a `filterable` masked column is referenced in a predicate (0.3.4).
 *
 * `masking.filterable` says a column may be asked about; this guard says it may
 * only be asked ONE way — full-value equality against a literal the caller already
 * holds. That distinction is the whole safety argument. Equality on a high-entropy
 * value is a coin-flip the caller cannot iterate (a 10-char hex code is 2^40); what
 * we refuse is everything that makes a masked value *searchable*:
 *   - `LIKE 'ab%'` / `REGEXP` / `MATCH … AGAINST` — prefix oracle, recovers the
 *     value character by character in a few dozen calls;
 *   - `>` / `<` / `BETWEEN` — binary search over the value space;
 *   - arithmetic and bitwise operators — `379 = code >> 4` bisects the value while
 *     *looking* like an equality;
 *   - comparison against another COLUMN — leaks a relation we never authorised;
 *   - any function or cast wrapping the column (`LENGTH(x)`, `BINARY x`).
 *
 * TWO INDEPENDENT CHECKS, both required. Verifying a term in isolation is NOT
 * enough — that was the flaw an audit of the first cut found, in two shapes:
 *   1. `379 = code >> 4` — the equality is real, but MySQL binds `>>` tighter, so
 *      the term actually compares against a SHIFTED value. Bisection in ~21 calls.
 *   2. `code = 'known' = other_code` — two individually-legal terms chained, so the
 *      first one's boolean RESULT becomes an operand of the second.
 * Both slipped because the term matched a vouched-for shape while its NEIGHBOURS
 * changed what it meant. So:
 *   (a) ERASURE — every vouched-for term is replaced by a sentinel, and if the
 *       column's name still appears anywhere afterwards, the reference sat in a
 *       context we do not vouch for. An operator nobody anticipated fails CLOSED:
 *       it is caught by its RESIDUE, not by being enumerated here.
 *   (b) BOOLEAN CONTEXT — each sentinel must be delimited by `AND`/`OR`/`XOR`/`NOT`,
 *       a parenthesis, or the fragment's edge. Anything else abutting the term
 *       (an operator, a literal, another term) means the predicate was composed in
 *       a way that changes what we verified.
 * `AND` is such a delimiter only while it is a connector. The one that belongs to a BETWEEN is
 * not, so a fragment that names a filterable column may not contain BETWEEN at all.
 *
 * INPUT CONTRACT: none — assertPredicate() collapses string literals itself, so a
 * caller cannot forget to (an earlier cut left that to the tool, in a comment, with
 * the same regex living in three places). Double-quoted literals are deliberately
 * NOT collapsed and never accepted as values: under `sql_mode=ANSI_QUOTES` MySQL
 * reads `"x"` as an IDENTIFIER, so treating it as a literal would let a column
 * comparison pass as equality.
 *
 * QUOTING IS ESTABLISHED BEFORE ANY SHAPE IS READ. assertPredicate() runs
 * SqlQuoteScanner first, which refuses a fragment whose literals would be paired
 * differently under `sql_mode=NO_BACKSLASH_ESCAPES` and one whose back-quoted identifiers
 * do not contain plain identifiers. Both used to be open premises here: literal collapsing
 * assumed backslash escaping (so a crafted literal could re-pair the quotes and hide a
 * column reference entirely, in which case NO shape was checked at all), and
 * normalizeForShapes() turned back-ticks into spaces without checking they pair up (so
 * `` `voucher_code = 'a'` `` — ONE identifier to MySQL — read here as a vouched-for
 * equality, survivable only because the SERVER then failed the statement). With the
 * scanner ahead of them, collapsing reads the same literals MySQL will, and a back-tick
 * can only ever wrap a bare name — so neutralising it is now a simplification, not an
 * assumption. Both closed in 0.3.5, when read_query started reusing this path.
 */
class MaskedPredicateGuard
{
    /**
     * A literal the caller may compare a masked column against: a collapsed
     * single-quoted string, and nothing else.
     *
     * Bare numbers are deliberately absent. On a string column MySQL compares
     * against a number by coercing BOTH sides to double, and a non-numeric string
     * coerces to its leading digits — so `code = 6069` is TRUE for every value
     * starting `6069`, i.e. a prefix oracle wearing an equality's clothes, and
     * `code = 0` matches every value that starts with a non-digit. Nothing is lost
     * by requiring quotes: `col = '12345'` compares exactly on a numeric column too,
     * because there MySQL converts the LITERAL to the column's type.
     */
    private const LITERAL = "''";

    /**
     * Marker left where a vouched-for term was erased. A control byte, so it cannot
     * occur in the SQL identifiers/keywords the context check reads around it — and
     * unlike the `1=1` this once used, it can never itself satisfy a shape (those
     * digits made `code = 'x' = other` pass, because `1` was a valid operand).
     *
     * Both this and PLACEHOLDER are only trustworthy because assertPredicate() refuses
     * C0 control characters in the input outright: a marker the caller can forge is not
     * a marker. See the rejection there for what a planted one would buy.
     */
    private const ERASED = "\x1f";

    /** Wraps a literal's index while redaction works on a template. Same reasoning as ERASED. */
    private const PLACEHOLDER = "\x1e";

    /**
     * Boolean connectors that may delimit a vetted term. `&&` / `||` are absent on
     * purpose: `||` is string concatenation under `sql_mode=PIPES_AS_CONCAT`, so its
     * meaning is environment-dependent — spell connectors out.
     */
    private const CONNECTORS = 'and|or|xor';

    /**
     * Cap on how many distinct values one call may test against masked columns
     * (`IN` items and equality terms counted together — an `OR` chain is just an
     * `IN` spelled out, so capping only one of them would be theatre).
     *
     * Its job is to blunt GROUP TESTING: with an unbounded `IN`, a caller bisects a
     * candidate set and finds a value from a domain of N in log2(N) calls — 15 calls
     * for a date of birth. Capped at K, locating it costs ~N/K calls instead, which
     * for any domain worth protecting is a visible burst in the audit trail rather
     * than a handful of innocuous-looking calls. Entropy is still the primary
     * defence; this only limits the damage of a column made filterable in error.
     */
    public const MAX_VALUES = 50;

    /**
     * Cap on the raw predicate's length in bytes.
     *
     * Not a performance limit — a safety one. The scanners here are regexes, and a
     * subject large enough to exhaust the PCRE JIT stack turns a scan into a non-answer;
     * before Pcre made that fail closed, ~16 KB of backslashes inside one closed literal
     * disabled the entire policy. MAX_VALUES bounds how many values a call may test,
     * which bounds any legitimate `IN` list, so 4 KB is far above anything an honest
     * diagnostic filter needs and far below where the engine gets into trouble.
     */
    public const MAX_LENGTH = 4096;

    public function __construct(
        private ColumnMasker $masker,
        private QueryGuard $queryGuard,
    ) {}

    /**
     * The CONFIG rules behind a set of masked columns — what the audit trail may name.
     *
     * Lives here because both tools already hold this guard, while only one of them holds a
     * ColumnMasker; routing through it keeps the two trails identical rather than nearly so,
     * which is where this pair has drifted before.
     *
     * @param  list<string>  $columns  tokens as they appeared in the caller's SQL
     * @return list<string>  patterns from the project config, caller data removed by construction
     */
    public function maskingRulesFor(array $columns, ?string $table): array
    {
        $rules = [];

        foreach ($columns as $column) {
            if (($rule = $this->masker->maskingRuleFor($column, $table)) !== null) {
                $rules[] = $rule;
            }
        }

        return array_values(array_unique($rules));
    }

    /**
     * THE entry point. Runs the full masked-column predicate policy in the one order
     * that is correct, so a caller cannot assemble the steps wrongly:
     *   1. collapse string literals (so no value can masquerade as an operator);
     *   2. refuse a predicate that is not a plain boolean expression — a set operation,
     *      an injected GROUP BY / ORDER BY / HAVING, or ANY subquery. Each is its own
     *      oracle (a subquery reaches another table, where masking resolves under the
     *      WRONG table), and all three live here rather than at the call site: a
     *      predicate this class vouches for has to be a predicate, not a smuggled clause,
     *      and `read_query` will reuse this method without inheriting a checklist;
     *   3. refuse any masked column the project did NOT mark filterable — the
     *      blanket rule that has applied since 0.3.3;
     *   4. for the filterable ones, require a vouched-for shape AND boolean context.
     *
     * Returns the filterable masked columns actually used (lower-cased, distinct) so
     * the caller can record them in the audit trail — with a credential-shaped
     * column, knowing WHO asked about it and WHEN is worth more than the refusal we
     * just declined to make.
     *
     * @return list<string>
     *
     * @throws QueryGuardException
     */
    public function assertPredicate(string $rawFragment, ?string $table): array
    {
        // Length is capped before any pattern touches the text. Every scanner below is a
        // regex, and a regex is a resource: a long enough subject makes the engine give up
        // rather than answer, and an engine that gave up used to read as "nothing matched"
        // (see Pcre). Two independent defences are cheaper than trusting either one, and
        // this is the one that cannot itself fail — a diagnostic filter is never this long.
        if (strlen($rawFragment) > self::MAX_LENGTH) {
            throw new QueryGuardException(
                'The condition is longer than '.self::MAX_LENGTH.' bytes and was refused. '
                .'Filter on fewer values, or split the query.'
            );
        }

        // Control characters are refused as a CLASS, before anything else looks at the
        // text. Two of them are load-bearing internally — the erasure sentinel and the
        // redaction placeholder — and a caller who can smuggle either one forges a
        // marker this class treats as its own: a planted placeholder makes the audit
        // redactor substitute the very literal it just removed, putting the masked value
        // back into `mcp_audit_log`, and an out-of-range index makes the recorded
        // predicate differ from the one that ran. Refusing only those two bytes would
        // repeat the mistake this guard was built to avoid (enumerating instances
        // instead of closing the class), and the next sentinel would reopen it. A SQL
        // predicate has no legitimate use for C0 controls anyway; tab/newline/CR stay
        // allowed because they are ordinary whitespace.
        self::assertNoControlCharacters($rawFragment);

        // Establish where the literals and quoted identifiers ARE before anything reads
        // shapes off them. Everything below — the collapsing, the erasure patterns, the
        // boolean-context check — is only meaningful once the fragment parses the same way
        // for us and for MySQL, and this is what refuses the fragments where it does not.
        //
        // Deliberately redundant: assertNoSubquery() below normalises through the same
        // scanner, so an ambiguous fragment would be refused there too. Stated plainly
        // because a mutation test proves it — the point of the call is that THIS method is
        // self-contained (read_query reuses it without inheriting a checklist) rather than
        // resting on a sibling check that happens to normalise, and on a fragment that
        // collapses to empty the sibling never runs at all.
        SqlQuoteScanner::assertUnambiguous($rawFragment);

        $fragment = self::collapseSingleQuotedLiterals($rawFragment);

        // A non-empty predicate that collapses to nothing is, by definition, a state in
        // which this guard checked nothing: every scan below reads $fragment, and all of
        // them pass trivially on an empty subject. Collapsing now fails closed on its own
        // (Pcre), so this is a second, independent net under the same hole — if some future
        // transformation loses the text another way, the policy still refuses instead of
        // waving the predicate through. Cheap, and it needs no knowledge of how it broke.
        if (trim($rawFragment) !== '' && trim($fragment) === '') {
            throw new QueryGuardException(
                'The condition could not be analysed and was refused.'
            );
        }

        if (trim($fragment) !== '') {
            // From the mask, not from $fragment, which keeps comments: `GROUP/**/BY` is GROUP BY.
            if (Pcre::matches('/\b(union|intersect|except|group\s+by|order\s+by|having)\b/i', SqlQuoteScanner::mask($rawFragment))) {
                throw new QueryGuardException(
                    'The condition may only be a boolean expression (no set operations, GROUP BY, '
                    .'ORDER BY or HAVING).'
                );
            }

            // A subquery reaches ANOTHER table, but masking here resolves under the table
            // this predicate belongs to — so a column masked per-table over there
            // (`customers.name` inside a predicate over `orders`) would slip the checks
            // below and the result becomes an oracle for it.
            $this->queryGuard->assertNoSubquery("SELECT 1 WHERE {$rawFragment}");
        }

        if (($refused = $this->masker->firstMaskedIdentifier($fragment, $table, allowFilterable: true)) !== null) {
            throw QueryGuardException::forMaskedColumns(
                "The condition may not reference the masked column [{$refused}].",
                // The RULE, not the token: see QueryGuardException::$maskedRules.
                [$this->masker->maskingRuleFor($refused, $table)],
                'not_filterable'
            );
        }

        return $this->assertSafeShapes($fragment, $table);
    }

    /**
     * Collapse single-quoted string literals to an empty literal, so the scanners read
     * operators and identifiers only. Idempotent.
     *
     * NOT a sanitizer, despite being public: it leaves back-ticks and comments untouched,
     * and it is not length-preserving (that is `QueryGuard`'s mask, which has to carry
     * offsets). What it IS: the shortest reading in which shape patterns can match a literal
     * as the two-byte token `''`.
     *
     * Where a literal begins and ends is decided by SqlQuoteScanner — the same authority the
     * rest of the package reads — rather than by a regex of its own. It used to use
     * `/'(?:[^'\\]|\\.)*'/`, which disagreed with the scanner about the DOUBLED quote:
     * `'a''b'` is one literal to the scanner and to MySQL, and two to that pattern. The
     * disagreement happened to fail closed (the residue tripped the boolean-context check,
     * so a code containing an apostrophe was simply unfilterable), but a docblock two methods
     * up asserted the two readings agreed — and an agreement that holds by luck is the exact
     * shape of defect this class keeps producing.
     *
     * Fails CLOSED: an engine failure used to cast to `''` and silently disable every check
     * downstream (see Pcre); ambiguous quoting is refused by the scanner.
     *
     * @throws QueryGuardException if the quoting is ambiguous or unterminated
     */
    public static function collapseSingleQuotedLiterals(string $sql): string
    {
        [$collapsed] = self::rewriteLiterals($sql, static fn (): string => "''");

        return $collapsed;
    }

    /**
     * Rewrite every string literal in $sql through $replace, and return the rewritten text
     * together with the literals in the order they were found.
     *
     * THE single reader of "where are the literals" for this class. Both callers used to
     * decide that for themselves and, three separate times, decided differently:
     * verification and redaction disagreed about back-ticks, then about a missing separator,
     * and most recently about the DOUBLED QUOTE — `'a''b'` is ONE literal to MySQL and to
     * the scanner, and was TWO to the regex redaction still used. That last one both
     * accepted a predicate the previous release refused AND wrote its value to the audit log
     * in the clear, because a shape that verified could no longer be located for cutting.
     *
     * Splitting the PATTERN into one builder (an earlier fix) was not enough, because the
     * drift was in the INPUT. This is the version that has no next spelling: there is one
     * scan, and both readings are derived from it.
     *
     * @param  callable(int, string): string  $replace  receives the literal's index and text
     * @return array{string, list<string>}
     *
     * @throws QueryGuardException
     */
    private static function rewriteLiterals(string $sql, callable $replace): array
    {
        $rewritten = '';
        $literals = [];
        $cursor = 0;

        foreach (SqlQuoteScanner::assertUnambiguous($sql) as [$offset, $length, $kind]) {
            if ($kind !== SqlQuoteScanner::LITERAL) {
                continue;
            }

            $literal = substr($sql, $offset, $length);
            $literals[] = $literal;
            $rewritten .= substr($sql, $cursor, $offset - $cursor).$replace(count($literals) - 1, $literal);
            $cursor = $offset + $length;
        }

        return [$rewritten.substr($sql, $cursor), $literals];
    }

    /**
     * Refuse C0 control characters (tab/newline/CR excepted — ordinary whitespace).
     *
     * Called at the top of assertPredicate() AND at the top of redactMaskedLiterals(),
     * which is public and can be reached with its own string. The requirement used to be
     * stated in a comment on the ERASED constant ("only trustworthy because assertPredicate
     * refuses C0") and enforced in one of the two places — a contract living between
     * methods rather than in them, which is the exact shape of the defect an earlier round
     * removed from CountRowsTool by giving this class a single entry point. `read_query`
     * is expected to reuse this path without inheriting a checklist.
     *
     * Note MAX_LENGTH is enforced by assertPredicate(), NOT here: redactMaskedLiterals()
     * takes its own string and is bounded only by whoever calls it. Pcre still fails
     * closed on a subject the engine cannot handle, so the outcome is a refusal either
     * way — but the bound is the caller's, and saying otherwise would be the kind of
     * docblock this class keeps getting bitten by.
     *
     * @throws QueryGuardException
     */
    private static function assertNoControlCharacters(string $fragment): void
    {
        if (Pcre::matches('/[\x00-\x08\x0b\x0c\x0e-\x1f]/', $fragment)) {
            throw new QueryGuardException(
                'The condition contains a control character and was refused.'
            );
        }
    }

    /**
     * The ONE reading of a predicate's text that shape matching is done against, used by
     * BOTH the verification and the redaction path.
     *
     * It is length-PRESERVING on purpose: every transformation maps one byte to one byte,
     * so an offset in the normalised text is the same offset in the text it came from.
     * That is what lets redaction locate a vetted term here and cut it out of the original,
     * instead of matching the original a second time with its own idea of the rules.
     *
     * The two readings drifting apart is a defect this class has now produced twice. The
     * first time, verification read back-ticks as spaces while redaction read them raw, so
     * `` `code` = 'secret' `` verified but was written to the audit log in the clear. The
     * fix split the PATTERN into one builder but left the two INPUTS different — and the
     * same hole reopened one character narrower: `` `code`IN('secret') ``, where the space
     * the verification path sees (from the back-tick) is what satisfies `\s+in`, while the
     * redaction path sees the back-tick consumed and no separator at all. Normalising once,
     * here, is the only version of this that does not have a next spelling.
     */
    private static function normalizeForShapes(string $fragment): string
    {
        // Back-ticks become spaces, so a quoted identifier reads as the bare one the shapes
        // expect — the same neutralisation SqlQuoteScanner::mask() performs, and safe for
        // the same reason: assertPredicate() has already refused any back-tick that does not
        // wrap a plain identifier, so nothing inside one can survive as SQL structure. Every
        // whitespace byte becomes a plain space so a newline between tokens cannot hide an
        // operator. `\s` not `\s+` — collapsing runs would change the length.
        return strtolower(Pcre::replace('/\s/', ' ', str_replace('`', ' ', $fragment)));
    }

    /**
     * @return list<string>
     *
     * @throws QueryGuardException
     */
    private function assertSafeShapes(string $fragment, ?string $table): array
    {
        $columns = array_values(array_unique(array_map(
            'strtolower',
            array_filter(
                $this->masker->maskedIdentifiers($fragment, $table),
                fn (string $column): bool => $this->masker->isFilterable($column, $table)
            )
        )));

        if ($columns === []) {
            return [];
        }

        // A comment can sit between a column and its operator (`code/**/LIKE''`), so
        // reasoning about shapes would first have to reason about comment stripping.
        // Refuse the marker instead: the diagnostic case never needs it, and the
        // assembled statement is separately comment-checked by QueryGuard.
        if (Pcre::matches('/\/\*|--|#/', $fragment)) {
            throw QueryGuardException::forMaskedColumns(
                'A condition on the masked column ['.$columns[0].'] may not contain SQL comments.',
                [$this->masker->maskingRuleFor($columns[0], $table)],
                'comment_in_predicate'
            );
        }

        // The AND of a BETWEEN is no connector: `'m' BETWEEN 'a' AND code = 'x'` compares the RANGE
        // `'a' … code` and then its result with 'x', so a term that looks vouched for would search
        // for the value. Refused as a word, wherever it stands, instead of pairing the ANDs.
        // Literals are already collapsed here, so only the word itself can match.
        if (Pcre::matches('/\bbetween\b/i', $fragment)) {
            throw QueryGuardException::forMaskedColumns(
                'A condition on the masked column ['.$columns[0].'] may not contain BETWEEN, also not on another column. '
                .'Write `>=` and `<=` for the other column.',
                [$this->masker->maskingRuleFor($columns[0], $table)],
                'shape'
            );
        }

        // Scratch copy for shape matching only — never executed. Same normalisation the
        // redaction path uses, from the same method, so the two cannot read the text
        // differently.
        $scratch = self::normalizeForShapes($fragment);

        $values = 0;

        foreach ($columns as $column) {
            $scratch = $this->eraseSafeTerms($scratch, $column, $values);
        }

        foreach ($columns as $column) {
            // Also as a piece of a longer name (`x$code`), which the masker reports as `code`.
            if (Pcre::matches('/'.self::wholeName($column).'|\b'.preg_quote($column, '/').'\b/', $scratch)) {
                throw QueryGuardException::forMaskedColumns(
                    "The masked column [{$column}] may only be compared for equality against a "
                    ."literal value you already hold — `{$column} = 'value'`, `{$column} IN ('a','b')` "
                    ."or `{$column} IS [NOT] NULL`. Ranges, LIKE/REGEXP, arithmetic, casts like "
                    .'BINARY, functions and comparisons to another column are refused (they would '
                    .'let the value be searched for rather than confirmed). Quote the value — a '
                    .'bare number would compare numerically and match on a prefix.',
                    [$this->masker->maskingRuleFor($column, $table)],
                    'shape'
                );
            }
        }

        $this->assertBooleanContext($scratch, $columns, $table);

        if ($values > self::MAX_VALUES) {
            throw new QueryGuardException(
                'A single call may test at most '.self::MAX_VALUES.' values against masked columns '
                ."(got {$values}). Split the query."
            );
        }

        return $columns;
    }

    /**
     * Require every erased term to sit in boolean context. This is the check that makes
     * term-level verification trustworthy: a vouched-for equality still means what we
     * verified ONLY if nothing binds to the masked value alongside it. An operator on
     * either side (`… >> 4`, `379 = …`), an adjacent literal (`= 'a' 'b' =` — MySQL
     * concatenates them), or another term abutting this one all change the comparison
     * MySQL performs, so each is refused even though the term itself matched.
     *
     * A PARENTHESIS is an allowed delimiter, and deliberately so — not an exception to
     * the rule but a consequence of it. `(code = 'a') >> 4` is accepted because the
     * parenthesis forces MySQL to evaluate the comparison FIRST: whatever wraps it then
     * operates on the resulting boolean, never on the masked value, so it learns the same
     * single bit the bare equality already discloses. The invariant is therefore "nothing
     * binds to the masked VALUE", not "nothing appears nearby".
     *
     * @param  list<string>  $columns  named in the error, since which one offends is not
     *                                 recoverable once its term has been erased
     */
    private function assertBooleanContext(string $scratch, array $columns, ?string $table): void
    {
        $offset = 0;

        while (($position = strpos($scratch, self::ERASED, $offset)) !== false) {
            $left = substr($scratch, 0, $position);
            $right = substr($scratch, $position + strlen(self::ERASED));

            $leftOk = Pcre::matches('/(?:^|\(|(?<![a-z0-9_$])(?:'.self::CONNECTORS.'|not))\s*$/', $left);
            $rightOk = Pcre::matches('/^\s*(?:$|\)|(?:'.self::CONNECTORS.')(?![a-z0-9_$]))/', $right);

            if (! $leftOk || ! $rightOk) {
                throw QueryGuardException::forMaskedColumns(
                    'A condition on a masked column ['.implode(', ', $columns).'] must stand on its '
                    .'own, joined only by AND / OR / XOR / NOT or parentheses. Something else binds to '
                    .'it — an operator, a cast or a second comparison — which changes what is being '
                    .'compared (e.g. `379 = code >> 4` is a bisection, not an equality). Parenthesise '
                    .'the comparison if you need to combine its result with something else.',
                    array_map(fn (string $c): ?string => $this->masker->maskingRuleFor($c, $table), $columns),
                    'boolean_context'
                );
            }

            $offset = $position + strlen(self::ERASED);
        }
    }

    /**
     * The three vouched-for shapes for one column, parameterised by how a literal is
     * spelled. ONE definition, two readers: the guard matches them against collapsed
     * literals to verify, the audit redactor matches them against real literals to strip
     * values. A second copy would let the two disagree about what a vetted term is.
     *
     * A table qualifier is part of the REFERENCE, so it is matched with the column —
     * otherwise `gift_card_items.code = 'x'` would leave a dangling `items.` that the
     * boolean-context check reads (correctly, on what it sees) as something binding to
     * the term. count_rows resolves one table, so a qualifier can only name it; anything
     * else is a MySQL error, not a bypass.
     *
     * `\s*=` immediately against the identifier is what keeps every other operator out:
     * `!=`, `<>`, `<=>`, `>=`, `<=`, `>`, `<` all put a non-`=` character in that
     * position, so they never match and their residue trips the erasure check. What
     * these patterns canNOT see is what binds OUTSIDE the term — assertBooleanContext().
     *
     * @return array{null: string, in: string, eq: string}
     */
    private static function shapes(string $column, string $literal): array
    {
        // No back-ticks appear here: BOTH readers run normalizeForShapes() first, which
        // turns them into spaces. Tolerating them in the pattern instead is what let the
        // two paths disagree — the pattern then has to encode "a back-tick also separates
        // tokens" at every position where a separator is required, and the one place that
        // was missed (`\s+in`) leaked a plaintext credential into the audit log. Word
        // boundaries are look-arounds so a qualifier can be matched with the column.
        $c = '(?:[a-z0-9_$]+\s*\.\s*)?'.self::wholeName($column);

        return [
            // Tests presence, not a value — so it consumes no guess and hides no literal.
            'null' => '/'.$c.'\s+is\s+(?:not\s+)?null\b/i',
            // A set of full-value equalities; each item is one guess.
            'in' => '/'.$c.'\s+in\s*\(\s*('.$literal.'(?:\s*,\s*'.$literal.')*)\s*\)/i',
            'eq' => '/'.$c.'\s*=\s*'.$literal.'|'.$literal.'\s*=\s*'.$c.'/i',
        ];
    }

    /**
     * The column as a whole name. Look-arounds over the characters of a name, not `\b`: `$`
     * belongs to a name but is no word character, so `\b` never matches after `code$` and would
     * find `code` inside `x$code`, which is another column.
     */
    private static function wholeName(string $column): string
    {
        return '(?<![a-z0-9_$])'.preg_quote($column, '/').'(?![a-z0-9_$])';
    }

    /**
     * Erase every vouched-for term for $column from the scratch fragment, adding the
     * number of literal values each consumed to $values.
     */
    private function eraseSafeTerms(string $scratch, string $column, int &$values): string
    {
        $shapes = self::shapes($column, self::LITERAL);

        $scratch = Pcre::replace($shapes['null'], self::ERASED, $scratch);

        $scratch = Pcre::replaceCallback(
            $shapes['in'],
            function (array $m) use (&$values): string {
                $values += count(explode(',', $m[1]));

                return self::ERASED;
            },
            $scratch
        );

        return Pcre::replaceCallback(
            $shapes['eq'],
            function () use (&$values): string {
                $values++;

                return self::ERASED;
            },
            $scratch
        );
    }

    /**
     * Replace the VALUES compared against masked columns with a placeholder, keeping the
     * column and the kind of test. For the audit trail: the trail exists to answer "who
     * asked about which column, and when", and it answers that from `masked_predicate`
     * and this — but a filterable column is credential-shaped, and writing its plaintext
     * into a persistent table would make the audit log itself a new place the secret
     * lives. Losing "which value" costs detection of value-sweeping, which the CALL COUNT
     * on a column already signals.
     *
     * Only the vetted shapes are rewritten, so a literal belonging to an ordinary column
     * (`status = 'paid'`) is preserved and the trail stays useful.
     *
     * @param  list<string>  $columns  the filterable masked columns assertPredicate() reported
     */
    public function redactMaskedLiterals(string $rawFragment, array $columns): string
    {
        if ($columns === []) {
            return $rawFragment;
        }

        // The placeholder below is only a trustworthy marker while the caller cannot spell
        // it. assertPredicate() guarantees that for the package's own call path; this makes
        // the method safe on its own terms rather than by convention — as does re-establishing
        // the quoting, since a fragment whose literals re-pair would have this method cut the
        // wrong spans and write the very value it is here to remove.
        self::assertNoControlCharacters($rawFragment);
        SqlQuoteScanner::assertUnambiguous($rawFragment);

        // ONE left-to-right pass decides where every literal begins and ends, the way any
        // correct scanner must — and it is the SAME pass verification used, not a second
        // one that happens to agree. Matching literals again with a regex does not work:
        // a masked column's name spelled INSIDE an ordinary literal re-pairs the quotes and
        // the match straddles the boundary (`note = 'x code = ' AND code = 'SECRET'` →
        // `note = 'x code = [redacted]SECRET'`), and a DOUBLED quote splits one literal
        // into two, so a shape that verified could not be located to cut and its value went
        // to the audit log verbatim. Placeholders make the boundaries a fact.
        [$template, $literals] = self::rewriteLiterals(
            $rawFragment,
            static fn (int $index): string => self::PLACEHOLDER.$index.self::PLACEHOLDER
        );

        // Terms are LOCATED in the normalised reading and CUT from the template by offset.
        // Both steps matter. Locating here is what makes redaction see exactly what
        // verification vouched for — the previous cut matched the raw text with the same
        // patterns but a different input, and the one spelling where that mattered
        // (`` `code`IN('secret') ``) wrote the credential to the audit log. Cutting from
        // the template, not from the normalised copy, is what keeps the trail faithful:
        // the operator reads back their own spelling, minus the values.
        $normalized = self::normalizeForShapes($template);

        /** @var list<array{int, int, string}> $cuts */
        $cuts = [];

        foreach ($columns as $column) {
            $shapes = self::shapes($column, self::PLACEHOLDER.'\d+'.self::PLACEHOLDER);

            foreach ([
                'in' => $column.' IN ([redacted])',
                'eq' => $column.' = [redacted]',
            ] as $shape => $replacement) {
                preg_match_all($shapes[$shape], $normalized, $matches, PREG_OFFSET_CAPTURE);
                Pcre::assertNoError();

                foreach ($matches[0] as [$text, $offset]) {
                    $length = strlen($text);
                    $absorbedLeft = false;
                    $absorbedRight = false;

                    // A back-tick reads as a SPACE in the normalised copy, so a quoted
                    // identifier's quotes sit just outside the match even though the
                    // identifier itself is inside it. Absorb them, or the trail keeps a
                    // dangling `` ` `` where the term stood and reads as corrupted.
                    while ($offset > 0 && $template[$offset - 1] === '`') {
                        $offset--;
                        $length++;
                        $absorbedLeft = true;
                    }

                    while (($template[$offset + $length] ?? '') === '`') {
                        $length++;
                        $absorbedRight = true;
                    }

                    // An absorbed back-tick was also the only SEPARATOR when the caller
                    // wrote no space — `…'S1'AND`pin_code`='S2'` would otherwise be recorded
                    // as `…ANDpin_code = [redacted]`, where `AND` and the column have fused
                    // into one token and the trail no longer parses as SQL. Put the
                    // separator back, since that is what the back-tick was doing.
                    $cuts[] = [
                        $offset,
                        $length,
                        ($absorbedLeft ? ' ' : '').$replacement.($absorbedRight ? ' ' : ''),
                    ];
                }
            }
        }

        // Right to left, so each cut's offset is still valid when it is applied. Overlaps
        // cannot arise from the shapes as written, but a cut landing inside one already
        // applied is skipped rather than trusted — an offset that no longer means what it
        // meant is exactly the kind of state this method must not paper over.
        usort($cuts, fn (array $a, array $b): int => $b[0] <=> $a[0]);

        $redactedFrom = strlen($template);

        /** @var list<string> $secrets values a vetted term compared a masked column against */
        $secrets = [];

        foreach ($cuts as [$offset, $length, $replacement]) {
            if ($offset + $length > $redactedFrom) {
                continue;
            }

            // Remember WHICH values this term consumed before the term disappears.
            if (preg_match_all(
                '/'.self::PLACEHOLDER.'(\d+)'.self::PLACEHOLDER.'/',
                substr($template, $offset, $length),
                $used
            ) > 0) {
                foreach ($used[1] as $index) {
                    $secrets[] = $literals[(int) $index] ?? '';
                }
            }

            Pcre::assertNoError();

            $template = substr_replace($template, $replacement, $offset, $length);
            $redactedFrom = $offset;
        }

        // Restore what was not redacted — EXCEPT a literal that CONTAINS a value the vetted
        // term compared a masked column against. `voucher_code = 'S' AND note = 'S'`
        // otherwise wrote the secret to the audit table under an ordinary column, defeating
        // the whole point by adding one `AND`. Matching on the value's TEXT is deliberate:
        // it needs no notion of which column the copy sits on.
        //
        // CONTAINS, case-insensitively, not equals: an audit found that an exact match is
        // routed around by the most natural diagnostic spelling there is —
        // `WHERE code = 'ABC' OR note LIKE '%ABC%'` — and by a trailing space or different
        // case, which MySQL's default collation would match anyway. The docblock here used
        // to claim that "a spelling nobody anticipated cannot route around it"; wrapping the
        // value in two per-cent signs did. Over-redaction is the failure direction this can
        // afford: a short value redacts unrelated literals, which is visible in the trail
        // rather than silent.
        //
        // Trimmed because absorbing a leading back-tick can put a separator space at the
        // very start, where it separates nothing.
        $bodies = array_values(array_filter(array_map(
            static fn (string $secret): string => self::literalBody($secret),
            $secrets
        ), static fn (string $body): bool => $body !== ''));

        return trim(Pcre::replaceCallback(
            '/'.self::PLACEHOLDER.'(\d+)'.self::PLACEHOLDER.'/',
            function (array $m) use ($literals, $bodies): string {
                $literal = $literals[(int) $m[1]] ?? '';
                $body = self::literalBody($literal);

                foreach ($bodies as $secret) {
                    if (stripos($body, $secret) !== false) {
                        return '[redacted]';
                    }
                }

                return $literal;
            },
            $template
        ));
    }

    /**
     * The text INSIDE a quoted literal. Comparisons are made on this, not on the literal as
     * written, so `'%ABC%'` and `'ABC'` are recognised as carrying the same value.
     */
    private static function literalBody(string $literal): string
    {
        return strlen($literal) >= 2 ? substr($literal, 1, -1) : $literal;
    }
}
