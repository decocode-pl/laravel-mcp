<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Security;

/**
 * Layer B of the read restriction: always-on, deny-by-default column masking.
 * A column whose name matches a pattern is masked regardless of which tool or
 * query surfaced it. `allowlist` un-masks specific columns; `partial` applies a
 * recognisable-but-not-readable masker (email / last4).
 *
 * TABLE-QUALIFIED masking (0.3.0): the same column name can be PII in one table
 * and a harmless label in another (`customers.name` vs `tracks.name`). When a
 * caller knows the source table it passes it in, and two extra layers apply on
 * top of the name-based ones:
 *   - `table_patterns`  — mask `column` only within matching `table`s.
 *   - `table_allowlist` — un-mask `column` only within matching `table`s (the
 *     most specific rule, so it can expose a globally-masked column — e.g. a FK
 *     — in one table without exposing it everywhere).
 * Both keys and column entries are glob patterns (PatternMatcher). Decision
 * precedence, most specific first: table_allowlist → table_patterns →
 * global allowlist → global patterns → visible. When no table context is known
 * (`$table === null`, e.g. a multi-table JOIN result or a nested JSON key) only
 * the global name-based layers run — behaviour is exactly as before 0.3.0.
 *
 * Aliasing (`SELECT password AS x`) evades name-based masking; the raw
 * `read_query` tool closes that gap by REJECTING projection aliases before a
 * query runs (see QueryGuard::guardProjection). Curated domain tools are
 * unaffected — they control their own projection.
 *
 * PR-001: nested PII inside JSON/serialized columns is handled by JsonScrubber,
 * wired into maskRow() below when `scrubJson` is on. Nested keys carry no table
 * context, so they always use the name-based decision.
 *
 * FILTERABILITY vs VISIBILITY (0.3.4): masking a value used to also remove the
 * column from every predicate — the oracle guards refuse any masked column in a
 * WHERE, because filtering on a secret turns a row count into an existence oracle.
 * That conflates two different questions: "may the caller SEE this value" and "may
 * the caller ASK about a value it already holds" (a voucher code quoted in a
 * customer ticket, an order id from an e-mail). `filterable` splits them: a listed
 * column stays fully masked in output, but may appear in a narrowly-shaped
 * equality predicate (see MaskedPredicateGuard). It is deny-by-default and
 * table-qualified on purpose — filterability is safe only where the value space is
 * too large to WALK (≳2^40: a 10+ character code, a UUID, a hash). The per-call
 * value cap does not bound a caller's total guesses, so anything sequential or
 * ≤10^8 (an order or invoice number, a short reference) is enumerable in days, and
 * low-entropy PII (a date of birth, a postcode, an e-mail from a known list) is a
 * membership oracle in a single call. Only the project's own config can make that
 * call per column; `config/mcp.php` carries the numbers.
 */
class ColumnMasker
{
    /**
     * Hex characters kept from the fingerprint HMAC. 12 hex = 48 bits: two
     * distinct values colliding inside one table is ~1e-4 at 300k distinct rows,
     * so "same fingerprint" reads as "same value" in practice. Length does not
     * affect confidentiality (the key is secret either way), only collisions.
     */
    private const FINGERPRINT_LENGTH = 12;

    private ?JsonScrubber $scrubber = null;

    /** Memoized purpose-bound HMAC key; false = derived and found unusable. */
    private string|false|null $fingerprintKey = null;

    /**
     * @param  list<string>  $patterns
     * @param  list<string>  $allowlist
     * @param  array<string,string>  $partial
     * @param  array<string,list<string>>  $tablePatterns  table-pattern => list of column-patterns to mask
     * @param  array<string,list<string>>  $tableAllowlist  table-pattern => list of column-patterns to un-mask
     * @param  array<string,list<string>>  $filterable  table-pattern => list of column-patterns that stay masked but may be filtered on
     */
    public function __construct(
        private array $patterns,
        private array $allowlist,
        private array $partial,
        private string $placeholder,
        private bool $scrubJson = false,
        private array $tablePatterns = [],
        private array $tableAllowlist = [],
        private array $filterable = [],
    ) {}

    public static function fromConfig(): self
    {
        $masking = (array) config('mcp.masking', []);

        return new self(
            (array) ($masking['patterns'] ?? []),
            array_map('strtolower', (array) ($masking['allowlist'] ?? [])),
            array_change_key_case((array) ($masking['partial'] ?? []), CASE_LOWER),
            (string) ($masking['placeholder'] ?? '[masked]'),
            (bool) ($masking['scrub_json'] ?? true),
            // Not case-folded here (unlike patterns/allowlist/partial) because
            // matchesTableRules() lower-cases both the table and column at match
            // time — the maps are nested, so a single array_change_key_case would
            // only touch the table keys anyway.
            (array) ($masking['table_patterns'] ?? []),
            (array) ($masking['table_allowlist'] ?? []),
            (array) ($masking['filterable'] ?? []),
        );
    }

    public function placeholder(): string
    {
        return $this->placeholder;
    }

    public function shouldMask(string $column, ?string $table = null): bool
    {
        $column = strtolower($column);
        $table = $table !== null ? strtolower($table) : null;

        // Table-scoped rules are the most specific: when the source table is
        // known, an explicit per-table decision wins over the global layers.
        if ($table !== null) {
            // A per-table un-mask can expose a globally-masked column in one table.
            if ($this->matchedTableRule($this->tableAllowlist, $table, $column) !== null) {
                return false;
            }

            // A per-table pattern masks a column the global patterns miss
            // (a bare `name` in a person table, `old`/`new` in a revisions table).
            if ($this->matchedTableRule($this->tablePatterns, $table, $column) !== null) {
                return true;
            }
        }

        if (in_array($column, $this->allowlist, true)) {
            return false;
        }

        foreach ($this->patterns as $pattern) {
            if (PatternMatcher::matches(strtolower((string) $pattern), $column)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The CONFIGURED rule that made this column masked — a pattern from the project's
     * config, never the caller's own text.
     *
     * Exists because `maskedIdentifiers()` returns tokens lifted out of the caller's SQL,
     * and anything matching a glob counts: `masking.patterns` ships `*voucher_code*`, so
     * `a1b2c3d4e5voucher_code` matches and IS the value the guard was protecting. Naming
     * that token anywhere durable — an audit row, a refusal message — writes the value out
     * the side, past every redaction applied to the statement itself. Naming the RULE says
     * the same useful thing ("a voucher-code column was referenced") and cannot carry data,
     * because the rule came from the deployment's config file.
     *
     * Returns null when nothing matches, which for a column already known to be masked
     * means the decision came from a table-scoped rule this method could not attribute —
     * callers treat null as "do not name it".
     */
    public function maskingRuleFor(string $column, ?string $table = null): ?string
    {
        $column = strtolower($column);
        $table = $table !== null ? strtolower($table) : null;

        // Same precedence as shouldMask(), INCLUDING its two un-masking exits. Skipping them
        // would make this a second reader of the same precedence that disagreed with the
        // first — the drift this package produces serially. Today every caller passes a
        // column already known to be masked, so the disagreement is invisible; the method is
        // public with a defaulted `$table`, so "today" is not an argument.
        if ($table !== null && $this->matchedTableRule($this->tableAllowlist, $table, $column) !== null) {
            return null;
        }

        // Per-table rules are the more specific answer when there is one.
        if ($table !== null && ($rule = $this->matchedTableRule($this->tablePatterns, $table, $column)) !== null) {
            return $rule;
        }

        if (in_array($column, $this->allowlist, true)) {
            return null;
        }

        foreach ($this->patterns as $pattern) {
            if (PatternMatcher::matches(strtolower((string) $pattern), $column)) {
                return (string) $pattern;
            }
        }

        return null;
    }

    /**
     * True when a MASKED column may still be referenced in a predicate — an
     * explicit, per-project risk acceptance (see the class docblock). Deny-by-default:
     * nothing is filterable unless `masking.filterable` lists it.
     *
     * Requires table context. With `$table === null` the answer is always false: the
     * rules are table-qualified, and guessing which table an identifier belongs to
     * would be the wrong direction to guess in. Every tool that consults this
     * resolves a single source table first (count_rows owns its table; read_query
     * refuses a multi-table FROM), so this costs no real capability.
     *
     * Note this is only meaningful for columns that ARE masked — an un-masked column
     * is filterable anyway, and no oracle guard looks at it.
     */
    public function isFilterable(string $column, ?string $table = null): bool
    {
        if ($table === null) {
            return false;
        }

        return $this->matchedTableRule(
            $this->explicitlyTabledFilterableRules(),
            strtolower($table),
            strtolower($column)
        ) !== null;
    }

    /**
     * The `filterable` rules whose TABLE key names a table outright. A wildcard key
     * (`'*'`, `orders*`) is dropped rather than honoured: it would grant predicate
     * access to a credential-shaped column across every table in the schema —
     * including ones nobody reviewed — which is the one misconfiguration here with
     * catastrophic reach, and it has no legitimate use (filterability is a judgement
     * about ONE column's entropy in ONE table). Column-side globs stay allowed.
     * `mcp:masking:audit` reports ignored keys so the drop is never silent.
     *
     * @return array<string,list<string>>
     */
    private function explicitlyTabledFilterableRules(): array
    {
        return array_filter(
            $this->filterable,
            fn (string $tablePattern): bool => ! str_contains($tablePattern, '*'),
            ARRAY_FILTER_USE_KEY
        );
    }

    /**
     * Table keys in `masking.filterable` that were ignored for being wildcards, so a
     * reviewer (and `mcp:masking:audit`) can see that a rule is not in force.
     *
     * @return list<string>
     */
    public function ignoredFilterableTableKeys(): array
    {
        return self::wildcardKeys($this->filterable);
    }

    /**
     * The raw `masking.filterable` map, so `mcp:masking:audit` can check each rule
     * against the real schema and report the ones that match nothing. A rule that fires
     * on no column is indistinguishable from "not configured" at runtime — both just
     * refuse — and a typo in a table or column name is exactly that.
     *
     * @return array<string,list<string>>
     */
    public function filterableRules(): array
    {
        return $this->filterable;
    }

    /**
     * Wildcard table keys in `masking.table_allowlist`. Unlike `filterable`, these ARE
     * honoured — the map predates it and projects rely on globbing — but a wildcard here
     * UN-MASKS a column across every matching table and view, which is the widest reach
     * anything in this config has. Dropping them would break existing deployments, so
     * `mcp:masking:audit` surfaces them loudly instead of the package deciding silently.
     *
     * @return list<string>
     */
    public function wildcardTableAllowlistKeys(): array
    {
        return self::wildcardKeys($this->tableAllowlist);
    }

    /**
     * @param  array<string,list<string>>  $rules
     * @return list<string>
     */
    private static function wildcardKeys(array $rules): array
    {
        return array_values(array_filter(
            array_map('strval', array_keys($rules)),
            fn (string $tablePattern): bool => str_contains($tablePattern, '*')
        ));
    }

    /**
     * The partial masker configured for a column (`email` / `last4` / `fingerprint`),
     * or null when the column is fully redacted. Exposed so `mcp:masking:audit` can
     * report softened columns: a partial masker is the other deliberate relaxation in
     * 0.3.4, and `fingerprint` in particular leaks equivalence classes, so it belongs
     * in the same review as `filterable`.
     */
    public function partialMasker(string $column): ?string
    {
        return $this->partial[strtolower($column)] ?? null;
    }

    /**
     * The first identifier in a raw SQL fragment that names a masked column, or
     * null if none do. Backs the filter/sort oracle guards: filtering or ordering
     * on a masked column (`WHERE api_token LIKE 'ab%'`, `ORDER BY pesel`) turns the
     * result into an existence oracle for that value, extractable bit-by-bit even
     * though the column is redacted in the projection.
     *
     * Scans bare word tokens; the caller must pass a fragment with string literals
     * already stripped (so a value like `WHERE note = 'pesel'` is not mistaken for
     * the column). `$table` carries the source table so per-table masking
     * (customers.name) is honoured — pass the same table used for maskRow().
     *
     * `$allowFilterable` (0.3.4) skips columns the project marked `filterable`, so
     * the caller can vet them separately with MaskedPredicateGuard instead of
     * refusing them outright. It defaults to FALSE so every existing caller keeps
     * the strict, blanket refusal by construction — opting in is a deliberate act
     * per tool, and a tool that has not been taught to shape-check its predicate
     * cannot accidentally inherit the relaxation.
     */
    public function firstMaskedIdentifier(string $fragment, ?string $table = null, bool $allowFilterable = false): ?string
    {
        foreach ($this->maskedIdentifiers($fragment, $table) as $identifier) {
            if ($allowFilterable && $this->isFilterable($identifier, $table)) {
                continue;
            }

            return $identifier;
        }

        return null;
    }

    /**
     * Every distinct identifier in the fragment that names a masked column, in the
     * order encountered: whole names first, then the pieces of names with `$`.
     * Shared by firstMaskedIdentifier() and MaskedPredicateGuard (which needs the
     * full set to vet each reference's shape) — same tokenizer, so the two can never
     * disagree on what counts as a reference.
     *
     * @return list<string>
     */
    public function maskedIdentifiers(string $fragment, ?string $table = null): array
    {
        if (trim($fragment) === '') {
            return [];
        }

        // Token = any run of identifier chars, INCLUDING a leading digit: a back-ticked
        // column may legally start with one (`` `2fa_secret` ``), and dropping the digit
        // would miss an exact-match masking pattern. Bare numbers are scanned too but
        // never match a column name, so they are harmless noise.
        //
        // Whole names first: `$` belongs to a name, and `pay$code` read as `pay` and `code`
        // matches no rule for `pay$code`. Then the pieces the scan has always read, so that
        // `x$email` is still refused by a rule for `email`: this guard may take too much, not
        // too little.
        $identifiers = [];

        foreach (['/[a-z0-9_$]+/i', '/[a-z0-9_]+/i'] as $names) {
            preg_match_all($names, $fragment, $matches);

            // `preg_match_all` reports an engine failure as `false`, which is indistinguishable
            // from "no identifiers" once the result array is read — and no identifiers means no
            // masked column, i.e. the answer that lets the predicate through. This is the scan
            // the whole masking policy rests on, so it refuses instead of guessing.
            Pcre::assertNoError();

            $identifiers = [...$identifiers, ...$matches[0]];
        }

        $masked = [];

        foreach (array_unique($identifiers) as $identifier) {
            if ($this->shouldMask($identifier, $table)) {
                $masked[] = $identifier;
            }
        }

        return $masked;
    }

    public function maskValue(string $column, mixed $value, ?string $table = null): mixed
    {
        if ($value === null || ! $this->shouldMask($column, $table)) {
            return $value;
        }

        return match ($this->partial[strtolower($column)] ?? null) {
            'email' => $this->maskEmail((string) $value),
            'last4' => $this->maskLast4((string) $value),
            'fingerprint' => $this->maskFingerprint((string) $value),
            default => $this->placeholder,
        };
    }

    /**
     * @param  array<string,mixed>  $row
     * @return array<string,mixed>
     */
    public function maskRow(array $row, ?string $table = null): array
    {
        foreach ($row as $column => $value) {
            $name = (string) $column;

            // A column masked by name is redacted wholesale — no need to peek inside.
            if ($this->shouldMask($name, $table)) {
                $row[$column] = $this->maskValue($name, $value, $table);

                continue;
            }

            // Otherwise, if the value is a structured payload (JSON or PHP-serialized),
            // scrub nested PII keys (PR-001). Nested keys have no table context.
            $row[$column] = $this->scrubJson && is_string($value)
                ? $this->scrubber()->scrubString($value)
                : $value;
        }

        return $row;
    }

    /**
     * True when any table-pattern in $rules matches $table AND one of its
     * column-patterns matches $column. Both sides are glob patterns; a table key
     * of `*` therefore applies its columns to every table.
     *
     * @param  array<string,list<string>>  $rules
     */
    private function matchedTableRule(array $rules, string $table, string $column): ?string
    {
        foreach ($rules as $tablePattern => $columnPatterns) {
            if (! PatternMatcher::matches(strtolower((string) $tablePattern), $table)) {
                continue;
            }

            foreach ((array) $columnPatterns as $columnPattern) {
                if (PatternMatcher::matches(strtolower((string) $columnPattern), $column)) {
                    // Returns WHICH rule matched, not merely that one did. The callers that
                    // only need a yes/no compare against null; `maskingRuleFor()` needs the
                    // name. It used to walk this map a second time to get it, which made two
                    // readers of one precedence — the drift this class keeps paying for.
                    return "{$tablePattern}.{$columnPattern}";
                }
            }
        }

        return null;
    }

    private function scrubber(): JsonScrubber
    {
        return $this->scrubber ??= new JsonScrubber($this);
    }

    private function maskEmail(string $email): string
    {
        if (! str_contains($email, '@')) {
            return $this->placeholder;
        }

        [$local, $domain] = explode('@', $email, 2);
        $first = $local === '' ? '' : $local[0];

        return $first.'***@'.$domain;
    }

    private function maskLast4(string $value): string
    {
        $digits = preg_replace('/\D/', '', $value) ?? '';

        return strlen($digits) >= 4 ? '****'.substr($digits, -4) : $this->placeholder;
    }

    /**
     * Keyed, truncated HMAC of the value — a stable pseudonym, not a redaction
     * (0.3.4). It answers the question a flat `[masked]` destroys: "are these two
     * rows the same value?" Two vouchers sharing a code, an order id repeated across
     * invoices, a duplicated external reference — all visible as an equal
     * fingerprint, while the value itself never leaves the server. That closes the
     * common diagnostic case without relaxing any predicate guard.
     *
     * The key is derived from APP_KEY under a purpose-bound label, so a fingerprint
     * cannot be correlated with any other use of APP_KEY, and never matches across
     * deployments (each app has its own key). Because the key is secret, a caller
     * holding a candidate value still cannot confirm it — unlike an unsalted hash,
     * which would be trivially brute-forced for a low-entropy column.
     *
     * FAIL-CLOSED: with no usable APP_KEY there is no secret to key on, an unkeyed
     * digest would be offline-guessable, so this degrades to the full placeholder
     * rather than emitting a weak fingerprint.
     *
     * Residual, accepted, and the reason this is opt-in per exact column name: a
     * fingerprint still reveals the EQUIVALENCE CLASSES of a column. For a voucher
     * code that is the whole point; for `email` or `date_of_birth` it links rows
     * belonging to the same person, so do not enable it there.
     *
     * PRECONDITION, also on the project: do NOT fingerprint a column whose values
     * appear UN-MASKED anywhere else in the exposed schema (a copy under a different
     * column name, a table outside `table_patterns`, a view). The message is the bare
     * value — deliberately, so equal values link across columns and tables, which is
     * what makes duplicate-hunting work — but that also means one visible plaintext
     * occurrence lets a caller build a value→fingerprint dictionary and lift the mask
     * without ever learning the key. `mcp:masking:audit` reports which columns are
     * fingerprinted so this stays reviewable.
     */
    private function maskFingerprint(string $value): string
    {
        $key = $this->fingerprintKey();

        if ($key === false) {
            return $this->placeholder;
        }

        return '[fp:'.substr(hash_hmac('sha256', $value, $key), 0, self::FINGERPRINT_LENGTH).']';
    }

    /**
     * Purpose-bound HMAC key derived from APP_KEY, or false when there is nothing
     * strong enough to key on.
     *
     * The strength floor matters: a 48-bit fingerprint is only unguessable while the
     * KEY is. With a short or placeholder APP_KEY an attacker can brute-force the key
     * itself and then dictionary-attack a low-entropy column offline, so "non-empty"
     * is not a sufficient test — require at least 16 bytes of actual key material,
     * decoding Laravel's `base64:` form first so the check measures the real key and
     * not its encoding.
     */
    private function fingerprintKey(): string|false
    {
        if ($this->fingerprintKey !== null) {
            return $this->fingerprintKey;
        }

        $appKey = (string) config('app.key', '');

        if (str_starts_with($appKey, 'base64:')) {
            $appKey = (string) base64_decode(substr($appKey, 7), true);
        }

        return $this->fingerprintKey = strlen($appKey) < 16
            ? false
            : hash_hmac('sha256', 'decocode/laravel-mcp:column-fingerprint', $appKey, true);
    }
}
