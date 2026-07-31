<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Security;

/**
 * Renders a REFUSED call safe to write to the audit trail.
 *
 * The success path has a precise redactor: `MaskedPredicateGuard::redactMaskedLiterals()`
 * cuts the values compared against columns it knows are masked. A refusal has none of that
 * knowledge — the guard stopped before anything was resolved — while carrying exactly the
 * values worth protecting, because a probe against a masked column IS a refusal on every
 * deployment that has not opted the column into `masking.filterable`.
 *
 * So the rule here is not "remove the values" but its inverse: **keep only what is known to
 * be safe, and reduce everything else to `?`.** The trail gets the SHAPE of the attempt —
 * which operators, which clauses, how it was put together — and nothing that could be data.
 *
 * `statement()` is therefore an ALLOW-list and a single left-to-right pass, with no regex on
 * the input at all. It replaced a two-step deny-list (locate quoted literals via
 * `SqlQuoteScanner`, then blank numeric/hex/bit ones) that seven adversarial rounds could not
 * make hold: each round closed one spelling of a value and the next found another. See the
 * KEYWORDS constant for that history, and read it before adding a "just also strip X" rule
 * anywhere in this class — that instinct is what the rewrite exists to retire.
 *
 * The other methods here are narrower and NOT allow-lists: `reason()` and `identifier()`
 * bound and scrub text whose provenance is known (a guard's own sentence, a table argument).
 * They are the weaker half of this class by construction — keep caller bytes out of their
 * inputs rather than trusting their filters. `rules()` is the safe one: what it bounds comes
 * from the deployment's config, never from a caller.
 */
final class TrailRedactor
{
    /**
     * Characters allowed to survive inside a `[…]` span of a guard message. Guard messages
     * name columns and keywords, which fit this; the one that echoes caller bytes (a
     * back-quoted identifier refused for its content) does not, and gets cut.
     */
    private const IDENTIFIER_SPAN = '/^[A-Za-z0-9_$, .]{1,64}$/';

    /**
     * C0 control bytes (bar tab / newline / CR) and DEL. They have no business in a log line,
     * and the messages most likely to carry them are exactly the ones reporting that a caller
     * sent them. One constant rather than a copy per method: this class already paid for two
     * copies of a scrub drifting apart.
     */
    private const CONTROL_BYTES = '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/';

    /**
     * Three or more digits in a row is data wherever it sits, so it is blanked without being
     * anchored to a token boundary — the anchored form let `secret_value_4111111111111111`
     * through, because the digits follow a letter. Two digits are `address_2`-shaped and
     * carry nothing on their own.
     */
    private const DIGIT_RUN = '/\d{3,}/';

    /**
     * Longest statement written to a trail row. The tools cap their INPUT (64 KB), but a
     * refusal should not write anything like that much: the shape of an attempt is visible
     * in its opening, and a refused call is caller-controlled write amplification against
     * the control plane — one 4 MB `where` produced a 4 MB audit row before this cap.
     */
    private const MAX_STATEMENT = 4096;

    /** Longest refusal reason stored. Enough for a full guard sentence, far short of a payload. */
    private const MAX_REASON = 300;

    /** Longest single identifier / column / rule stored. */
    private const MAX_NAME = 120;

    /** How many config rules one refusal may write to the trail. */
    private const MAX_COLUMNS = 16;

    /**
     * SQL keywords and punctuation that may be reproduced verbatim in a refused statement.
     *
     * This is an ALLOW-list, and that is the entire design. Seven adversarial rounds tried to
     * write the same thing as a deny-list — blank the quoted literals; also the digit runs;
     * also the identifiers that match a masking glob; also the `$` inside those identifiers;
     * also the qualifier before the dot — and every round a value turned up in a spelling the
     * previous one had not enumerated. That is not a sequence of oversights, it is the shape
     * of the problem: at refusal time NOTHING is known about the statement, so "remove what
     * looks like data" has no bottom. Listing what may be KEPT does.
     *
     * @var array<string,true>
     */
    private const KEYWORDS = [
        'SELECT' => true, 'FROM' => true, 'WHERE' => true, 'AND' => true, 'OR' => true,
        'XOR' => true, 'NOT' => true, 'NULL' => true, 'IS' => true, 'IN' => true,
        'LIKE' => true, 'REGEXP' => true, 'BETWEEN' => true, 'ORDER' => true, 'GROUP' => true,
        'BY' => true, 'HAVING' => true, 'LIMIT' => true, 'OFFSET' => true, 'ASC' => true,
        'DESC' => true, 'DISTINCT' => true, 'AS' => true, 'ON' => true, 'JOIN' => true,
        'INNER' => true, 'LEFT' => true, 'RIGHT' => true, 'OUTER' => true, 'CROSS' => true,
        'UNION' => true, 'INTERSECT' => true, 'EXCEPT' => true, 'ALL' => true, 'WITH' => true,
        'COUNT' => true, 'SHOW' => true, 'TABLES' => true, 'COLUMNS' => true, 'EXPLAIN' => true,
        'DESCRIBE' => true, 'CASE' => true, 'WHEN' => true, 'THEN' => true, 'ELSE' => true,
        'END' => true, 'EXISTS' => true, 'TRUE' => true, 'FALSE' => true, 'BINARY' => true,
    ];

    /** Punctuation and operators kept as-is. Nothing here can carry a value. */
    private const PUNCTUATION = [
        '(' => true, ')' => true, ',' => true, '.' => true, '=' => true, '<' => true,
        '>' => true, '!' => true, '+' => true, '-' => true, '*' => true, '/' => true,
        '%' => true, ';' => true, '|' => true, '&' => true, '^' => true, '~' => true,
    ];

    /**
     * The statement as it may be stored: its SKELETON, or null when even that cannot be built.
     *
     * Every token that is not a known SQL keyword — every identifier, every literal, every
     * number, every alias, qualified or not, quoted or not — becomes `?`. So
     * `SELECT id FROM orders WHERE a1b2c3d4e5.voucher_code = 'secret'` is stored as
     * `SELECT ? FROM ? WHERE ?.? = ?`.
     *
     * The trail loses column names, and that is a real cost, paid deliberately: what the row
     * still carries is the SHAPE of the attempt (which is what distinguishes a probe from a
     * diagnosis), the reason code, and the masking RULES from the project's config — all of
     * which come from this package or the deployment, never from the caller. What it cannot
     * carry, in any spelling, is a value.
     *
     * Null is a real answer, not an error: see below.
     */
    public static function statement(string $sql): ?string
    {
        $out = '';
        $length = strlen($sql);
        $i = 0;

        // A hand-rolled scan, not a regex. Every previous version of this method was a regex
        // deciding what to REMOVE, and each one shipped with a spelling it did not know about.
        // This loop decides what to KEEP, one byte at a time, and its output is by construction
        // a subset of {keywords} ∪ {punctuation} ∪ {'?', ' '} — a property that can be stated
        // and tested, rather than a list of vectors someone had to think of.
        while ($i < $length && strlen($out) <= self::MAX_STATEMENT) {
            $char = $sql[$i];

            // Identifier-ish run: a keyword survives, anything else becomes `?`. The run
            // deliberately swallows `$` and digits, so no part of a name can leak by being
            // scanned as a separate token — the failure of rounds 6 and 7.
            if (($char >= 'A' && $char <= 'Z') || ($char >= 'a' && $char <= 'z') || $char === '_') {
                $start = $i;
                while ($i < $length && (
                    ($sql[$i] >= 'A' && $sql[$i] <= 'Z') || ($sql[$i] >= 'a' && $sql[$i] <= 'z')
                    || ($sql[$i] >= '0' && $sql[$i] <= '9') || $sql[$i] === '_' || $sql[$i] === '$'
                )) {
                    $i++;
                }

                $word = strtoupper(substr($sql, $start, $i - $start));
                $out .= isset(self::KEYWORDS[$word]) ? $word.' ' : '? ';

                continue;
            }

            if ($char >= '0' && $char <= '9') {
                while ($i < $length && (
                    ($sql[$i] >= '0' && $sql[$i] <= '9') || $sql[$i] === '.'
                    || ($sql[$i] >= 'A' && $sql[$i] <= 'Z') || ($sql[$i] >= 'a' && $sql[$i] <= 'z')
                    || $sql[$i] === '_' || $sql[$i] === '$'
                )) {
                    $i++;
                }

                $out .= '? ';

                continue;
            }

            if (isset(self::PUNCTUATION[$char])) {
                $out .= $char;
                $i++;

                continue;
            }

            // Everything else — whitespace, quotes, back-ticks, control bytes, multi-byte
            // sequences — collapses. A quoted region is not parsed at all here: its opening
            // quote is not punctuation, so it and its contents become a single `?`.
            if ($char === "'" || $char === '"' || $char === '`') {
                $quote = $char;
                $i++;
                while ($i < $length && $sql[$i] !== $quote) {
                    $i++;
                }
                $i++;   // past the closing quote, or past the end if it never closes
                $out .= '? ';

                continue;
            }

            if ($out !== '' && substr($out, -1) !== ' ') {
                $out .= ' ';
            }

            $i++;
        }

        $out = trim($out);

        if ($out === '') {
            // Nothing recognisable at all. Storing an empty string would read as "no statement";
            // null says "there was one, and it could not be reduced to a shape".
            return null;
        }

        return $i < $length ? $out.' … [truncated]' : $out;
    }

    /**
     * A guard's refusal message, safe to store next to the statement.
     *
     * Needed because the message is not the harmless half it looks like. Guard messages name
     * columns and keywords — but the one for a back-quoted identifier quotes the identifier's
     * CONTENT, which is caller bytes, and that is why it was refused in the first place. In a
     * row where the statement itself was withheld, an unfiltered message hands back the very
     * text the withholding was for.
     */
    public static function reason(string $message): string
    {
        // Control bytes first: they have no business in a log line, and the message that
        // reports them is the one most likely to carry them.
        $clean = preg_replace(self::CONTROL_BYTES, '', $message);

        if (! is_string($clean)) {
            return '[unprintable]';
        }

        // Then the interpolated spans. A column list survives; anything else is cut, so the
        // sentence still says WHAT was wrong without repeating what the caller wrote.
        $filtered = preg_replace_callback(
            '/\[([^\]]*)\]/',
            static fn (array $m): string => preg_match(self::IDENTIFIER_SPAN, $m[1]) === 1 ? "[{$m[1]}]" : '[…]',
            $clean
        );

        $filtered = is_string($filtered) ? $filtered : '[unprintable]';

        // Digit runs last — see DIGIT_RUN for why they are not anchored to a token boundary.
        $filtered = preg_replace(self::DIGIT_RUN, '#', $filtered);

        return mb_strimwidth(is_string($filtered) ? $filtered : '[unprintable]', 0, self::MAX_REASON, '…');
    }

    /**
     * A caller-supplied identifier (a table name) as it may be stored — control bytes out,
     * length bounded. Recorded even when it is not a valid identifier, because that may be
     * exactly why the call was refused.
     */
    public static function identifier(string $value): string
    {
        $clean = preg_replace(self::CONTROL_BYTES, '', $value);

        if (! is_string($clean)) {
            return '[unprintable]';
        }

        // Digit runs go. A table NAME is caller text on its way to a durable log, so it is a
        // channel like any other: `count_rows(table: '44051401359')` wrote the digits straight
        // through while the neighbouring fields were being scrubbed. The cost is real and
        // documented in the README — `orders_2024` is stored as `orders_#`.
        $blanked = preg_replace(self::DIGIT_RUN, '#', $clean);

        // Losing the name is acceptable; writing raw caller data is not.
        return mb_strimwidth(is_string($blanked) ? $blanked : '[unprintable]', 0, self::MAX_NAME, '…');
    }

    /**
     * Masking RULES on their way to the trail.
     *
     * Unlike a caller's token, a rule comes from the deployment's own config, so it cannot
     * carry caller data and is not stripped — `orders.gift_card` and `*voucher_code*` are
     * meant to survive intact, and scrubbing them would eat the `.` and the `*` that make
     * them readable. Bounded all the same: a config can be long, and a trail row should not
     * be. Bounded in COUNT as well as in length, because the number of rules one refusal can
     * name follows from the caller's statement.
     *
     * @param  list<string>  $rules
     * @return list<string>
     */
    public static function rules(array $rules): array
    {
        return array_values(array_map(
            static fn (string $rule): string => mb_strimwidth($rule, 0, self::MAX_NAME, '…'),
            array_slice($rules, 0, self::MAX_COLUMNS)
        ));
    }
}
