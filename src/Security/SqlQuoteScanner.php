<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Security;

/**
 * Decides where a statement's string literals, back-quoted identifiers and comments
 * begin and end — WITHOUT assuming which quoting rules the server runs under.
 *
 * Every scanner in this package answers "does this SQL reference something we refuse",
 * and every one of them first has to know which bytes are DATA and which are STRUCTURE.
 * That reading used to be three independent regexes applied in sequence, and each one
 * assumed the others had not already changed the text under it:
 *
 *  - literals were matched as `/'(?:[^'\\]|\\.)*'/`, correct only while `sql_mode`
 *    excludes `NO_BACKSLASH_ESCAPES`. Under that mode MySQL pairs the quotes
 *    differently, so a crafted value re-pairs the literals the scanners see and a masked
 *    column can sit in a region none of them looks at — no shape is then checked at all.
 *    `pinSqlMode()` closed the ENVIRONMENTAL half (the package pins its own session);
 *    this closes the PARSER half, so the guards no longer rest on the pin succeeding;
 *  - comments were stripped BEFORE literals were found, so an ordinary value containing
 *    `#` or `--` had its statement truncated mid-literal (`WHERE note = 'a#b'`);
 *  - and `--` was read as a comment unconditionally, though MySQL requires whitespace
 *    after it: in `WHERE a = 1--b`, `b` is a COLUMN MySQL negates twice, while the strip
 *    deleted it — hiding a masked column from the oracle guard.
 *
 * One left-to-right pass, the way any correct scanner works, removes all three: each byte
 * belongs to exactly one region, decided once.
 *
 * AMBIGUITY IS REFUSED, NOT GUESSED AT. The statement is scanned TWICE, once under each
 * escaping rule, and accepted only when both readings agree byte for byte. A statement
 * whose literals mean different things in the two modes is ambiguous by definition.
 * `'a''b'` (the doubled quote, which escapes in BOTH modes) is unaffected; only `\'`
 * inside a literal, whose very extent is mode-dependent, is refused.
 *
 * BACK-QUOTED IDENTIFIERS ARE PARSED, NOT NEUTRALISED. Blanking every back-tick to a
 * space without checking that they pair up reads the CONTENT of a quoted identifier as
 * SQL structure: `` `voucher_code = 'a'` `` is ONE identifier to MySQL, but a scanner
 * that just drops the back-ticks sees a vouched-for equality. That used to be survivable
 * only because MySQL then failed the statement with "unknown column" — i.e. the safety
 * rested on the SERVER, not on the guard. Here an identifier's extent is scanned like a
 * literal's and its content must look like an identifier, so what is inside back-ticks
 * can never be read as structure.
 */
final class SqlQuoteScanner
{
    /**
     * Characters a back-quoted identifier may contain. Narrower than MySQL allows (which
     * is very nearly anything): a diagnostic query has no need for a column named with a
     * space or an operator, and every character excluded here is one that could otherwise
     * be read as structure by a scanner further down. Deny on doubt.
     */
    private const IDENTIFIER_BODY = '/^[a-zA-Z0-9_$]+$/D';

    /**
     * Bytes refused anywhere in the statement: C0 controls except tab/newline/CR, plus DEL.
     *
     * This is a byte scan, deliberately not a pattern — it is the defence that must hold
     * when the ones built out of regexes are the thing under attack, so it cannot itself
     * depend on the regex engine.
     *
     * It closes a CLASS rather than a byte. MySQL ends `--` with "whitespace or a control
     * character", and an audit found the scanner's idea of that set was one byte narrower
     * than the server's: `0x7F` starts a comment for MySQL but not here (measured with a
     * 256-byte differential sweep against 8.4.10). The consequence is not "one byte of
     * drift" — it is that an apostrophe sitting in what MySQL treats as a comment opens a
     * LITERAL for the scanner, which then runs across newlines and blanks the real SQL in
     * between. `… WHERE id=1 --<DEL>'\nUNION SELECT payload FROM sessions --<DEL>'` hid a
     * UNION over a blocklisted table from every scan while the server executed it.
     * Aligning the one byte would leave the next spelling; refusing control bytes outright
     * means no such byte can steer the parse. A diagnostic SQL statement has no use for
     * them, and tab/newline/CR — the only ones that are ordinary whitespace — stay allowed.
     */
    private const REFUSED_BYTES = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11"
        ."\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x7f";

    /**
     * A number literal whose end MySQL's lexer finds and PCRE's `\b` does not, read off the
     * mask (literal content and comments blanked, lower-cased) inside assertUnambiguous().
     *
     * Every keyword scan in this package finds a word by `\b`, and PCRE sees no boundary
     * inside `1.0union`. MySQL's lexer does: a number literal that contains a `.` or an
     * exponent ends at the first letter, so `1.0UNION`, `1.UNION`, `.5UNION`, `1e0UNION` and
     * `1.0e1UNION` are a number and a keyword (measured on 8.4.13 — `WHERE id = 1.0UNION
     * TABLE customers` returned the other table's rows unmasked). A plain digit run glued to
     * a letter (`1union`) and `0x1…` / `0b1…` are identifiers to MySQL, and to `\b` too, so
     * they are not this class. Three shapes are refused:
     *  - a decimal or exponent number glued to a following word (`[a-z_$]` or a non-ASCII
     *    byte);
     *  - ANY number directly followed by `.digit` (`1.0.5UNION`, `0x1.5UNION`, `1e1.5UNION`):
     *    the second number is a `.5` the first shape would otherwise skip because of the
     *    look-behind. MySQL rejects two adjacent numbers today, but that is grammar standing
     *    in for a check, which is exactly what this guard replaces.
     *  - a dot directly before a `.digit` (`..5UNION`, `dual..5UNION`), with no look-behind:
     *    MySQL reads `.` + `.5` + `UNION` and rejects it today, again by grammar alone.
     *    Cost: a user variable whose name has dots before a digit (`@a..5`) is refused too.
     * The preceding character must not continue an identifier or a qualified name
     * (`t.5union`, `o.1e0union` are column names), which the look-behind excludes. Numbers
     * are matched ATOMICALLY: without it the engine backtracks out of a fraction or an
     * exponent and reads `1.5e3 OR` as `1.5` glued to `e`, or `1.5` as `1` before `.5`.
     * Anything matched is refused: no diagnostic query needs `1.0AND`, and inserting the
     * space the lexer implies would hand every scanner a different string from the one the
     * server reads. Checked HERE rather than in QueryGuard::validate() so that every reader
     * of this class's spans — mask(), stripComments(), the predicate guard's verdict —
     * inherits the refusal by construction, not by the order its caller happens to run in.
     */
    private const GLUED_NUMBER = '/(?<![a-z0-9_$.])(?:'
        .'(?>(?:\d+\.\d*|\.\d+)(?:e[+-]?\d+)?|\d+e[+-]?\d+)[a-z_$\x80-\xff]'
        .'|(?>0x[0-9a-f]+|0b[01]+|\d+(?:\.\d*)?(?:e[+-]?\d+)?|\.\d+(?:e[+-]?\d+)?)\.\d'
        .')|\.\.\d/';

    /**
     * What a covered name reads as in syntax(). A control byte, so a caller cannot write one
     * (REFUSED_BYTES), and not a word character, so `\b` still finds the keyword that touches it.
     */
    public const COVER = "\x01";

    /**
     * The bare words the server reads as a NAME whatever they spell, measured on MySQL 8.0 / 8.4
     * and MariaDB 10.6 / 11.4: a word that touches a dot on either side (`t.from`, and `limit.id`
     * for an alias `` `limit` ``; with a space on that side, or before a back-tick, it is the
     * keyword), a word directly after `@`, and a word with `$` anywhere in it (`where$a`,
     * `x$from`), inside which `\b` would see a boundary.
     */
    private const NAME_WORDS = '/(?<=[.@])[a-z0-9_$]+'
        .'|(?<![a-z0-9_$])(?:[a-z0-9_]*\$[a-z0-9_$]*|[a-z_][a-z0-9_]*(?=\.[a-z0-9_$]))/i';

    /**
     * The last statement that passed assertUnambiguous(), and its spans. A tool call reads the same
     * text about thirty times. Only a verified statement is kept, so a refusal is always repeated.
     *
     * @var array{string, list<array{int, int, string}>}
     */
    private static array $verified = ['', []];

    public const LITERAL = 'literal';

    public const IDENTIFIER = 'identifier';

    public const COMMENT = 'comment';

    /**
     * The length-PRESERVING normal form every structural scan reads: the content of each
     * string literal blanked to spaces (its quotes kept, so a literal is still visibly a
     * literal), each comment blanked entirely, and each back-quoted identifier's quotes
     * turned into spaces while its name is kept (so `` `voucher_code` `` is scanned as the
     * bare column it names).
     *
     * Length-preserving on purpose: an offset in the mask is the same offset in the SQL it
     * came from, which is what lets a caller LOCATE a clause here and CUT it out of the
     * original — instead of matching the original a second time with its own idea of where
     * literals are. Two readings of one string is the drift this class exists to remove,
     * so it is the only reading there is.
     *
     * @throws QueryGuardException whenever assertUnambiguous() refuses the statement
     */
    public static function mask(string $sql): string
    {
        return self::applyMask($sql, self::assertUnambiguous($sql));
    }

    /**
     * The statement as SYNTAX: the same bytes as mask() at the same offsets, with every name that
     * a keyword scan could take for a keyword covered — back-quoted names (their quotes stay, as
     * a visible delimiter) and NAME_WORDS.
     *
     * mask() gives up the quotes to show the name, and with them the one fact that tells
     * `` AS `where` `` from a WHERE clause. A scan that cut clauses out of it stopped at the alias
     * and never saw the JOIN behind it. So where a clause begins and ends is read HERE, and which
     * table or column stands there is read from mask() at the same offset. Do not look for a
     * forbidden word or a masked column in this reading: it hides them by design.
     *
     * @throws QueryGuardException whenever assertUnambiguous() refuses the statement
     */
    public static function syntax(string $sql): string
    {
        return Pcre::replaceCallback(
            self::NAME_WORDS,
            static fn (array $m): string => str_repeat(self::COVER, strlen($m[0])),
            self::applyMask($sql, self::assertUnambiguous($sql), coverNames: true)
        );
    }

    /**
     * mask() over spans already verified, so assertUnambiguous() can read the same normal
     * form without recursing into itself.
     *
     * @param  list<array{int, int, string}>  $spans
     */
    private static function applyMask(string $sql, array $spans, bool $coverNames = false): string
    {
        return self::replaceSpans($sql, $spans, static fn (string $text, int $length, string $kind): string => match (true) {
            // Keep the name, blank the quotes: `` `abc` `` → ` abc `. The name has already
            // been checked to be an identifier, so nothing inside can read as structure.
            $kind === self::IDENTIFIER && ! $coverNames => ' '.substr($text, 1, -1).' ',
            $kind === self::IDENTIFIER => '`'.str_repeat(self::COVER, $length - 2).'`',
            // Keep the quotes, blank the content: `'abc'` → `'   '`.
            $kind === self::LITERAL => "'".str_repeat(' ', $length - 2)."'",
            default => str_repeat(' ', $length),
        });
    }

    /**
     * The statement with each span rewritten and the text between them untouched. One pass that
     * appends: replacing inside the string copied all of it for every literal, which took seconds
     * on a statement of 64 KB. The replacement must keep the length.
     *
     * @param  list<array{int, int, string}>  $spans  in the order they appear
     * @param  callable(string, int, string): string  $replace  (text, length, kind)
     */
    private static function replaceSpans(string $sql, array $spans, callable $replace): string
    {
        $result = '';
        $position = 0;

        foreach ($spans as [$offset, $length, $kind]) {
            $result .= substr($sql, $position, $offset - $position).$replace(substr($sql, $offset, $length), $length, $kind);
            $position = $offset + $length;
        }

        return $result.substr($sql, $position);
    }

    /**
     * The statement with COMMENTS blanked to spaces and everything else — literals
     * included — left exactly as written. This is what gets executed, so it must still be
     * the caller's SQL; blanking rather than deleting keeps every offset valid, so the
     * mask above indexes the same bytes as the query that runs.
     *
     * @throws QueryGuardException
     */
    public static function stripComments(string $sql): string
    {
        return self::replaceSpans(
            $sql,
            self::assertUnambiguous($sql),
            static fn (string $text, int $length, string $kind): string => $kind === self::COMMENT ? str_repeat(' ', $length) : $text
        );
    }

    /**
     * Scan under both escaping rules and require them to agree; return the spans. Also the
     * single place that refuses control bytes, a backslash or a double quote outside a
     * literal (via scan()), a back-quoted identifier that is not one, a byte outside ASCII in
     * the structure, and a number glued to the next word — the refusals every `\b` keyword scan
     * downstream relies on.
     *
     * Public so a caller that only needs the VERDICT (the predicate guard, which keeps its
     * own collapsing for shape matching) can get it without also taking this class's normal
     * form. The refusal is the point either way: once both readings agree, a backslash-
     * assuming regex downstream is reading the same literals MySQL will.
     *
     * @return list<array{int, int, string}> [offset, length, kind]
     *
     * @throws QueryGuardException on a control byte, an unterminated or mode-dependent quote,
     *                             a structural double quote or backslash, an identifier that
     *                             is not one, a structural byte outside ASCII, or a number
     *                             glued to the next word
     */
    public static function assertUnambiguous(string $sql): array
    {
        if ($sql === self::$verified[0]) {
            return self::$verified[1];
        }

        // Before any parsing: a byte scan, so the check that guards the parsers cannot fail
        // the way they can. See REFUSED_BYTES for the class this closes.
        if (strcspn($sql, self::REFUSED_BYTES) !== strlen($sql)) {
            throw new QueryGuardException(
                'The query contains a control character and was refused. Only tab, newline and '
                .'carriage return are allowed as whitespace.'
            );
        }

        $withEscapes = self::scan($sql, backslashEscapes: true);
        $withoutEscapes = self::scan($sql, backslashEscapes: false);

        if ($withEscapes === null || $withoutEscapes === null) {
            throw new QueryGuardException(
                'The query has an unterminated quote or comment and was refused. Close every '
                ."string literal, back-quoted identifier and /* … */ comment (write ''  for a "
                .'quote inside a literal).'
            );
        }

        if ($withEscapes !== $withoutEscapes) {
            throw new QueryGuardException(
                'The query is quoted in a way that means different things under different MySQL '
                .'sql_mode settings (a backslash before a quote), so it was refused rather than '
                ."guessed at. Write a quote inside a literal as '' instead of \\'."
            );
        }

        foreach ($withEscapes as [$offset, $length, $kind]) {
            if ($kind !== self::IDENTIFIER) {
                continue;
            }

            $name = substr($sql, $offset + 1, $length - 2);

            if (preg_match(self::IDENTIFIER_BODY, $name) !== 1) {
                // The offset, NOT the content. This message is the only one in the package
                // that used to quote caller bytes back — and since 0.3.6 refusals are written
                // to `mcp_audit_log`, quoting them meant the trail recorded, in the reason
                // field, precisely the text it had just declined to record as a statement.
                // An operator does not need the bytes to fix their query; they wrote them.
                throw new QueryGuardException(
                    'A back-quoted identifier may only contain ASCII letters, digits, `_` and `$` — the one at '
                    ."offset {$offset} ({$length} bytes) does not, and its content would otherwise be read as SQL."
                );
            }
        }

        $structure = self::applyMask($sql, $withEscapes);

        // On the verified spans: a number glued to the next word (see GLUED_NUMBER).
        if (Pcre::matches(self::GLUED_NUMBER, strtolower($structure))) {
            throw new QueryGuardException('A number glued to a following word is not allowed; separate them with a space.');
        }

        // The server takes any byte from 0x80 up as part of a name, while every scan here reads
        // names as ASCII words: `klienciż` came out as the table `klienci`, so the rules of
        // another table applied. Refused rather than read, because a name is also compared with
        // the config under PHP's idea of case, not the server's. A byte scan, not a pattern.
        if (strcspn($structure, self::nonAsciiBytes()) !== strlen($structure)) {
            throw new QueryGuardException(
                'A character outside ASCII is only allowed inside a string literal; the name of a table, '
                .'column or alias may only contain ASCII letters, digits, `_` and `$`.'
            );
        }

        self::$verified = [$sql, $withEscapes];

        return $withEscapes;
    }

    private static function nonAsciiBytes(): string
    {
        static $bytes = null;

        return $bytes ??= implode('', array_map('chr', range(0x80, 0xFF)));
    }

    /**
     * One left-to-right pass over the statement. Returns null — "this does not parse" —
     * when a quote or a block comment is left open at the end.
     *
     * A DOUBLE QUOTE outside a literal is REFUSED, because its meaning is mode-dependent in
     * a way no single reading survives:
     *   - with `ANSI_QUOTES` set, `"x"` is an IDENTIFIER;
     *   - without it — the default, and what `pinSqlMode()` actively pins — `"x"` is a
     *     STRING, and an apostrophe inside it is an ORDINARY BYTE.
     * An earlier cut left these bytes unscanned, reasoning that reading the token as
     * structure was the conservative choice. It is the opposite. On the mode the package
     * pins for itself, `WHERE "a'" IS NOT NULL AND voucher_code LIKE 'ZQ%' AND "'b" …` has
     * MySQL execute the predicate, while the scanner reads the two apostrophes as one
     * literal and blanks everything between them — so `voucher_code` disappears from every
     * scan, the shape guard is never consulted, and the same trick hides `UNION`, a
     * subquery and a blocklisted table. Measured on 8.4.10: the statement runs and
     * discriminates (1 row for a hit, 0 for a miss).
     *
     * Scanning it under both readings and comparing (the trick used for backslashes) would
     * work, but refusing is better here: `"` has no role in a diagnostic SELECT that `'`
     * (values) and back-ticks (identifiers) do not already fill, so the capability lost is
     * negligible next to a delimiter whose meaning the server can flip. A double quote
     * INSIDE a string literal is untouched, so JSON values (`'{"a":1}'`) are unaffected.
     *
     * @return list<array{int, int, string}>|null
     *
     * @throws QueryGuardException on a structural double quote or backslash
     */
    private static function scan(string $sql, bool $backslashEscapes): ?array
    {
        $spans = [];
        $length = strlen($sql);
        $i = 0;

        while ($i < $length) {
            $char = $sql[$i];
            $next = $sql[$i + 1] ?? '';

            if ($char === '#' || ($char === '-' && $next === '-' && self::endsDoubleDash($sql[$i + 2] ?? ''))) {
                // Line comment. MySQL requires whitespace (or end of input) after `--`,
                // which is why the third byte is inspected: `1--2` is arithmetic, and
                // reading it as a comment would delete a column reference from the scan.
                $end = strcspn($sql, "\n", $i) + $i;
                $spans[] = [$i, $end - $i, self::COMMENT];
                $i = $end;

                continue;
            }

            if ($char === '/' && $next === '*') {
                $end = strpos($sql, '*/', $i + 2);

                if ($end === false) {
                    return null;
                }

                $spans[] = [$i, $end + 2 - $i, self::COMMENT];
                $i = $end + 2;

                continue;
            }

            if ($char === '"') {
                throw new QueryGuardException(
                    'A double quote outside a string literal is not allowed — MySQL reads "x" as a '
                    .'string or as an identifier depending on sql_mode, so it cannot be read one way '
                    ."safely. Use ' for values and back-ticks for identifiers."
                );
            }

            // Outside a literal a backslash has no meaning on MySQL 8 (syntax error), but
            // MariaDB and MySQL 5.7 lex `\N` as NULL and end the token after two bytes, so
            // `\NUNION` is NULL followed by UNION — invisible to every `\b` scan downstream.
            // Refused for the same reason as the double quote: no single reading is safe.
            if ($char === '\\') {
                throw new QueryGuardException(
                    'A backslash outside a string literal is not allowed (MariaDB reads \\N as NULL); '
                    .'write NULL.'
                );
            }

            if ($char !== "'" && $char !== '`') {
                $i++;

                continue;
            }

            $start = $i;
            $i++;

            while (true) {
                if ($i >= $length) {
                    return null;
                }

                // A backslash escapes the next byte in a string literal — but ONLY while the
                // server honours backslash escaping, which is the whole disagreement this
                // scanner exists to detect. It never applies inside back-ticks.
                if ($char === "'" && $backslashEscapes && $sql[$i] === '\\') {
                    $i += 2;

                    continue;
                }

                if ($sql[$i] === $char) {
                    // A doubled delimiter escapes itself in BOTH modes (`''` in a literal,
                    // ` `` ` in an identifier), so it never ends the span.
                    if (($sql[$i + 1] ?? '') === $char) {
                        $i += 2;

                        continue;
                    }

                    $i++;

                    break;
                }

                $i++;
            }

            $spans[] = [$start, $i - $start, $char === "'" ? self::LITERAL : self::IDENTIFIER];
        }

        return $spans;
    }

    /**
     * True when the byte after `--` makes it a comment introducer rather than two minus
     * signs. MySQL accepts whitespace or a control character there; end of input counts too,
     * which is what the empty string means here.
     *
     * "Control character" is where this drifted from the server: MySQL also counts `0x7F`,
     * which `< ' '` does not — and one byte of drift was a full bypass, because an
     * apostrophe inside what MySQL treats as a comment opens a LITERAL here and blanks the
     * real SQL after it. That is now closed upstream by REFUSED_BYTES rather than by
     * widening this test: every control byte except tab/newline/CR is refused before the
     * scan begins, so the only ones that can reach here are the three that are ordinary
     * whitespace to both readers. Widening the test would have fixed the byte; refusing the
     * class is what makes the next spelling impossible.
     */
    private static function endsDoubleDash(string $char): bool
    {
        return $char === '' || $char === ' ' || $char === "\t" || $char === "\n" || $char === "\r";
    }
}
