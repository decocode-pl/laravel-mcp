<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Security\QueryGuardException;
use Decocode\LaravelMcp\Security\SqlQuoteScanner;

// ---- the normal form every structural scan reads --------------------------

it('blanks literal content while keeping the statement byte-aligned', function (string $sql, string $expected) {
    expect(SqlQuoteScanner::mask($sql))->toBe($expected);
    // Length-preserving is the property the clause split depends on: an offset in the
    // mask has to be the same offset in the SQL that runs.
    expect(strlen(SqlQuoteScanner::mask($sql)))->toBe(strlen($sql));
})->with([
    // The quotes stay (a literal is still visibly a literal); only the content is blanked.
    'literal' => ["WHERE a = 'secret'", "WHERE a = '      '"],
    'doubled quote' => ["WHERE a = 'it''s'", "WHERE a = '     '"],
    'back-quoted identifier' => ['WHERE `code` = 1', 'WHERE  code  = 1'],
    'line comment' => ["SELECT 1 -- note\nFROM t", "SELECT 1        \nFROM t"],
    'block comment' => ['SELECT /* hi */ 1', 'SELECT          1'],
    'empty literal' => ["WHERE a = ''", "WHERE a = ''"],
]);

it('refuses SQL whose literals depend on the sql_mode quoting rules', function () {
    // BOTH readings parse here — they just disagree about what the statement says. Under
    // the default mode the backslash escapes the quote, so `-- '` sits INSIDE a literal and
    // `voucher_code` is a real, scannable reference. Under NO_BACKSLASH_ESCAPES the literal
    // ends at `'x\'`, and `-- ' AND voucher_code = 'S'` becomes a COMMENT — invisible to
    // every scan, including the masked-column one, while the server still runs one of the
    // two. This is the residuum pinSqlMode() could only close environmentally.
    expect(fn () => SqlQuoteScanner::mask("a = 'x\\' -- ' AND voucher_code = 'S'"))
        ->toThrow(QueryGuardException::class, 'different MySQL sql_mode');
});

it('refuses a backslash-quote that leaves one reading unterminated', function () {
    // The commoner spelling of the same ambiguity: re-pairing shifts every quote after it,
    // so one of the two readings runs off the end.
    expect(fn () => SqlQuoteScanner::mask("a = 'x\\' AND code = 'secret' AND b = '"))
        ->toThrow(QueryGuardException::class);
});

it('accepts the doubled quote, which escapes in both modes', function () {
    expect(SqlQuoteScanner::mask("a = 'it''s' AND b = 1"))->toBe("a = '     ' AND b = 1");
});

it('refuses an unterminated quote or comment', function (string $sql) {
    expect(fn () => SqlQuoteScanner::mask($sql))
        ->toThrow(QueryGuardException::class, 'unterminated');
})->with([
    'open literal' => ["SELECT id FROM t WHERE a = 'x"],
    'open identifier' => ['SELECT id FROM `t'],
    'open block comment' => ['SELECT id FROM t /* x'],
]);

// ---- back-quoted identifiers are PARSED, not neutralised -------------------

it('refuses a back-quoted identifier that carries SQL rather than a name', function () {
    // `` `voucher_code = 'a'` `` is ONE identifier to MySQL. A scanner that merely drops
    // the back-ticks reads a vouched-for equality here; the safety used to rest on MySQL
    // rejecting the unknown column afterwards.
    expect(fn () => SqlQuoteScanner::mask("SELECT id FROM t WHERE `voucher_code = 'a'` IS NULL"))
        ->toThrow(QueryGuardException::class, 'back-quoted identifier');
});

it('keeps a legitimate back-quoted column readable as the bare name', function () {
    // The name must survive the mask, or the masked-column scan stops seeing it.
    expect(SqlQuoteScanner::mask('WHERE `voucher_code` IS NULL'))
        ->toContain('voucher_code');
});

// ---- comments: found in one pass, together with literals -------------------

it('does not truncate a literal that contains a comment marker', function (string $sql) {
    // Stripping comments BEFORE finding literals cut these mid-value, leaving an
    // unterminated literal for every scan downstream.
    expect(SqlQuoteScanner::mask($sql))->toEndWith("'");
})->with([
    'hash in a value' => ["SELECT id FROM t WHERE note = 'a#b'"],
    'double dash in a value' => ["SELECT id FROM t WHERE note = 'a-- b'"],
]);

it('refuses control bytes, so none of them can steer the parse', function (string $sql) {
    // Found by an adversarial audit of the fix above, with a 256-byte differential sweep
    // against MySQL 8.4.10: the server ends `--` on "whitespace or a control character",
    // and 0x7F (DEL) counts for it but not for endsDoubleDash(). One byte of drift was a
    // full bypass — an apostrophe inside what MySQL treats as a comment opens a LITERAL
    // here, which then runs across newlines and blanks the real SQL between two of them:
    // `… --<DEL>'\nUNION SELECT payload FROM sessions --<DEL>'` hid a UNION over a
    // blocklisted table from every scan while the server executed it. Refusing the CLASS
    // is what makes the next spelling impossible; widening the byte test would not have.
    expect(fn () => SqlQuoteScanner::mask($sql))
        ->toThrow(QueryGuardException::class, 'control character');
})->with([
    'DEL after double dash' => ["SELECT id FROM t WHERE id=1 --\x7f'\nUNION SELECT payload FROM sessions --\x7f'"],
    'bare DEL' => ["SELECT id FROM t WHERE a = \x7f"],
    'NUL' => ["SELECT id FROM t WHERE a = 1\x00"],
    'vertical tab' => ["SELECT id FROM t\x0bWHERE a = 1"],
]);

it('keeps allowing the whitespace controls MySQL and the scanner agree on', function (string $sql) {
    expect(SqlQuoteScanner::mask($sql))->toContain('voucher_code');
})->with([
    'newline' => ["SELECT id FROM t\nWHERE voucher_code = 'a'"],
    'tab' => ["SELECT id FROM t\tWHERE voucher_code = 'a'"],
    'carriage return' => ["SELECT id FROM t\r\nWHERE voucher_code = 'a'"],
]);

it('does not read `--` as a comment when MySQL would not', function () {
    // MySQL needs whitespace after `--`; in `1--b` the `b` is a COLUMN it negates twice.
    // Reading it as a comment deleted that reference from every scan — including the
    // masked-column one.
    expect(SqlQuoteScanner::mask('WHERE a = 1--voucher_code'))->toContain('voucher_code');

    // …while the real comment form still goes.
    expect(SqlQuoteScanner::mask('WHERE a = 1 -- voucher_code'))->not->toContain('voucher_code');
});

it('refuses a double quote outside a literal (its meaning depends on sql_mode)', function (string $sql) {
    // This replaces a test that asserted the OPPOSITE — that leaving `"…"` unscanned was
    // the conservative reading because ANSI_QUOTES makes it an identifier. It is the
    // opposite: without ANSI_QUOTES (the default, and what pinSqlMode actively pins) `"x"`
    // is a STRING and an apostrophe inside it is an ordinary byte. So
    // `WHERE "a'" IS NOT NULL AND voucher_code LIKE 'ZQ%' AND "'b" …` has MySQL run the
    // predicate while the scanner pairs the two apostrophes into one literal and blanks
    // `voucher_code` out of every scan — no shape check, and the same trick hides UNION,
    // a subquery and a blocklisted table. Measured on MySQL 8.4.10: the statement executes
    // and discriminates (1 row on a hit, 0 on a miss).
    expect(fn () => SqlQuoteScanner::mask($sql))
        ->toThrow(QueryGuardException::class, 'double quote');
})->with([
    'quoted identifier' => ['WHERE "voucher_code" = 1'],
    'apostrophe smuggled inside' => ["SELECT id FROM t WHERE \"a'\" IS NOT NULL AND voucher_code LIKE 'ZQ%' AND \"'b\" IS NOT NULL"],
]);

it('leaves a double quote INSIDE a literal alone (JSON values still work)', function () {
    expect(SqlQuoteScanner::mask('WHERE payload = \'{"a":1}\''))->toBe("WHERE payload = '       '");
});
