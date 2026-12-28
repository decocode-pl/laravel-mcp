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

// ---- the reading of the syntax: names covered (0.4.1) --------------------------------

/** The syntax reading with the cover shown as `~`. */
function syntaxOf(string $sql): string
{
    return str_replace("\x01", '~', SqlQuoteScanner::syntax($sql));
}

it('covers every name that a keyword scan could take for syntax', function (string $sql, string $expected) {
    expect(syntaxOf($sql))->toBe($expected);
})->with([
    'back-quoted' => ['FROM orders AS `where` JOIN x', 'FROM orders AS `~~~~~` JOIN x'],
    'after a dot' => ['t.from, t.`from`', '~.~~~~, t.`~~~~`'],
    'after a quoted schema' => ['`shop`.order', '`~~~~`.~~~~~'],
    // The server reads a keyword here, so this must stay visible.
    'after a dot and a space' => ['shop . order', 'shop . order'],
    'after a dot and a comment' => ['shop./**/order', 'shop.    order'],
    'before a dot' => ['limit.id, a+FROM.x_1, shop.order.id', '~~~~~.~~, a+~~~~.~~~, ~~~~.~~~~~.~~'],
    // Keywords again: a space, a comment or a back-tick on that side.
    'before a dot, not touching a name' => ['limit .id limit. id limit/**/.id limit.`id`', 'limit .~~ limit. id limit    .~~ limit.`~~`'],
    'numbers are not names' => ['1.5, limit 2.0', '1.~, limit 2.~'],
    'word with $' => ['where$a x$from $limit a$', '~~~~~~~ ~~~~~~ ~~~~~~ ~~'],
    'upper case' => ['T.FROM, WHERE$A, @LIMIT', '~.~~~~, ~~~~~~~, @~~~~~'],
    'variables' => ['@limit, @a.limit, @@global.limit', '@~~~~~, @~.~~~~~, @@~~~~~~.~~~~~'],
    'keywords and plain names stay' => ['SELECT a_1 FROM t WHERE 1=1', 'SELECT a_1 FROM t WHERE 1=1'],
    'no space after a quoted name' => ['`t`WHERE', '`~`WHERE'],
    'literals and comments' => ["'a.from' /* t.from */ x", "'      '              x"],
]);

it('keeps both readings aligned with the statement', function (string $sql) {
    $names = SqlQuoteScanner::mask($sql);
    $syntax = SqlQuoteScanner::syntax($sql);

    expect(strlen($names))->toBe(strlen($sql));
    expect(strlen($syntax))->toBe(strlen($sql));

    // Byte by byte: the syntax reading is the names reading, a cover, or the quote of a name.
    for ($i = 0; $i < strlen($sql); $i++) {
        expect($syntax[$i] === $names[$i] || $syntax[$i] === "\x01" || ($syntax[$i] === '`' && $sql[$i] === '`'))->toBeTrue();
    }
})->with([
    "SELECT `a`, t.from, x\$y FROM `shop`.`t` /* `c` */ WHERE a = 'it''s `x`.from' ORDER BY `limit`, 2 -- end",
    "SELECT 'Łódź', t.`b` FROM t\n.\tx WHERE @a.b = 1.5",
    '', '`a`', 'a.b.c.d', '$', '@', '.',
]);

it('refuses a byte outside ASCII unless a literal or a comment holds it', function (string $sql) {
    foreach (['mask', 'syntax', 'stripComments', 'assertUnambiguous'] as $reader) {
        expect(fn () => SqlQuoteScanner::{$reader}($sql))->toThrow(QueryGuardException::class, 'ASCII letters, digits, `_` and `$`');
    }
})->with(['FROM klienciż', 'FROM `klienciż`', "imię = 'x'", "a\u{00A0}b", "a\xffb", "a\x80b"]);

it('accepts bytes outside ASCII in literals and comments', function () {
    expect(SqlQuoteScanner::stripComments("a = 'żółw' /* ż */ # ż"))->toStartWith("a = 'żółw'");
});

it('repeats a refusal and never answers for another statement', function () {
    $good = "SELECT `a`, 'x' /* c */ FROM t";

    foreach ([1, 2] as $ignored) {
        expect(SqlQuoteScanner::mask($good))->toBe("SELECT  a , ' '         FROM t");
        expect(fn () => SqlQuoteScanner::mask($good." WHERE a = 'x"))->toThrow(QueryGuardException::class);
        // Refused by the last checks, twice in a row.
        expect(fn () => SqlQuoteScanner::mask('SELECT 1.0UNION'))->toThrow(QueryGuardException::class, 'glued');
        expect(fn () => SqlQuoteScanner::mask('SELECT 1.0UNION'))->toThrow(QueryGuardException::class, 'glued');
        expect(fn () => SqlQuoteScanner::syntax('SELECT ż'))->toThrow(QueryGuardException::class, 'ASCII');
        expect(fn () => SqlQuoteScanner::syntax('SELECT ż'))->toThrow(QueryGuardException::class, 'ASCII');
        expect(SqlQuoteScanner::mask("SELECT 'yy' FROM t"))->toBe("SELECT '  ' FROM t");
        expect(SqlQuoteScanner::stripComments($good))->toBe("SELECT `a`, 'x'         FROM t");
        expect(SqlQuoteScanner::mask(''))->toBe('');
    }
});
