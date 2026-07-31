<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Security\TrailRedactor;

it('reduces a statement to its skeleton — keywords, punctuation and placeholders only', function () {
    $skeleton = TrailRedactor::statement("SELECT id FROM orders WHERE gift_card = 'a1b2c3d4e5' LIMIT 10");

    expect($skeleton)->toBe('SELECT ? FROM ? WHERE ? = ? LIMIT ?');
});

it('emits ONLY tokens from a closed set, whatever the input', function (string $sql) {
    // The property, not a list of vectors. Seven adversarial rounds each found a spelling the
    // previous deny-list had not enumerated ($ inside an identifier, a qualifier before the
    // dot, a back-tick in the middle). An allow-list makes that class unreachable: anything
    // the scan does not RECOGNISE becomes `?`, so a value has nowhere to be.
    $skeleton = (string) TrailRedactor::statement($sql);

    foreach (preg_split('/\s+/', $skeleton, -1, PREG_SPLIT_NO_EMPTY) as $token) {
        // Punctuation runs are kept as-is; strip them and whatever remains must be a keyword
        // or a placeholder.
        $bare = trim($token, '()' . ',.=<>!+-*/%;|&^~');

        expect($bare === '' || $bare === '?' || $bare === '…' || $bare === '[truncated]'
            || preg_match('/^[A-Z]+$/', $bare) === 1)->toBeTrue("unexpected token [{$token}] from [{$sql}]");
    }

    // …and none of the secrets in these vectors survive.
    foreach (['a1b2c3d4e5', '44051401359', 'f47ac10b', 'HUNTER2', 'secret'] as $needle) {
        expect(strtolower($skeleton))->not->toContain(strtolower($needle));
    }
})->with([
    'quoted value' => "SELECT id FROM t WHERE code = 'a1b2c3d4e5'",
    'bare number' => 'SELECT id FROM t WHERE pesel = 44051401359',
    'hex' => 'SELECT id FROM t WHERE token = 0xf47ac10b',
    'glued identifier' => 'SELECT id FROM t ORDER BY a1b2c3d4e5voucher_code',
    'dollar separated' => 'SELECT id FROM t ORDER BY a1b2c3d4e5$voucher_code',
    'qualified' => 'SELECT id FROM t ORDER BY a1b2c3d4e5.voucher_code',
    'back-quoted qualifier' => 'SELECT id FROM t ORDER BY `a1b2c3d4e5`.`voucher_code`',
    'back-tick inside' => 'SELECT id FROM t WHERE `a1b2c3d4e5`voucher_code` = 1',
    'unterminated quote' => "SELECT id FROM t WHERE code = 'a1b2c3d4e5",
    'comment smuggling' => "SELECT id FROM t -- a1b2c3d4e5\nWHERE 1=1",
    'table name is the secret' => 'SELECT id FROM mcp_a1b2c3d4e5secret',
    'control bytes' => "SELECT id FROM t WHERE x = 'a1b2c3d4e5'\x00\x1b",
    'multibyte' => "SELECT id FROM t WHERE imię = 'a1b2c3d4e5'",
]);

it('truncates a statement far below the input cap', function () {
    $long = 'SELECT id FROM t WHERE note = '."'".str_repeat('x', 100_000)."'";

    expect(strlen((string) TrailRedactor::statement($long)))->toBeLessThan(5000);
});

it('returns null when nothing recognisable is left', function () {
    expect(TrailRedactor::statement("\x01\x02\x03"))->toBeNull();
});

it('keeps a column list in a refusal reason but cuts caller-supplied bytes', function () {
    $kept = TrailRedactor::reason('The condition may not reference the masked column [gift_card].');
    expect($kept)->toContain('[gift_card]');

    // The one guard message that echoes caller bytes: a back-quoted identifier refused FOR
    // its content. In a row where the statement itself was withheld, this field must not
    // hand back the very text the withholding was for.
    $cut = TrailRedactor::reason('A back-quoted identifier may only contain letters, digits, `_` and `$` — [HUNTER2 secret-value-4111111111111111] does not.');
    expect($cut)->not->toContain('4111111111111111')
        ->and($cut)->not->toContain('HUNTER2')
        ->and($cut)->toContain('[…]');
});

it('blanks a digit run wherever it sits, including glued to letters', function () {
    // The boundary-anchored version left this untouched, because the digits follow a `_`.
    $reason = TrailRedactor::reason('refused: secret_value_4111111111111111 here');

    expect($reason)->not->toContain('4111111111111111')->toContain('secret_value_#');
});

it('bounds how many config rules one refusal may write to the trail', function () {
    // Bounded in COUNT, not only in length: how many rules a refusal names follows from the
    // caller's statement, and the trail is fail-closed — a row nobody can bound is a row that
    // can be made to fill the table.
    $many = array_map(fn (int $i): string => "*rule{$i}*", range(1, 50));

    expect(TrailRedactor::rules($many))->toHaveCount(16);
});

it('strips control bytes from a refusal reason', function () {
    expect(TrailRedactor::reason("refused \x00\x1b\x7f here"))->toBe('refused  here');
});

it('bounds an identifier and strips control bytes from it', function () {
    expect(TrailRedactor::identifier("orders\x00\x07"))->toBe('orders');
    expect(mb_strlen(TrailRedactor::identifier(str_repeat('t', 500))))->toBeLessThanOrEqual(121);
});
