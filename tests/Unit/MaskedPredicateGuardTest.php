<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Security\ColumnMasker;
use Decocode\LaravelMcp\Security\MaskedPredicateGuard;
use Decocode\LaravelMcp\Security\QueryGuard;
use Decocode\LaravelMcp\Security\QueryGuardException;

/**
 * `voucher_code` and `pin_code` are masked globally and BOTH marked filterable in
 * `gift_card_items` — two filterable columns in one table is the configuration in
 * which term-chaining lives, so it is the fixture. `pesel` is masked and NOT
 * filterable.
 */
function predicateGuard(): MaskedPredicateGuard
{
    return new MaskedPredicateGuard(
        new ColumnMasker(
            patterns: ['voucher_code', 'pin_code', 'pesel'],
            allowlist: [],
            partial: [],
            placeholder: '[masked]',
            scrubJson: false,
            filterable: ['gift_card_items' => ['voucher_code', 'pin_code']],
        ),
        new QueryGuard,
    );
}

/** assertPredicate() takes the RAW fragment — it collapses literals itself. */
function assertShape(string $where, string $table = 'gift_card_items'): array
{
    return predicateGuard()->assertPredicate($where, $table);
}

it('accepts the vouched-for equality shapes on a filterable masked column', function (string $where) {
    expect(assertShape($where))->toBe(['voucher_code']);
})->with([
    'equality' => ["voucher_code = 'a1b2c3d4e5'"],
    'no spaces' => ["voucher_code='a1b2c3d4e5'"],
    'reversed' => ["'a1b2c3d4e5' = voucher_code"],
    'back-ticked' => ["`voucher_code` = 'a1b2c3d4e5'"],
    'newline separated' => ["voucher_code\n=\n'a1b2c3d4e5'"],
    'in list' => ["voucher_code IN ('a','b')"],
    'is null' => ['voucher_code IS NULL'],
    'is not null' => ['voucher_code IS NOT NULL'],
    'quoted digits' => ["voucher_code = '12345'"],
    'combined with a plain column' => ["order_id = 7 AND voucher_code = 'a1b2c3d4e5'"],
    'negated equality' => ["NOT voucher_code = 'a1b2c3d4e5'"],
    'two equalities OR-ed' => ["voucher_code = 'a' OR voucher_code = 'b'"],
    'parenthesised' => ["(voucher_code = 'a')"],
    'parenthesised group' => ["(voucher_code = 'a' OR voucher_code = 'b') AND order_id = 7"],
    'mixed case column' => ["VOUCHER_CODE = 'a'"],
    'table-qualified' => ["gift_card_items.voucher_code = 'a'"],
]);

it('accepts two different filterable columns joined by a boolean connector', function () {
    expect(assertShape("voucher_code = 'a' AND pin_code = 'b'"))->toBe(['voucher_code', 'pin_code']);
});

it('refuses every shape that would make a masked value searchable rather than confirmable', function (string $where) {
    expect(fn () => assertShape($where))->toThrow(QueryGuardException::class);
})->with([
    // Prefix oracles — recover the value character by character.
    'like prefix' => ["voucher_code LIKE '60%'"],
    'not like' => ["voucher_code NOT LIKE '60%'"],
    'regexp' => ["voucher_code REGEXP '^60'"],
    'rlike' => ["voucher_code RLIKE '^60'"],
    'sounds like' => ["voucher_code SOUNDS LIKE 'abc'"],
    'full-text match' => ["MATCH (voucher_code) AGAINST ('60*')"],
    // Ordering oracles — binary-search the value space.
    'greater than' => ["voucher_code > 'a'"],
    'less or equal' => ["voucher_code <= 'z'"],
    'between' => ["voucher_code BETWEEN 'a' AND 'z'"],
    'the AND of a between' => ["'m' BETWEEN 'a' AND voucher_code = '1'"],
    'the AND of a not between' => ["'m' NOT BETWEEN 'a' AND voucher_code = '1'"],
    'the AND of a between in parentheses' => ["('m' between ('a') and voucher_code IN ('1'))"],
    'a between with IS NULL' => ["'m' BETWEEN 'a' AND voucher_code IS NULL"],
    'a between on another column' => ["id BETWEEN 1 AND 5 AND voucher_code = 'x'"],
    'not equal' => ["voucher_code != 'a'"],
    'ansi not equal' => ["voucher_code <> 'a'"],
    'null-safe equal' => ["voucher_code <=> 'a'"],
    'null-safe equal no spaces' => ["voucher_code<=>'a'"],
    // The same oracles hidden behind an expression or a cast.
    'length' => ["voucher_code = 'a' AND LENGTH(voucher_code) = 10"],
    'substring' => ["SUBSTRING(voucher_code,1,1) = '6'"],
    'left' => ["LEFT(voucher_code,2) = '60'"],
    'instr' => ["INSTR(voucher_code,'60') > 0"],
    'hex wrapper' => ["HEX(voucher_code) = '60'"],
    'binary cast' => ["BINARY voucher_code = 'a'"],
    // Leaks a relation we never authorised (two columns compared, no known value).
    'column comparison' => ['voucher_code = order_reference'],
    'reversed column comparison' => ['order_reference = voucher_code'],
    // Not a literal we can vouch for.
    'double-quoted operand' => ['voucher_code = "a1b2c3d4e5"'],
    'hex literal' => ['voucher_code = 0x36303639'],
    'in with an expression' => ["voucher_code IN ('a', LEFT(x,1))"],
    'in with a column' => ['voucher_code IN (order_reference)'],
    // Truthiness: on a string column `IS TRUE` leaks whether the value starts with a
    // non-zero digit, so only the NULL forms of `IS` may pass.
    'is true' => ['voucher_code IS TRUE'],
    'is not false' => ['voucher_code IS NOT FALSE'],
    'not in' => ["voucher_code NOT IN ('a','b')"],
    'row constructor' => ["(voucher_code, order_id) = ('a', 1)"],
    // Semantics-changing / scan-confusing constructs.
    'collate' => ["voucher_code = 'a' COLLATE utf8mb4_general_ci"],
    'collate before operator' => ["voucher_code COLLATE utf8mb4_bin = 'a'"],
    'block comment' => ["voucher_code/**/LIKE/**/'60%'"],
    'line comment' => ["voucher_code -- \n = 'a'"],
    'hash comment' => ["voucher_code # x\n = 'a'"],
]);

it('refuses a comment even when nothing else about the predicate is wrong', function (string $where) {
    // The vectors above are refused by the RESIDUE check (the column survives the
    // erasure), so the comment ban itself was never exercised — deleting it kept the
    // suite green. Here the equality is vetted and the boolean context is intact, so the
    // comment ban is the only rule that can refuse, and the message pins it.
    expect(fn () => assertShape($where))
        ->toThrow(QueryGuardException::class, 'may not contain SQL comments');
})->with([
    'block comment beside a vetted term' => ["order_id = 1 /* note */ AND voucher_code = 'a'"],
    'line comment before a vetted term' => ["order_id = 1 -- note\n AND voucher_code = 'a'"],
    'hash comment before a vetted term' => ["order_id = 1 # note\n AND voucher_code = 'a'"],
]);

it('refuses a bare number, which MySQL would compare numerically and match on a prefix', function (string $where) {
    // On a string column MySQL coerces BOTH sides to double, and a non-numeric string
    // coerces to its leading digits: `code = 6069` is TRUE for every value starting
    // `6069`, and `code = 0` for every value starting with a non-digit. That is a
    // prefix oracle wearing an equality's clothes. Quoting the value compares exactly
    // — including on a numeric column, where MySQL converts the LITERAL instead.
    expect(fn () => assertShape($where))->toThrow(QueryGuardException::class);
})->with([
    'bare number' => ['voucher_code = 6069'],
    'bare zero' => ['voucher_code = 0'],
    'reversed bare number' => ['6069 = voucher_code'],
    'negative' => ['voucher_code = -6069'],
    'decimal' => ['voucher_code = 60.69'],
    'group test over digit prefixes' => ['voucher_code IN (0,1,2,3,4,5,6,7,8,9)'],
]);

it('refuses a term that another operator binds to, even though the term itself is an equality', function (string $where) {
    // The audit finding this class came from: `379 = voucher_code >> 4` IS a literal
    // equality by shape, but MySQL binds `>>` tighter, so the comparison is against a
    // SHIFTED value — a bisection that recovers the value in ~21 calls, and one that
    // also defeats MAX_VALUES (a single masked `&` group-tests half the domain).
    expect(fn () => assertShape($where))->toThrow(QueryGuardException::class);
})->with([
    'right shift' => ["'379' = voucher_code >> 4"],
    'left shift' => ["'379' = voucher_code << 4"],
    'bitwise and' => ["'6069' = voucher_code & 65535"],
    'bitwise or' => ["'6069' = voucher_code | 1"],
    'bitwise xor' => ["'6069' = voucher_code ^ 1"],
    'plus' => ["'379' = voucher_code + 1"],
    'minus' => ["'379' = voucher_code - 1"],
    'multiply' => ["'379' = voucher_code * 2"],
    'divide' => ["'379' = voucher_code / 2"],
    'modulo' => ["'379' = voucher_code % 10"],
    'div keyword' => ["'379' = voucher_code DIV 2"],
    'trailing arithmetic on the left form' => ["voucher_code = 'a' + 1"],
]);

it('refuses two vetted terms chained so one feeds the other', function (string $where) {
    // Each half is individually legal; chained, the FIRST term's boolean result becomes
    // an operand of the second — i.e. a comparison against another masked column, the
    // shape we promise to refuse.
    expect(fn () => assertShape($where))->toThrow(QueryGuardException::class);
})->with([
    'equality chained to a column' => ["voucher_code = 'known' = pin_code"],
    'is null chained' => ['voucher_code IS NULL = pin_code'],
    'in chained' => ["voucher_code IN ('a') = pin_code"],
    // Adjacent literals concatenate in MySQL, which would otherwise feed the reversed
    // shape a fresh operand and hide the chain.
    'adjacent literals' => ["voucher_code = 'a' 'b' = pin_code"],
    'chained to a literal' => ["voucher_code = 'a' = 'b'"],
]);

it('accepts a parenthesised comparison even when something wraps its result', function (string $where) {
    // Deliberate, and the reason `(` / `)` are allowed delimiters: the parenthesis forces
    // MySQL to evaluate the comparison FIRST, so whatever wraps it operates on the
    // resulting boolean and never on the masked value — it learns the same single bit the
    // bare equality already discloses. Pinned as a test because this is the argument that
    // makes the boolean-context check sound; if it ever stops holding, this should fail.
    expect(assertShape($where))->toContain('voucher_code');
})->with([
    'shifted result' => ["(voucher_code = 'a') >> 4"],
    'result compared' => ["(voucher_code = 'a') = 1"],
    'result wrapped in a function' => ["isnull(voucher_code = 'a')"],
    'result on the right' => ["4 >> (voucher_code = 'a')"],
]);

it('refuses connectors whose meaning depends on sql_mode', function (string $where) {
    // `||` is string concatenation under PIPES_AS_CONCAT, so a term joined by it is not
    // reliably a boolean composition. Spell connectors out.
    expect(fn () => assertShape($where))->toThrow(QueryGuardException::class);
})->with([
    'pipes' => ["voucher_code = 'a' || pin_code = 'b'"],
    'ampersands' => ["voucher_code = 'a' && pin_code = 'b'"],
]);

it('accepts a wildcard character inside the literal — `=` never interprets it', function () {
    // The guard vets the OPERATOR, and a literal reaching `=` is compared whole: `%` is
    // an ordinary character there, not a wildcard. Worth pinning, because it is the one
    // case where allowing a literal through could look like allowing a LIKE.
    expect(assertShape("voucher_code = '60%'"))->toBe(['voucher_code']);
    expect(fn () => assertShape("voucher_code LIKE '60%'"))->toThrow(QueryGuardException::class);
});

it('cannot have its operator disguised by a mis-paired string literal', function () {
    // The residual `NO_BACKSLASH_ESCAPES` weakness cannot promote a search operator to
    // equality: the operator's bytes sit OUTSIDE any quote in both the scanner's and
    // MySQL's reading, so a `LIKE` still reads as `LIKE` here and leaves residue.
    expect(fn () => assertShape("voucher_code LIKE '\\' = '"))
        ->toThrow(QueryGuardException::class);
});

it('refuses a shape that hides beside an accepted one on the same column', function () {
    expect(fn () => assertShape("voucher_code = 'a' OR voucher_code LIKE 'b%'"))
        ->toThrow(QueryGuardException::class);
});

it('refuses a smuggled control character as a class, whatever the caller does with it', function (string $where) {
    // These vectors are chosen so the control-character rejection is the ONLY thing that
    // can refuse them — no masked column left in residue, boolean context intact. An
    // earlier version of this test used fragments that also tripped the residue check,
    // so the defence could be deleted with the suite still green (a review caught it by
    // mutation). Assert on the message too, so a future rewrite cannot quietly reroute
    // the rejection to a different rule and still look covered.
    expect(fn () => assertShape($where))
        ->toThrow(QueryGuardException::class, 'control character');
})->with([
    // The erasure sentinel: a forged one would be read as "a term was vetted here".
    'sentinel alone' => ["order_id = 1 AND \x1f"],
    'sentinel beside a plain column' => ["order_id = \x1f"],
    // The redaction placeholder: this is the one that mattered. Planted inside a
    // double-quoted literal it survives to redaction, where the restore step puts the
    // masked value BACK into the audit trail; an out-of-range index instead makes the
    // recorded predicate differ from the one that ran.
    'placeholder restores the redacted value' => ["voucher_code = 'a1b2c3d4e5' AND \"\x1e0\x1e\" = \"\x1e0\x1e\""],
    'placeholder with an out-of-range index' => ["voucher_code = 'a1b2c3d4e5' AND \"\x1e9\x1e\" = \"x\""],
    'placeholder without any masked column' => ["order_id = \x1e0\x1e"],
    // Any other C0 control is refused for the same reason: the class is closed, not the
    // two bytes that happen to be load-bearing today.
    'NUL byte' => ["order_id = 1\x00"],
    'vertical tab' => ["order_id = \x0b1"],
]);

it('leaves ordinary whitespace alone while refusing control characters', function () {
    // Tab / newline / CR are whitespace in SQL and appear in hand-written conditions.
    expect(assertShape("voucher_code\t=\r\n'a1b2c3d4e5'"))->toBe(['voucher_code']);
});

it('caps how many values one call may test against masked columns', function () {
    $items = implode(',', array_fill(0, MaskedPredicateGuard::MAX_VALUES + 1, "'x'"));

    expect(fn () => assertShape("voucher_code IN ({$items})"))
        ->toThrow(QueryGuardException::class, 'at most 50 values');

    // An OR chain is an IN spelled out — it must hit the same ceiling, or the cap would
    // only be theatre (group testing would just use OR instead).
    $chain = implode(' OR ', array_fill(0, MaskedPredicateGuard::MAX_VALUES + 1, "voucher_code = 'x'"));

    expect(fn () => assertShape($chain))->toThrow(QueryGuardException::class, 'at most 50 values');

    // The cap counts across columns, not per column.
    $half = (int) (MaskedPredicateGuard::MAX_VALUES / 2) + 1;
    $across = implode(' OR ', array_merge(
        array_fill(0, $half, "voucher_code = 'x'"),
        array_fill(0, $half, "pin_code = 'y'")
    ));

    expect(fn () => assertShape($across))->toThrow(QueryGuardException::class, 'at most 50 values');

    // Just inside the cap still passes.
    $atCap = implode(',', array_fill(0, MaskedPredicateGuard::MAX_VALUES, "'x'"));

    expect(assertShape("voucher_code IN ({$atCap})"))->toBe(['voucher_code']);
});

it('refuses a masked column the project did not mark filterable', function () {
    // The blanket 0.3.3 rule still applies to everything outside `masking.filterable`,
    // and the guard — not the caller — enforces it, so the order cannot be got wrong.
    expect(fn () => assertShape("pesel = '44051401359'"))
        ->toThrow(QueryGuardException::class, 'masked column [pesel]');
    expect(fn () => assertShape("pesel LIKE '44%'"))
        ->toThrow(QueryGuardException::class, 'masked column [pesel]');
});

it('only treats a column as filterable in the table the project listed', function () {
    // Same column name, different table → still masked, so the blanket refusal applies.
    expect(fn () => assertShape("voucher_code = 'a'", 'invoices'))
        ->toThrow(QueryGuardException::class, 'masked column [voucher_code]');

    // …and with no table context at all, filterability is never granted.
    expect(fn () => predicateGuard()->assertPredicate("voucher_code = 'a'", null))
        ->toThrow(QueryGuardException::class, 'masked column [voucher_code]');
});

it('refuses a predicate that is not a plain boolean expression', function (string $where) {
    // These live in the guard, not at the call site: a predicate it vouches for has to be
    // a predicate, not a smuggled clause — and `read_query` reuses this method without
    // inheriting a checklist. A subquery in particular reaches ANOTHER table, where
    // masking resolves under the wrong table.
    expect(fn () => assertShape($where))->toThrow(QueryGuardException::class);
})->with([
    'set operation' => ["1=1 UNION SELECT voucher_code FROM gift_card_items"],
    'injected group by' => ['1=1 GROUP BY voucher_code'],
    'injected group by with a comment' => ['1=1 GROUP/**/BY id'],
    'injected order by with a comment' => ['1=1 ORDER/* x */BY id'],
    'injected order by' => ['1=1 ORDER BY voucher_code'],
    'injected having' => ['1=1 HAVING count(*) > 5'],
    'subquery' => ['order_id IN (SELECT id FROM orders)'],
    // A subquery shielded by parentheses beside a vetted term — the shape check alone
    // would not see it, which is why the clause guard belongs in the same entry point.
    'subquery beside a vetted term' => ["(SELECT 1) = (voucher_code = 'a')"],
]);

it('returns nothing for a predicate that touches no masked column', function () {
    expect(assertShape("order_id = 7 AND status = 'paid'"))->toBe([]);
    expect(assertShape(''))->toBe([]);
});

it('does not mistake a literal containing a column name for a reference to it', function () {
    // Literal collapsing happens inside the guard, so a value that merely spells a
    // masked column name is not read as one.
    expect(assertShape("note = 'voucher_code'"))->toBe([]);
});

it('never leaves a masked value in the audit fragment, in ANY accepted spelling', function (string $where) {
    // Property over the WHOLE acceptance surface, not a hand-picked example. The first
    // cut of redaction passed its own examples while missing back-ticked and qualified
    // columns — the same asymmetry that produced the round-1 blocker (a shape tested on
    // the way IN, but not on the way OUT). If a spelling is accepted, its value must not
    // survive into the trail; asserting that once covers every spelling we ever add.
    $guard = predicateGuard();

    expect($guard->redactMaskedLiterals($where, $guard->assertPredicate($where, 'gift_card_items')))
        ->not->toContain('SECRETVALUE');
})->with([
    'equality' => ["voucher_code = 'SECRETVALUE'"],
    'no spaces' => ["voucher_code='SECRETVALUE'"],
    'reversed' => ["'SECRETVALUE' = voucher_code"],
    'back-ticked' => ["`voucher_code` = 'SECRETVALUE'"],
    'back-ticked reversed' => ["'SECRETVALUE' = `voucher_code`"],
    'back-ticked qualified' => ["`gift_card_items`.`voucher_code` = 'SECRETVALUE'"],
    'qualified' => ["gift_card_items.voucher_code = 'SECRETVALUE'"],
    'newline separated' => ["voucher_code\n=\n'SECRETVALUE'"],
    'in list' => ["voucher_code IN ('SECRETVALUE','other')"],
    'in list no spaces' => ["voucher_code IN('SECRETVALUE')"],
    'back-ticked in list' => ["`voucher_code` IN ('SECRETVALUE')"],
    'mixed case column' => ["VOUCHER_CODE = 'SECRETVALUE'"],
    'combined with a plain column' => ["order_id = 7 AND voucher_code = 'SECRETVALUE'"],
    'negated' => ["NOT voucher_code = 'SECRETVALUE'"],
    'parenthesised' => ["(voucher_code = 'SECRETVALUE')"],
    'two columns' => ["voucher_code = 'SECRETVALUE' AND pin_code = 'SECRETVALUE'"],
    'or chain' => ["voucher_code = 'SECRETVALUE' OR voucher_code = 'other'"],
    // A masked column's name spelled inside an ORDINARY literal must not re-pair the
    // quotes and drag the real value out of redaction.
    'column name inside another literal' => ["note = 'x voucher_code = ' AND voucher_code = 'SECRETVALUE'"],
]);

/**
 * The hand-written list above is a list of spellings SOMEBODY THOUGHT OF, and that is
 * exactly how the leak got through twice: round 2 missed `` `code` = 'secret' ``, and the
 * fix for it was written with a space — so `` `code`IN('secret') ``, one character away
 * from a case that WAS listed, still wrote the credential to the audit log.
 *
 * So the surface is GENERATED: every combination of how a column may be qualified, how it
 * may be quoted, and what may sit between the tokens. Whatever the guard accepts out of
 * that product must not leave its value behind. New separators or quotings extend the
 * product, not a list someone has to remember to append to.
 */
it('never leaves a masked value in the trail, over the GENERATED spelling surface', function () {
    $guard = predicateGuard();

    $columns = ['voucher_code', '`voucher_code`', 'gift_card_items.voucher_code',
        '`gift_card_items`.`voucher_code`', 'gift_card_items.`voucher_code`', 'VOUCHER_CODE'];
    $gaps = ['', ' ', '  ', "\t", "\n", "\r\n"];
    $shapes = [
        fn (string $c, string $g): string => "{$c}{$g}={$g}'SECRETVALUE'",
        fn (string $c, string $g): string => "'SECRETVALUE'{$g}={$g}{$c}",
        fn (string $c, string $g): string => "{$c}{$g}IN{$g}({$g}'SECRETVALUE'{$g})",
        fn (string $c, string $g): string => "{$c}{$g}in{$g}({$g}'SECRETVALUE'{$g},{$g}'zz'{$g})",
        fn (string $c, string $g): string => "order_id = 7 AND {$c}{$g}={$g}'SECRETVALUE'",
        fn (string $c, string $g): string => "NOT {$c}{$g}={$g}'SECRETVALUE'",
    ];

    $accepted = 0;
    $leaked = [];

    foreach ($columns as $column) {
        foreach ($gaps as $gap) {
            foreach ($shapes as $shape) {
                $where = $shape($column, $gap);

                try {
                    $used = $guard->assertPredicate($where, 'gift_card_items');
                } catch (QueryGuardException) {
                    continue;   // Refused outright — nothing reaches the trail.
                }

                // A spelling with NO separator (`voucher_codeIN('x')`) is one token for
                // this package's tokeniser AND for MySQL's lexer — both read it as the
                // identifier `voucher_codein`, so the statement does not parse, the tool
                // returns the database error, and `$audit->log` (which runs only after a
                // successful run) is never reached. Not a leak, and excluded on that
                // reasoning rather than by listing the six strings it produces.
                if (preg_match('/(?<![a-z0-9_])voucher_code(?![a-z0-9_])/i', $where) !== 1) {
                    continue;
                }

                $accepted++;

                if (str_contains($guard->redactMaskedLiterals($where, $used), 'SECRETVALUE')) {
                    $leaked[] = $where;
                }
            }
        }
    }

    expect($leaked)->toBe([]);
    // Guards the guard: if a future change refused everything, the property above would
    // pass vacuously and stop being evidence of anything.
    expect($accepted)->toBeGreaterThan(100);
});

it('strips the values compared against masked columns, keeping ordinary literals', function () {
    $guard = predicateGuard();

    // Only the vetted shapes are rewritten, so the trail keeps the parts that carry no
    // secret — otherwise redaction would cost more audit fidelity than it buys.
    expect($guard->redactMaskedLiterals("voucher_code = 'a1b2c3d4e5' AND status = 'paid'", ['voucher_code']))
        ->toBe("voucher_code = [redacted] AND status = 'paid'");

    expect($guard->redactMaskedLiterals("voucher_code IN ('a','b')", ['voucher_code']))
        ->toBe('voucher_code IN ([redacted])');

    // Reversed form is normalised, not left carrying the value.
    expect($guard->redactMaskedLiterals("'a1b2c3d4e5' = voucher_code", ['voucher_code']))
        ->toBe('voucher_code = [redacted]');

    // Both columns of a two-column predicate are stripped.
    expect($guard->redactMaskedLiterals("voucher_code = 'a' AND pin_code = 'b'", ['voucher_code', 'pin_code']))
        ->toBe('voucher_code = [redacted] AND pin_code = [redacted]');

    // IS NULL carries no value, so there is nothing to strip.
    expect($guard->redactMaskedLiterals('voucher_code IS NULL', ['voucher_code']))
        ->toBe('voucher_code IS NULL');

    // Nothing masked → the fragment is recorded verbatim.
    expect($guard->redactMaskedLiterals("status = 'paid'", []))->toBe("status = 'paid'");
});

it('redacts a value repeated on an ORDINARY column, not just on the masked one', function () {
    // The trail must not become another place the secret lives — and it did, via one
    // extra `AND`: only the vetted term was rewritten, so the same value copied onto a
    // plain column was written out in full. Matched on the literal's TEXT, so it does not
    // depend on recognising which column the copy sits on.
    $guard = predicateGuard();

    $where = "voucher_code = 'SECRETVALUE' AND note = 'SECRETVALUE'";
    expect($guard->redactMaskedLiterals($where, $guard->assertPredicate($where, 'gift_card_items')))
        ->toBe('voucher_code = [redacted] AND note = [redacted]');

    // An IN item repeated elsewhere is caught too.
    $where = "voucher_code IN ('S1','S2') AND note = 'S2'";
    expect($guard->redactMaskedLiterals($where, $guard->assertPredicate($where, 'gift_card_items')))
        ->toBe('voucher_code IN ([redacted]) AND note = [redacted]');

    // An unrelated literal still survives — redaction must not cost the whole trail.
    $where = "voucher_code = 'SECRETVALUE' AND status = 'paid'";
    expect($guard->redactMaskedLiterals($where, $guard->assertPredicate($where, 'gift_card_items')))
        ->toBe("voucher_code = [redacted] AND status = 'paid'");
});

it('keeps the audit trail parseable when a back-tick was the only separator', function () {
    // Absorbing the quoting back-ticks removes the only thing separating the previous
    // keyword from the column, so `…'S1'AND`pin_code`='S2'` came out as `…ANDpin_code`:
    // `AND` fused into the identifier and the trail stopped parsing as SQL.
    $guard = predicateGuard();
    $where = "`voucher_code`='S1'AND`pin_code`='S2'";

    $redacted = $guard->redactMaskedLiterals($where, $guard->assertPredicate($where, 'gift_card_items'));

    expect($redacted)
        ->toContain('AND pin_code')
        ->not->toContain('ANDpin_code')
        ->not->toContain('S1')
        ->not->toContain('S2');
});

it('keeps redaction offsets honest when the fragment carries multi-byte text', function (string $note) {
    // Redaction locates terms in a normalised copy and cuts them out of the original BY
    // OFFSET, which is only sound while the normalisation maps one byte to one byte.
    // `strtolower` (byte-wise, untouched above 0x7F), `str_replace` of a back-tick and
    // `\s` without the /u flag all satisfy that — but the failure mode if one ever stops
    // doing so is silent and ugly: the cut lands mid-term, so the trail can misreport what
    // ran, or leave the value in place. Multi-byte text is where that would show first.
    $guard = predicateGuard();
    $where = "note = '{$note}' AND voucher_code = 'SECRETVALUE'";

    $redacted = $guard->redactMaskedLiterals($where, $guard->assertPredicate($where, 'gift_card_items'));

    expect($redacted)
        ->toBe("note = '{$note}' AND voucher_code = [redacted]")
        ->not->toContain('SECRETVALUE');
})->with([
    'polish diacritics' => ['zażółć gęślą jaźń'],
    'cjk' => ['日本語テキスト'],
    'emoji (4-byte)' => ['emoji 🎁🎉'],
    'latin-1 supplement' => ['ÄÖÜ ß'],
]);

it('refuses a forged placeholder at the redaction entry point too, not only via assertPredicate', function () {
    // redactMaskedLiterals() is public and takes its own string. Its safety argument is
    // that the caller cannot spell the placeholder byte — which was TRUE for the package's
    // own path and unenforced everywhere else, i.e. a contract between two methods rather
    // than inside either. Asserted here so a second caller (read_query, next thread)
    // cannot inherit the promise without the check.
    $guard = predicateGuard();

    expect(fn () => $guard->redactMaskedLiterals("voucher_code = 'a\x1e0\x1eb'", ['voucher_code']))
        ->toThrow(QueryGuardException::class, 'control character');
});

it('refuses a fragment whose literals depend on the sql_mode quoting rules', function () {
    // The guard runs BEFORE QueryGuard::validate() sees the assembled statement, so it may
    // not rely on that later pass: everything it does — collapsing, erasure, boolean
    // context — is only meaningful once the fragment parses the same way here and on the
    // server.
    //
    // Honest about what this covers: the refusal is DOUBLED inside assertPredicate — the
    // explicit scanner call at the top, and assertNoSubquery(), which normalises through
    // the same scanner. Mutating either one alone leaves this green, so it pins the
    // BEHAVIOUR, not one line. The explicit call is kept anyway: it makes this method
    // self-contained (read_query reuses it without inheriting a checklist) instead of
    // resting on a sibling check happening to normalise first.
    expect(fn () => predicateGuard()->assertPredicate(
        "note = 'x\\' -- ' AND voucher_code = 'S'",
        'gift_card_items'
    ))->toThrow(QueryGuardException::class, 'different MySQL sql_mode');
});

it('refuses a back-quoted identifier that carries a predicate (shape-guard bypass)', function () {
    // One identifier to MySQL; neutralising the back-ticks made this read as a vouched-for
    // equality, leaving the SERVER's "unknown column" as the only thing refusing it.
    expect(fn () => predicateGuard()->assertPredicate(
        "`voucher_code = 'S'` IS NULL",
        'gift_card_items'
    ))->toThrow(QueryGuardException::class, 'back-quoted identifier');
});

it('redacts a repeated value however it is wrapped', function (string $fragment) {
    // An exact-match repeat check was routed around by the most natural diagnostic spelling
    // there is — "find it by code, or by a mention in the note" — and by a trailing space or
    // different case, which MySQL's default collation matches anyway. The check compares the
    // value INSIDE the quotes, case-insensitively, so a wrapper no longer smuggles it into
    // the trail.
    $guard = predicateGuard();
    $columns = $guard->assertPredicate($fragment, 'gift_card_items');

    expect($guard->redactMaskedLiterals($fragment, $columns))
        ->not->toContain('ABCD1234EF');
})->with([
    'wrapped in wildcards' => ["voucher_code = 'ABCD1234EF' OR note LIKE '%ABCD1234EF%'"],
    'prefix wildcard' => ["voucher_code = 'ABCD1234EF' OR note LIKE 'ABCD1234EF%'"],
    'trailing space' => ["voucher_code = 'ABCD1234EF' OR note = 'ABCD1234EF '"],
    'exact repeat' => ["voucher_code = 'ABCD1234EF' OR note = 'ABCD1234EF'"],
]);

it('redacts a repeated value spelled in a different case', function () {
    $guard = predicateGuard();
    $fragment = "voucher_code = 'ABCD1234EF' OR note = 'abcd1234ef'";
    $columns = $guard->assertPredicate($fragment, 'gift_card_items');

    expect($guard->redactMaskedLiterals($fragment, $columns))->not->toContain('abcd1234ef');
});

it('redacts a value containing a doubled quote (verifier/redactor drift)', function (string $fragment) {
    // Third time this class appeared: verification and redaction disagreed about back-ticks,
    // then about a missing separator, then about the DOUBLED QUOTE. `'a''b'` is ONE literal
    // to MySQL and to the scanner, and was TWO to the regex redaction still used here — so a
    // shape that verified could not be located to cut, and the value went to the audit log
    // verbatim. Both readings now come from one scan, which is why there is no next spelling.
    $guard = predicateGuard();
    $columns = $guard->assertPredicate($fragment, 'gift_card_items');

    expect($guard->redactMaskedLiterals($fragment, $columns))->not->toContain('REALSECRET9');
})->with([
    'equality' => ["voucher_code = 'X''REALSECRET9'"],
    'in list' => ["voucher_code IN ('a''b','REALSECRET9')"],
]);

it('redaction re-establishes the quoting on its own input', function () {
    // Public method, reachable with its own string: a fragment whose literals re-pair would
    // have it cut the wrong spans and write back the very value it exists to remove.
    expect(fn () => predicateGuard()->redactMaskedLiterals(
        "note = 'x\\' -- ' AND voucher_code = 'S'",
        ['voucher_code']
    ))->toThrow(QueryGuardException::class);
});

it('collapses single-quoted literals idempotently, the scanner\'s way', function () {
    expect(MaskedPredicateGuard::collapseSingleQuotedLiterals("a = 'x'"))->toBe("a = ''");
    expect(MaskedPredicateGuard::collapseSingleQuotedLiterals("a = ''"))->toBe("a = ''");

    // The doubled quote is ONE literal — to MySQL, to SqlQuoteScanner and now here too.
    // The old regex read it as two, and a docblock elsewhere asserted the two readings
    // agreed; they agreed only by luck (the residue failed closed).
    expect(MaskedPredicateGuard::collapseSingleQuotedLiterals("a = 'x''y'"))->toBe("a = ''");

    // A double quote outside a literal is refused upstream, so it can never reach a shape.
    expect(fn () => MaskedPredicateGuard::collapseSingleQuotedLiterals('a = "x"'))
        ->toThrow(QueryGuardException::class);
});

it('reads a column name with $ as one name (0.4.1)', function () {
    $guard = new MaskedPredicateGuard(
        new ColumnMasker(
            patterns: ['code', 'code$', '$code', 'pay$code'],
            allowlist: [],
            partial: [],
            placeholder: '[masked]',
            scrubJson: false,
            filterable: ['items' => ['code', 'code$', '$code', 'pay$code']],
        ),
        new QueryGuard,
    );

    foreach (['code', 'code$', '$code', 'pay$code', '`pay$code`', 'x$t.code', 'items.pay$code'] as $column) {
        $name = trim(substr((string) strrchr('.'.$column, '.'), 1), '`');

        expect($guard->assertPredicate("{$column} = 'SECRET'", 'items'))->toContain($name);
        expect($guard->redactMaskedLiterals("{$column} = 'SECRET'", [$name]))->toBe("{$name} = [redacted]");

        // The residue of a refused shape has to be found, also when the name ends with `$`.
        foreach (["{$column} LIKE 'S%'", "{$column} > 'S'", "LENGTH({$column}) = '6'", "{$column} = id"] as $probe) {
            expect(fn () => $guard->assertPredicate($probe, 'items'))->toThrow(QueryGuardException::class);
        }
    }

    // A column that merely contains the name is refused with it, as before: too much, not too little.
    foreach (["x\$code LIKE 'a%'", "code\$x > 'a'", "x\$code = 'S'", "code = 'S' AND x\$code LIKE 'a%'"] as $probe) {
        expect(fn () => $guard->assertPredicate($probe, 'items'))->toThrow(QueryGuardException::class, 'may only be compared');
    }
    expect($guard->assertPredicate("x\$codes LIKE 'a%' AND code = 'S'", 'items'))->toBe(['code']);

    // A name that ends or starts like a connector does not connect anything.
    foreach (["x\$and code = 'S'", "code = 'S' and\$x"] as $probe) {
        expect(fn () => $guard->assertPredicate($probe, 'items'))->toThrow(QueryGuardException::class, 'must stand on its own');
    }
});

it('finds a refused shape of a name with $ whose parts are not masked (0.4.1)', function () {
    $columns = ['pay$', '$key'];
    $guard = new MaskedPredicateGuard(
        new ColumnMasker(patterns: $columns, allowlist: [], partial: [], placeholder: '[masked]', scrubJson: false, filterable: ['items' => $columns]),
        new QueryGuard,
    );

    foreach ($columns as $column) {
        expect($guard->assertPredicate("{$column} = 'S'", 'items'))->toBe([$column]);

        foreach (["{$column} LIKE 'S%'", "{$column} > 'S'", "LENGTH({$column}) = '6'"] as $probe) {
            expect(fn () => $guard->assertPredicate($probe, 'items'))->toThrow(QueryGuardException::class, 'may only be compared');
        }
    }

    // A longer name is another column, and is only refused when a masked name shows up in it as a piece.
    expect($guard->assertPredicate("pay\$\$x LIKE 'a%' AND pay\$ = 'S'", 'items'))->toBe(['pay$']);
    expect(fn () => $guard->assertPredicate("x\$key LIKE 'a%' AND \$key = 'S'", 'items'))->toThrow(QueryGuardException::class);
});
