<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Security\ColumnMasker;
use Decocode\LaravelMcp\Security\MaskedPredicateGuard;
use Decocode\LaravelMcp\Security\Pcre;
use Decocode\LaravelMcp\Security\QueryGuard;
use Decocode\LaravelMcp\Security\QueryGuardException;
use Decocode\LaravelMcp\Security\TableBlocklist;

/**
 * A regex that did not RUN is not a regex that matched NOTHING.
 *
 * Every scanner in this package answers a question of the form "does this SQL contain
 * something we refuse". `preg_*` signals an engine failure with `null`/`false`, and the
 * package used to cast that away — so an over-long or pathological subject turned every
 * one of those answers into "no, it contains nothing", i.e. allow. These tests pin the
 * opposite behaviour on the paths where it decided access.
 *
 * The subject below is ~16 KB of backslashes inside a properly CLOSED literal: legal SQL
 * that MySQL parses without complaint, but enough to exhaust the PCRE JIT stack of the
 * literal-collapsing pattern.
 */
function pcreBlowoutSubject(string $prefix): string
{
    return $prefix." '".str_repeat('\\', 16384)."'";
}

it('refuses instead of returning an empty subject when the engine gives up', function () {
    expect(fn () => Pcre::replace("/'(?:[^'\\\\]|\\\\.)*'/", "''", pcreBlowoutSubject('x <>')))
        ->toThrow(QueryGuardException::class, 'too complex to analyse safely');
});

it('completes normally when the engine can do its job', function () {
    expect(Pcre::replace("/'(?:[^'\\\\]|\\\\.)*'/", "''", "a = 'x'"))->toBe("a = ''");
});

it('assertNoError refuses after a match that could not complete', function () {
    // Provoke a real engine error, then assert the guard notices it.
    @preg_match("/'(?:[^'\\\\]|\\\\.)*'/", pcreBlowoutSubject('x <>'));

    expect(fn () => Pcre::assertNoError())->toThrow(QueryGuardException::class);
});

it('assertNoError passes after a match that completed', function () {
    preg_match('/a/', 'abc');

    expect(fn () => Pcre::assertNoError())->not->toThrow(QueryGuardException::class);
});

/**
 * The blocklist is the check that keeps `read_query` out of the control-plane tables,
 * and `read_query` caps no lengths — so this is the path where the fail-open cast was
 * reachable with a plain tool call. Before the fix this returned null (= nothing
 * blocked) for a statement that plainly names a blocked table.
 */
it('refuses a statement it cannot scan rather than reporting no blocked table', function () {
    $blocklist = new TableBlocklist(['sessions', 'password_resets', 'mcp_*']);

    expect($blocklist->firstBlockedReference('SELECT id FROM sessions'))->toBe('sessions');

    expect(fn () => $blocklist->firstBlockedReference(
        pcreBlowoutSubject('SELECT id FROM sessions WHERE x <>')
    ))->toThrow(QueryGuardException::class);
});

/**
 * Stated as the PROPERTY, not as one implementation of it: on a subject it cannot scan,
 * this check must never answer "no positional sort". Refusing and detecting are both
 * acceptable; only the permissive answer is a bug. Written this way because the path
 * happens to survive today (QueryGuard::stripStringLiterals already fell back to the
 * untouched SQL, so the tail stays visible) — asserting a throw would pin the mechanism
 * instead of the guarantee, and would start failing the day the mechanism improves.
 */
it('never answers "no positional sort" for a subject it could not scan', function () {
    $guard = new QueryGuard;

    expect($guard->hasPositionalSort('SELECT id FROM t ORDER BY 2'))->toBeTrue();

    $hostile = pcreBlowoutSubject('SELECT id FROM t WHERE x <>').' ORDER BY 2';

    try {
        expect($guard->hasPositionalSort($hostile))->toBeTrue();
    } catch (QueryGuardException) {
        expect(true)->toBeTrue();
    }
});

it('refuses an identifier scan it could not run rather than reporting no masked column', function () {
    $masker = new ColumnMasker(
        patterns: ['pesel'],
        allowlist: [],
        partial: [],
        placeholder: '[masked]',
        scrubJson: false,
    );

    expect($masker->maskedIdentifiers("pesel = 'x'", 'people'))->toBe(['pesel']);

    expect(fn () => $masker->maskedIdentifiers(pcreBlowoutSubject("pesel = 'x' AND y <>"), 'people'))
        ->toThrow(QueryGuardException::class);
})->skip(
    fn (): bool => preg_match_all('/[a-z0-9_]+/i', pcreBlowoutSubject("pesel = 'x' AND y <>"), $m) !== false,
    'the identifier pattern is linear and does not blow up on this subject; assertNoError still guards it'
);

/**
 * The length cap is the defence that cannot itself fail — it runs before any pattern
 * touches the text. It matters because the blow-up threshold (~16 KB) sits ABOVE it:
 * in `count_rows` the cap is what actually refuses these, and Pcre is the net beneath.
 */
it('caps predicate length before any pattern reads the text', function () {
    $guard = new MaskedPredicateGuard(
        new ColumnMasker(
            patterns: ['pesel'],
            allowlist: [],
            partial: [],
            placeholder: '[masked]',
            scrubJson: false,
        ),
        new QueryGuard,
    );

    $tooLong = "id = 1 AND note = '".str_repeat('x', MaskedPredicateGuard::MAX_LENGTH)."'";

    expect(fn () => $guard->assertPredicate($tooLong, 'people'))
        ->toThrow(QueryGuardException::class, 'longer than '.MaskedPredicateGuard::MAX_LENGTH.' bytes');

    // Just under the cap still works, so the cap is not quietly refusing everything.
    $fits = "id = 1 AND note = '".str_repeat('x', MaskedPredicateGuard::MAX_LENGTH - 30)."'";

    expect($guard->assertPredicate($fits, 'people'))->toBe([]);
});
