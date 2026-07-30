<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Security;

/**
 * PCRE calls that fail CLOSED.
 *
 * `preg_replace()` and friends return `null` when the engine gives up — a JIT stack
 * overflow, a backtrack limit, a bad UTF-8 subject. PHP does not throw; the caller is
 * expected to check. Every guard in this package casts the result to string instead,
 * and `(string) null` is `''` — so an engine failure silently hands the scanners an
 * EMPTY subject, in which nothing matches and everything is therefore allowed.
 *
 * That is not hypothetical. A predicate carrying ~16 KB of backslashes inside a
 * properly closed literal blows the JIT stack of the literal-collapsing pattern, and
 * the masked-column policy then reads `''`: no set-operation scan, no subquery check,
 * no masked identifier, no shape check. `count_rows` becomes an unrestricted boolean
 * oracle over the whole schema. The blanket refusal shipped in 0.3.3 fails the same
 * way, through the same cast.
 *
 * The rule this class exists to make unforgettable: in a security scanner, a regex
 * that did not run is NOT a regex that matched nothing. Refuse instead. An honest
 * diagnostic query never comes close to these limits, so the false-positive cost is
 * nil, while the failure it prevents is total.
 *
 * `preg_match()` needs a wrapper too, and the direction is the opposite of what it looks
 * like. Nearly every check here is written "if the pattern MATCHES, refuse":
 *
 *     if (preg_match($bad, $sql) === 1) { throw … }
 *
 * On an engine failure that returns `false`, `false === 1` is `false`, and the refusal
 * does not happen — the permissive branch. So `=== 1` fails OPEN, not closed, for exactly
 * the shape this package writes most. Use matches() there.
 *
 * The inverse shape — `$ok = preg_match($good, $x) === 1; if (! $ok) throw` — does fail
 * closed on its own, because a non-match and a failure both deny. Those may stay as they
 * are, and are marked where they occur.
 */
final class Pcre
{
    /**
     * @throws QueryGuardException if the engine could not complete the match
     */
    public static function replace(string $pattern, string $replacement, string $subject): string
    {
        $result = preg_replace($pattern, $replacement, $subject);

        if ($result === null) {
            throw self::failure();
        }

        return $result;
    }

    /**
     * @param  callable(array<int|string, string>): string  $callback
     *
     * @throws QueryGuardException if the engine could not complete the match
     */
    public static function replaceCallback(string $pattern, callable $callback, string $subject): string
    {
        $result = preg_replace_callback($pattern, $callback, $subject);

        if ($result === null) {
            throw self::failure();
        }

        return $result;
    }

    /**
     * Did the pattern match? Refuses if the question could not be answered.
     *
     * For every check of the form "if this matches, refuse" — where a bare `=== 1` turns
     * an engine failure into a silent pass.
     *
     * @throws QueryGuardException if the engine could not complete the match
     */
    public static function matches(string $pattern, string $subject): bool
    {
        $result = preg_match($pattern, $subject);

        if ($result === false) {
            throw self::failure();
        }

        return $result === 1;
    }

    /**
     * Refuse if the LAST pcre call did not complete. For `preg_match_all`, whose falsy
     * error return is indistinguishable from "no match" at the call site.
     *
     * @throws QueryGuardException
     */
    public static function assertNoError(): void
    {
        if (preg_last_error() !== PREG_NO_ERROR) {
            throw self::failure();
        }
    }

    private static function failure(): QueryGuardException
    {
        // The reason is deliberately not echoed back: it is an engine detail, and the
        // caller's only useful move is to send a smaller, simpler condition.
        return new QueryGuardException(
            'The query was too complex to analyse safely and was refused. Simplify it — '
            .'a diagnostic query never needs to be this long or this deeply nested.'
        );
    }
}
