<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Security;

use RuntimeException;

class QueryGuardException extends RuntimeException
{
    /**
     * The masking RULES this refusal was about — patterns from the project's config, never
     * the caller's own tokens.
     *
     * The distinction is the whole point. `maskedIdentifiers()` returns whatever the caller
     * wrote that happened to match a glob, and with `*voucher_code*` in the config the token
     * `a1b2c3d4e5voucher_code` matches — carrying, in its own name, the value the guard just
     * refused to let anyone search for. Naming that token in a durable place writes the value
     * out the side, past every redaction applied to the statement. Naming the RULE says the
     * same useful thing and cannot carry data.
     *
     * Carried as data rather than parsed back out of the message, because a trail field
     * re-derived from prose is a second reader of the same fact — the drift this package
     * keeps paying for. Empty for refusals that have nothing to do with a masked column.
     *
     * @var list<string>
     */
    private array $maskedRules = [];

    /**
     * WHICH masked-column rule was broken, as a fixed code from the code itself.
     *
     * The trail's `refusal` is rebuilt from rules rather than from the guard's sentence (the
     * sentence names the caller's token), and rules alone collapse four different refusals
     * into one line: an oracle-shaped predicate, a broken boolean context, an SQL comment and
     * a plain reference to a non-filterable column all read identically. That difference is
     * the discriminator between "someone is enumerating" and "someone mistyped" — the whole
     * reason an operator reads this field. A constant carries it without carrying data.
     *
     * Defaults to `guard`, NOT to `masked_column`: about twenty sites still throw this exception
     * the plain way (`Empty projection.`, `Only a single statement is allowed.`), and a default
     * naming masked columns would have every one of them report a reason that was never true.
     * Nothing reads the field on that path today — which is precisely why a wrong default would
     * sit there undisturbed until something did.
     */
    private string $reasonCode = 'guard';

    /**
     * The blocklist PATTERN behind a refusal about a blocked table — again from config, never
     * the caller's token.
     *
     * Separate from `$maskedRules` although both carry a config pattern and both exist to keep
     * a caller's token out of the trail. Sharing the field was the obvious shortcut and it was
     * measured: a `count_rows` refused for naming a blocked table landed in `masked_predicate`,
     * and `mcp:audit:report --masked-only` then announced "1 masked-column call", "Masked
     * columns were referenced in a WHERE" and "`mcp_*` — 0 executed, 1 refused" under a heading
     * about `masking.filterable`. Not one of those sentences was true of that row. An operator
     * hunting for a value sweep would have chased a blocked-table refusal, and a real sweep
     * would have been one line harder to see. Two questions, two fields.
     */
    private ?string $blockedPattern = null;

    /**
     * @param  string  $message  shown to the CALLER — may name their own token, which they wrote
     * @param  list<?string>  $rules  written to the TRAIL — config patterns only; nulls are
     *                                  expected (an unattributable column) and filtered here,
     *                                  so callers may pass `maskingRuleFor()` output straight
     * @param  string  $reasonCode  written to the TRAIL — a literal from this package, never input
     */
    public static function forMaskedColumns(string $message, array $rules, string $reasonCode = 'masked_column'): self
    {
        $exception = new self($message);
        $exception->maskedRules = array_values(array_unique(array_filter(
            $rules,
            static fn (?string $rule): bool => is_string($rule) && $rule !== ''
        )));
        $exception->reasonCode = $reasonCode;

        return $exception;
    }

    /**
     * A refusal about a BLOCKED TABLE.
     *
     * The pattern is nullable for the caller's convenience — `TableBlocklist::patternFor()`
     * returns `?string` — but the stand-in is applied HERE, so the field is never null once
     * this factory has run. That matters more than it looks: the trail writer branches on
     * `blockedPattern() !== null`, and the `null` branch falls through to recording the
     * exception's own MESSAGE, which names the token the caller typed. A pattern that cannot
     * be attributed must still not turn a blocked-table refusal back into an echo. Every call
     * site guarded that with its own `?? 'blocked table'` until this was centralised; one
     * forgotten copy would have been silent.
     *
     * @param  string  $message  shown to the CALLER — names the token they typed
     * @param  string|null  $pattern  written to the TRAIL — a blocklist entry from config
     */
    public static function forBlockedTable(string $message, ?string $pattern): self
    {
        $exception = new self($message);
        $exception->blockedPattern = $pattern !== null && $pattern !== '' ? $pattern : 'blocked table';
        $exception->reasonCode = 'blocked_table';

        return $exception;
    }

    public function reasonCode(): string
    {
        return $this->reasonCode;
    }

    public function blockedPattern(): ?string
    {
        return $this->blockedPattern;
    }

    /**
     * @return list<string>
     */
    public function maskedRules(): array
    {
        return $this->maskedRules;
    }
}
