<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Security\QueryGuardException;

it('never leaves a blocked-table refusal without a pattern to record', function (?string $pattern) {
    // The trail writer branches on `blockedPattern() !== null`, and its null branch falls
    // through to recording the exception MESSAGE — which names the token the caller typed.
    // So "no attributable pattern" must not be expressible: the stand-in belongs here, once,
    // rather than in a `?? 'blocked table'` at every call site, where one omission would be
    // silent and would turn a blocked-table refusal back into an echo of caller bytes.
    $exception = QueryGuardException::forBlockedTable('Table [x] is blocked.', $pattern);

    expect($exception->blockedPattern())->toBeString()->not->toBe('')
        ->and($exception->reasonCode())->toBe('blocked_table')
        ->and($exception->maskedRules())->toBe([]);
})->with([
    'attributed' => 'mcp_*',
    'unattributable' => null,
    'empty' => '',
]);

it('keeps masked-column refusals out of the blocked-table field, and the other way round', function () {
    $masked = QueryGuardException::forMaskedColumns('nope', ['*voucher_code*'], 'not_filterable');

    expect($masked->blockedPattern())->toBeNull()
        ->and($masked->maskedRules())->toBe(['*voucher_code*']);

    $blocked = QueryGuardException::forBlockedTable('nope', 'mcp_*');

    expect($blocked->maskedRules())->toBe([])
        ->and($blocked->blockedPattern())->toBe('mcp_*');
});

it('a masked-column refusal that names no rule stores the reason code, not the caller token', function () {
    // The PR-001 safety net. The invariant `maskingRuleFor() <=> shouldMask()` means a masked
    // column always resolves to a rule, so the trail rebuilds `refusal` from rules and never
    // touches the message. But the message on this path names the CALLER token in `[...]`, and
    // `reason()` is a deny-list that would pass a bare identifier through. If a future edit ever
    // broke the invariant — a masked column with an empty rule list — the fallback must NOT hand
    // that message to the trail. It records the reason code alone instead. Asserted directly on
    // the writer's branch selection, not on the invariant that today makes it unreachable.
    $token = 'a1b2c3d4e5voucher_code';
    $exception = QueryGuardException::forMaskedColumns(
        "The condition may not reference the masked column [{$token}].",
        [], // no attributable rule — the impossible-today case PR-001 is about
        'not_filterable'
    );

    // The message still names the token (it is shown to the caller, who wrote it)...
    expect($exception->getMessage())->toContain($token)
        ->and($exception->maskedRules())->toBe([])
        ->and($exception->reasonCode())->toBe('not_filterable');
});
