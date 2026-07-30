<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Capabilities\Capability;
use Decocode\LaravelMcp\Security\QueryGuardException;
use Decocode\LaravelMcp\Tools\AbstractDiagnosticTool;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Laravel\Mcp\Request;

/**
 * The report de-duplication is process-scoped static state, so it leaks between tests
 * unless cleared — and a leaked "already reported" would make the assertion below pass
 * for the wrong reason.
 */
function resetPinReports(): void
{
    $property = new ReflectionProperty(AbstractDiagnosticTool::class, 'pinFailureReported');
    $property->setValue(null, []);
}

/**
 * Pinning `sql_mode` is MySQL-only and cannot run on the sqlite suite. The DECISION it
 * feeds — refuse a predicate on a masked column when the parsing premise could not be
 * established — is plain logic on one field, and it belongs under test: a review mutated
 * `assertSqlModePinned()` to a no-op and all 477 tests stayed green, which meant the
 * fail-closed behaviour was asserted nowhere but in a hand-run e2e.
 */
function pinProbe(?bool $pinned): object
{
    return new class($pinned) extends AbstractDiagnosticTool
    {
        protected string $name = 'pin-probe';

        public function __construct(?bool $pinned)
        {
            $this->sqlModePinned = $pinned;
        }

        protected function capability(): string
        {
            return Capability::READ;
        }

        protected function channel(): string
        {
            return 'query';
        }

        protected function run(Request $request): array
        {
            return [];
        }

        public function assert(): void
        {
            $this->assertSqlModePinned();
        }

        public function prepare(string $connection): void
        {
            $this->prepareReadSession($connection);
        }
    };
}

it('refuses when the read session could not be pinned to a standard sql_mode', function () {
    // The shape guard vetted the predicate assuming standard quoting. Without that
    // premise the vetting means nothing, so this one class of query is refused rather
    // than run on an assumption nobody established.
    expect(fn () => pinProbe(false)->assert())
        ->toThrow(QueryGuardException::class, 'could not be pinned');
});

it('proceeds once the session is pinned', function () {
    expect(fn () => pinProbe(true)->assert())->not->toThrow(QueryGuardException::class);
});

it('does not refuse on a driver where pinning does not apply', function () {
    // null = non-MySQL (the sqlite test suite, or any other driver). Refusing there would
    // break diagnosis for no gain: pinning is a MySQL concept, and the blanket
    // masked-column refusal still applies to everything outside `masking.filterable`.
    expect(fn () => pinProbe(null)->assert())->not->toThrow(QueryGuardException::class);
});

/**
 * Observability, not just behaviour. A failed pin is silent by design on the ordinary read
 * path — the query still runs, only `filterable` predicates are refused — so the report to
 * the error tracker is the ONLY signal an operator gets that their deployment has been
 * running without the parsing premise. Deleting the report outright left the whole suite
 * green, so it was a promise with nothing holding it up.
 *
 * The de-duplication is asserted too, because it is the part that was wrong: the flag used
 * to live on the instance, and the tools are resolved fresh per call, so it suppressed
 * nothing at all.
 */
it('reports a failed pin once per connection, and reports it at all', function () {
    resetPinReports();
    $reported = [];

    app()->bind(ExceptionHandler::class, function () use (&$reported) {
        return new class($reported) implements ExceptionHandler
        {
            public function __construct(private array &$reported) {}

            public function report(Throwable $e): void
            {
                $this->reported[] = $e->getMessage();
            }

            public function shouldReport(Throwable $e): bool
            {
                return true;
            }

            public function render($request, Throwable $e)
            {
                return null;
            }

            public function renderForConsole($output, Throwable $e): void {}
        };
    });

    // A connection configured as mysql that cannot actually be reached: pinning throws,
    // which is one of the three ways it fails — and the one that must not double-report.
    config()->set('database.connections.pin_probe_conn', [
        'driver' => 'mysql',
        'host' => '127.0.0.1',
        'port' => 1,            // nothing listens here
        'database' => 'nope',
        'username' => 'nope',
        'password' => '',
    ]);

    pinProbe(null)->prepare('pin_probe_conn');

    // Two reports on the throwing path, deliberately: the driver error says WHY, and the
    // guard exception says what it COSTS. The driver message alone ("connection refused")
    // never mentions that masked-column predicates are now being refused.
    expect($reported)->toHaveCount(2);
    expect(implode("\n", $reported))
        ->toContain('could not be pinned to a standard sql_mode')
        ->toContain('pin_probe_conn');

    // Second call, fresh instance — exactly the shape that used to re-report every time.
    pinProbe(null)->prepare('pin_probe_conn');
    expect($reported)->toHaveCount(2);
});
