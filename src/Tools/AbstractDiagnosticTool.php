<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Tools;

use Decocode\LaravelMcp\Audit\AuditException;
use Decocode\LaravelMcp\Audit\AuditLogger;
use Decocode\LaravelMcp\Capabilities\CapabilityResolver;
use Decocode\LaravelMcp\Security\DatabaseErrorReason;
use Decocode\LaravelMcp\Security\QueryGuardException;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Laravel\Mcp\Request;
use Laravel\Mcp\Response;
use Laravel\Mcp\Server\Tool;
use Laravel\Mcp\Support\ValidationMessages;
use Throwable;

/**
 * Shared spine for every read-only diagnostic tool:
 *  1. resolve the calling MCP identity (guard `mcp`, wired in F3);
 *  2. gate on the tool's required capability (defence-in-depth over the DB grant);
 *  3. hide the tool from callers who lack that capability (conditional registration);
 *  4. run the concrete tool logic;
 *  5. record the call to the fail-closed audit trail before any data is returned.
 *
 * Subclasses implement run() and declare their capability + audit channel.
 */
abstract class AbstractDiagnosticTool extends Tool
{
    /**
     * sql_mode flags that change how SQL is PARSED rather than how it behaves, and so
     * invalidate what the guards read. `NO_BACKSLASH_ESCAPES` and `ANSI_QUOTES` re-pair
     * quotes and re-read double-quoted tokens as identifiers; `HIGH_NOT_PRECEDENCE`
     * turns `NOT col = 'x'` into `(NOT col) = 'x'`, which is a different comparison from
     * the one the predicate guard vetted (it accepts `NOT` as a delimiter).
     *
     * @var list<string>
     */
    private const PARSING_MODES = ['NO_BACKSLASH_ESCAPES', 'ANSI_QUOTES', 'HIGH_NOT_PRECEDENCE'];

    /**
     * True/false once a MySQL session was pinned; null on drivers where it does not
     * apply. Protected rather than private so the fail-closed DECISION can be tested
     * without a MySQL server: pinning itself is MySQL-only, but "what do we do when the
     * pin failed" is plain logic on one field, and it went uncovered until a review
     * mutated it to a no-op and the whole suite stayed green.
     */
    protected ?bool $sqlModePinned = null;

    /**
     * Connections whose pin failure has already been reported in THIS process.
     *
     * Static because the tools are resolved from the container on every `tools/call`:
     * an instance field is a fresh `false` each time and de-duplicates nothing. See
     * reportPinFailure() for what this bound does and does not promise.
     *
     * @var array<string,true>
     */
    private static array $pinFailureReported = [];

    /**
     * Capability required to see and use this tool (see Capability::*).
     */
    abstract protected function capability(): string;

    /**
     * Audit channel label (query | tool | command).
     */
    abstract protected function channel(): string;

    /**
     * Execute the tool. Return:
     *   [
     *     'payload'      => array,      // returned to the model as JSON
     *     'row_count'    => ?int,       // audited
     *     'audit_params' => array,      // what was asked (audited)
     *     'summary'      => ?array,     // optional audited result summary
     *   ]
     *
     * @return array<string,mixed>
     */
    abstract protected function run(Request $request): array;

    /**
     * Conditional registration: a caller never sees a tool beyond its grants.
     */
    public function shouldRegister(Request $request, CapabilityResolver $resolver): bool
    {
        return $resolver->allows($this->account($request), $this->capability());
    }

    public function handle(Request $request, CapabilityResolver $resolver, AuditLogger $audit): Response
    {
        $account = $this->account($request);

        // Re-check at execution time: visibility and execution are independent locks.
        if (! $resolver->allows($account, $this->capability())) {
            return Response::error('This MCP identity is not permitted to use this tool.');
        }

        try {
            $outcome = $this->run($request);
        } catch (QueryGuardException $e) {
            return Response::error('Query rejected: '.$e->getMessage());
        } catch (ValidationException $e) {
            // A missing or ill-typed argument (e.g. calling read_query without
            // `sql`): surface the framework's field-level message so the operator
            // fixes the call, instead of the generic "failed to run".
            return Response::error(ValidationMessages::from($e));
        } catch (QueryException $e) {
            // SQL that parsed but the database rejected (unknown column, syntax
            // error). This is a *diagnostic* tool: the operator who wrote the
            // statement should see the real reason to correct it. DatabaseErrorReason
            // surfaces only structural (SQLSTATE class 42) errors verbatim and
            // collapses data-dependent ones, so no row value can leak through the
            // error path past the masker.
            return Response::error('Query failed: '.DatabaseErrorReason::from($e));
        } catch (Throwable $e) {
            report($e);

            return Response::error('The diagnostic tool failed to run.');
        }

        // Fail-closed audit: if we cannot record what left, we return nothing.
        try {
            $audit->log(
                channel: $this->channel(),
                name: $this->name(),
                parameters: (array) ($outcome['audit_params'] ?? []),
                accountId: $account instanceof Model ? (int) $account->getKey() : null,
                rowCount: $outcome['row_count'] ?? null,
                resultSummary: $outcome['summary'] ?? null,
            );
        } catch (AuditException $e) {
            report($e);

            return Response::error('Audit logging failed; refusing to return data (fail-closed).');
        }

        return $this->json((array) ($outcome['payload'] ?? []));
    }

    /**
     * Put the read session into the state the guards assume, before any query runs:
     * a statement-runtime cap, and a `sql_mode` without the two flags that change how
     * SQL is *parsed*. Best effort, MySQL-only, no-op on other drivers.
     */
    protected function prepareReadSession(string $connection): void
    {
        if ((string) config("database.connections.{$connection}.driver") !== 'mysql') {
            return;
        }

        $this->capStatementRuntime($connection);
        $this->pinSqlMode($connection);
    }

    /**
     * Cap statement runtime (best effort — the forced LIMIT is the primary load guard).
     */
    private function capStatementRuntime(string $connection): void
    {
        $seconds = (int) config('mcp.read.timeout_seconds', 10);

        if ($seconds <= 0) {
            return;
        }

        try {
            DB::connection($connection)->statement('SET SESSION MAX_EXECUTION_TIME = '.($seconds * 1000));
        } catch (Throwable) {
            // Best effort.
        }
    }

    /**
     * Remove `NO_BACKSLASH_ESCAPES` and `ANSI_QUOTES` from the read session's sql_mode.
     *
     * Every SQL guard in this package reads quotes and identifiers the standard way:
     * literal stripping assumes backslash escaping, and a double-quoted token is
     * treated as a STRING (never an identifier). Those two flags invert both
     * assumptions, and under them a crafted literal can re-pair the quotes a scanner
     * sees — hiding a masked column from the oracle guard entirely, so no shape check
     * runs at all. That is an environmental premise the package should not merely hope
     * for, so it pins it on its own session rather than trusting the server default.
     *
     * Surgical on purpose: the current mode is read and only those two flags removed, so
     * the STRICT modes, ONLY_FULL_GROUP_BY and anything else the deployment relies on stay.
     * Tokens are re-filtered to `[A-Z0-9_]` before being interpolated, so the value —
     * which comes from the server, not the caller — cannot carry anything else.
     *
     * The quote-agnostic stripper that fixes the parsing side at the source is a
     * separate change; this closes the environmental half now. MySQL-only path, so it
     * is not exercised by the sqlite test suite (same limitation as `SHOW GRANTS`).
     */
    private function pinSqlMode(string $connection): void
    {
        $this->sqlModePinned = false;
        $threw = null;

        try {
            $current = (string) (DB::connection($connection)
                ->selectOne('SELECT @@SESSION.sql_mode AS mode')->mode ?? '');

            // An unreadable mode must NOT be treated as "no modes set": writing an empty
            // sql_mode would strip STRICT_*/ONLY_FULL_GROUP_BY from the session, turning a
            // hardening step into a downgrade of the deployment's own settings.
            //
            // Note the single exit below: these two abandon cases used to `return` from
            // inside the `try`, which jumped clean over the reporting block that follows —
            // so two of the three ways a pin can silently fail produced no trace at all,
            // under a docblock promising the opposite.
            if (trim($current) !== '' && $this->allTokensWellFormed($modes = array_map('trim', explode(',', $current)))) {
                $kept = array_diff($modes, self::PARSING_MODES);

                DB::connection($connection)->statement("SET SESSION sql_mode = '".implode(',', $kept)."'");

                // Verify rather than assume. A silent no-op here would leave the shape guard
                // resting on a premise nobody checked — which is exactly the failure mode this
                // method exists to remove.
                $after = (string) (DB::connection($connection)
                    ->selectOne('SELECT @@SESSION.sql_mode AS mode')->mode ?? '');

                $this->sqlModePinned = array_intersect(
                    array_map('trim', explode(',', $after)),
                    self::PARSING_MODES
                ) === [];
            }
        } catch (Throwable $e) {
            // The DB grant and output masking remain the hard boundaries, so an ordinary
            // read still proceeds — but the failure is reported once, below, and a caller
            // relying on the premise is refused (see assertSqlModePinned).
            $threw = $e;
        }

        if ($this->sqlModePinned === false) {
            $this->reportPinFailure($connection, $threw);
        }
    }

    /**
     * A token we cannot vouch for is a failed pin, not something to drop quietly:
     * dropping it would silently rewrite the deployment's sql_mode.
     *
     * @param  list<string>  $modes
     */
    private function allTokensWellFormed(array $modes): bool
    {
        foreach ($modes as $mode) {
            if (preg_match('/^[A-Z0-9_]+$/', $mode) !== 1) {
                return false;
            }
        }

        return true;
    }

    /**
     * Report a pin that did not take — including when nothing threw, which is the quiet
     * case that matters: without it the only trace is a refusal in count_rows, while
     * read_query (whose guards rest on the same parsing premise) proceeds with nobody the
     * wiser.
     *
     * De-duplicated per CONNECTION, per PROCESS. Not per instance, which is what this used
     * to say and never did: the tools are resolved fresh from the container on every
     * `tools/call`, so an instance flag was `false` again each time and suppressed exactly
     * nothing — on a setup where the SET reliably fails (an SQL proxy, a locked-down
     * server) the tracker got one line per tool call, which is the flood the flag was added
     * to prevent. Process-scoped is an honest bound rather than a global one: a long-lived
     * worker collapses many calls into one report, and a fresh process reports once more.
     */
    private function reportPinFailure(string $connection, ?Throwable $threw): void
    {
        if (isset(self::$pinFailureReported[$connection])) {
            return;
        }

        // The driver exception alone says "connection refused" and nothing about the
        // consequence, so the operator would not learn that the guards are now running
        // without their parsing premise and that `filterable` predicates are being
        // refused. Both go out: the cause, and what it means.
        if ($threw !== null) {
            report($threw);
        }

        report(new QueryGuardException(
            "MCP read session on [{$connection}] could not be pinned to a standard sql_mode; "
            .'SQL guards assume standard quoting. Predicates on masked columns will be refused.'
        ));

        // Set AFTER reporting: if the handler itself throws, the signal is not silently
        // marked as delivered for the rest of the process.
        self::$pinFailureReported[$connection] = true;
    }

    /**
     * Refuse to proceed when the parsing-mode premise could not be established.
     *
     * Only the callers that DEPEND on it call this — a predicate touching a
     * `masking.filterable` column, whose shape check assumes standard quoting. For an
     * ordinary read the blanket masked-column refusal still applies, so a failed pin
     * there is a hardening miss, not a hole, and refusing would break diagnosis for no
     * gain. Null (non-MySQL driver, e.g. the sqlite test suite) is not a failure.
     */
    protected function assertSqlModePinned(): void
    {
        if ($this->sqlModePinned === false) {
            throw new QueryGuardException(
                'Refusing a predicate on a masked column: the read session could not be pinned to a '
                .'standard sql_mode, and the guard that vets such predicates assumes standard quoting.'
            );
        }
    }

    protected function account(Request $request): ?Authenticatable
    {
        $guard = (string) config('mcp.auth.guard', 'mcp');

        try {
            return $request->user($guard);
        } catch (Throwable) {
            // Guard not wired yet (pre-F3) → treat as no identity → denied.
            return null;
        }
    }

    /**
     * @param  array<string,mixed>  $payload
     */
    protected function json(array $payload): Response
    {
        $json = json_encode(
            $payload,
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE
        );

        return $json === false
            ? Response::error('Result could not be serialized.')
            : Response::text($json);
    }
}
