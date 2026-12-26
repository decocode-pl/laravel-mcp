<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Tools;

use Decocode\LaravelMcp\Audit\AuditException;
use Decocode\LaravelMcp\Audit\AuditLogger;
use Decocode\LaravelMcp\Capabilities\CapabilityResolver;
use Decocode\LaravelMcp\Security\DatabaseErrorReason;
use Decocode\LaravelMcp\Security\QueryGuardException;
use Decocode\LaravelMcp\Security\TrailRedactor;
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
            // Trailed, since 0.3.6. An identity calling a tool its grants do not cover is the
            // plainest form of "who is probing", and it used to leave NOTHING — so an account
            // whose grant had been revoked could sweep every tool in the package invisibly,
            // which is the same question this release exists to answer, one layer up.
            $this->attempt = ['tool' => $this->name(), 'capability' => $this->capability()];
            $this->logAttempt($audit, $account, 'denied');

            return Response::error('This MCP identity is not permitted to use this tool.');
        }

        // The attempt belongs to THIS call. Tools are resolved per `tools/call` today, but
        // `Mcp::local` keeps its context for a whole session and a registered instance would
        // be reused — a later call refused by a guard would then be logged carrying the
        // PREVIOUS call's SQL, possibly under a different account.
        $this->attempt = null;

        try {
            $outcome = $this->run($request);
        } catch (QueryGuardException $e) {
            // A guard refuses BEFORE anything reaches the database, so recordAttempt() has
            // not run and the trail would otherwise stay empty. It did, for five releases:
            // `--outcome=rejected` in the reader described a row nobody ever wrote, and an
            // operator asking "did anyone probe a masked column" read the resulting zero as
            // "nobody tried". That is the wrong answer to the one question the trail exists
            // to answer — and the MOST wrong on the deployments where `masking.filterable`
            // is empty, because there EVERY predicate on a masked column is refused here.
            if ($this->attempt === null) {
                // What the guard refused ON, when it was a masked column: recorded as the
                // CONFIG RULE, never the caller's token. The token is what matched a glob,
                // and a token matching `*voucher_code*` may BE a voucher code — naming it
                // here would write the value out the side, past the blanking applied to the
                // statement in the very same row.
                //
                // The reason is rebuilt from those rules for the same reason: the guard's own
                // sentence names the token, and redacting prose after the fact is guesswork.
                //
                // Written under the SAME key the success path uses, so one question — "who
                // went after this masked column" — has one answer covering both the calls
                // that ran and the calls that were stopped. Without it `--masked-only`
                // reported zero probes on every deployment where the column is not
                // filterable, which is the shipped default.
                $rules = $e->maskedRules();
                $blocked = $e->blockedPattern();

                if ($blocked !== null) {
                    // Its OWN field. A blocked table and a masked column are different
                    // questions and the trail is read by filtering on them — see
                    // QueryGuardException::$blockedPattern for what sharing one field did to
                    // `--masked-only`.
                    $pattern = TrailRedactor::rules([$blocked])[0];

                    $trail = [
                        'blocked_pattern' => $pattern,
                        'refusal' => TrailRedactor::reason(
                            $e->reasonCode().': the statement referenced a table blocked by '.$pattern.'.'
                        ),
                    ];
                } elseif ($rules !== []) {
                    // Bounded ONCE and reused: the field and the sentence must not be able to
                    // disagree about which rules this refusal was about, and a policy that caps
                    // one field and not its neighbour is a policy waiting to drift.
                    $bounded = TrailRedactor::rules($rules);

                    $trail = [
                        'masked_predicate' => $bounded,
                        'refusal' => TrailRedactor::reason(
                            $e->reasonCode().': the condition referenced a column masked by '
                            .implode(', ', $bounded).'.'
                        ),
                    ];
                } elseif ($e->reasonCode() === 'guard') {
                    // A plain guard refusal — `Empty projection.`, `Forbidden keyword: …` off a
                    // fixed list, `Offending item is #N`. None of these interpolate caller bytes
                    // (every site was checked), so the message is safe to store.
                    $trail = ['refusal' => TrailRedactor::reason($e->getMessage())];
                } else {
                    // A masked-column / blocked-table refusal that reached here with NO rule to
                    // name — the invariant `maskingRuleFor() ⟺ shouldMask()` says this cannot
                    // happen, but the message on THIS path names the caller's token in `[…]`, and
                    // `reason()` is a deny-list that would pass it (a bare identifier is not a
                    // digit run). So the fallback records the reason CODE alone, never the
                    // sentence: the one branch where the sentence is unsafe is the one branch that
                    // must not use it, invariant or no invariant. This is the hardening PR-001
                    // asked for — the safety net made actually safe rather than only apparently so.
                    $trail = ['refusal' => $e->reasonCode()];
                }

                $this->attempt = $this->rejectionAttempt($request) + $trail;
            }

            $this->logAttempt($audit, $account, 'rejected');

            return Response::error('Query rejected: '.$e->getMessage());
        } catch (ValidationException $e) {
            // Trailed too (0.3.6): the arguments never reached a guard, so nothing is known
            // about them and none are recorded — but the CALL happened, and a run of malformed
            // calls is a probe like any other. Only the field names are kept; they come from
            // the tool's own schema, not from the caller's values.
            if ($this->attempt === null) {
                $this->attempt = ['tool' => $this->name(), 'invalid_fields' => array_slice(array_keys($e->errors()), 0, 16)];
            }

            $this->logAttempt($audit, $account, 'invalid');

            // A missing or ill-typed argument (e.g. calling read_query without
            // `sql`): surface the framework's field-level message so the operator
            // fixes the call, instead of the generic "failed to run".
            return Response::error(ValidationMessages::from($e));
        } catch (QueryException $e) {
            // The statement REACHED the database. Whether it then succeeded or was
            // rejected is not the audit's business — see logAttempt().
            //
            // If the trail could NOT be written, this path must answer exactly what the
            // success path answers when the trail cannot be written — otherwise a caller
            // with a broken audit table still reads one bit per call: a predicate can be
            // made to fail precisely when it MATCHES, so "database error" would mean HIT
            // and "audit refused" would mean MISS. Same sentence for both makes the two
            // indistinguishable, which is the only answer that discloses nothing.
            if (! $this->logAttempt($audit, $account, 'failed')) {
                return Response::error('Audit logging failed; refusing to return data (fail-closed).');
            }

            // SQL that parsed but the database rejected (unknown column, syntax
            // error). This is a *diagnostic* tool: the operator who wrote the
            // statement should see the real reason to correct it. DatabaseErrorReason
            // surfaces only structural (SQLSTATE class 42) errors verbatim and
            // collapses data-dependent ones, so no row value can leak through the
            // error path past the masker.
            return Response::error('Query failed: '.DatabaseErrorReason::from($e));
        } catch (Throwable $e) {
            report($e);
            $this->logAttempt($audit, $account, 'failed');

            return Response::error('The diagnostic tool failed to run.');
        }

        // Fail-closed audit: if we cannot record what left, we return nothing.
        try {
            $audit->log(
                channel: $this->channel(),
                name: $this->name(),
                // Records `outcome: ok` explicitly, matching what logAttempt() writes on the
                // failure paths. Until 0.3.6 success was encoded as the ABSENCE of the field,
                // so a reader had to infer it — and "no marker means fine" is the reading that
                // turns a row written by something else, or a truncated write, into a success.
                // `+` keeps a tool's own value if it ever sets one.
                parameters: (array) ($outcome['audit_params'] ?? []) + ['outcome' => 'ok'],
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
     * What the audit trail should record if this call dies before returning.
     *
     * Set by a tool immediately BEFORE it hands a statement to the database, and read on
     * every failure path. Null means nothing reached the database, so there is nothing to
     * record.
     *
     * @var array<string, mixed>|null
     */
    private ?array $attempt = null;

    /**
     * Declare that a statement is about to be executed, and what the trail should say about
     * it. Call this immediately before the query — never after.
     *
     * Without it the trail recorded only the calls that SUCCEEDED, which inverts what it is
     * for. A predicate on a filterable column can be made to fail exactly when it MATCHES —
     * `WHERE code = '<guess>' AND EXP(id*1000) > 0` overflows only if a row comes back
     * (measured on 8.4.10: a hit raises SQLSTATE 22003, a miss returns zero rows) — so a
     * caller sweeping candidates got one bit per call while `mcp_audit_log` filled up with
     * nothing but the misses. The trail is the compensating control for the whole
     * `filterable` relaxation, so "execute without a trace" is the one primitive it must not
     * offer, and an earlier fix only moved one of the three ways to reach it.
     *
     * @param  array<string, mixed>  $parameters
     */
    protected function recordAttempt(array $parameters): void
    {
        $this->attempt = $parameters;
    }

    /**
     * What the trail should record when a GUARD refuses the call — i.e. before the tool
     * got anywhere near declaring an attempt of its own.
     *
     * The default records nothing beyond the refusal reason, which is right for tools whose
     * arguments are already structured (a table name, an id). Tools that accept SQL override
     * it, and the rule for them is absolute: **the refused statement may only be recorded as
     * a SKELETON** — every token that is not a known SQL keyword becomes `?`
     * (TrailRedactor::statement()). At this point nothing is known about which columns the
     * statement touched, so the redaction that protects the success path (which cuts the
     * values compared against MASKED columns, by name) cannot run — and the values in a
     * refused probe are exactly the ones worth protecting. Keeping only the keywords is the
     * one policy that does not depend on guessing how a value might be spelled.
     *
     * @return array<string,mixed>
     */
    protected function rejectionAttempt(Request $request): array
    {
        return [];
    }

    /**
     * A statement as the trail may hold it, or the fact that it may not hold it.
     *
     * The redaction itself lives in TrailRedactor — one implementation, so the two tools
     * that record refusals cannot drift apart, and so the rule is testable on its own. What
     * this method adds is the SHAPE of the recorded row: either the statement, or a stand-in
     * that says why it is missing and how big it was. An operator has to be able to tell a
     * one-line probe from a 60 KB blob even when neither may be stored.
     *
     * @return array<string,mixed>
     */
    protected static function safeStatement(string $sql, string $key = 'sql'): array
    {
        $redacted = TrailRedactor::statement($sql);

        return $redacted === null
            ? [$key.'_omitted' => 'unparsable', $key.'_bytes' => strlen($sql)]
            : [$key => $redacted];
    }

    /**
     * Write the trail for a call that did not return normally. Returns whether it was written.
     *
     * Two callers, two different meanings for `false`, and they are NOT interchangeable:
     *  - `QueryException` — the statement reached the database, so an unwritten trail must produce
     *    the SAME sentence the success path produces when it cannot write one. Otherwise the reply
     *    itself is the oracle: "database error" would mean HIT and "audit refused" would mean MISS.
     *  - `QueryGuardException` / `Throwable` — nothing reached the database (or nothing is known to
     *    have), so best effort is right: turning a logging failure into a second error would tell
     *    the caller less, not more.
     * The success path stays fail-CLOSED: there, data is about to be returned, so an unrecordable
     * disclosure is refused outright.
     *
     * @param  Authenticatable|null  $account
     */
    private function logAttempt(AuditLogger $audit, $account, string $outcome): bool
    {
        if ($this->attempt === null) {
            return true;
        }

        try {
            $audit->log(
                channel: $this->channel(),
                name: $this->name(),
                parameters: $this->attempt + ['outcome' => $outcome],
                accountId: $account instanceof Model ? (int) $account->getKey() : null,
                rowCount: null,
                resultSummary: null,
            );
            return true;
        } catch (Throwable $e) {
            report($e);

            return false;
        }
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
     * These two flags change how SQL is PARSED: they re-pair quotes and re-read a
     * double-quoted token as an identifier. The package no longer DEPENDS on their absence
     * — SqlQuoteScanner (0.3.5) refuses any statement whose literals would be paired
     * differently under them, so a scanner can no longer be shown a different statement
     * than the server executes. This narrows the blast radius instead: with the flags off,
     * the readings the guards accept and the reading MySQL performs are the same one, so a
     * legitimate query is not refused for an ambiguity the session need not have.
     *
     * Surgical on purpose: the current mode is read and only those two flags removed, so
     * the STRICT modes, ONLY_FULL_GROUP_BY and anything else the deployment relies on stay.
     * Tokens are re-filtered to `[A-Z0-9_]` before being interpolated, so the value —
     * which comes from the server, not the caller — cannot carry anything else.
     *
     * MySQL-only path, so it is not exercised by the sqlite test suite (same limitation as
     * `SHOW GRANTS`).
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
