<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * The trail shipped with indexes for "which account" and "which tool", but none for
 * "when" — while every question an operator actually asks of it is time-bounded
 * ("what ran in the last hour", "what happened around the incident"). `mcp_audit_log`
 * grows by a row per call and is the ONE table the package writes on the hot path, so
 * without this the reader degrades to a full scan exactly when it matters most.
 */
return new class extends Migration
{
    public function up(): void
    {
        $schema = Schema::connection($this->connection());
        $table = $this->table();

        // Idempotent on purpose: deployments that published the package migrations
        // (`--tag=mcp-migrations`) run their own copy of the table, and an operator may
        // well have added this index by hand after the 0.3.5 review flagged the gap.
        // A migration that dies on "index already exists" would block the whole deploy.
        //
        // `unknownMeans: true` — an introspection failure is read as "it may already be
        // there", so the deploy is not broken by a CREATE INDEX that might be a duplicate.
        if (! $schema->hasTable($table) || $this->hasCreatedAtIndex(unknownMeans: true)) {
            return;
        }

        $schema->table($table, function (Blueprint $blueprint): void {
            $blueprint->index('created_at');
        });
    }

    public function down(): void
    {
        $schema = Schema::connection($this->connection());
        $table = $this->table();

        // The mirror image: here "unknown" must mean DON'T, because a DROP INDEX for an
        // index that is not there (or was created by hand under another name) fails. Reusing
        // up()'s reading would turn a rollback into an error — the same default, flipped by
        // context, which is why it is a parameter rather than a constant.
        if (! $schema->hasTable($table) || ! $this->hasCreatedAtIndex(unknownMeans: false)) {
            return;
        }

        try {
            $schema->table($table, function (Blueprint $blueprint): void {
                $blueprint->dropIndex(['created_at']);
            });
        } catch (Throwable) {
            // An index added by hand carries a different name, so the conventional
            // `<table>_created_at_index` is not there to drop. Rolling back a migration that
            // added nothing must not fail — the index simply outlives it.
        }
    }

    /**
     * Schema::hasIndex() goes through the driver's schema introspection, which can fail on a
     * connection that cannot introspect. What that failure MEANS depends on the direction —
     * see the call sites.
     */
    private function hasCreatedAtIndex(bool $unknownMeans): bool
    {
        try {
            return Schema::connection($this->connection())->hasIndex($this->table(), ['created_at']);
        } catch (Throwable $e) {
            // Said out loud, because on the `up()` side "unknown" means the index is NOT
            // created and the migration still reports success — after which the reader falls
            // back to a full scan of the hottest table in the package. The RUNBOOK's
            // `SHOW INDEX` check is what actually catches this; this line is what makes an
            // operator go and run it.
            // `error_log()`, not `fwrite(STDERR, …)`: the STDERR constant only exists under
            // the CLI SAPI, so a `migrate` invoked from a request or a queue worker would
            // turn this warning into a fatal — on a path that is already the failure path.
            error_log("[mcp] Could not introspect indexes on `{$this->table()}` ({$e->getMessage()}). "
                .'Assuming the `created_at` index is '.($unknownMeans ? 'present' : 'absent')
                .'. Verify with SHOW INDEX before relying on mcp:audit:report.');

            return $unknownMeans;
        }
    }

    /**
     * The trail lives where the READER looks for it: `mcp.audit.table`. Hard-coding the
     * default name here would put the index on a different table than the one being read
     * whenever a deployment renamed it — silently, since both would exist.
     */
    private function table(): string
    {
        return (string) config('mcp.audit.table', 'mcp_audit_log');
    }

    /**
     * Migration connection, as every other migration in this package. Note the coupling: the
     * reader honours `mcp.audit.connection`, so a deployment that points the two at different
     * databases gets the index in one and the queries in the other. The RUNBOOK check
     * (`SHOW INDEX`) is what catches that.
     */
    private function connection(): ?string
    {
        return config('mcp.migration_connection');
    }
};
