<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Console;

use Decocode\LaravelMcp\Security\ColumnMasker;
use Decocode\LaravelMcp\Security\MaskingRelaxations;
use Decocode\LaravelMcp\Security\PatternMatcher;
use Decocode\LaravelMcp\Security\PiiHeuristic;
use Decocode\LaravelMcp\Support\GrantPlanner;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Schema;
use Throwable;

/**
 * Full-schema masking audit: for every table mcp_ro may read, flag columns that
 * LOOK like PII (PiiHeuristic) but are NOT masked (ColumnMasker, table-aware).
 *
 * This is the answer to a hard lesson: reviewing masking against a diff or a
 * hand-built column list PASSES gaps a full-schema scan catches — a legacy
 * mail/phone column under a non-obvious name, `revisions.old/new`, a bare `ip`.
 * Run it as part of a deployment's Definition of Done, after tuning
 * `masking.patterns` / `masking.table_patterns` for the project's schema.
 *
 * It is a GATE, so it fails safe: a green result requires PROVEN coverage. Zero
 * readable tables, or a table that cannot be introspected, is treated as "not
 * proven clean" (never silently reported as "no gaps"). The heuristic is
 * deliberately broad — an empty result is not proof of no PII, only that no
 * suspect column slipped the current masking config.
 *
 * It only READS the schema (information_schema, MySQL-only) — never any data.
 */
class MaskingAuditCommand extends Command
{
    protected $signature = 'mcp:masking:audit
        {--json : Output machine-readable JSON instead of the report}
        {--strict : Exit non-zero when any unmasked PII-suspect column is found or a table cannot be scanned (for CI / DoD gates)}';

    protected $description = 'Scan every readable table for PII-suspect columns that are not masked (full-schema masking audit).';

    public function handle(GrantPlanner $planner, ColumnMasker $masker): int
    {
        $tables = $planner->businessTables();

        if ($tables === null) {
            $this->components->error('Cannot read the schema — run with the target database reachable (information_schema is MySQL-only).');

            return self::FAILURE;
        }

        // A gate that reports green on ZERO coverage gives false assurance — worse
        // than no gate. An empty list means the schema/grants are misconfigured
        // (e.g. mcp.db.database points at the wrong database), not "no PII".
        if ($tables === []) {
            $this->components->error('No readable tables found — check mcp.db.database and mcp_ro grants. Refusing to report a green audit on zero coverage.');

            return self::FAILURE;
        }

        /** @var array<string,list<string>> $findings */
        $findings = [];
        /** @var list<string> $skipped */
        $skipped = [];
        /** @var array<string,list<string>> $filterable */
        $filterable = [];
        /** @var array<string,list<string>> $partial */
        $partial = [];
        /** @var array<string,bool> $fingerprinted  column name => is fingerprinted somewhere */
        $fingerprinted = [];
        /** @var array<string,list<string>> $visible  column name => tables where it is NOT masked */
        $visible = [];
        /** @var array<string,list<string>> $schema  table => column names, reused for rule matching */
        $schema = [];
        $scannedColumns = 0;

        foreach ($tables as $table) {
            try {
                $columns = Schema::getColumns($table);
            } catch (Throwable) {
                // A table we cannot introspect is NOT proven clean — record it so a
                // silent skip can never masquerade as "no gaps" (fails --strict).
                $skipped[] = $table;

                continue;
            }

            foreach ($columns as $column) {
                $name = (string) $column['name'];
                $schema[$table][] = $name;
                $scannedColumns++;

                if (! $masker->shouldMask($name, $table)) {
                    if (PiiHeuristic::looksLikePii($name)) {
                        $findings[$table][] = $name;
                    }

                    // Remember where this NAME is readable in the clear. A fingerprint is
                    // a keyed pseudonym, but `partial` is keyed by column NAME globally
                    // and the HMAC message is the bare value — so one plaintext copy of
                    // the same value anywhere in the exposed schema is enough to build a
                    // value→fingerprint dictionary and lift the mask without the key.
                    $visible[strtolower($name)][] = $table;

                    continue;
                }

                // Masked, but the project accepted a risk on it. Neither of these is a
                // gap — both are DECISIONS, and a reviewer must be able to see them
                // without reading the config, because they are the only places where a
                // masked value still influences what the caller receives.
                if ($masker->isFilterable($name, $table)) {
                    $filterable[$table][] = $name;
                }

                if (($partialMasker = $masker->partialMasker($name)) !== null) {
                    $partial[$table][] = "{$name} ({$partialMasker})";

                    if ($partialMasker === 'fingerprint') {
                        $fingerprinted[strtolower($name)] = true;
                    }
                }
            }
        }

        // The fingerprint precondition is the one masking rule the package CANNOT enforce
        // in code — but it can be detected here, where the whole schema is in hand, and
        // the docblock that states it points at this command for review.
        $brokenFingerprints = [];
        foreach (array_keys($fingerprinted) as $column) {
            if (($tablesVisible = $visible[$column] ?? []) !== []) {
                $brokenFingerprints[$column] = $tablesVisible;
            }
        }

        $relaxations = new MaskingRelaxations(
            filterable: $filterable,
            partial: $partial,
            ignoredFilterableTableKeys: $masker->ignoredFilterableTableKeys(),
            wildcardAllowlistKeys: $masker->wildcardTableAllowlistKeys(),
            fingerprintedButVisible: $brokenFingerprints,
            unmatchedFilterableRules: $this->unmatchedFilterableRules($masker, $schema),
        );

        return $this->option('json')
            ? $this->renderJson($findings, $skipped, $relaxations, count($tables), $scannedColumns)
            : $this->renderText($findings, $skipped, $relaxations, count($tables), $scannedColumns);
    }

    /**
     * `masking.filterable` entries that matched no real column in the scanned schema.
     *
     * This map is the only one in the block shaped `table => [columns]` while its
     * neighbours are flat, so `'filterable' => ['voucher_code']` is an easy mistake — and
     * a silent one: the rule simply never fires, which looks exactly like "we decided not
     * to enable it". A typo in a table or column name reads the same way. Across five
     * deployments each with its own config, the difference has to be visible.
     *
     * @param  array<string,list<string>>  $schema  table => column names, as scanned
     * @return list<string>
     */
    private function unmatchedFilterableRules(ColumnMasker $masker, array $schema): array
    {
        $unmatched = [];

        foreach ($masker->filterableRules() as $tablePattern => $columnPatterns) {
            // Wildcard table keys are dropped by design and reported on their own line;
            // listing them here too would read as a second, different problem.
            if (str_contains((string) $tablePattern, '*')) {
                continue;
            }

            foreach ((array) $columnPatterns as $columnPattern) {
                $matched = false;

                foreach ($schema as $table => $columns) {
                    if (! PatternMatcher::matches(strtolower((string) $tablePattern), strtolower((string) $table))) {
                        continue;
                    }

                    foreach ($columns as $column) {
                        if (PatternMatcher::matches(strtolower((string) $columnPattern), strtolower($column))) {
                            $matched = true;
                            break 2;
                        }
                    }
                }

                if (! $matched) {
                    $unmatched[] = "{$tablePattern}.{$columnPattern}";
                }
            }
        }

        return $unmatched;
    }

    /**
     * Report the deliberate relaxations, so they are reviewed alongside the gaps.
     */
    private function reportRelaxations(MaskingRelaxations $relaxations): void
    {
        if ($relaxations->filterable !== []) {
            $count = array_sum(array_map('count', $relaxations->filterable));

            $this->components->info(
                "{$count} masked column(s) are marked FILTERABLE — values stay masked, but an "
                .'equality predicate on them is allowed:'
            );

            foreach ($relaxations->filterable as $table => $columns) {
                $this->line("  <fg=cyan>{$table}</>: ".implode(', ', $columns));
            }

            $this->line('  Confirm each value space is too large to WALK (≳2^40 — a 10+ character code,');
            $this->line('  a UUID, a hash). NOT an order/invoice number or a short sequential reference:');
            $this->line('  the 50-value cap is per call, so a 6-digit code falls in hours. On low-entropy');
            $this->line('  data (e-mail, date of birth, postcode) equality alone is a membership oracle.');
            $this->newLine();
        }

        if ($relaxations->partial !== []) {
            $count = array_sum(array_map('count', $relaxations->partial));

            $this->components->info(
                "{$count} masked column(s) use a PARTIAL masker — the output is softened, not redacted:"
            );

            foreach ($relaxations->partial as $table => $columns) {
                $this->line("  <fg=cyan>{$table}</>: ".implode(', ', $columns));
            }

            $this->line('  `fingerprint` reveals which rows share a value — right for a code or');
            $this->line('  reference, a linkage leak on personal data. Never fingerprint a column');
            $this->line('  whose values appear un-masked elsewhere in the schema (dictionary attack).');
            $this->newLine();
        }

        // A wildcard table key in `masking.filterable` is dropped, not honoured — say
        // so, or the project would believe a rule is in force when it is not.
        if ($relaxations->ignoredFilterableTableKeys !== []) {
            $this->components->warn(
                'Ignored '.count($relaxations->ignoredFilterableTableKeys).' `masking.filterable` '
                .'table key(s) with a wildcard (filterability must name a table outright): '
                .implode(', ', $relaxations->ignoredFilterableTableKeys)
            );
            $this->newLine();
        }

        // `table_allowlist` DOES honour wildcards (it predates `filterable` and projects
        // rely on it), and a wildcard there UN-MASKS across every matching table — the
        // widest-reaching thing in this config. It cannot be silently dropped without
        // breaking deployments, so it is surfaced loudly instead.
        if ($relaxations->wildcardAllowlistKeys !== []) {
            $this->components->warn(
                count($relaxations->wildcardAllowlistKeys).' `masking.table_allowlist` table key(s) '
                .'use a wildcard — they UN-MASK columns across every matching table (and view): '
                .implode(', ', $relaxations->wildcardAllowlistKeys).'. Prefer explicit table names.'
            );
            $this->newLine();
        }

        // The one masking rule the package cannot enforce in code — but CAN detect here.
        if ($relaxations->fingerprintedButVisible !== []) {
            $this->components->error(
                'Fingerprinted column NAME(s) left un-masked in another table — the fingerprint '
                .'can then be reversed with a value→digest dictionary, without the key:'
            );

            foreach ($relaxations->fingerprintedButVisible as $column => $tables) {
                $this->line("  <fg=red>{$column}</> is un-masked in: ".implode(', ', $tables));
            }

            $this->line('  Either mask it there too, or stop fingerprinting it.');
            // Said plainly, because a clean result here reads as "the precondition holds"
            // and it does not: the attack needs the same VALUES in the clear, not the same
            // NAME, and a copy under a different column name is invisible to this check.
            $this->line('  NOTE: this compares column NAMES. The same values stored under a DIFFERENT');
            $this->line('  name are not detected — review those by hand.');
            $this->newLine();
        }

        // A rule that fires on nothing looks exactly like "not configured" at runtime.
        if ($relaxations->unmatchedFilterableRules !== []) {
            $this->components->warn(
                count($relaxations->unmatchedFilterableRules).' `masking.filterable` rule(s) match no '
                .'column in this schema — a typo, or the wrong shape (the map is '
                .'`table => [columns]`, unlike its flat neighbours): '
                .implode(', ', $relaxations->unmatchedFilterableRules)
            );
            $this->newLine();
        }
    }

    /**
     * @param  array<string,list<string>>  $findings
     * @param  list<string>  $skipped
     */
    private function renderText(array $findings, array $skipped, MaskingRelaxations $relaxations, int $tableCount, int $columnCount): int
    {
        $db = (string) (config('mcp.db.database') ?? 'the database');

        $this->line("-- decocode/laravel-mcp — masking audit for `{$db}`");
        $this->line("-- Scanned {$tableCount} readable tables / {$columnCount} columns.");
        $this->newLine();

        if ($skipped !== []) {
            $this->components->warn(
                count($skipped).' table(s) could NOT be introspected (not proven clean): '.implode(', ', $skipped)
            );
            $this->newLine();
        }

        $this->reportRelaxations($relaxations);

        if ($findings === []) {
            if ($skipped === [] && ! $relaxations->hasDefect()) {
                $this->components->info("No unmasked PII-suspect columns found across {$tableCount} tables.");

                return self::SUCCESS;
            }

            // Nothing the heuristic flags, but the run is still not clean: a table went
            // unscanned, or a relaxation is internally inconsistent. Saying so plainly
            // matters more than the exit code — the LAST line is what an operator reads,
            // and printing a green summary under a red error is how a gate gets trusted
            // when it should not be.
            if ($relaxations->hasDefect()) {
                $this->components->warn(
                    'No unmasked PII-suspect columns — but see the error(s) above: the masking '
                    .'configuration contradicts itself and is NOT proven safe.'
                );
            }

            return $this->option('strict') ? self::FAILURE : self::SUCCESS;
        }

        $gapCount = array_sum(array_map('count', $findings));
        $this->components->warn(
            count($findings)." table(s) hold {$gapCount} unmasked PII-suspect column(s):"
        );
        $this->newLine();

        foreach ($findings as $table => $columns) {
            $this->line("  <fg=cyan>{$table}</>");
            foreach ($columns as $column) {
                $this->line("    - {$column}");
            }
        }

        $this->newLine();
        $this->line('These are HEURISTIC suggestions (deliberately broad — expect false positives to');
        $this->line('dismiss; an empty result is NOT proof of no PII). Confirm each: a name that looks');
        $this->line('like PII but is not (an entity `name`, a `filename`) can be ignored. Close a real');
        $this->line('gap with <fg=cyan>masking.patterns</> (everywhere) or <fg=cyan>masking.table_patterns</> (one table).');

        return $this->option('strict') ? self::FAILURE : self::SUCCESS;
    }

    /**
     * @param  array<string,list<string>>  $findings
     * @param  list<string>  $skipped
     */
    private function renderJson(array $findings, array $skipped, MaskingRelaxations $relaxations, int $tableCount, int $columnCount): int
    {
        $this->line((string) json_encode([
            'database' => config('mcp.db.database'),
            'tables_scanned' => $tableCount,
            'columns_scanned' => $columnCount,
            'tables_skipped' => $skipped,
            'unmasked_suspect_count' => array_sum(array_map('count', $findings)),
            'findings' => $findings,
            // Recorded DECISIONS, not gaps — these do not fail --strict, because the
            // project chose them: columns that may be filtered on despite being masked,
            // columns whose output is only softened, and keys dropped for being wildcards.
            'filterable_masked' => $relaxations->filterable,
            'partial_masked' => $relaxations->partial,
            'ignored_filterable_table_keys' => $relaxations->ignoredFilterableTableKeys,
            'wildcard_table_allowlist_keys' => $relaxations->wildcardAllowlistKeys,
            // Detected problems — nobody chose these. They joined the block above by being
            // added to the same array literal and inherited an exemption written for their
            // neighbours: a reversible fingerprint printed as an `error` while the command
            // exited 0 and, in text mode, signed off green. Only the first fails --strict
            // (see MaskingRelaxations::hasDefect for why the second does not).
            'fingerprinted_but_visible' => $relaxations->fingerprintedButVisible,
            'unmatched_filterable_rules' => $relaxations->unmatchedFilterableRules,
            // Carried in the payload because the JSON consumer is CI — the reason --strict
            // exists — and an empty `fingerprinted_but_visible` otherwise reads as proof.
            // It is not: the check compares column NAMES, while the dictionary attack needs
            // the same VALUES, which may well sit under a different name.
            'fingerprinted_but_visible_caveat' =>
                'Compares column NAMES only. The same values stored under a different column '
                .'name are NOT detected — review those by hand.',
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));

        // A gate: findings, unscanned tables and self-contradicting masking config all
        // mean "not proven clean".
        return ($this->option('strict') && ($findings !== [] || $skipped !== [] || $relaxations->hasDefect()))
            ? self::FAILURE
            : self::SUCCESS;
    }
}
