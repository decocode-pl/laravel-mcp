<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Console;

use Illuminate\Console\Command;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use InvalidArgumentException;
use Throwable;

/**
 * Read the audit trail: what the model asked production, when, and how it ended.
 *
 * `mcp_audit_log` was write-only for five releases — the package recorded every call and
 * gave nobody a way to look. That matters more than a missing convenience: the trail is
 * the COMPENSATING CONTROL the `masking.filterable` relaxation is argued on. The cap on
 * `IN (…)` values is defended as "a sweep shows up as a burst in the audit", and the whole
 * error-path work in 0.3.5 exists so a sweep cannot execute without a trace. None of that
 * is a control until somebody can see it, which is what this command is for.
 *
 * Sibling of `mcp:masking:audit`, and the division is deliberate: that one audits the
 * CONFIGURATION (which columns are masked, which relaxations were accepted), this one
 * audits the TRAFFIC (which calls actually happened against those columns).
 *
 * SECURITY — the output carries production data. A statement that RAN is stored with the
 * literals compared against masked columns cut out; everything else about it is verbatim SQL,
 * and a WHERE on an un-masked column contains whatever the caller typed. One a guard REFUSED
 * is stored as a SKELETON — every token that is not a known SQL keyword becomes `?`, so it
 * carries shape and nothing else (see TrailRedactor::statement()). Treat the report exactly
 * like the data it queries.
 *
 * This is an OPERATOR-side command. It is unreachable over MCP today for the plainest reason
 * available — the artisan-over-MCP channel is not implemented, so nothing can invoke any
 * command. `config('mcp.commands.denylist')` lists `mcp:*`, but that entry has no reader in
 * `src/` yet, so it is a stated intention rather than a control, and this docblock will not
 * pretend otherwise. When that channel is built, the denylist MUST be enforced and tested —
 * `tests/Feature/ScaffoldTest.php` pins `mcp:audit:report` to the `mcp:*` pattern so the
 * requirement is not rediscovered later.
 *
 * It only READS the trail — never writes, prunes or rotates it.
 */
class AuditReportCommand extends Command
{
    /**
     * Nothing beyond this many rows is rendered. A trail read is a diagnostic, not an
     * export — but the cap is announced whenever it bites (see renderText/renderJson),
     * because a silently truncated report reads as "that was all of it".
     */
    private const MAX_LIMIT = 1000;

    /**
     * How many rows are pulled from the database at a time while the window is walked.
     *
     * The whole window is examined — see handle() for why a scan cap was the wrong shape
     * here — so the bound that matters is MEMORY, not coverage: rows are decoded, counted
     * and dropped, and only the newest `--limit` matches are kept.
     */
    private const CHUNK = 1000;

    /**
     * The tools that write to the trail. Used to reject a mistyped `--tool` rather than
     * answer it with an empty report, which reads as "this tool was never called".
     *
     * @var list<string>
     */
    private const TOOLS = ['read_query', 'count_rows', 'schema_describe', 'order_inspect'];

    /**
     * Every outcome the trail can hold. `ok` (returned), `rejected` (a guard refused it),
     * `denied` (the identity lacked the capability), `invalid` (the arguments did not validate)
     * and `failed` (the database refused it) are written by the tools; `unknown` is what a row
     * whose parameters cannot be decoded reports as, and it is filterable for the same reason
     * it is never hidden — it is the row worth finding.
     *
     * @var list<string>
     */
    private const OUTCOMES = ['ok', 'rejected', 'denied', 'invalid', 'failed', 'unknown'];

    protected $signature = 'mcp:audit:report
        {--since= : Start of the window — a date, a datetime, or a relative expression like "-24 hours" (default: -7 days)}
        {--until= : End of the window (default: now). A bare date covers the whole day.}
        {--tool= : Only this tool (read_query, count_rows, schema_describe, order_inspect)}
        {--account= : Only this MCP account id}
        {--outcome= : Only calls that ended this way: ok, rejected, denied, invalid, failed or unknown}
        {--masked-only : Only calls whose WHERE referenced a masked column (the `filterable` relaxation)}
        {--limit=100 : Rows to render, newest first (max '.self::MAX_LIMIT.')}
        {--json : Output machine-readable JSON instead of the report}';

    protected $description = 'Report what was asked of production over MCP: calls, outcomes and masked-column predicates from the audit trail.';

    public function handle(): int
    {
        $connection = (string) config('mcp.audit.connection', 'mcp_ctl');
        $table = (string) config('mcp.audit.table', 'mcp_audit_log');

        try {
            $since = $this->instant('since', '-7 days');
            $until = $this->instant('until', 'now', isUpperBound: true);
        } catch (Throwable $e) {
            $this->components->error($e->getMessage());

            return self::FAILURE;
        }

        if ($since > $until) {
            $this->components->error('--since is later than --until; the window is empty.');

            return self::FAILURE;
        }

        $limit = (int) $this->option('limit');

        if ($limit < 1) {
            $this->components->error('--limit must be a positive integer.');

            return self::FAILURE;
        }

        $limit = min($limit, self::MAX_LIMIT);

        // Both of these would otherwise fail SILENTLY into an empty report, which reads
        // exactly like "nothing happened": `--account=admin` casts to 0 and matches no row,
        // and an outcome nobody writes filters everything out. An operator checking whether
        // an account swept a column must not be told "no" because of a typo.
        if (($account = $this->option('account')) !== null
            && (! ctype_digit(ltrim((string) $account, '+')) || (int) $account < 1)) {
            $this->components->error(
                '--account must be a positive numeric MCP account id, ids start at 1 '
                .'(see `php artisan mcp:account:list`).'
            );

            return self::FAILURE;
        }

        if (($outcome = $this->option('outcome')) !== null
            && ! in_array(strtolower((string) $outcome), self::OUTCOMES, true)) {
            $this->components->error('--outcome must be one of: '.implode(', ', self::OUTCOMES).'.');

            return self::FAILURE;
        }

        // Same reasoning as `--account`: a mistyped tool name would answer "no calls" for a
        // tool that is being called constantly.
        if (($tool = $this->option('tool')) !== null && ! in_array((string) $tool, self::TOOLS, true)) {
            $this->components->error(
                "Unknown tool [{$tool}] — expected one of: ".implode(', ', self::TOOLS).'.'
            );

            return self::FAILURE;
        }

        // An unreachable trail must never render as "no calls". Same lesson as the masking
        // audit refusing to sign off on zero coverage: silence and emptiness look identical
        // in a report, and only one of them is good news.
        try {
            if (! Schema::connection($connection)->hasTable($table)) {
                $this->components->error(
                    "Audit table `{$table}` does not exist on connection `{$connection}` — run `php artisan migrate`. "
                    .'Refusing to report an empty trail on a missing table.'
                );

                return self::FAILURE;
            }
        } catch (Throwable $e) {
            $this->components->error(
                "Cannot reach the audit trail on connection `{$connection}`: {$e->getMessage()}"
            );

            return self::FAILURE;
        }

        // The window is walked in full, in chunks, and every matching row is counted before
        // anything is rendered. The first version capped the scan at 5 000 newest rows and
        // announced the cap — which is honest but still exploitable: a caller who wanted a
        // burst hidden only had to follow it with cheap ordinary calls until the probes fell
        // off the end of the cap. Aggregates are the reason this command exists, so they are
        // computed over the WHOLE window; memory stays bounded because rows are decoded,
        // counted and dropped, and only the newest `--limit` matches are kept.
        $stats = [
            'scanned' => 0, 'matched' => 0, 'unreadable' => 0,
            'by_tool' => [], 'by_outcome' => [], 'activity' => [],
        ];
        /** @var array<int,array<string,mixed>> $page  ring buffer of the newest `--limit` matches */
        $page = [];
        $kept = 0;

        try {
            // A row with no timestamp falls outside EVERY window, so it is invisible to a
            // report that only ever asks time-bounded questions — and invisible is the one
            // thing a trail may not be. The column is nullable and the logger always fills
            // it, so a count above zero means something wrote this table that was not the
            // logger. Deliberately NOT window-scoped: an undated row belongs to no window.
            $undated = DB::connection($connection)->table($table)->whereNull('created_at')->count();

            $this->walk($connection, $table, $since, $until, function (object $row) use (&$stats, &$page, &$kept, $limit): void {
                $stats['scanned']++;
                $entry = $this->decode($row);

                // Aggregated BEFORE the content filters, not after. `--outcome=ok` used to
                // print "0 refused" for a column that had just been refused five times, under
                // a header claiming the counts covered everything — the filter narrowed the
                // rows AND, silently, the arithmetic. The counts describe the window; the
                // filters describe the rows printed from it.
                $this->accumulate($stats, $entry);

                if (! $this->keeps($entry)) {
                    return;
                }

                $stats['matched']++;

                // The walk is ASCENDING, so the newest rows arrive last — the page is the
                // TAIL of the matches. Kept in a ring buffer: exactly `--limit` entries are
                // ever held, whatever the window contains. The first version trimmed a
                // growing array at twice the limit, which is amortised O(1) but bounds
                // memory at 2 × limit × row — and a row here can carry a 64 KB statement.
                $page[$kept % $limit] = $entry;
                $kept++;
            });
        } catch (Throwable $e) {
            $this->components->error("Failed to read the audit trail: {$e->getMessage()}");

            return self::FAILURE;
        }

        // Unroll the ring: oldest slot first is (kept % limit) once it has wrapped, and the
        // report renders newest first, so the unrolled order is reversed.
        $page = $kept > $limit
            ? array_merge(array_slice($page, $kept % $limit), array_slice($page, 0, $kept % $limit))
            : $page;
        $page = array_reverse($page);

        $window = [
            'scanned' => $stats['scanned'],
            'matched' => $stats['matched'],
            'unreadable' => $stats['unreadable'],
            'limit' => $limit,
            'undated' => $undated,
            'by_tool' => $this->sorted($stats['by_tool']),
            'by_outcome' => $this->sorted($stats['by_outcome']),
            'activity' => $this->sortedActivity($stats['activity']),
        ];

        return $this->option('json')
            ? $this->renderJson($page, $since, $until, $window, $connection, $table)
            : $this->renderText($page, $since, $until, $window, $connection, $table);
    }

    /**
     * Walk every row of the window, oldest first, in chunks — handing each to $visit.
     *
     * Pages on `(created_at, id)` rather than on the primary key, and that is the whole
     * point of the migration this release ships. `chunkById()` orders by `id`, and MySQL
     * then plans the query on the PRIMARY key: measured on 8.4.10, `ORDER BY id` over a
     * `created_at` range picked `key=PRIMARY` and walked the table from the start, so the
     * new index was never touched. Ordering by the same column the window filters on lets
     * one index serve both the range and the order — and in InnoDB a secondary index carries
     * the primary key, so `(created_at, id)` is exactly what `index(created_at)` provides.
     *
     * The compound cursor is what makes it safe: rows written in the same second are common
     * here (a burst is the thing being looked for), and a cursor on the timestamp alone would
     * either skip them or loop on them forever.
     *
     * @param  callable(object): void  $visit
     */
    private function walk(string $connection, string $table, Carbon $since, Carbon $until, callable $visit): void
    {
        $cursorAt = null;
        $cursorId = 0;

        while (true) {
            $query = $this->filtered($connection, $table, $since, $until)
                // Only the columns the reader renders. `result_summary` is a JSON column
                // this command never reads, and it would otherwise be pulled for every row.
                ->select('id', 'created_at', 'account_id', 'channel', 'name', 'row_count', 'parameters')
                ->orderBy('created_at')
                ->orderBy('id')
                ->limit(self::CHUNK);

            if ($cursorAt !== null) {
                $query->where(function (Builder $keyset) use ($cursorAt, $cursorId): void {
                    $keyset->where('created_at', '>', $cursorAt)
                        ->orWhere(fn (Builder $tie) => $tie->where('created_at', $cursorAt)->where('id', '>', $cursorId));
                });
            }

            $rows = $query->get();

            foreach ($rows as $row) {
                $visit($row);
                $cursorAt = $row->created_at;
                $cursorId = (int) $row->id;
            }

            if (count($rows) < self::CHUNK) {
                return;
            }
        }
    }

    /**
     * Fold one matching entry into the running totals.
     *
     * @param  array<string,mixed>  $stats
     * @param  array<string,mixed>  $entry
     */
    private function accumulate(array &$stats, array $entry): void
    {
        if ($entry['unreadable']) {
            $stats['unreadable']++;
        }

        $tool = $entry['name'];
        $stats['by_tool'][$tool] = ($stats['by_tool'][$tool] ?? 0) + 1;

        $outcome = $entry['outcome'];
        $stats['by_outcome'][$outcome] = ($stats['by_outcome'][$outcome] ?? 0) + 1;

        foreach ($entry['masked_columns'] as $column) {
            $stats['activity'][$column]['calls'] = ($stats['activity'][$column]['calls'] ?? 0) + 1;
            $stats['activity'][$column]['accounts'][$entry['account_id'] ?? 'unknown'] = true;

            // Split, because since 0.3.6 this list holds two very different events and one
            // total would read as the worse of them: a call that RAN disclosed something
            // about the column, a call a guard REFUSED disclosed nothing. 500 refusals are a
            // caller hammering a wall; 500 executions are 500 answers.
            $key = $entry['outcome'] === 'rejected' ? 'rejected' : 'executed';
            $stats['activity'][$column][$key] = ($stats['activity'][$column][$key] ?? 0) + 1;
        }
    }

    /**
     * @param  array<string,int>  $counts
     * @return array<string,int>
     */
    private function sorted(array $counts): array
    {
        arsort($counts);

        return $counts;
    }

    /**
     * @param  array<string,array{calls:int,executed?:int,rejected?:int,accounts:array<int|string,true>}>  $activity
     * @return array<string,array{calls:int,executed:int,rejected:int,accounts:list<int|string>}>
     */
    private function sortedActivity(array $activity): array
    {
        foreach ($activity as $column => $data) {
            $activity[$column]['accounts'] = array_keys($data['accounts']);
            $activity[$column]['executed'] = $data['executed'] ?? 0;
            $activity[$column]['rejected'] = $data['rejected'] ?? 0;
        }

        // Busiest column first — this list is read top-down looking for the outlier.
        uasort($activity, fn (array $a, array $b): int => $b['calls'] <=> $a['calls']);

        return $activity;
    }

    /**
     * Build the query. Only COLUMN filters live here — see keeps() for the rest.
     *
     * Time bounds are inclusive on both ends: an operator reading
     * `--since=2026-07-01 --until=2026-07-01` means that day, not nothing.
     */
    private function filtered(string $connection, string $table, Carbon $since, Carbon $until): Builder
    {
        $query = DB::connection($connection)->table($table)
            ->whereBetween('created_at', [$since, $until]);

        if (($tool = $this->option('tool')) !== null) {
            $query->where('name', (string) $tool);
        }

        if (($account = $this->option('account')) !== null) {
            $query->where('account_id', (int) $account);
        }

        return $query;
    }

    /**
     * Does this entry survive the content filters (`--masked-only`, `--outcome`)?
     *
     * These deliberately run in PHP, on the DECODED row, rather than as a `LIKE` in the
     * query. A LIKE over the JSON column is both too loose (it matches a statement that
     * merely contains the word) and too tight in the one case that matters: a row whose
     * parameters are not valid JSON matches no content pattern, so the database silently
     * dropped exactly the rows nobody can read — behind a filter whose contract is to
     * narrow, not to conceal. The first version of this command did that, and the test
     * that caught it is `it keeps a row whose parameters cannot be decoded`.
     *
     * @param  array<string,mixed>  $entry
     */
    private function keeps(array $entry): bool
    {
        // An undecodable row is always shown, whatever the filters say: it may be the very
        // call being looked for, and it is the one row whose contents cannot be argued
        // about. It is counted separately (`unreadable`) and the report says how many rows
        // arrived this way, so the count never reads as "these all matched your filter".
        if ($entry['unreadable']) {
            return true;
        }

        if ($this->option('masked-only') && $entry['masked_columns'] === []) {
            return false;
        }

        if (($outcome = $this->option('outcome')) !== null) {
            return $entry['outcome'] === strtolower((string) $outcome);
        }

        return true;
    }

    /**
     * Normalise one trail row into what the report shows.
     *
     * @return array{id:int,created_at:?string,account_id:?int,channel:string,name:string,outcome:string,row_count:?int,statement:?string,masked_columns:list<string>,parameters:array<string,mixed>,unreadable:bool}
     */
    private function decode(object $row): array
    {
        $parameters = json_decode((string) ($row->parameters ?? ''), true);
        $unreadable = ! is_array($parameters);
        $parameters = $unreadable ? [] : $parameters;

        // The statement is stored under `sql` by read_query/count_rows; schema_describe and
        // order_inspect record structured arguments instead, so there is nothing to show
        // and the raw parameters carry the whole story (rendered in --json).
        $statement = isset($parameters['sql']) && is_string($parameters['sql'])
            ? $parameters['sql']
            : null;

        // Every field below is type-CHECKED rather than cast. A cast reads well until the
        // value is an array, at which point `(string)` raises "Array to string conversion"
        // and one odd row kills the whole report with a stack trace — the exact shape of
        // hiding this command exists to prevent. A row that does not hold what it should is
        // downgraded to `unreadable`, which is the one class that is never filtered out.
        $outcome = $parameters['outcome'] ?? 'ok';

        if (! $unreadable && ! is_string($outcome)) {
            $unreadable = true;
        }

        // Same reasoning for the predicate list: an entry present but not shaped as a list
        // of column names must not silently read as "no masked columns", because that is
        // precisely what `--masked-only` would then hide.
        $masked = [];
        $rawMasked = $parameters['masked_predicate'] ?? [];

        if ($rawMasked !== []) {
            if (! is_array($rawMasked)) {
                $unreadable = true;
            } else {
                foreach ($rawMasked as $column) {
                    is_string($column) ? $masked[] = $column : $unreadable = true;
                }
            }
        }

        return [
            'id' => (int) $row->id,
            'created_at' => $row->created_at === null ? null : (string) $row->created_at,
            'account_id' => $row->account_id === null ? null : (int) $row->account_id,
            'channel' => is_scalar($row->channel) ? (string) $row->channel : '?',
            'name' => is_scalar($row->name) ? (string) $row->name : '?',
            // A row with NO outcome pre-dates 0.3.6, when success was recorded by omission
            // and only the failure paths wrote the field. Reading absence as `ok` is safe for
            // exactly those rows and for no other reason — every row written since says so
            // outright. (The trail's own writer stopped relying on absence for the same
            // reason: see AbstractDiagnosticTool's success path.)
            'outcome' => $unreadable ? 'unknown' : strtolower((string) $outcome),
            'row_count' => $row->row_count === null ? null : (int) $row->row_count,
            'statement' => $statement,
            'masked_columns' => $masked,
            'parameters' => $parameters,
            'unreadable' => $unreadable,
        ];
    }

    /**
     * Parse a window bound. Accepts what an operator would type — an ISO date, a datetime,
     * or a relative expression ("-24 hours", "yesterday").
     *
     * A BARE DATE covers the whole day. `Carbon::parse('2026-07-01')` is midnight, so taken
     * literally `--since=2026-07-01 --until=2026-07-01` is a window of zero width and the
     * report answers "no calls recorded" for a day full of them — false-green in exactly the
     * mode this command is reached for, reviewing an incident by date. So a date without a
     * time is widened to the end of its day on `--until` (and pinned to its start on
     * `--since`, which `parse` already does but is worth being explicit about).
     */
    private function instant(string $option, string $default, bool $isUpperBound = false): Carbon
    {
        $raw = $this->option($option);

        // An empty string is NOT a value: `--since=` used to reach Carbon::parse('') = now,
        // silently producing a now→now window and an empty report with exit 0.
        $value = (is_string($raw) && trim($raw) !== '') ? trim($raw) : $default;

        try {
            $instant = Carbon::parse($value);
        } catch (Throwable) {
            throw new InvalidArgumentException(
                "Cannot read --{$option}=\"{$value}\" as a date — try \"2026-07-01\", \"2026-07-01 14:00\" or \"-24 hours\"."
            );
        }

        return $this->isBareDate($value)
            ? ($isUpperBound ? $instant->endOfDay() : $instant->startOfDay())
            : $instant;
    }

    /**
     * A calendar date with no time part — the only form whose bound is a whole day.
     * `-24 hours` and `2026-07-01 14:00` mean an instant and are left alone.
     */
    private function isBareDate(string $value): bool
    {
        return preg_match('/^\d{4}-\d{1,2}-\d{1,2}$/', trim($value)) === 1;
    }

    /**
     * @param  list<array<string,mixed>>  $page  the rows rendered (newest first, capped by --limit)
     * @param  array<string,mixed>  $window  totals over the WHOLE window (see handle())
     */
    private function renderText(array $page, Carbon $since, Carbon $until, array $window, string $connection, string $table): int
    {
        $this->line("-- decocode/laravel-mcp — audit trail `{$table}` on connection `{$connection}`");
        $this->line('-- Window: '.$since->toDateTimeString().' → '.$until->toDateTimeString());
        // "in the window" alone would overstate the coverage when --tool/--account are in
        // play: those narrow the query itself, so rows they exclude were never examined.
        // The content filters (--outcome / --masked-only) do NOT narrow the counts — they
        // only choose which of these rows get printed.
        $scope = ($this->option('tool') !== null || $this->option('account') !== null)
            ? 'row(s) matching the tool/account filters'
            : 'row(s) in the window';
        $this->line("-- Examined {$window['scanned']} {$scope}; every count below covers all of them.");
        $this->newLine();

        if ($window['undated'] > 0) {
            $this->components->warn(
                "{$window['undated']} row(s) in `{$table}` have no `created_at` and therefore appear in NO "
                .'time window, including this one. The logger always sets it — inspect them directly.'
            );
            $this->newLine();
        }

        if ($page === []) {
            // Deliberately not phrased as "all clear": an empty window is only evidence
            // about this window, on this connection, for these filters.
            $this->components->info(
                $window['scanned'] === 0
                    ? 'No calls recorded in this window (with the filters given).'
                    : "No calls left after the content filters ({$window['scanned']} row(s) examined)."
            );

            // …but the counts still stand, and this is exactly when they matter most:
            // `--outcome=ok` over a window full of REFUSALS printed nothing at all, under a
            // header promising the numbers covered everything. An empty page is not an empty
            // window, and only --json used to say so.
            if ($window['scanned'] > 0) {
                $this->newLine();
                $this->summarise($window);
            }

            return self::SUCCESS;
        }

        $rendered = count($page);
        $matched = $window['matched'];
        $shown = $this->option('masked-only')
            ? "{$rendered} masked-column call(s) of {$matched} matched"
            : "{$rendered} of {$matched} matched call(s)";

        $this->components->info("{$shown}, newest first.");

        // Never let a cap pass silently — a truncated report that does not say so is read
        // as the whole picture, and the whole point of this command is counting.
        if ($matched > $window['limit']) {
            $this->components->warn(
                'Truncated: '.($matched - $window['limit']).' older matching call(s) are NOT shown '
                ."(--limit={$window['limit']}). The counts above and below still cover them all. "
                .'Raise --limit (max '.self::MAX_LIMIT.') to see more rows.'
            );
        }

        $this->newLine();

        $this->summarise($window);

        $unreadable = $window['unreadable'];

        $this->table(
            ['id', 'when', 'account', 'tool', 'outcome', 'rows', 'masked', 'statement / arguments'],
            array_map(function (array $entry): array {
                return [
                    $entry['id'],
                    $entry['created_at'] ?? '—',
                    $entry['account_id'] ?? '—',
                    $entry['name'],
                    $entry['outcome'],
                    $entry['row_count'] ?? '—',
                    $entry['masked_columns'] === [] ? '' : implode(', ', $entry['masked_columns']),
                    $this->describe($entry),
                ];
            }, $page)
        );

        if ($unreadable > 0) {
            $this->newLine();
            $this->components->warn(
                "{$unreadable} of the {$matched} matched row(s) hold parameters that could not be read as "
                .'expected — shown as [unreadable] and counted as outcome `unknown`. They are kept in every '
                .'view, INCLUDING when a filter would exclude them, because a row nobody can read is the one '
                .'a filter must not hide — so they also inflate the match count above.'
            );
        }

        $this->newLine();
        $this->line('A statement that RAN is stored with the literals compared against masked columns cut out —');
        $this->line('the rest is verbatim SQL against production, so handle this output like the data it queries.');
        $this->line('One a guard REFUSED is stored as a SKELETON (`SELECT ? FROM ? WHERE ? = ?`): at refusal time');
        $this->line('nothing is known about the statement, so only its shape is kept — never a name or a value.');

        return self::SUCCESS;
    }

    /**
     * The counts, which describe the whole window — printed whether or not the page is empty.
     *
     * @param  array<string,mixed>  $window
     */
    private function summarise(array $window): void
    {
        $this->line('<options=bold>Per tool:</>');
        foreach ($window['by_tool'] as $tool => $count) {
            $this->line("  <fg=cyan>{$tool}</>: {$count}");
        }
        $this->newLine();

        $this->line('<options=bold>Per outcome:</>');
        foreach ($window['by_outcome'] as $outcome => $count) {
            $this->line("  {$outcome}: {$count}");
        }
        $this->newLine();

        if ($window['activity'] === []) {
            return;
        }

        $this->components->warn(
            'Masked columns were referenced in a WHERE. A burst on one column from one account is '
            .'a value sweep, not a diagnosis — read the two counts separately:'
        );

        foreach ($window['activity'] as $column => $data) {
            $accounts = implode(', ', array_map(fn ($a): string => (string) $a, $data['accounts']));
            $this->line(
                "  <fg=yellow>{$column}</> — {$data['executed']} executed, {$data['rejected']} refused"
                .", account(s): {$accounts}"
            );
        }

        // Stated rather than implied: "executed" means the project marked the column
        // `masking.filterable` and the call went through; "refused" means it did not and a
        // guard stopped it. Reading the second as the first turns a wall a caller kept
        // hitting into a disclosure that never happened.
        $this->line('  executed = allowed by `masking.filterable` and answered; refused = stopped by a guard.');
        $this->newLine();
    }

    /**
     * One cell describing what the call asked. Truncated for the table view only — the
     * untruncated text is always available via --json.
     *
     * @param  array<string,mixed>  $entry
     */
    private function describe(array $entry): string
    {
        if ($entry['unreadable']) {
            return '[unreadable]';
        }

        $text = $entry['statement'] ?? $this->argumentSummary($entry['parameters']);

        // A refused row's REASON is the most useful thing in it, and it was visible only in
        // --json for read_query: that tool records a `sql` key, so the statement branch won
        // and the reason never reached the cell. Appended rather than replaced — the shape
        // of the attempt and why it was stopped are both wanted, in that order.
        if (is_string($reason = ($entry['parameters']['refusal'] ?? null))) {
            $text = trim($text.' — '.$reason);
        }

        // Deliberately `preg_*` rather than the fail-closed Pcre wrapper, and named here
        // so it is not read as an oversight: this collapses whitespace for a table cell.
        // A failed match costs ragged formatting, never a missed check — and refusing to
        // print a trail row because a cosmetic regex gave up would be the worse failure.
        $text = trim(preg_replace('/\s+/', ' ', $text) ?? $text);

        return mb_strlen($text) > 120 ? mb_substr($text, 0, 119).'…' : $text;
    }

    /**
     * Render the non-SQL tools' arguments (schema_describe, order_inspect) compactly.
     *
     * @param  array<string,mixed>  $parameters
     */
    private function argumentSummary(array $parameters): string
    {
        $parts = [];

        $structured = false;

        foreach ($parameters as $key => $value) {
            // `refusal` is appended by describe() for every row that has one, so listing it
            // here as well printed it twice in the same cell.
            if ($key === 'outcome' || $key === 'refusal') {
                continue;
            }

            if (is_array($value)) {
                // Recorded, not skipped: a call whose arguments are ALL arrays would
                // otherwise render an empty cell, indistinguishable from "no arguments".
                $structured = true;

                continue;
            }

            $parts[] = $key.'='.(is_bool($value) ? ($value ? 'true' : 'false') : (string) $value);
        }

        if ($structured) {
            $parts[] = '[+structured]';
        }

        return implode(' ', $parts);
    }

    /**
     * @param  list<array<string,mixed>>  $page  the rows rendered (newest first, capped by --limit)
     * @param  array<string,mixed>  $window  totals over the WHOLE window (see handle())
     */
    private function renderJson(array $page, Carbon $since, Carbon $until, array $window, string $connection, string $table): int
    {
        $this->line((string) json_encode([
            'connection' => $connection,
            'table' => $table,
            'since' => $since->toDateTimeString(),
            'until' => $until->toDateTimeString(),
            // `scanned` is every row of the window that was examined — the window is walked
            // in full, so `matched` and every aggregate below are exact, not a lower bound.
            'scanned' => $window['scanned'],
            'matched' => $window['matched'],
            'rendered' => count($page),
            'limit' => $window['limit'],
            // Only the PAGE is capped. Carried explicitly because a script that does not
            // compare `rendered` with `matched` would read one page as the complete set.
            'truncated' => $window['matched'] > $window['limit'],
            // Rows with no timestamp: outside every window, so no time-bounded report can
            // see them. Above zero means something other than the logger wrote this table.
            'undated_rows' => $window['undated'],
            'by_tool' => $window['by_tool'],
            'by_outcome' => $window['by_outcome'],
            'masked_column_activity' => $window['activity'],
            // Counted in `matched` and never filtered out — see keeps().
            'unreadable_rows' => $window['unreadable'],
            'entries' => $page,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));

        return self::SUCCESS;
    }
}
