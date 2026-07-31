<?php

declare(strict_types=1);

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

beforeEach(function () {
    config()->set('database.connections.mcp_ctl', [
        'driver' => 'sqlite',
        'database' => ':memory:',
        'prefix' => '',
        'foreign_key_constraints' => false,
    ]);
    config()->set('database.default', 'mcp_ctl');
    config()->set('mcp.migration_connection', 'mcp_ctl');
    config()->set('mcp.audit.connection', 'mcp_ctl');
    config()->set('mcp.audit.table', 'mcp_audit_log');

    DB::purge('mcp_ctl');
    $this->artisan('migrate')->run();
});

/**
 * Write one trail row the way the tools write them: `parameters` is JSON, and success is
 * recorded as `outcome: ok` (0.3.6) or as no outcome at all (rows written before it).
 */
function trailRow(array $parameters, array $overrides = []): int
{
    return DB::connection('mcp_ctl')->table('mcp_audit_log')->insertGetId([
        'account_id' => $overrides['account_id'] ?? 1,
        'channel' => $overrides['channel'] ?? 'tool',
        'name' => $overrides['name'] ?? 'read_query',
        'parameters' => $overrides['raw_parameters'] ?? json_encode($parameters),
        'result_summary' => null,
        'row_count' => $overrides['row_count'] ?? 1,
        'exit_code' => null,
        'ip' => null,
        // array_key_exists, not ??: a test passing created_at => null means "no timestamp".
        'created_at' => array_key_exists('created_at', $overrides)
            ? $overrides['created_at']
            : Carbon::now()->toDateTimeString(),
    ]);
}

/** @return array<string,mixed> */
function auditReport(array $options = []): array
{
    // Asserting the exit code here, not in every caller: when the command dies, the JSON is
    // empty and each test would otherwise fail on a missing array key, hiding the real cause.
    expect(Artisan::call('mcp:audit:report', ['--json' => true] + $options))->toBe(0);

    return json_decode(Artisan::output(), true);
}

it('reports the calls recorded in the window, newest first', function () {
    trailRow(['sql' => 'SELECT id FROM orders LIMIT 1', 'outcome' => 'ok']);
    trailRow(['sql' => 'SELECT id FROM customers LIMIT 1', 'outcome' => 'ok']);

    $result = auditReport();

    expect($result['matched'])->toBe(2)
        ->and($result['entries'][0]['statement'])->toContain('customers')
        ->and($result['entries'][1]['statement'])->toContain('orders')
        ->and($result['by_tool']['read_query'])->toBe(2)
        ->and($result['by_outcome']['ok'])->toBe(2);
});

it('honours the window bounds', function () {
    trailRow(['sql' => 'SELECT id FROM orders LIMIT 1'], [
        'created_at' => Carbon::now()->subDays(30)->toDateTimeString(),
    ]);
    trailRow(['sql' => 'SELECT id FROM customers LIMIT 1']);

    expect(auditReport()['matched'])->toBe(1);                          // default window is -7 days
    expect(auditReport(['--since' => '-60 days'])['matched'])->toBe(2);
    expect(auditReport(['--since' => '-60 days', '--until' => '-14 days'])['matched'])->toBe(1);
});

it('refuses a window that runs backwards', function () {
    $exit = Artisan::call('mcp:audit:report', ['--since' => '-1 hour', '--until' => '-1 day']);

    expect($exit)->toBe(1)->and(Artisan::output())->toContain('--since is later than --until');
});

it('refuses an unparsable window bound instead of silently defaulting', function () {
    $exit = Artisan::call('mcp:audit:report', ['--since' => 'last quarter-ish']);

    expect($exit)->toBe(1)->and(Artisan::output())->toContain('Cannot read --since');
});

it('shows only masked-column calls under --masked-only', function () {
    trailRow(['sql' => 'SELECT id FROM orders LIMIT 1', 'outcome' => 'ok']);
    trailRow([
        'sql' => "SELECT id FROM orders WHERE gift_card = '[redacted]' LIMIT 1",
        'masked_predicate' => ['gift_card'],
        'outcome' => 'ok',
    ]);

    $result = auditReport(['--masked-only' => true]);

    expect($result['rendered'])->toBe(1)
        ->and($result['entries'][0]['masked_columns'])->toBe(['gift_card'])
        ->and($result['masked_column_activity']['gift_card']['calls'])->toBe(1);
});

it('counts a masked-column sweep per column and per account — the burst the cap is argued on', function () {
    foreach (range(1, 5) as $i) {
        trailRow([
            'sql' => "SELECT id FROM orders WHERE gift_card = '[redacted]' LIMIT 1",
            'masked_predicate' => ['gift_card'],
            'outcome' => 'ok',
        ], ['account_id' => 7]);
    }
    trailRow([
        'sql' => "SELECT id FROM orders WHERE gift_card = '[redacted]' LIMIT 1",
        'masked_predicate' => ['gift_card'],
        'outcome' => 'ok',
    ], ['account_id' => 9]);

    $activity = auditReport()['masked_column_activity'];

    expect($activity['gift_card']['calls'])->toBe(6)
        ->and($activity['gift_card']['accounts'])->toHaveCount(2);
});

it('keeps a row whose parameters cannot be decoded, even under --masked-only', function () {
    trailRow([], ['raw_parameters' => '{"sql": broken']);

    $result = auditReport(['--masked-only' => true]);

    expect($result['rendered'])->toBe(1)
        ->and($result['unreadable_rows'])->toBe(1)
        ->and($result['entries'][0]['outcome'])->toBe('unknown');
});

it('reads a success written before the outcome field existed', function () {
    trailRow(['sql' => 'SELECT id FROM orders LIMIT 1']);          // no `outcome` key at all
    trailRow(['sql' => 'SELECT 1', 'outcome' => 'rejected']);

    expect(auditReport()['entries'][1]['outcome'])->toBe('ok');
    expect(auditReport(['--outcome' => 'ok'])['matched'])->toBe(1);
    expect(auditReport(['--outcome' => 'rejected'])['matched'])->toBe(1);
});

it('filters by tool and by account', function () {
    trailRow(['sql' => 'SELECT 1', 'outcome' => 'ok'], ['name' => 'read_query', 'account_id' => 1]);
    trailRow(['table' => 'orders', 'outcome' => 'ok'], ['name' => 'count_rows', 'account_id' => 2]);

    expect(auditReport(['--tool' => 'count_rows'])['matched'])->toBe(1);
    expect(auditReport(['--account' => 2])['matched'])->toBe(1);
    expect(auditReport(['--tool' => 'read_query', '--account' => 2])['matched'])->toBe(0);
});

it('says so when the limit truncates the report', function () {
    foreach (range(1, 5) as $i) {
        trailRow(['sql' => "SELECT {$i}", 'outcome' => 'ok']);
    }

    $result = auditReport(['--limit' => 2]);

    expect($result['matched'])->toBe(5)
        ->and($result['rendered'])->toBe(2)
        ->and($result['truncated'])->toBeTrue();

    Artisan::call('mcp:audit:report', ['--limit' => 2]);
    expect(Artisan::output())->toContain('Truncated: 3 older matching call(s) are NOT shown');
});

it('counts the burst over every matching call, not just the rendered page', function () {
    foreach (range(1, 5) as $i) {
        trailRow([
            'sql' => "SELECT id FROM orders WHERE gift_card = '[redacted]' LIMIT 1",
            'masked_predicate' => ['gift_card'],
            'outcome' => 'ok',
        ]);
    }

    // A sweep that falls off page one is exactly the sweep worth seeing — the aggregate
    // must not shrink with --limit.
    $result = auditReport(['--limit' => 1]);

    expect($result['rendered'])->toBe(1)
        ->and($result['masked_column_activity']['gift_card']['calls'])->toBe(5)
        ->and($result['by_outcome']['ok'])->toBe(5);
});

it('cannot be made to overlook a burst by burying it under ordinary traffic', function () {
    $now = Carbon::now()->toDateTimeString();

    // The sweep goes in FIRST (oldest), then 5 000 cheap ordinary calls on top. An earlier
    // version read only the newest 5 000 rows of the window and announced the cap, which is
    // honest but still exploitable: this is the shape that pushed the probes off the end.
    trailRow([
        'sql' => "SELECT id FROM orders WHERE gift_card = '[redacted]' LIMIT 1",
        'masked_predicate' => ['gift_card'],
        'outcome' => 'ok',
    ], ['account_id' => 7]);

    $rows = [];
    foreach (range(1, 5000) as $i) {
        $rows[] = [
            'account_id' => 1,
            'channel' => 'tool',
            'name' => 'read_query',
            'parameters' => json_encode(['sql' => "SELECT {$i}", 'outcome' => 'ok']),
            'result_summary' => null,
            'row_count' => 1,
            'exit_code' => null,
            'ip' => null,
            'created_at' => $now,
        ];
    }

    foreach (array_chunk($rows, 500) as $chunk) {
        DB::connection('mcp_ctl')->table('mcp_audit_log')->insert($chunk);
    }

    $result = auditReport(['--limit' => 5]);

    expect($result['scanned'])->toBe(5001)
        ->and($result['matched'])->toBe(5001)
        ->and($result['rendered'])->toBe(5)
        ->and($result['truncated'])->toBeTrue()
        // The one row that matters is nowhere near the rendered page, and still counted.
        ->and($result['masked_column_activity']['gift_card']['calls'])->toBe(1);
});

it('counts the whole window even when a filter narrows what is printed', function () {
    trailRow(['sql' => "SELECT id FROM orders WHERE gift_card = '[redacted]'",
        'masked_predicate' => ['orders.gift_card'], 'outcome' => 'ok']);

    foreach (range(1, 5) as $i) {
        trailRow(['sql' => 'SELECT id FROM orders WHERE gift_card = #',
            'masked_predicate' => ['orders.gift_card'], 'refusal' => 'refused', 'outcome' => 'rejected']);
    }

    // `--outcome=ok` narrows the ROWS PRINTED, not the arithmetic. Before this, the report
    // answered "0 refused" for a column that had just been probed five times, under a header
    // claiming the counts covered everything.
    $result = auditReport(['--outcome' => 'ok']);

    expect($result['matched'])->toBe(1)
        ->and($result['masked_column_activity']['orders.gift_card']['executed'])->toBe(1)
        ->and($result['masked_column_activity']['orders.gift_card']['rejected'])->toBe(5)
        ->and($result['by_outcome']['rejected'])->toBe(5);
});

it('reads a bare date as the whole day, not as midnight', function () {
    $today = Carbon::now()->toDateString();

    trailRow(['sql' => 'SELECT 1', 'outcome' => 'ok'], [
        'created_at' => Carbon::now()->setTime(14, 33)->toDateTimeString(),
    ]);

    // Taken literally this window is zero wide (midnight → midnight) and the report answers
    // "no calls recorded" for a day full of them — false-green in exactly the mode this
    // command is reached for: reviewing an incident by date.
    expect(auditReport(['--since' => $today, '--until' => $today])['matched'])->toBe(1);

    // A bound WITH a time is still an instant, not a day.
    expect(auditReport([
        '--since' => $today.' 00:00',
        '--until' => $today.' 12:00',
    ])['matched'])->toBe(0);
});

it('survives a row whose outcome is not a string, instead of dying on it', function () {
    // The class the whole `unreadable` branch exists for: one odd row must not take the
    // report down with `Array to string conversion` and a stack trace.
    trailRow([], ['raw_parameters' => json_encode(['sql' => 'SELECT 1', 'outcome' => ['ok']])]);
    trailRow(['sql' => 'SELECT 2', 'outcome' => 'ok']);

    $result = auditReport();

    expect($result['matched'])->toBe(2)
        ->and($result['unreadable_rows'])->toBe(1)
        ->and($result['by_outcome']['unknown'])->toBe(1);
});

it('treats a malformed masked_predicate as unreadable rather than as "no masked columns"', function () {
    // Silently reading this as "no masked columns" would let `--masked-only` hide it — the
    // filter concealing the row it was asked to find.
    trailRow([], ['raw_parameters' => json_encode([
        'sql' => 'SELECT 1',
        'masked_predicate' => [['gift_card']],
        'outcome' => 'ok',
    ])]);

    expect(auditReport(['--masked-only' => true])['rendered'])->toBe(1);
});

it('clamps --limit to the documented maximum', function () {
    trailRow(['sql' => 'SELECT 1', 'outcome' => 'ok']);

    expect(auditReport(['--limit' => 99999])['limit'])->toBe(1000);
});

it('treats an empty --since as "not given" instead of as "now"', function () {
    trailRow(['sql' => 'SELECT 1', 'outcome' => 'ok'], [
        'created_at' => Carbon::now()->subDay()->toDateTimeString(),
    ]);

    // `Carbon::parse('')` is now, which silently produced a now→now window and an empty
    // report with exit 0 — the "cichy pusty raport" class this command otherwise refuses.
    expect(auditReport(['--since' => ''])['matched'])->toBe(1);
});

it('refuses to report an empty trail when the table is missing', function () {
    Schema::connection('mcp_ctl')->drop('mcp_audit_log');

    $exit = Artisan::call('mcp:audit:report');

    expect($exit)->toBe(1)
        ->and(Artisan::output())->toContain('does not exist')
        ->and(Artisan::output())->not->toContain('No calls recorded');
});

it('refuses a filter that would silently match nothing', function () {
    trailRow(['sql' => 'SELECT 1', 'outcome' => 'ok']);

    // Both of these used to produce an empty report, which reads as "nothing happened"
    // rather than "you mistyped the filter".
    expect(Artisan::call('mcp:audit:report', ['--account' => 'admin']))->toBe(1);
    expect(Artisan::output())->toContain('--account must be a positive numeric');

    expect(Artisan::call('mcp:audit:report', ['--account' => '0']))->toBe(1);

    expect(Artisan::call('mcp:audit:report', ['--outcome' => 'okay']))->toBe(1);
    expect(Artisan::output())->toContain('--outcome must be one of');

    // A mistyped tool name answered "no calls" for a tool being called constantly.
    expect(Artisan::call('mcp:audit:report', ['--tool' => 'read-query']))->toBe(1);
    expect(Artisan::output())->toContain('Unknown tool');
});

it('flags rows with no timestamp — they fall outside every window', function () {
    trailRow(['sql' => 'SELECT 1', 'outcome' => 'ok'], ['created_at' => null]);
    trailRow(['sql' => 'SELECT 2', 'outcome' => 'ok']);

    expect(auditReport()['undated_rows'])->toBe(1);

    Artisan::call('mcp:audit:report');
    expect(Artisan::output())->toContain('appear in NO time window');
});

it('renders describe-style arguments for tools that record no SQL', function () {
    trailRow(['action' => 'describe', 'table' => 'orders', 'outcome' => 'ok'], ['name' => 'schema_describe']);

    Artisan::call('mcp:audit:report');
    $output = Artisan::output();

    expect($output)->toContain('schema_describe')->toContain('table=orders');
});

it('indexes created_at, and the migration survives being run in any order', function () {
    expect(Schema::connection('mcp_ctl')->hasIndex('mcp_audit_log', ['created_at']))->toBeTrue();

    $migration = require __DIR__.'/../../database/migrations/2026_01_01_000300_add_created_at_index_to_mcp_audit_log_table.php';

    // Re-running `up()` must not blow up on "index already exists": a deployment may have
    // published the migrations, or added the index by hand.
    $migration->up();
    expect(Schema::connection('mcp_ctl')->hasIndex('mcp_audit_log', ['created_at']))->toBeTrue();

    // …and `down()` must survive the mirror case. "Unknown" flips meaning between the two
    // directions (create-if-absent vs drop-if-present), which is the sort of asymmetry that
    // only shows up on a rollback nobody rehearsed.
    $migration->down();
    expect(Schema::connection('mcp_ctl')->hasIndex('mcp_audit_log', ['created_at']))->toBeFalse();

    $migration->down();   // dropping what is not there
    $migration->up();
    expect(Schema::connection('mcp_ctl')->hasIndex('mcp_audit_log', ['created_at']))->toBeTrue();
});

it('puts the index where the READER looks, not on a hard-coded table name', function () {
    // The reader honours `mcp.audit.table`; a migration hard-coding the default would index
    // a different table than the one being queried, silently, on any deployment that renamed
    // it — both tables would exist and both would look fine.
    config()->set('mcp.audit.table', 'mcp_audit_log_renamed');

    Schema::connection('mcp_ctl')->create('mcp_audit_log_renamed', function ($t) {
        $t->id();
        $t->timestamp('created_at')->nullable();
    });

    $migration = require __DIR__.'/../../database/migrations/2026_01_01_000300_add_created_at_index_to_mcp_audit_log_table.php';
    $migration->up();

    expect(Schema::connection('mcp_ctl')->hasIndex('mcp_audit_log_renamed', ['created_at']))->toBeTrue();
});
