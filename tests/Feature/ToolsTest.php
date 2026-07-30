<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Audit\AuditLogger;
use Decocode\LaravelMcp\Capabilities\Capability;
use Decocode\LaravelMcp\Capabilities\CapabilityResolver;
use Decocode\LaravelMcp\Models\McpServiceAccount;
use Decocode\LaravelMcp\Security\MaskedPredicateGuard;
use Decocode\LaravelMcp\Tools\CountRowsTool;
use Decocode\LaravelMcp\Tools\OrderInspectTool;
use Decocode\LaravelMcp\Tools\ReadQueryTool;
use Decocode\LaravelMcp\Tools\SchemaDescribeTool;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Laravel\Mcp\Request;

beforeEach(function () {
    // Isolated in-memory SQLite for both control-plane and read connections.
    foreach (['mcp_ctl', 'mcp_ro'] as $conn) {
        config()->set("database.connections.{$conn}", [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
            'foreign_key_constraints' => false,
        ]);
    }
    config()->set('database.default', 'mcp_ctl');
    config()->set('mcp.migration_connection', 'mcp_ctl');
    config()->set('mcp.read.connection', 'mcp_ro');

    // A guard so the tools can resolve the acting MCP identity in tests.
    config()->set('auth.guards.mcp', ['driver' => 'session', 'provider' => 'mcp_service']);
    config()->set('auth.providers.mcp_service', ['driver' => 'eloquent', 'model' => McpServiceAccount::class]);
    config()->set('mcp.auth.guard', 'mcp');

    DB::purge('mcp_ctl');
    DB::purge('mcp_ro');
    $this->artisan('migrate')->run();

    // Business data lives on the read connection.
    Schema::connection('mcp_ro')->create('customers', function ($table): void {
        $table->integer('id');
        $table->string('name');
        $table->string('email');
        $table->string('password');
        $table->text('meta')->nullable();
    });
    DB::connection('mcp_ro')->table('customers')->insert([
        'id' => 1,
        'name' => 'Jan',
        'email' => 'jan@decocode.pl',
        'password' => 'secret',
        'meta' => json_encode(['buyer' => ['pesel' => '44051401359', 'city' => 'Kraków']]),
    ]);
});

function readAccount(): McpServiceAccount
{
    $account = McpServiceAccount::create(['name' => 'reader']);
    $account->abilities()->create(['capability' => Capability::READ]);

    return $account;
}

function callTool(object $tool, array $args)
{
    return $tool->handle(new Request($args), app(CapabilityResolver::class), app(AuditLogger::class));
}

it('read_query masks sensitive columns and scrubs nested JSON PII', function () {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(ReadQueryTool::class), [
        'sql' => 'SELECT id, name, email, password, meta FROM customers',
    ]);

    expect($response->isError())->toBeFalse();

    $row = json_decode((string) $response->content(), true)['rows'][0];

    expect($row['password'])->toBe('[masked]');   // masked by column name
    expect($row['name'])->toBe('Jan');             // bare name stays visible (entity-name collision)
    expect($row['email'])->toBe('[masked]');       // direct PII masked by default

    $meta = json_decode($row['meta'], true);
    expect($meta['buyer']['pesel'])->toBe('[masked]');   // PR-001 nested scrub
    expect($meta['buyer']['city'])->toBe('Kraków');
});

it('read_query applies a table_pattern to a single-table SELECT (0.3.0)', function () {
    // The bare `name` is PII in customers → mask it there via a table pattern.
    config()->set('mcp.masking.table_patterns', ['customers' => ['name']]);
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(ReadQueryTool::class), ['sql' => 'SELECT id, name FROM customers']);

    $row = json_decode((string) $response->content(), true)['rows'][0];
    expect($row['name'])->toBe('[masked]');   // resolved to `customers` → table pattern hits
});

it('read_query rejects column aliasing (masking evasion)', function () {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(ReadQueryTool::class), ['sql' => 'SELECT password AS pw FROM customers']);

    expect($response->isError())->toBeTrue();
});

it('read_query refuses a blocked table', function () {
    test()->actingAs(readAccount(), 'mcp');
    Schema::connection('mcp_ro')->create('sessions', fn ($t) => $t->integer('id'));

    $response = callTool(app(ReadQueryTool::class), ['sql' => 'SELECT * FROM sessions']);

    expect($response->isError())->toBeTrue();
});

it('read_query refuses a blocked table smuggled via a comma-join', function () {
    test()->actingAs(readAccount(), 'mcp');
    Schema::connection('mcp_ro')->create('sessions', fn ($t) => $t->integer('id'));

    $response = callTool(app(ReadQueryTool::class), ['sql' => 'SELECT * FROM customers, sessions']);

    expect($response->isError())->toBeTrue();
});

it('read_query refuses a UNION that would graft PII past the masker', function () {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(ReadQueryTool::class), [
        'sql' => 'SELECT id FROM customers UNION SELECT password FROM customers',
    ]);

    expect($response->isError())->toBeTrue();
});

it('read_query refuses a derived-table alias that would rename PII past the masker', function () {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(ReadQueryTool::class), [
        'sql' => 'SELECT * FROM (SELECT password AS x FROM customers) t',
    ]);

    expect($response->isError())->toBeTrue();
});

it('read_query refuses a function-wrapped projection that could rename PII', function () {
    test()->actingAs(readAccount(), 'mcp');

    // A padded auto-alias would truncate past the "password" substring, evading name masking.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT if(length('aaaaaaaa') > 0, password, null) FROM customers",
    ]);

    expect($response->isError())->toBeTrue();
});

it('read_query refuses a WHERE that references a masked column (oracle guard)', function () {
    test()->actingAs(readAccount(), 'mcp');

    // `WHERE email LIKE 'a%'` would be an existence oracle: the projection redacts
    // email, but the row set reveals whether any value starts with 'a', extractable
    // bit-by-bit. Must be refused before the query runs.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id FROM customers WHERE email LIKE 'a%'",
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('masked column [email]');
});

it('read_query refuses ORDER BY on a masked column (order oracle)', function () {
    test()->actingAs(readAccount(), 'mcp');

    // Ordering by a masked column leaks its sort order (a partial oracle), so the
    // filter/sort tail — not just WHERE — is guarded.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => 'SELECT id FROM customers ORDER BY password',
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('masked column [password]');
});

it('read_query honours per-table masking in the oracle guard', function () {
    test()->actingAs(readAccount(), 'mcp');

    // `name` is not globally masked, but a table pattern makes it PII in customers.
    // The guard must resolve the source table and refuse a WHERE on it there.
    config()->set('mcp.masking.table_patterns', ['customers' => ['name']]);

    $response = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id FROM customers WHERE name = 'Jan'",
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('masked column [name]');
});

it('read_query allows a WHERE on non-masked columns', function () {
    test()->actingAs(readAccount(), 'mcp');

    // Filtering on ordinary columns (id) stays fully functional.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => 'SELECT id, name FROM customers WHERE id = 1',
    ]);

    expect($response->isError())->toBeFalse();
    $payload = json_decode((string) $response->content(), true);
    expect($payload['row_count'])->toBe(1);
});

it('read_query refuses SELECT DISTINCT on a masked column (cardinality oracle)', function () {
    test()->actingAs(readAccount(), 'mcp');

    // DISTINCT dedups by the real value before masking, so row_count would reveal how
    // many distinct passwords exist — the sister leak of GROUP BY on a masked column.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => 'SELECT DISTINCT password FROM customers',
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('DISTINCT on the masked column [password]');
});

it('read_query allows SELECT DISTINCT on a non-masked column', function () {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(ReadQueryTool::class), [
        'sql' => 'SELECT DISTINCT name FROM customers',
    ]);

    expect($response->isError())->toBeFalse();
});

it('read_query refuses SELECT DISTINCT * (dedups on masked column values)', function () {
    test()->actingAs(readAccount(), 'mcp');

    // `*` is not a scannable name, but DISTINCT * dedups on the whole row — including
    // password's real value — so row_count leaks its cardinality. Must be refused.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => 'SELECT DISTINCT * FROM customers',
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('DISTINCT * is not allowed');
});

it('read_query refuses a positional ORDER BY (masked column by position)', function () {
    test()->actingAs(readAccount(), 'mcp');

    // `ORDER BY 2` sorts by the 2nd projection column (password) without naming it,
    // so a name scan cannot see it — but MySQL still orders by the masked value.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => 'SELECT id, password FROM customers ORDER BY 2',
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('column position');
});

it('read_query allows ORDER BY on a non-masked column by name', function () {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(ReadQueryTool::class), [
        'sql' => 'SELECT id, name FROM customers ORDER BY id',
    ]);

    expect($response->isError())->toBeFalse();
});

it('read_query rejects a subquery in WHERE (table-context oracle)', function () {
    test()->actingAs(readAccount(), 'mcp');

    // A subquery in WHERE queries another table; the oracle guard resolves masking
    // under the OUTER table, so a per-table masked column referenced inside would
    // slip past. Rejected outright — a single-table tool needs no subqueries.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id FROM customers WHERE id IN (SELECT id FROM customers WHERE password LIKE 'a%')",
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('Subqueries are not allowed');
});

it('read_query rejects a cross-table subquery oracle on a per-table masked column', function () {
    test()->actingAs(readAccount(), 'mcp');

    // `name` is masked only in customers. Without the subquery ban, this filters
    // orders by whether a customer name matches — an oracle for customers.name,
    // because the guard would resolve masking under `orders` (the outer table).
    config()->set('mcp.masking.table_patterns', ['customers' => ['name']]);
    Schema::connection('mcp_ro')->create('orders', function ($table): void {
        $table->integer('id');
        $table->integer('customer_id');
    });

    $response = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id FROM orders WHERE customer_id IN (SELECT id FROM customers WHERE name LIKE 'Kowalsk%')",
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('Subqueries are not allowed');
});

it('read_query records a fail-closed audit row', function () {
    test()->actingAs(readAccount(), 'mcp');

    callTool(app(ReadQueryTool::class), ['sql' => 'SELECT id FROM customers']);

    $audit = DB::connection('mcp_ctl')->table('mcp_audit_log')->where('name', 'read_query')->first();
    expect($audit)->not->toBeNull();
    expect($audit->channel)->toBe('query');
});

it('read_query reports a DB error without leaking a WHERE literal (0.3.2 DX)', function () {
    test()->actingAs(readAccount(), 'mcp');

    // A query that parses and passes the guard but the database rejects, with a
    // would-be-PII literal in the WHERE. The filter is on `name` (not masked here —
    // no table pattern set in this test): the oracle guard now refuses a WHERE on a
    // masked column (email) BEFORE the query runs, so a masked column can no longer
    // reach the DB-error path. On SQLite an unknown column is HY000, so the reason
    // collapses to the generic message (the verbatim structural error is MySQL-only
    // — see DatabaseErrorReasonTest). Either way, nothing may leak.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT payer FROM customers WHERE name = 'leaked-pii@example.com'",
    ]);

    expect($response->isError())->toBeTrue();

    $message = (string) $response->content();
    expect($message)->toContain('Query failed:');
    expect($message)->not->toContain('The diagnostic tool');  // not the generic catch-all
    expect($message)->not->toContain('leaked-pii@example.com'); // bound WHERE literal never surfaces
    expect($message)->not->toContain(', SQL:');
    expect($message)->not->toContain('(Connection:');
});

it('count_rows also routes DB errors through the shared handler (0.3.2 DX)', function () {
    test()->actingAs(readAccount(), 'mcp');

    // Same change lives in the shared handle(); prove it for a second tool.
    $response = callTool(app(CountRowsTool::class), ['table' => 'no_such_table_xyz']);

    expect($response->isError())->toBeTrue();

    $message = (string) $response->content();
    expect($message)->toContain('Query failed:');
    expect($message)->not->toContain('The diagnostic tool');  // not the generic catch-all
});

it('read_query returns a clear message when the required sql argument is missing (0.3.2 DX)', function () {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(ReadQueryTool::class), []);

    expect($response->isError())->toBeTrue();

    $message = (string) $response->content();
    expect($message)->toContain('sql');                       // names the offending field
    expect($message)->not->toContain('The diagnostic tool');  // not the generic catch-all
});

it('hides tools from an identity without the read capability', function () {
    $account = McpServiceAccount::create(['name' => 'noperm']);
    test()->actingAs($account, 'mcp');

    $resolver = app(CapabilityResolver::class);

    expect(app(ReadQueryTool::class)->shouldRegister(new Request([]), $resolver))->toBeFalse();

    // ...and refuses execution even if invoked directly.
    $response = callTool(app(ReadQueryTool::class), ['sql' => 'SELECT * FROM customers']);
    expect($response->isError())->toBeTrue();
});

it('shows read tools to an identity with the read capability', function () {
    test()->actingAs(readAccount(), 'mcp');

    expect(app(ReadQueryTool::class)->shouldRegister(new Request([]), app(CapabilityResolver::class)))->toBeTrue();
});

it('count_rows returns an aggregate count and no row data', function () {
    test()->actingAs(readAccount(), 'mcp');
    DB::connection('mcp_ro')->table('customers')->insert([
        'id' => 2, 'name' => 'Ola', 'email' => 'ola@decocode.pl', 'password' => 'x', 'meta' => null,
    ]);

    $response = callTool(app(CountRowsTool::class), ['table' => 'customers']);
    $payload = json_decode((string) $response->content(), true);

    expect($response->isError())->toBeFalse();
    expect($payload['count'])->toBe(2);
    expect($payload)->not->toHaveKey('rows');
});

it('count_rows honours a WHERE filter', function () {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(CountRowsTool::class), ['table' => 'customers', 'where' => "name = 'Jan'"]);

    expect(json_decode((string) $response->content(), true)['count'])->toBe(1);
});

it('count_rows refuses a blocked table', function () {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(CountRowsTool::class), ['table' => 'sessions']);

    expect($response->isError())->toBeTrue();
});

it('count_rows rejects a non-identifier table (injection guard)', function () {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(CountRowsTool::class), ['table' => 'customers WHERE 1=1 UNION SELECT 1']);

    expect($response->isError())->toBeTrue();
});

it('count_rows rejects a mutating WHERE fragment', function () {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(CountRowsTool::class), ['table' => 'customers', 'where' => '1=1; DROP TABLE customers']);

    expect($response->isError())->toBeTrue();
});

it('count_rows rejects a set operation in the WHERE fragment', function () {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(CountRowsTool::class), [
        'table' => 'customers',
        'where' => '1=1 UNION SELECT password FROM customers',
    ]);

    expect($response->isError())->toBeTrue();
});

it('count_rows refuses a WHERE that references a masked column (oracle guard)', function () {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(CountRowsTool::class), [
        'table' => 'customers',
        'where' => "password LIKE 'a%'",
    ]);

    expect($response->isError())->toBeTrue();
});

it('count_rows refuses a cross-table subquery oracle on a per-table masked column', function () {
    test()->actingAs(readAccount(), 'mcp');

    // `name` is masked only in customers. count_rows resolves masking under the counted
    // table (orders), so without the subquery ban a subquery over customers would be an
    // oracle for customers.name via the count.
    config()->set('mcp.masking.table_patterns', ['customers' => ['name']]);
    Schema::connection('mcp_ro')->create('orders', function ($table): void {
        $table->integer('id');
        $table->integer('customer_id');
    });

    $response = callTool(app(CountRowsTool::class), [
        'table' => 'orders',
        'where' => "customer_id IN (SELECT id FROM customers WHERE name LIKE 'Sm%')",
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('Subqueries are not allowed');
});

it('count_rows refuses injected GROUP BY / ORDER BY in the WHERE fragment', function (string $where) {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(CountRowsTool::class), ['table' => 'customers', 'where' => $where]);

    expect($response->isError())->toBeTrue();
})->with([
    'group by masked' => ['1=1 GROUP BY password'],
    'order by masked' => ['1=1 ORDER BY password'],
    'having'          => ['1=1 HAVING count(*) > 5'],
]);

// ---- filterable masked columns in count_rows (0.3.4) ---------------------

/**
 * A voucher table shaped like the real one: the code is a credential (masked), and
 * the operator holds a copy of it from the customer's ticket.
 */
function voucherTable(): void
{
    Schema::connection('mcp_ro')->create('gift_card_items', function ($table): void {
        $table->integer('id');
        $table->integer('order_id');
        $table->string('voucher_code');
    });
    DB::connection('mcp_ro')->table('gift_card_items')->insert([
        ['id' => 1, 'order_id' => 10, 'voucher_code' => 'a1b2c3d4e5'],
        ['id' => 2, 'order_id' => 10, 'voucher_code' => 'a1b2c3d4e5'],   // the duplicate
        ['id' => 3, 'order_id' => 11, 'voucher_code' => 'ffffffffff'],
    ]);

    config()->set('mcp.masking.table_patterns', ['gift_card_items' => ['voucher_code']]);
    config()->set('mcp.masking.filterable', ['gift_card_items' => ['voucher_code']]);
}

it('count_rows answers a duplicate-code question on a filterable masked column', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // The whole point of the 0.3.4 split: the code is a value the operator ALREADY has
    // from the customer, so asking "how many rows carry it" reveals nothing new — while
    // the value itself stays masked everywhere it would be displayed.
    $response = callTool(app(CountRowsTool::class), [
        'table' => 'gift_card_items',
        'where' => "voucher_code = 'a1b2c3d4e5'",
    ]);

    expect($response->isError())->toBeFalse();
    expect(json_decode((string) $response->content(), true)['count'])->toBe(2);
});

it('count_rows records which masked columns a predicate touched', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    callTool(app(CountRowsTool::class), [
        'table' => 'gift_card_items',
        'where' => "voucher_code = 'a1b2c3d4e5'",
    ]);

    // A credential-shaped column trades a refusal for an audit trail, so the trail has
    // to name the column as its own field — greppable without parsing SQL.
    $entry = DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first();
    $params = json_decode((string) $entry->parameters, true);

    expect($params['masked_predicate'])->toBe(['voucher_code']);

    // The VALUE is stripped before the trail is written — a filterable column is
    // credential-shaped, and the audit table is persistent, so keeping the plaintext
    // would make the trail itself another place the secret lives. What survives is who
    // asked about WHICH column and when.
    expect($params['where'])->not->toContain('a1b2c3d4e5');
    expect($params['where'])->toContain('[redacted]');
    expect($params['where'])->toContain('voucher_code');

    // …and an ordinary count carries no such field.
    callTool(app(CountRowsTool::class), ['table' => 'gift_card_items', 'where' => 'order_id = 10']);
    $plain = json_decode(
        (string) DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first()->parameters,
        true
    );

    expect($plain)->not->toHaveKey('masked_predicate');
});

it('count_rows still refuses a searchable shape on a filterable masked column', function (string $where) {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    $response = callTool(app(CountRowsTool::class), ['table' => 'gift_card_items', 'where' => $where]);

    expect($response->isError())->toBeTrue();
})->with([
    // Filterability grants EQUALITY, not search: each of these recovers the value
    // without knowing it, which is what masking exists to prevent.
    'like prefix' => ["voucher_code LIKE '60%'"],
    'range' => ["voucher_code > '6'"],
    'function wrapper' => ['LENGTH(voucher_code) = 10'],
    'column comparison' => ['voucher_code = order_id'],
]);

it('count_rows refuses a bare number against a filterable masked column', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // MySQL would compare a string column numerically here, matching on the value's
    // leading digits — a prefix oracle. Only quoted literals are accepted.
    $response = callTool(app(CountRowsTool::class), [
        'table' => 'gift_card_items',
        'where' => 'voucher_code = 6069',
    ]);

    expect($response->isError())->toBeTrue();
});

it('count_rows refuses an operator binding to a vetted equality (bisection)', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // `'379' = voucher_code >> 4` is an equality by shape, but MySQL binds `>>` tighter,
    // so it compares against a shifted value — a bisection. Must be refused at the tool.
    $response = callTool(app(CountRowsTool::class), [
        'table' => 'gift_card_items',
        'where' => "'379' = voucher_code >> 4",
    ]);

    expect($response->isError())->toBeTrue();
});

it('count_rows caps how many values one call may test against a masked column', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    $items = implode(',', array_fill(0, MaskedPredicateGuard::MAX_VALUES + 1, "'x'"));

    $response = callTool(app(CountRowsTool::class), [
        'table' => 'gift_card_items',
        'where' => "voucher_code IN ({$items})",
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('at most 50 values');
});

it('count_rows refuses a masked column the project did not mark filterable', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // Same table, but `email` is masked by the global patterns and NOT listed as
    // filterable — the relaxation is per column, never a blanket one.
    $response = callTool(app(CountRowsTool::class), [
        'table' => 'customers',
        'where' => "email = 'jan@decocode.pl'",
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('email');
});

it('count_rows grants filterability only in the listed table', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // The column is MASKED in both tables but filterable in gift_card_items only, so the
    // refusal below is about filterability alone (a glob table key would have leaked it).
    Schema::connection('mcp_ro')->create('invoices', function ($table): void {
        $table->integer('id');
        $table->string('voucher_code');
    });
    config()->set('mcp.masking.table_patterns', [
        'gift_card_items' => ['voucher_code'],
        'invoices' => ['voucher_code'],
    ]);

    $response = callTool(app(CountRowsTool::class), [
        'table' => 'invoices',
        'where' => "voucher_code = 'a1b2c3d4e5'",
    ]);

    expect($response->isError())->toBeTrue();
});

it('count_rows keeps refusing masked predicates when nothing is marked filterable', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();
    // The shipped default: `filterable` empty → 0.3.3 behaviour, unchanged. An upgrade
    // must not widen anything until a project opts a column in.
    config()->set('mcp.masking.filterable', []);

    $response = callTool(app(CountRowsTool::class), [
        'table' => 'gift_card_items',
        'where' => "voucher_code = 'a1b2c3d4e5'",
    ]);

    expect($response->isError())->toBeTrue();
});

it('read_query is untouched by filterability — its oracle guard still refuses the column', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // Deliberate scope line for 0.3.4: only count_rows (whose predicate is a pure
    // boolean WHERE) takes the relaxation. read_query's tail mixes WHERE with
    // ORDER BY / GROUP BY in one scan, so relaxing it needs the tail split apart first
    // — a separate change with its own adversarial re-audit.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id, order_id FROM gift_card_items WHERE voucher_code = 'a1b2c3d4e5'",
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('voucher_code');
});

it('read_query fingerprints a masked code so duplicates are visible without the value', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();
    config()->set('app.key', 'base64:'.base64_encode(str_repeat('a', 32)));
    config()->set('mcp.masking.partial', ['voucher_code' => 'fingerprint']);

    $response = callTool(app(ReadQueryTool::class), [
        'sql' => 'SELECT id, order_id, voucher_code FROM gift_card_items WHERE order_id = 10',
    ]);
    $rows = json_decode((string) $response->content(), true)['rows'];

    // Two rows of one order carrying an equal fingerprint = the duplicate is confirmed,
    // with no predicate relaxation and no code in the transcript.
    expect($response->isError())->toBeFalse();
    expect($rows[0]['voucher_code'])->toMatch('/^\[fp:[0-9a-f]{12}\]$/');
    expect($rows[0]['voucher_code'])->toBe($rows[1]['voucher_code']);
    expect((string) $response->content())->not->toContain('a1b2c3d4e5');
});

it('schema.describe reports which masked columns may be filtered on', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    $response = callTool(app(SchemaDescribeTool::class), ['table' => 'gift_card_items']);
    $columns = collect(json_decode((string) $response->content(), true)['columns'])->keyBy('name');

    // Masked but usable in a predicate — without this flag the capability would be
    // undiscoverable and the caller would have to provoke a rejection to find it.
    expect($columns['voucher_code']['masked'])->toBeTrue();
    expect($columns['voucher_code']['filterable'])->toBeTrue();
    // An ordinary column is filterable because it is not masked at all.
    expect($columns['order_id']['filterable'])->toBeTrue();
});

it('schema.describe marks a masked column that is not filterable', function () {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(SchemaDescribeTool::class), ['table' => 'customers']);
    $columns = collect(json_decode((string) $response->content(), true)['columns'])->keyBy('name');

    expect($columns['email']['masked'])->toBeTrue();
    expect($columns['email']['filterable'])->toBeFalse();
});

it('schema.describe flags masked columns and never returns values', function () {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(SchemaDescribeTool::class), ['table' => 'customers']);
    $columns = collect(json_decode((string) $response->content(), true)['columns'])->keyBy('name');

    expect($columns['password']['masked'])->toBeTrue();
    expect($columns['email']['masked'])->toBeTrue();     // direct PII masked by default
    expect($columns['name']['masked'])->toBeFalse();     // bare name stays visible
    expect($columns['password'])->not->toHaveKey('value');
});

it('schema.describe hides blocked tables from the listing', function () {
    test()->actingAs(readAccount(), 'mcp');
    Schema::connection('mcp_ro')->create('sessions', fn ($t) => $t->integer('id'));

    $response = callTool(app(SchemaDescribeTool::class), []);
    $tables = json_decode((string) $response->content(), true)['tables'];

    expect($tables)->toContain('customers');
    expect($tables)->not->toContain('sessions');
});

it('schema.describe refuses to describe a blocked table', function () {
    test()->actingAs(readAccount(), 'mcp');

    $response = callTool(app(SchemaDescribeTool::class), ['table' => 'sessions']);
    $payload = json_decode((string) $response->content(), true);

    expect($payload)->toHaveKey('error');
});

it('order.inspect is hidden until configured', function () {
    test()->actingAs(readAccount(), 'mcp');
    config()->set('mcp.tools.order_inspect', []);

    expect(app(OrderInspectTool::class)->shouldRegister(new Request([]), app(CapabilityResolver::class)))->toBeFalse();
});

it('order.inspect returns a masked record once configured', function () {
    test()->actingAs(readAccount(), 'mcp');
    config()->set('mcp.tools.order_inspect', ['table' => 'customers', 'id_column' => 'id']);

    expect(app(OrderInspectTool::class)->shouldRegister(new Request([]), app(CapabilityResolver::class)))->toBeTrue();

    $response = callTool(app(OrderInspectTool::class), ['order_id' => 1]);
    $order = json_decode((string) $response->content(), true)['order'];

    expect($order['password'])->toBe('[masked]');
    expect($order['name'])->toBe('Jan');
});
