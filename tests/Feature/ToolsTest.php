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
use Illuminate\Support\Facades\Artisan;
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

    // 0.3.6: success is recorded explicitly, not as the absence of an outcome — the
    // reader (`mcp:audit:report`) must never have to infer "fine" from a missing field.
    expect(json_decode((string) $audit->parameters, true)['outcome'])->toBe('ok');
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

    // Since 0.3.6 this field holds the config RULE that made the column masked, not the
    // caller's token — a token matching `*voucher_code*` may BE a voucher code.
    expect($params['masked_predicate'])->toBe(['gift_card_items.voucher_code']);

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

it('read_query finds the rows carrying a filterable masked code, still masking it', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // 0.3.5: the operator holds the code from the customer's ticket and needs the ORDER
    // it belongs to — which count_rows, returning only an integer, cannot give. The value
    // stays masked in the projection, so the answer adds the row's context and nothing else.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id, order_id, voucher_code FROM gift_card_items WHERE voucher_code = 'a1b2c3d4e5'",
    ]);
    $payload = json_decode((string) $response->content(), true);

    expect($response->isError())->toBeFalse();
    expect($payload['row_count'])->toBe(2);
    expect(array_column($payload['rows'], 'order_id'))->toBe([10, 10]);
    expect($payload['rows'][0]['voucher_code'])->toBe('[masked]');
});

it('read_query still refuses ORDER BY on a filterable masked column', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // The reason the tail had to be SPLIT rather than relaxed: filterability is an
    // argument about equality on a high-entropy value, and says nothing about disclosing
    // the ordering of a whole result set. This must stay refused for a filterable column.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => 'SELECT id FROM gift_card_items ORDER BY voucher_code',
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('ORDER BY');
});

it('read_query still refuses GROUP BY on a filterable masked column', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    $response = callTool(app(ReadQueryTool::class), [
        'sql' => 'SELECT id FROM gift_card_items GROUP BY voucher_code',
    ]);

    expect($response->isError())->toBeTrue();
});

it('read_query refuses a filterable column in WHERE and ORDER BY at once', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // A vetted equality in the WHERE half must not buy the ORDER BY half: each region is
    // judged on its own, and the sort region takes no exemption at all.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id FROM gift_card_items WHERE voucher_code = 'a1b2c3d4e5' ORDER BY voucher_code",
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('ORDER BY');
});

it('read_query refuses searching a filterable masked column', function (string $where) {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // Same policy object as count_rows, so the same shapes are refused: filterability
    // grants EQUALITY, never search.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id FROM gift_card_items WHERE {$where}",
    ]);

    expect($response->isError())->toBeTrue();
})->with([
    'like prefix' => ["voucher_code LIKE 'a1%'"],
    'range' => ["voucher_code > 'a'"],
    'function wrapper' => ['LENGTH(voucher_code) = 10'],
    'column comparison' => ['voucher_code = order_id'],
    'bare number (numeric coercion)' => ['voucher_code = 6069'],
    'operator binding to the equality' => ["'379' = voucher_code >> 4"],
]);

it('read_query refuses a masked column the project did not mark filterable', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    $response = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id FROM customers WHERE email = 'jan@decocode.pl'",
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('email');
});

it('read_query keeps refusing masked predicates when nothing is marked filterable', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();
    // The shipped default: `filterable` empty → the blanket 0.3.3 refusal, unchanged.
    config()->set('mcp.masking.filterable', []);

    $response = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id FROM gift_card_items WHERE voucher_code = 'a1b2c3d4e5'",
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('voucher_code');
});

it('refuses a predicate whose literals re-pair under NO_BACKSLASH_ESCAPES', function (string $tool) {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // The parser-side residuum that survived 0.3.4. Under the default sql_mode the
    // backslash escapes the quote, so `-- '` is literal text and `voucher_code` is a
    // scannable reference; under NO_BACKSLASH_ESCAPES the literal ends early and the rest
    // becomes a COMMENT, hiding the masked column from every scan while the server still
    // executes one of the two readings. Neither tool may guess which.
    $where = "note = 'x\\' -- ' AND voucher_code = 'a1b2c3d4e5'";

    $response = $tool === 'read_query'
        ? callTool(app(ReadQueryTool::class), ['sql' => "SELECT id FROM gift_card_items WHERE {$where}"])
        : callTool(app(CountRowsTool::class), ['table' => 'gift_card_items', 'where' => $where]);

    expect($response->isError())->toBeTrue();
})->with(['read_query', 'count_rows']);

it('refuses a back-quoted identifier carrying a predicate past the shape guard', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // `` `voucher_code = 'a1b2c3d4e5'` `` is ONE identifier to MySQL. Neutralising the
    // back-ticks made the guard read a vouched-for equality, so the only thing refusing
    // this was the SERVER's "unknown column" — not the guard.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id FROM gift_card_items WHERE `voucher_code = 'a1b2c3d4e5'` IS NULL",
    ]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('back-quoted identifier');
});

it('refuses a double-quoted token smuggling a predicate past the scanners', function (string $tool) {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();
    config()->set('mcp.masking.filterable', []);

    // Found by an adversarial audit of 0.3.5 and reproduced on MySQL 8.4.10. Without
    // ANSI_QUOTES — the default, and the mode pinSqlMode() pins — `"a'"` is a STRING, so
    // its apostrophe is an ordinary byte to MySQL but opened a literal for the scanner.
    // The two apostrophes then paired across the predicate and blanked `voucher_code` out
    // of every scan: the shape guard was never consulted, and the same trick hid UNION, a
    // subquery and a blocklisted table. Measured: the statement ran and discriminated
    // (1 row for a hit, 0 for a miss) — a full prefix oracle.
    $where = "\"a'\" IS NOT NULL AND voucher_code LIKE 'a1%' AND \"'b\" IS NOT NULL";

    $response = $tool === 'read_query'
        ? callTool(app(ReadQueryTool::class), ['sql' => "SELECT id FROM gift_card_items WHERE {$where}"])
        : callTool(app(CountRowsTool::class), ['table' => 'gift_card_items', 'where' => $where]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('double quote');
})->with(['read_query', 'count_rows']);

it('read_query refuses an explainable statement that carries no SELECT', function (string $sql) {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();
    config()->set('mcp.masking.filterable', []);

    // `TABLE t ORDER BY c` (MySQL 8.0.19+) is explainable and contains no `select`, so a
    // refusal keyed on that word missed it entirely — skipping the projection guard, the
    // single-table check, the table resolution masking needs, the blanket refusal on
    // `ORDER BY <masked>` and the forced LIMIT, for a statement ANALYZE actually EXECUTES.
    $response = callTool(app(ReadQueryTool::class), ['sql' => $sql]);

    expect($response->isError())->toBeTrue();
})->with([
    'table' => ['EXPLAIN TABLE gift_card_items ORDER BY voucher_code'],
    'analyze table' => ['EXPLAIN ANALYZE TABLE gift_card_items ORDER BY voucher_code'],
    'format json table' => ['EXPLAIN FORMAT=JSON TABLE gift_card_items ORDER BY voucher_code'],
]);

it('read_query redacts a repeated value everywhere in the trail, not just in WHERE', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // 0.3.4 closed `code = 'S' AND note = 'S'` — a value repeated on an ORDINARY column
    // still reached the audit table. 0.3.5 reopened it OUTSIDE the WHERE clause, because
    // only that clause was handed to the redactor, and the sort region is outside it by
    // construction. The redactor's repeat-check can only see the text it is given.
    callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id, order_id FROM gift_card_items WHERE voucher_code = 'a1b2c3d4e5' "
            ."ORDER BY order_id = 'a1b2c3d4e5'",
    ]);

    $params = json_decode(
        (string) DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first()->parameters,
        true
    );

    expect($params['sql'])->not->toContain('a1b2c3d4e5');
    // Since 0.3.6 this field holds the config RULE that made the column masked, not the
    // caller's token — a token matching `*voucher_code*` may BE a voucher code.
    expect($params['masked_predicate'])->toBe(['gift_card_items.voucher_code']);
});

it('leaves an audit trail when the statement reaches the database and fails', function (string $tool) {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // The trail is the compensating control for the whole `filterable` relaxation, so
    // "execute with no trace" is the one primitive it must not offer. A predicate can be
    // made to fail exactly when it MATCHES — on MySQL 8.4.10 `AND EXP(id*1000) > 0`
    // overflows only if a row comes back, so a hit errors and a miss returns zero rows —
    // and the trail then recorded nothing but the misses, inverting what it is for.
    //
    // The previous version of this test asserted `isError() || $entry !== null`, which is
    // satisfied by the error ALONE: it permitted the very state it was meant to forbid, and
    // stayed green with the whole fix reverted. It now asserts the trail directly, and the
    // failure is forced with a statement the database refuses (an unknown column) rather
    // than one that depends on MySQL-only arithmetic, so it holds on sqlite too.
    $before = DB::connection('mcp_ctl')->table('mcp_audit_log')->count();

    $response = $tool === 'read_query'
        ? callTool(app(ReadQueryTool::class), [
            'sql' => "SELECT no_such_column FROM gift_card_items WHERE voucher_code = 'a1b2c3d4e5'",
        ])
        : callTool(app(CountRowsTool::class), [
            'table' => 'gift_card_items',
            'where' => "voucher_code = 'a1b2c3d4e5' AND no_such_column = 1",
        ]);

    $entry = DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first();

    expect($response->isError())->toBeTrue();
    expect(DB::connection('mcp_ctl')->table('mcp_audit_log')->count())->toBe($before + 1);

    $params = json_decode((string) $entry->parameters, true);
    expect($params['outcome'])->toBe('failed');
    // Since 0.3.6 this field holds the config RULE that made the column masked, not the
    // caller's token — a token matching `*voucher_code*` may BE a voucher code.
    expect($params['masked_predicate'])->toBe(['gift_card_items.voucher_code']);

    // …and the value is still redacted on the failure path.
    expect((string) $entry->parameters)->not->toContain('a1b2c3d4e5');
})->with(['read_query', 'count_rows']);

it('the trail fallback records a reason code, never a masked-column message that names the caller token', function () {
    test()->actingAs(readAccount(), 'mcp');

    // PR-001 hardening, tested on the WRITER, not on the invariant that today makes this path
    // unreachable. A fixture tool throws forMaskedColumns() with NO attributable rule — the
    // state `maskingRuleFor() <=> shouldMask()` forbids — and its message names the caller
    // token in `[...]`, exactly as the real guard messages do. The writer must fall to the
    // reason CODE, not hand that message to `reason()` (a deny-list that would pass a bare
    // identifier straight through to a durable audit row).
    $token = 'a1b2c3d4e5voucher_code';

    $tool = new class($token) extends \Decocode\LaravelMcp\Tools\AbstractDiagnosticTool
    {
        protected string $name = 'fixture_probe';

        public function __construct(private string $token) {}

        protected function capability(): string
        {
            return \Decocode\LaravelMcp\Capabilities\Capability::READ;
        }

        protected function channel(): string
        {
            return 'query';
        }

        protected function run(\Laravel\Mcp\Request $request): array
        {
            throw \Decocode\LaravelMcp\Security\QueryGuardException::forMaskedColumns(
                "The condition may not reference the masked column [{$this->token}].",
                [], // the impossible-today empty rule set PR-001 is about
                'not_filterable'
            );
        }
    };

    $response = callTool($tool, ['sql' => "SELECT id FROM t WHERE {$token} = 1"]);

    expect($response->isError())->toBeTrue();

    $entry = DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first();
    $params = json_decode((string) $entry->parameters, true);

    expect($params['outcome'])->toBe('rejected')
        ->and($params['refusal'])->toBe('not_filterable')
        ->and((string) $entry->parameters)->not->toContain($token);
});

it('records a trail when a GUARD refuses, with every literal blanked', function (string $tool, bool $quoted) {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // 0.3.6. A guard refuses before anything reaches the database, so recordAttempt() has
    // not run — and until now that meant no row at all. The reader offered `--outcome=rejected`
    // over a view nobody ever wrote, so "did anyone probe a masked column" answered zero.
    // That is the WORST case to miss: where `masking.filterable` is empty (the shipped
    // default), every probe on a masked column lands exactly here.
    $before = DB::connection('mcp_ctl')->table('mcp_audit_log')->count();

    // Both spellings of "a value": quoted, and bare. The bare one is the case the first
    // version of this path missed entirely — SqlQuoteScanner only sees inside quotes.
    $probe = $quoted ? "'a1b2c3d4e5'" : '98765432109876';
    $needle = trim($probe, "'");

    $response = $tool === 'read_query'
        ? callTool(app(ReadQueryTool::class), [
            'sql' => "SELECT id FROM gift_card_items WHERE voucher_code LIKE {$probe}",
        ])
        : callTool(app(CountRowsTool::class), [
            'table' => 'gift_card_items',
            'where' => "voucher_code LIKE {$probe}",
        ]);

    expect($response->isError())->toBeTrue();
    expect(DB::connection('mcp_ctl')->table('mcp_audit_log')->count())->toBe($before + 1);

    $entry = DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first();
    $params = json_decode((string) $entry->parameters, true);

    expect($params['outcome'])->toBe('rejected');
    expect($params['refusal'])->toBeString()->not->toBe('');

    // The whole point of blanking rather than redacting by column name: at refusal time
    // nothing is known about which columns the statement touched, so the value a probe
    // was testing must never reach the trail.
    expect((string) $entry->parameters)->not->toContain($needle);

    // …while the SHAPE survives, which is what makes the row worth having: since round 7 the
    // statement is stored as a SKELETON built from a closed keyword set, so the row says what
    // KIND of query was attempted without naming anything the caller wrote.
    expect($params[$tool === 'read_query' ? 'sql' : 'where'])->toContain('?');

    // And the refused column is recorded under the same key the success path uses, so
    // `--masked-only` answers "who went after this column" across both.
    // Since 0.3.6 this field holds the config RULE that made the column masked, not the
    // caller's token — a token matching `*voucher_code*` may BE a voucher code.
    expect($params['masked_predicate'])->toBe(['gift_card_items.voucher_code']);
})->with(['read_query', 'count_rows'])->with([
    'quoted value' => true,
    'bare numeric value' => false,
]);

it('redacts identifiers in one pass, without rewriting its own output', function () {
    config()->set('mcp.masking.patterns', ['*voucher_code*']);
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // TWO masked tokens, and the text substituted for the first one CONTAINS the second:
    // `[masked:*voucher_code*]`. Replacing in a loop fed that back to the next iteration and
    // produced `[masked:*[masked:*voucher_code*]*]` — nesting is the visible symptom; the rule
    // it breaks is that a redactor must read its input once.
    callTool(app(ReadQueryTool::class), [
        'sql' => 'SELECT id FROM gift_card_items ORDER BY a1b2c3d4e5voucher_code, voucher_code',
    ]);

    $params = json_decode(
        (string) DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first()->parameters,
        true
    );

    expect($params['sql'])->not->toContain('a1b2c3d4e5');

    // Back-quoted too: the substitution is not a plain identifier, so leaving the back-ticks
    // around it made SqlQuoteScanner refuse the redactor's OWN output and the row degraded to
    // `sql_omitted` for a statement that had parsed fine (round 6).
    callTool(app(ReadQueryTool::class), [
        'sql' => 'SELECT id FROM gift_card_items ORDER BY `a1b2c3d4e5voucher_code`',
    ]);

    $backquoted = json_decode(
        (string) DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first()->parameters,
        true
    );

    expect($backquoted)->toHaveKey('sql')
        ->and($backquoted['sql'])->not->toContain('a1b2c3d4e5');
});

it('names the blocklist PATTERN in the trail, never the table the caller typed', function () {
    test()->actingAs(readAccount(), 'mcp');
    Schema::connection('mcp_ro')->create('mcp_a1b2c3d4e5secret', fn ($t) => $t->integer('id'));

    // `mcp_*` is shipped in the blocklist, so a table whose NAME is the secret matches it —
    // and the refusal message quoting that name put it in the trail's `refusal` field, right
    // beside a `sql` field that had just been reduced to a skeleton (round 7).
    callTool(app(ReadQueryTool::class), ['sql' => 'SELECT id FROM mcp_a1b2c3d4e5secret']);

    $params = json_decode(
        (string) DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first()->parameters,
        true
    );

    expect(json_encode($params))->not->toContain('a1b2c3d4e5')
        ->and($params['blocked_pattern'])->toBe('mcp_*')
        ->and($params)->not->toHaveKey('masked_predicate')
        ->and($params['refusal'])->toContain('blocked_table');
});

it('names the blocklist pattern for count_rows too, including from the WHERE', function () {
    test()->actingAs(readAccount(), 'mcp');

    // The SECOND blocklist site in this tool. The round that closed the message above fixed
    // count_rows' `isBlocked($table)` check and left this one — the scan of the ASSEMBLED
    // statement — throwing the token back. Measured on that state: `where` reached the trail
    // as the skeleton `? IS NULL` while the same token stood verbatim in `refusal`, one field
    // over, which is exactly the disclosure the skeleton was introduced to make impossible.
    //
    // Driven through `where` rather than `table` on purpose: the table argument is vetted as a
    // bare identifier long before this line, so the only way in is an identifier the caller
    // writes into the predicate — the path the earlier fix could not have covered.
    //
    // The name must miss the MASKING globs while hitting the blocklist: the predicate guard
    // runs first, and a token containing `secret` is refused there as a masked column, which
    // is a different refusal that never reaches the line under test. The first draft of this
    // test did exactly that and passed for the wrong reason.
    callTool(app(CountRowsTool::class), [
        'table' => 'customers',
        'where' => 'mcp_a1b2c3d4e5voucher IS NULL',
    ]);

    $params = json_decode(
        (string) DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first()->parameters,
        true
    );

    expect(json_encode($params))->not->toContain('a1b2c3d4e5')
        ->and($params['where'])->toBe('? IS NULL')
        ->and($params['blocked_pattern'])->toBe('mcp_*')
        ->and($params['refusal'])->toContain('blocked_table');
});

it('does not count a blocked-table refusal as a masked-column probe', function () {
    test()->actingAs(readAccount(), 'mcp');
    Schema::connection('mcp_ro')->create('mcp_a1b2c3d4e5voucher', fn ($t) => $t->integer('id'));

    // Both refusals name a config PATTERN and both used to travel in `masked_predicate`,
    // because that was the field that already existed. Measured on that state, one blocked
    // TABLE refusal made `--masked-only` announce "1 masked-column call", "Masked columns
    // were referenced in a WHERE" and "`mcp_*` — 0 executed, 1 refused" under a heading
    // about `masking.filterable` — four sentences, none of them true of that row.
    callTool(app(CountRowsTool::class), ['table' => 'mcp_a1b2c3d4e5voucher']);
    callTool(app(ReadQueryTool::class), ['sql' => 'SELECT id FROM mcp_a1b2c3d4e5voucher']);
    callTool(app(CountRowsTool::class), ['table' => 'customers', 'where' => "email = 'x@example.com'"]);

    Artisan::call('mcp:audit:report', ['--masked-only' => true, '--since' => '-1 hour', '--json' => true]);
    $report = json_decode(Artisan::output(), true);

    // The masked-column probe is the ONLY row that answers "who went after a masked column".
    expect($report['matched'])->toBe(1)
        ->and($report['entries'][0]['masked_columns'])->toBe(['*email*']);

    // The blocked-table refusals are still recorded and still findable — by outcome, with the
    // pattern in plain sight. Dropped from one filter, not from the trail.
    Artisan::call('mcp:audit:report', ['--outcome' => 'rejected', '--since' => '-1 hour', '--json' => true]);
    $rejected = json_decode(Artisan::output(), true);

    expect($rejected['matched'])->toBe(3)
        ->and(json_encode($rejected))->toContain('blocked_pattern');
});

it('trails a call denied for lack of capability, and one with invalid arguments', function () {
    // Neither used to leave a row. An account whose grant was revoked could sweep every tool
    // in the package invisibly — the same "who is probing" question this release answers for
    // guards, one layer up.
    $account = McpServiceAccount::create(['name' => 'no-grants']);
    test()->actingAs($account, 'mcp');

    callTool(app(ReadQueryTool::class), ['sql' => 'SELECT id FROM customers']);

    $denied = json_decode(
        (string) DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first()->parameters,
        true
    );

    expect($denied['outcome'])->toBe('denied')
        ->and($denied['tool'])->toBe('read_query');

    test()->actingAs(readAccount(), 'mcp');
    callTool(app(ReadQueryTool::class), []);   // no `sql` at all

    $invalid = json_decode(
        (string) DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first()->parameters,
        true
    );

    expect($invalid['outcome'])->toBe('invalid')
        ->and($invalid['invalid_fields'])->toContain('sql');
});

it('trails an in-band refusal as rejected, not as a successful call', function () {
    test()->actingAs(readAccount(), 'mcp');
    Schema::connection('mcp_ro')->create('sessions', fn ($t) => $t->integer('id'));

    // schema_describe and order_inspect refuse IN BAND — an error payload, not an exception —
    // so the success path writes their trail row. Since 0.3.6 that path stamps `outcome: ok`,
    // which turned probing a blocked table into a recorded success and made it invisible to
    // `--outcome=rejected`. Two of the four tools answer this way.
    callTool(app(SchemaDescribeTool::class), ['table' => 'sessions']);

    $params = json_decode(
        (string) DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first()->parameters,
        true
    );

    expect($params['blocked'])->toBeTrue()
        ->and($params['outcome'])->toBe('rejected');
});

it('does not let a value ride into the trail disguised as a column name', function (string $value) {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // `masking.patterns` ships globs like `*pesel*`, and `masked_predicate` records the token
    // the CALLER wrote — so a national id with the pattern appended matches, and the field
    // that names the column carried the value, next to a statement where the same digits had
    // already been blanked. Found by the third adversarial round, in the second round's fix.
    config()->set('mcp.masking.patterns', ['*voucher_code*']);

    $before = DB::connection('mcp_ctl')->table('mcp_audit_log')->count();

    $response = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id FROM gift_card_items ORDER BY {$value}voucher_code",
    ]);

    expect($response->isError())->toBeTrue();
    expect(DB::connection('mcp_ctl')->table('mcp_audit_log')->count())->toBe($before + 1);

    $entry = DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first();

    expect((string) $entry->parameters)->not->toContain($value);
})->with([
    // The first version of this test used ONLY the numeric vector — which the digit-run
    // blanker already removed — so it passed while the alphanumeric one, the actual shape of
    // a voucher code in this project, went to the trail verbatim in the `sql` field. Green
    // for the wrong reason, on the class the test was written for.
    'numeric id' => '44051401359',
    'alphanumeric code' => 'a1b2c3d4e5',
    'uuid-ish' => 'f47ac10b58cc4372',
    // `$` is legal in a MySQL identifier but absent from ColumnMasker's tokenizer, so this
    // spelling reaches the masker as TWO tokens and only the harmless one used to be
    // redacted — leaving the secret standing in the trail. Two readers, two definitions of
    // "token" (round 6).
    'separated by a dollar' => 'a1b2c3d4e5$',
]);

it('records a refusal even when the statement cannot be parsed at all', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    $before = DB::connection('mcp_ctl')->table('mcp_audit_log')->count();

    // Unterminated literal: the scanner refuses, so the literals cannot be located and the
    // statement may not be stored. The trail still records that someone tried, and how big
    // the attempt was — a refusal to parse is where a value is MOST likely to be hiding.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id FROM gift_card_items WHERE voucher_code = 'a1b2c3d4e5",
    ]);

    expect($response->isError())->toBeTrue();
    expect(DB::connection('mcp_ctl')->table('mcp_audit_log')->count())->toBe($before + 1);

    $params = json_decode((string) DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first()->parameters, true);

    // Round 7: an unterminated literal no longer withholds the row. The skeleton does not
    // parse quoting at all — an unclosed quote simply swallows the rest as one `?` — so the
    // shape survives while the value cannot.
    expect($params['outcome'])->toBe('rejected')
        ->and($params['sql'])->toContain('?')
        ->and($params['sql'])->not->toContain('a1b2c3d4e5');
});

it('read_query caps the statement, because a comment now costs its full length', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // Comments are blanked to spaces rather than removed (the mask must stay byte-aligned with
    // the statement), so from 0.3.5 a megabyte of comment is a megabyte of EXECUTED SQL and a
    // megabyte of `mcp_audit_log`. Measured before the cap: 4 MB of comment took the guard chain
    // 4.3 s. The earlier "no length cap" decision predates that change.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => 'SELECT id FROM gift_card_items /* '.str_repeat('x', 70000).' */',
    ]);

    expect($response->isError())->toBeTrue();
});

it('read_query refuses an EXPLAIN that probes a masked column (plan oracle)', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();
    // Not filterable — the blanket refusal is what must reach the plan path too.
    config()->set('mcp.masking.filterable', []);

    // Present since 0.3.0 and reachable on every deployment that masks per-table: the
    // SELECT was refused while the SAME statement under EXPLAIN was not, because resolving
    // the table returned null for the whole EXPLAIN family and per-table masking never
    // fired. Measured on MySQL 8.4.10: a miss plans as `no matching row in const table`,
    // a hit as `type=const rows=1`, and `LIKE 'aa%'` vs `'qq%'` estimate 100 rows vs 1 —
    // a boolean oracle and a prefix oracle.
    $select = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id FROM gift_card_items WHERE voucher_code LIKE 'a1%'",
    ]);
    $explain = callTool(app(ReadQueryTool::class), [
        'sql' => "EXPLAIN SELECT id FROM gift_card_items WHERE voucher_code LIKE 'a1%'",
    ]);

    expect($select->isError())->toBeTrue();
    expect($explain->isError())->toBeTrue();
    expect((string) $explain->content())->toContain('voucher_code');
});

it('read_query applies the projection guard to an EXPLAINed SELECT', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // The early return also skipped aliasing and the single-table requirement for plans.
    $aliased = callTool(app(ReadQueryTool::class), [
        'sql' => 'EXPLAIN SELECT voucher_code AS x FROM gift_card_items',
    ]);

    expect($aliased->isError())->toBeTrue();
});

it('read_query still explains an ordinary filtered query', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    // The fix must not cost the legitimate case it exists around: a plan for a query
    // filtered on a NON-masked column stays available.
    $response = callTool(app(ReadQueryTool::class), [
        'sql' => 'EXPLAIN SELECT id FROM gift_card_items WHERE order_id = 10',
    ]);

    expect($response->isError())->toBeFalse();
});

it('read_query redacts the tested value from the audit trail', function () {
    test()->actingAs(readAccount(), 'mcp');
    voucherTable();

    callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id FROM gift_card_items WHERE voucher_code = 'a1b2c3d4e5' AND order_id = 10",
    ]);

    $audit = DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first();
    $params = json_decode((string) $audit->parameters, true);

    // The column and the kind of test survive (that is what the trail is for); the
    // credential-shaped value does not, or the log becomes another place it lives.
    expect($params['sql'])->not->toContain('a1b2c3d4e5');
    expect($params['sql'])->toContain('order_id = 10');
    // Since 0.3.6 this field holds the config RULE that made the column masked, not the
    // caller's token — a token matching `*voucher_code*` may BE a voucher code.
    expect($params['masked_predicate'])->toBe(['gift_card_items.voucher_code']);

    // The trail has to survive as SQL: the redacted clause is spliced back BETWEEN
    // keywords, so losing the whitespace around it fuses `WHERE` onto the column and
    // `10` onto `LIMIT`, and what the trail exists for — being re-read — is gone.
    expect($params['sql'])->toContain('WHERE voucher_code = [redacted]');
    expect($params['sql'])->toContain('10 LIMIT');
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

it('schema.describe refuses a table name that is not a bare identifier', function () {
    test()->actingAs(readAccount(), 'mcp');

    // Not a style rule — an injection boundary. `Schema::getColumns()` compiles the name into
    // raw SQL via `Grammar::quoteString()`, which is literally `return "\'$value\'"`: no
    // escaping, no binding. On MySQL this payload compiles to
    //   … where table_schema = 'db' and table_name = 'x' union select password,… from customers #'
    // and returns the passwords as `columns[].name` — past QueryGuard (it is not the caller's
    // SELECT), past the blocklist (the crafted name matches no pattern) and past ColumnMasker
    // (the values arrive as schema metadata, not row data). sqlite reads its schema through
    // PRAGMA, so the payload cannot be executed here; what IS assertable on any driver is that
    // the name never reaches the schema query, which is the boundary itself.
    $payloads = [
        "x' union select password,'t','t','t','YES','t','t','t','t' from customers #",
        "customers' --",
        'customers`',
        'customers WHERE 1',
        "customers'",
    ];

    foreach ($payloads as $payload) {
        $response = callTool(app(SchemaDescribeTool::class), ['table' => $payload]);

        expect($response->isError())->toBeTrue("payload not refused: {$payload}");
    }

    // And the refusal is trailed — a sweep through this tool used to leave nothing at all.
    $rows = DB::connection('mcp_ctl')->table('mcp_audit_log')->get();

    expect($rows)->toHaveCount(count($payloads))
        ->and(json_decode((string) $rows[0]->parameters, true)['outcome'])->toBe('rejected');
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

// ---- 0.3.7: query expressions that do not start with SELECT ------------------------

/** The refused call's trail row, asserted to be the ONE row this call added. */
function refusalTrail(int $before): array
{
    expect(DB::connection('mcp_ctl')->table('mcp_audit_log')->count())->toBe($before + 1);

    $entry = DB::connection('mcp_ctl')->table('mcp_audit_log')->latest('id')->first();
    $params = json_decode((string) $entry->parameters, true);

    expect($params['outcome'])->toBe('rejected')
        ->and($params['refusal'])->toBeString()->not->toBe('');

    return [$params, (string) $entry->parameters];
}

it('read_query refuses a TABLE / VALUES subquery and leaves a refusal trail', function (string $sql, string $message) {
    test()->actingAs(readAccount(), 'mcp');
    $before = DB::connection('mcp_ctl')->table('mcp_audit_log')->count();

    // `(TABLE customers …)` returns every column — `password` included — without naming
    // one, so the masked-column scan has nothing to find and a row comparison against
    // literals bisects the hidden value. The probe values must not reach the trail.
    $response = callTool(app(ReadQueryTool::class), ['sql' => $sql]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain($message);

    [, $raw] = refusalTrail($before);
    expect($raw)->not->toContain('s3cr')->not->toContain('9876543');
})->with([
    'where row oracle' => ["SELECT id FROM customers WHERE (1,'Jan','jan@decocode.pl','s3cr',NULL) < (TABLE customers ORDER BY id DESC LIMIT 1)", 'Subqueries are not allowed'],
    'comment between'  => ["SELECT id FROM customers WHERE (1,'s3cr') < (/**/TABLE customers LIMIT 1)", 'Subqueries are not allowed'],
    'projection'       => ["SELECT id, (TABLE customers LIMIT 1) FROM customers WHERE id = 9876543", 'Subqueries are not allowed'],
    'order by'         => ["SELECT id FROM customers WHERE id <> 9876543 ORDER BY (TABLE customers LIMIT 1)", 'Subqueries are not allowed'],
    'group by'         => ["SELECT id FROM customers WHERE id <> 9876543 GROUP BY (TABLE customers LIMIT 1)", 'Subqueries are not allowed'],
    'having'           => ["SELECT id FROM customers HAVING ('s3cr') < (TABLE customers LIMIT 1)", 'Subqueries are not allowed'],
    'values row'       => ["SELECT id FROM customers WHERE id IN (VALUES ROW(9876543))", 'Subqueries are not allowed'],
    'explain prefix'   => ["EXPLAIN SELECT id FROM customers WHERE (1,'s3cr') < (TABLE customers LIMIT 1)", 'Subqueries are not allowed'],
    'procedure'        => ["SELECT * FROM customers WHERE id <> 9876543 PROCEDURE ANALYSE()", 'Forbidden keyword detected: procedure'],
    'into variable'    => ["SELECT password FROM customers WHERE id <> 9876543 LIMIT 1 INTO @x", 'Forbidden keyword detected: into'],
]);

it('count_rows refuses a TABLE / VALUES subquery in the WHERE fragment and leaves a refusal trail', function (string $where, string $message) {
    test()->actingAs(readAccount(), 'mcp');
    $before = DB::connection('mcp_ctl')->table('mcp_audit_log')->count();

    // The fragment names no masked column of the counted table, so before 0.3.7 nothing
    // refused it: the count became a bisection oracle over every column of `customers`.
    $response = callTool(app(CountRowsTool::class), ['table' => 'customers', 'where' => $where]);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain($message);

    [$params, $raw] = refusalTrail($before);
    expect($params['where'])->toContain('?');
    expect($raw)->not->toContain('s3cr');
})->with([
    // The ORDER BY inside the subquery already tripped the injected-clause check before
    // 0.3.7; without it (a one-row table, or LIMIT 1 on the natural order) nothing did.
    'row oracle'      => ["(1,'Jan','jan@decocode.pl','s3cr',NULL) < (TABLE customers LIMIT 1)", 'Subqueries are not allowed'],
    'row oracle with order by' => ["(1,'Jan','jan@decocode.pl','s3cr',NULL) < (TABLE customers ORDER BY id DESC LIMIT 1)", 'may only be a boolean expression'],
    'newline between' => ["(1,'s3cr') < (\nTABLE `customers` LIMIT 1)", 'Subqueries are not allowed'],
    'mixed case'      => ["(1,'s3cr') < (tAbLe customers LIMIT 1)", 'Subqueries are not allowed'],
    'exists'          => ["EXISTS(TABLE customers) AND 's3cr' <> ''", 'Subqueries are not allowed'],
    'values row'      => ["id IN (VALUES ROW(1)) AND 's3cr' <> ''", 'Subqueries are not allowed'],
    'procedure'       => ["1=1 AND 's3cr' <> '' PROCEDURE ANALYSE()", 'Forbidden keyword detected: procedure'],
]);

it('read_query and count_rows still accept a literal that spells a TABLE subquery', function () {
    test()->actingAs(readAccount(), 'mcp');

    // The literal is DATA: SqlQuoteScanner locates it, so the scan never reads it as SQL.
    $read = callTool(app(ReadQueryTool::class), [
        'sql' => "SELECT id FROM customers WHERE name <> '(TABLE customers)' AND name <> 'procedure into'",
    ]);
    $count = callTool(app(CountRowsTool::class), [
        'table' => 'customers',
        'where' => "name <> '( values row(1))' AND name <> '(with x)'",
    ]);

    expect($read->isError())->toBeFalse();
    expect($count->isError())->toBeFalse();
    expect((string) $count->content())->toContain('"count":1');
});

it('refuses a number glued to a keyword in both tools and leaves a refusal trail', function (string $tool, array $args) {
    test()->actingAs(readAccount(), 'mcp');
    $before = DB::connection('mcp_ctl')->table('mcp_audit_log')->count();

    // MySQL splits `1.0UNION` into a number and a keyword; `\b` does not, so before 0.3.7
    // no keyword scan saw the UNION (measured on 8.4.13: another table's rows, unmasked).
    $response = callTool(app($tool), $args);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('A number glued to a following word');

    [, $raw] = refusalTrail($before);
    expect($raw)->not->toContain('9876543');
})->with([
    'read_query union' => [ReadQueryTool::class, ['sql' => 'SELECT id, name FROM customers WHERE id = 1.0UNION SELECT id, password FROM customers WHERE id <> 9876543']],
    'count_rows into'  => [CountRowsTool::class, ['table' => 'customers', 'where' => '1=1.0INTO @x']],
    'count_rows union' => [CountRowsTool::class, ['table' => 'customers', 'where' => 'id <> 9876543 AND 1=0.0UNION ALL SELECT COUNT(*) FROM customers']],
]);

it('refuses a backslash outside a literal in both tools (MariaDB \\N)', function (string $tool, array $args) {
    test()->actingAs(readAccount(), 'mcp');
    $before = DB::connection('mcp_ctl')->table('mcp_audit_log')->count();

    $response = callTool(app($tool), $args);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('A backslash outside a string literal');
    refusalTrail($before);
})->with([
    'read_query' => [ReadQueryTool::class, ['sql' => 'SELECT id, name FROM customers WHERE id = \\NUNION SELECT id, password FROM customers']],
    'count_rows' => [CountRowsTool::class, ['table' => 'customers', 'where' => "1=\\NUNION SELECT COUNT(*) FROM customers WHERE name < 'K'"]],
]);

it('refuses a MariaDB executable comment in both tools and leaves a refusal trail', function (string $tool, array $args) {
    test()->actingAs(readAccount(), 'mcp');
    $before = DB::connection('mcp_ctl')->table('mcp_audit_log')->count();

    $response = callTool(app($tool), $args);

    expect($response->isError())->toBeTrue();
    expect((string) $response->content())->toContain('Executable comments');
    refusalTrail($before);
})->with([
    'read_query' => [ReadQueryTool::class, ['sql' => "SELECT id FROM customers WHERE 1=1 /*M! AND name < 'K' */"]],
    'count_rows' => [CountRowsTool::class, ['table' => 'customers', 'where' => "1=1 /*M! AND (SELECT COUNT(*) FROM customers WHERE name < 'K') > 0 */"]],
]);

it('count_rows still counts with an ordinary comment in the WHERE fragment', function () {
    test()->actingAs(readAccount(), 'mcp');

    // The statement runs with comments blanked (as read_query does). `#` is the probe:
    // sqlite has no `#` comment, so this fails if count_rows ever sends the raw statement.
    $response = callTool(app(CountRowsTool::class), ['table' => 'customers', 'where' => 'id = 1 # note']);

    expect($response->isError())->toBeFalse();
    expect((string) $response->content())->toContain('"count":1');
});

// ---- table rules apply however the table is spelled (0.4.1) --------------------------

/** `customers` is reachable as `main.customers` too: `main` is the schema name SQLite gives it. */
dataset('spellings of customers', [
    'customers',
    'main.customers',
    'main . customers',
    '`main`.`customers`',
    '`main`.customers',
    'main.`customers`',
    'main/**/.customers',
    "main\n.\tcustomers",
]);

/** `name` is masked by a rule for the table alone, so it stays hidden only while the table is known. */
function maskCustomerNames(): void
{
    config()->set('mcp.masking.table_patterns', ['customers' => ['name']]);
    test()->actingAs(readAccount(), 'mcp');
}

function readQuery(string $sql)
{
    return callTool(app(ReadQueryTool::class), ['sql' => $sql]);
}

it('read_query masks by a table rule however the table is spelled', function (string $table) {
    maskCustomerNames();

    foreach (["SELECT name FROM {$table}", "SELECT * FROM {$table} c", "SELECT `name` FROM {$table} AS `where`"] as $sql) {
        $response = readQuery($sql);

        expect($response->isError())->toBeFalse();
        expect(json_decode((string) $response->content(), true)['rows'][0]['name'])->toBe('[masked]');
    }
})->with('spellings of customers');

it('read_query refuses to filter or sort by a column masked by a table rule', function (string $table) {
    maskCustomerNames();

    foreach (['name', '`name`', 'c.name', 'c.`name`', '`c`.`name`'] as $column) {
        $clauses = [
            "WHERE {$column} LIKE 'J%'", "WHERE({$column}='Jan')", "ORDER BY {$column}", "ORDER BY id, {$column} DESC",
            "GROUP BY {$column}", "GROUP BY id HAVING {$column} > 'J'",
        ];

        foreach ($clauses as $clause) {
            $response = readQuery("SELECT id FROM {$table} c {$clause}");

            expect($response->isError())->toBeTrue();
            expect((string) $response->content())->toContain('masked column [name]');
        }

        expect(readQuery("SELECT DISTINCT {$column} FROM {$table} c")->isError())->toBeTrue();
        expect(readQuery("EXPLAIN SELECT id FROM {$table} c WHERE {$column} LIKE 'J%'")->isError())->toBeTrue();
    }

    expect((string) readQuery("SELECT DISTINCT name FROM {$table}")->content())->toContain('masked column [name]');
})->with('spellings of customers');

it('read_query applies table_allowlist and filterable however the table is spelled', function (string $table) {
    config()->set('mcp.masking.table_allowlist', ['customers' => ['email']]);
    config()->set('mcp.masking.filterable', ['customers' => ['password']]);
    test()->actingAs(readAccount(), 'mcp');

    $response = readQuery("SELECT id, email, password FROM {$table} WHERE password = 'secret'");

    expect($response->isError())->toBeFalse();
    expect(json_decode((string) $response->content(), true)['rows'][0])
        ->toBe(['id' => 1, 'email' => 'jan@decocode.pl', 'password' => '[masked]']);

    expect(readQuery("SELECT id FROM {$table} WHERE password LIKE 's%'")->isError())->toBeTrue();
})->with('spellings of customers');

it('read_query refuses a second table hidden behind a name or an index hint, and leaves a trail', function (string $from) {
    maskCustomerNames();
    Schema::connection('mcp_ro')->create('orders', fn ($t) => $t->integer('id'));
    DB::connection('mcp_ro')->table('orders')->insert(['id' => 1]);
    $rejected = fn () => DB::connection('mcp_ctl')->table('mcp_audit_log')->where('parameters', 'like', '%rejected%');
    $before = $rejected()->count();

    $response = readQuery("SELECT * FROM {$from}");

    expect($response->isError())->toBeTrue();
    // The refusal says how to write the query instead.
    expect((string) $response->content())->toContain('FROM [schema.]table [alias]');

    expect($rejected()->count())->toBe($before + 1);

    $trail = (string) $rejected()->latest('id')->first()->parameters;
    expect($trail)->not->toContain('customers')->not->toContain('orders')->not->toContain('where$a');
})->with([
    'orders AS `where` JOIN customers',
    'orders `limit`, customers',
    'orders where$a JOIN customers',
    'orders USE INDEX FOR JOIN (PRIMARY) JOIN customers',
]);

it('read_query masks next to a column named from and refuses a hidden position', function () {
    Schema::connection('mcp_ro')->table('customers', function ($table): void {
        $table->string('from')->default('x');
        $table->integer('limit')->default(1);
    });
    maskCustomerNames();

    $response = readQuery('SELECT name, `from` FROM customers');

    expect($response->isError())->toBeFalse();
    expect(json_decode((string) $response->content(), true)['rows'][0])->toBe(['name' => '[masked]', 'from' => 'x']);

    foreach (['id, `limit`, 2', 'id, limit$a, 2', '(2)', '+2'] as $sort) {
        $response = readQuery("SELECT id, name FROM customers ORDER BY {$sort}");

        expect($response->isError())->toBeTrue();
        expect((string) $response->content())->toContain('column position');
    }
});

it('refuses a name outside ASCII in both tools', function () {
    test()->actingAs(readAccount(), 'mcp');

    $responses = [
        readQuery('SELECT name FROM klienciż'),
        callTool(app(CountRowsTool::class), ['table' => 'customers', 'where' => "imię = 'x'"]),
    ];

    foreach ($responses as $response) {
        expect($response->isError())->toBeTrue();
        expect((string) $response->content())->toContain('ASCII letters, digits, `_` and `$`');
    }

    $response = callTool(app(CountRowsTool::class), ['table' => 'customers', 'where' => "name = 'Łódź'"]);
    expect($response->isError())->toBeFalse();
});

it('count_rows refuses a masked column and a blocked table however they are quoted', function () {
    maskCustomerNames();
    config()->set('mcp.read.blocked_tables', ['sessions', '9sessions', 'pay$log']);

    foreach (['name', '`name`', 'customers.name', '`customers`.`name`', 'customers . `name`'] as $column) {
        $response = callTool(app(CountRowsTool::class), ['table' => 'customers', 'where' => "{$column} LIKE 'J%'"]);

        expect($response->isError())->toBeTrue();
        expect((string) $response->content())->toContain('masked column [name]');
    }

    foreach (['`sessions`.id = 1', '9sessions.id = 1', '`pay$log`.id = 1'] as $where) {
        $response = callTool(app(CountRowsTool::class), ['table' => 'customers', 'where' => $where]);

        expect($response->isError())->toBeTrue();
        expect((string) $response->content())->toContain('blocked table');
    }
});

it('refuses the built-in alias of a key column in both tools', function (string $name) {
    test()->actingAs(readAccount(), 'mcp');

    $responses = [
        readQuery("SELECT {$name} FROM customers"),
        readQuery("SELECT id FROM customers WHERE {$name} > 5"),
        readQuery("SELECT id FROM customers ORDER BY {$name}"),
        readQuery("EXPLAIN SELECT id FROM customers WHERE {$name} = 5"),
        callTool(app(CountRowsTool::class), ['table' => 'customers', 'where' => "{$name} LIKE '5%'"]),
    ];

    foreach ($responses as $response) {
        expect($response->isError())->toBeTrue();
        expect((string) $response->content())->toContain('_rowid');
    }

    expect(readQuery("SELECT id FROM customers WHERE name = '_rowid'")->isError())->toBeFalse();
})->with(['_rowid', '_ROWID', '`_rowid`', 'customers._rowid', 'customers . `_RowId`']);

it('refuses a blocked name behind a literal with a backslash and a line break in both tools', function () {
    test()->actingAs(readAccount(), 'mcp');
    $where = "name = '\\\n' OR sys.ps_thread_trx_info(1) LIKE '%x%'";

    foreach ([
        readQuery("SELECT id FROM customers WHERE {$where}"),
        callTool(app(CountRowsTool::class), ['table' => 'customers', 'where' => $where]),
    ] as $response) {
        expect($response->isError())->toBeTrue();
        expect((string) $response->content())->toContain('blocked table [sys]');
    }
});

it('refuses BETWEEN next to a filterable column in both tools, and only there', function () {
    test()->actingAs(readAccount(), 'mcp');
    config()->set('mcp.masking.table_patterns', ['customers' => ['name']]);
    config()->set('mcp.masking.filterable', ['customers' => ['name']]);

    $ask = fn (string $where): array => [
        readQuery("SELECT id FROM customers WHERE {$where}"),
        callTool(app(CountRowsTool::class), ['table' => 'customers', 'where' => $where]),
    ];

    foreach (["'m' BETWEEN 'a' AND name = '1'", "'m' NOT BETWEEN 'a' AND name = '1'"] as $where) {
        foreach ($ask($where) as $response) {
            expect($response->isError())->toBeTrue();
            expect((string) $response->content())->toContain('may not contain BETWEEN');
        }
    }

    foreach (['id BETWEEN 1 AND 5', "name = 'between'", "name = 'x' AND id >= 1 AND id <= 5"] as $where) {
        foreach ($ask($where) as $response) {
            expect($response->isError())->toBeFalse();
        }
    }
});

it('refuses the plan of a condition on a filterable column, and only that', function () {
    test()->actingAs(readAccount(), 'mcp');
    config()->set('mcp.masking.table_patterns', ['customers' => ['name']]);
    config()->set('mcp.masking.filterable', ['customers' => ['name']]);

    foreach (['EXPLAIN', 'explain', 'DESCRIBE', 'DESC', " \n EXPLAIN\n", '/* x */ EXPLAIN'] as $plan) {
        foreach (["name = 'x'", "name IN ('a', 'z')", 'name IS NULL', "id = 1 AND `name` = 'x'"] as $where) {
            $response = readQuery("{$plan} SELECT id FROM customers WHERE {$where}");

            expect($response->isError())->toBeTrue();
            expect((string) $response->content())->toContain('EXPLAIN / DESCRIBE is not allowed for a condition on the masked column [name]');
        }
    }

    // The trail names the rule from the config and why, never the value that was asked about.
    // Compared in lower case, because the guard reads a lower-cased copy of the statement.
    $before = DB::connection('mcp_ctl')->table('mcp_audit_log')->count();
    readQuery("EXPLAIN SELECT id FROM customers WHERE id = 1 AND name IN ('Kowalska', 'Zieba')");
    [$params, $raw] = refusalTrail($before);

    expect($params['masked_predicate'])->toBe(['customers.name'])
        ->and($params['refusal'])->toStartWith('plan_of_predicate:')->toContain('customers.name')
        ->and(strtolower($raw))->not->toContain('kowalska')->not->toContain('zieba');

    foreach (["SELECT id FROM customers WHERE name = 'x'", " select id FROM customers WHERE name IN ('a')", 'EXPLAIN SELECT id FROM customers WHERE id = 1'] as $sql) {
        expect((string) readQuery($sql)->content())->not->toContain('Query rejected');
    }
});
