<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Capabilities\Capability;
use Decocode\LaravelMcp\Models\McpServiceAccount;
use Decocode\LaravelMcp\Servers\DiagnosticsServer;
use Decocode\LaravelMcp\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Laravel\Mcp\Facades\Mcp;

// The diagnostics server over real HTTP, on the route an application registers, in every protocol
// version clients use. The tools' own behaviour is covered by ToolsTest.

const DIAGNOSTICS = '/mcp/diagnostics';

beforeEach(function () {
    foreach (['mcp_ctl', 'mcp_ro'] as $connection) {
        config()->set("database.connections.{$connection}", ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
        DB::purge($connection);
    }
    config()->set('database.default', 'mcp_ctl');
    config()->set('mcp.migration_connection', 'mcp_ctl');
    config()->set('auth.guards.mcp', ['driver' => 'session', 'provider' => 'mcp_service']);
    config()->set('auth.providers.mcp_service', ['driver' => 'eloquent', 'model' => McpServiceAccount::class]);
    $this->artisan('migrate')->run();

    Schema::connection('mcp_ro')->create('customers', function ($table): void {
        $table->integer('id');
        $table->string('email');
    });
    DB::connection('mcp_ro')->table('customers')->insert(['id' => 1, 'email' => 'anna@example.com']);

    Mcp::web(DIAGNOSTICS, DiagnosticsServer::class)->middleware(['auth:mcp', 'mcp.ip-allowlist', 'throttle:60']);

    $this->account = McpServiceAccount::create(['name' => 'reader']);
    $this->account->abilities()->create(['capability' => Capability::READ]);
});

dataset('protocols', [TestCase::MODERN, ...TestCase::LEGACY]);

it('serves the diagnostic tools to a client of protocol', function (string $version) {
    $this->actingAs($this->account, 'mcp');

    $connected = $this->mcpConnect(DIAGNOSTICS, $version)->assertOk()->json('result');
    expect($connected['protocolVersion'] ?? $connected['supportedVersions'][0])->toBe($version);

    $tools = $this->mcp(DIAGNOSTICS, $version, 'tools/list')->assertOk()->json('result.tools');
    expect(array_column($tools, 'name'))->toBe(['read_query', 'count_rows', 'schema_describe']);

    $answer = $this->mcp(DIAGNOSTICS, $version, 'tools/call', [
        'name' => 'read_query',
        'arguments' => ['sql' => 'SELECT id, email FROM customers'],
    ])->assertOk()->assertDontSee('anna@example.com');

    expect($answer->json('result.isError'))->toBeFalse()
        ->and(json_decode($answer->json('result.content.0.text'), true)['rows'])->toBe([['id' => 1, 'email' => '[masked]']]);

    $trail = DB::connection('mcp_ctl')->table('mcp_audit_log')->get();
    expect($trail)->toHaveCount(1)
        ->and($trail[0]->name)->toBe('read_query')
        ->and((int) $trail[0]->account_id)->toBe($this->account->getKey());
})->with('protocols');

it('names the supported versions to a client of an unknown one', function () {
    $this->actingAs($this->account, 'mcp');

    $this->mcp(DIAGNOSTICS, '2099-01-01', 'tools/list')
        ->assertStatus(400)
        ->assertJsonPath('error.data.supported', [TestCase::MODERN]);

    // An `initialize` of an unknown version is answered with the newest one of its kind.
    $this->mcp(DIAGNOSTICS, '2025-11-25', 'initialize', ['protocolVersion' => '2024-11-05'])
        ->assertOk()
        ->assertJsonPath('result.protocolVersion', '2025-11-25');
});

it('does not let intermediaries share a list of tools that depends on the account', function () {
    $list = fn (): array => $this->mcp(DIAGNOSTICS, TestCase::MODERN, 'tools/list')->assertOk()->json('result');

    $this->actingAs($this->account, 'mcp');
    expect($list())->toMatchArray(['cacheScope' => 'private', 'ttlMs' => 0])->and($list()['tools'])->toHaveCount(3);

    $this->actingAs(McpServiceAccount::create(['name' => 'without grants']), 'mcp');
    expect($list())->toMatchArray(['cacheScope' => 'private', 'ttlMs' => 0])->and($list()['tools'])->toBe([]);
});

it('refuses every protocol without an account', function (string $version) {
    $this->mcpConnect(DIAGNOSTICS, $version)->assertUnauthorized();
    $this->mcp(DIAGNOSTICS, $version, 'tools/list')->assertUnauthorized();
})->with('protocols');

// The status codes README names for 1.x; laravel/mcp 0.8 answered all of these with 200.
it('answers protocol errors with HTTP errors', function (string $version) {
    $this->actingAs($this->account, 'mcp');

    $this->mcp(DIAGNOSTICS, $version, 'no/such-method')->assertStatus(404)->assertJsonPath('error.code', -32601);
    $this->mcp(DIAGNOSTICS, $version, 'tools/call', ['name' => 'no_such_tool'])->assertStatus(400)->assertJsonPath('error.code', -32602);
})->with('protocols');
