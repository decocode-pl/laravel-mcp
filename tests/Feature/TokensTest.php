<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Models\McpServiceAccount;
use Illuminate\Foundation\Console\ClosureCommand;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;

beforeEach(function () {
    config()->set('database.connections.mcp_ctl', [
        'driver' => 'sqlite',
        'database' => ':memory:',
        'prefix' => '',
        'foreign_key_constraints' => false,
    ]);
    config()->set('database.default', 'mcp_ctl');
    config()->set('mcp.migration_connection', 'mcp_ctl');

    DB::purge('mcp_ctl');
    $this->artisan('migrate')->run();
});

// NOTE: minting a Passport personal access token needs Passport installed
// (keys + personal access client) — that is an app concern, verified at the
// pilot. These cover the package's own command guards, which run before Passport.

it('token:issue fails for an unknown account', function () {
    $this->artisan('mcp:token:issue', ['account' => 'ghost'])->assertFailed();
});

it('token:issue refuses a disabled account before touching Passport', function () {
    $account = McpServiceAccount::create(['name' => 'ci-bot']);
    $account->forceFill(['revoked_at' => now()])->save();

    $this->artisan('mcp:token:issue', ['account' => 'ci-bot'])
        ->expectsOutputToContain('disabled')
        ->assertFailed();
});

it('token:issue names the commands that make a token possible', function () {
    McpServiceAccount::create(['name' => 'ci-bot']);

    // Passport has no keys and no client in this suite, so issuing fails.
    $this->artisan('mcp:token:issue', ['account' => 'ci-bot'])
        ->expectsOutputToContain('php artisan passport:keys')
        ->expectsOutputToContain('php artisan passport:client --personal --provider=mcp_service')
        ->doesntExpectOutputToContain('passport:install')
        ->assertFailed();
});

it('mcp:install names the same commands', function () {
    // The real one would leave files in the skeleton all tests share.
    Artisan::registerCommand(new ClosureCommand('vendor:publish {--tag=*}', fn (): int => 0));

    $this->artisan('mcp:install')
        ->expectsOutputToContain('php artisan passport:keys')
        ->expectsOutputToContain('php artisan passport:client --personal --provider=mcp_service')
        ->doesntExpectOutputToContain('passport:install')
        ->assertSuccessful();

    expect(config_path('mcp.php'))->not->toBeFile();
});

it('token:revoke fails for an unknown account', function () {
    $this->artisan('mcp:token:revoke', ['account' => 'ghost'])->assertFailed();
});
