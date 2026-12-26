<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Models\McpServiceAccount;
use Illuminate\Cookie\CookieValuePrefix;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Laravel\Passport\ApiTokenCookieFactory;
use Laravel\Passport\Passport;
use Laravel\Passport\PassportServiceProvider;

// The `mcp` guard as an app wires it: Passport's real driver over the package's own
// accounts, on a route protected by `auth:mcp`. Nothing here is a stand-in, because the
// question is what Passport lets through.

beforeEach(function () {
    config()->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
    config()->set('database.connections.mcp_ctl', ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
    config()->set('database.default', 'mcp_ctl');
    config()->set('mcp.migration_connection', 'mcp_ctl');
    DB::purge('mcp_ctl');

    config()->set('auth.providers.mcp_service', ['driver' => 'eloquent', 'model' => McpServiceAccount::class]);
    config()->set('auth.guards.mcp', ['driver' => 'passport', 'provider' => 'mcp_service']);

    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    openssl_pkey_export($key, $private);
    config()->set('passport.private_key', $private);
    config()->set('passport.public_key', openssl_pkey_get_details($key)['key']);

    $passport = new PassportServiceProvider(app());
    $passport->register();
    $passport->boot();

    $this->artisan('migrate')->run();
    $this->artisan('migrate', [
        '--path' => dirname((new ReflectionClass(Passport::class))->getFileName(), 2).'/database/migrations',
        '--realpath' => true,
    ])->run();

    Passport::tokensCan(['mcp:use' => 'Read-only diagnostics']);
    Route::middleware('auth:mcp')->post('/guarded', fn (): string => 'account='.Auth::guard('mcp')->id());

    $this->account = McpServiceAccount::create(['name' => 'diag']);
});

it('accepts a bearer token issued for the account', function () {
    $this->artisan('passport:client', ['--personal' => true, '--name' => 'mcp', '--provider' => 'mcp_service'])->run();
    $token = $this->account->createToken('mcp', ['mcp:use'])->accessToken;

    $this->postJson('/guarded', [], ['Authorization' => 'Bearer '.$token])
        ->assertOk()
        ->assertSee('account='.$this->account->getKey());
});

it('says that revoking tokens does not cut off a connector', function () {
    $this->artisan('mcp:token:revoke', ['account' => 'diag', '--all' => true])
        ->expectsOutputToContain(
            'Only if the app has the operator gate and passport.guard is mcp_web, '
            ."you can run mcp:account:revoke {$this->account->getKey()} --disable instead",
        )
        ->assertSuccessful();
});

it('refuses the session cookie Passport accepts next to a bearer token', function () {
    $cookie = app(ApiTokenCookieFactory::class)->make($this->account->getKey(), 'csrf');

    $this->call('POST', '/guarded', [], [
        $cookie->getName() => app('encrypter')->encrypt(
            CookieValuePrefix::create($cookie->getName(), app('encrypter')->getKey()).$cookie->getValue(),
            false
        ),
    ], [], ['HTTP_X_CSRF_TOKEN' => 'csrf', 'HTTP_ACCEPT' => 'application/json'])->assertUnauthorized();
});
