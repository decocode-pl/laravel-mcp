<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Contracts\McpOperatorCheck;
use Decocode\LaravelMcp\Http\Middleware\EnsureMcpOperator;
use Decocode\LaravelMcp\McpServiceProvider;
use Decocode\LaravelMcp\Models\McpServiceAccount;
use Decocode\LaravelMcp\Security\RedirectAllowlist;
use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Http\Kernel as HttpKernel;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\View;
use Illuminate\Support\ServiceProvider;
use Laravel\Passport\Client;
use Laravel\Passport\ClientRepository;
use Laravel\Passport\Contracts\AuthorizationViewResponse;
use Laravel\Passport\Contracts\DeviceAuthorizationViewResponse;
use Laravel\Passport\Contracts\DeviceUserCodeViewResponse;
use Laravel\Passport\Passport;
use Laravel\Passport\PassportServiceProvider;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\Routing\Exception\RouteNotFoundException;

/**
 * Replays the real provider order on the test app: Laravel registers every provider
 * before it boots any, and Passport defines its routes in boot(). That ordering is
 * the whole premise of the device-grant kill-switch, so the test reproduces it —
 * calling register() alone is also what proves the flag is not flipped from boot().
 * Testbench's own `#[WithConfig]`/`#[DefineEnvironment]` cannot be attached to Pest
 * closures, hence the replay rather than a dedicated TestCase with Passport in
 * getPackageProviders().
 */
function replayProviderBoot(): void
{
    (new McpServiceProvider(app()))->register();

    $passport = new PassportServiceProvider(app());
    $passport->register();
    $passport->boot();
}

/** Every registered route name starting with `$prefix`, sorted. */
function passportRouteNames(string $prefix = 'passport.'): array
{
    $names = array_values(array_filter(
        array_keys(Route::getRoutes()->getRoutesByName()),
        fn (string $name): bool => str_starts_with($name, $prefix)
    ));
    sort($names);

    return $names;
}

/**
 * The device grant exists only since Passport 13, while composer.json also allows 12.
 * Read through property_exists() so the file runs on both; the cases that need the
 * flow to EXIST are skipped on 12, the ones asserting its absence are not.
 */
function passportHasDeviceGrant(): bool
{
    return property_exists(Passport::class, 'deviceCodeGrantEnabled');
}

/** What `config/mcp.php` makes of one raw env value (null = variable not set). */
function deviceGrantConfigFor(?string $value): mixed
{
    $key = 'MCP_OAUTH_DEVICE_GRANT_ENABLED';
    $server = $_SERVER[$key] ?? null;
    $env = $_ENV[$key] ?? null;

    try {
        unset($_SERVER[$key], $_ENV[$key]);

        if ($value !== null) {
            $_SERVER[$key] = $_ENV[$key] = $value;
        }

        return (require __DIR__.'/../../config/mcp.php')['oauth']['device_grant_enabled'];
    } finally {
        unset($_SERVER[$key], $_ENV[$key]);

        if ($server !== null) {
            $_SERVER[$key] = $server;
        }

        if ($env !== null) {
            $_ENV[$key] = $env;
        }
    }
}

/**
 * Runs the bound authorization view response the way Passport's controller does.
 * `$query` is spliced into the authorize URL verbatim, so a caller can omit
 * `redirect_uri` or send it array-shaped — both are legal OAuth requests.
 * `$clientRedirects` are the redirects the client has REGISTERED.
 */
function authorizationResponseFor(array $query, array $clientRedirects = [])
{
    $request = Request::create('/oauth/authorize?'.http_build_query($query + ['state' => 'st4te']));

    $client = new Client(['name' => 'Claude']);
    $client->redirect_uris = $clientRedirects;

    return app(AuthorizationViewResponse::class)->withParameters([
        'client' => $client,
        'user' => null,
        'scopes' => [],
        'request' => $request,
        'authToken' => 'tok',
    ])->toResponse($request);
}

/** A throwaway RSA key, generated once per run so that no key is ever stored in the repo. */
function passportTestKey(): string
{
    static $pem = null;

    if ($pem === null) {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($key, $pem);
    }

    return $pem;
}

/**
 * The README's example of an app's own authorization view. Apps copy it, so a change to
 * RedirectAllowlist that breaks it has to fail here. Keep the two in step.
 */
function bindAuthorizationViewFromReadme(): void
{
    Passport::authorizationView(function (array $parameters) {
        ['client' => $client, 'request' => $request] = $parameters;

        if (RedirectAllowlist::isMcpClient($client, RedirectAllowlist::requested($request))) {
            $request->session()->forget(['authToken', 'authRequest']);

            return response('This client is not authorized here.', 403);
        }

        return response('APP OWN VIEW');
    });
}

/**
 * Prepares the app for a real GET /oauth/authorize: Passport's routes and controller,
 * a session, and (unless a case is about their absence) a signing key.
 */
function bootAuthorizeRoute(?string $privateKey): void
{
    config()->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
    config()->set('session.driver', 'array');

    replayProviderBoot();
    // Passport 12 binds its own authorization view in register(), which the replay has
    // just run again. In an app every boot() follows every register(), so ours comes last.
    (new McpServiceProvider(app()))->boot();

    config()->set('passport.private_key', $privateKey);
}

/**
 * Registers one public OAuth client and returns the authorize URL it would send.
 * Only the database lookup is replaced; validation by the OAuth server stays real.
 */
function authorizeUrlFor(string $redirect): string
{
    $client = new Client;
    $client->forceFill(['id' => 1, 'name' => 'Claude', 'revoked' => false] + (passportHasDeviceGrant()
        ? ['redirect_uris' => [$redirect]]
        : ['redirect' => $redirect]));

    app()->instance(ClientRepository::class, new class($client) extends ClientRepository
    {
        public function __construct(private Client $client) {}

        // Untyped on purpose: Passport 12 declares find($id), 13 find(string|int $id).
        public function find($id): ?Client
        {
            return (string) $id === (string) $this->client->getKey() ? $this->client : null;
        }
    });

    return '/oauth/authorize?'.http_build_query([
        'response_type' => 'code',
        'client_id' => 1,
        'redirect_uri' => $redirect,
        'state' => 'st4te',
        'code_challenge' => str_repeat('c', 43),
        'code_challenge_method' => 'S256',
        // Skips the lookup of earlier grants, the only other query on this path.
        // The operator gate forces the same value on every channel B request.
        'prompt' => 'consent',
    ]);
}

/** Passport's own tables in memory, for the cases that go as far as issuing a code. */
function migratePassportTables(): void
{
    config()->set('database.connections.passport', ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
    config()->set('database.default', 'passport');
    config()->set('passport.connection', 'passport');
    DB::purge('passport');
    Artisan::call('migrate', [
        '--database' => 'passport',
        '--path' => dirname((new ReflectionClass(Passport::class))->getFileName(), 2).'/database/migrations',
        '--realpath' => true,
    ]);
}

/** The claude.ai connector's callback — the address the shipped allowlist pins. */
const MCP_CALLBACK = 'https://claude.ai/api/mcp/auth_callback';

/**
 * Passport's own routes as reviewed for this package, minus the device flow it turns off.
 * `passport.token.refresh` stays, because Passport offers no switch for it.
 */
const PASSPORT_ROUTES = [
    'passport.authorizations.approve',
    'passport.authorizations.authorize',
    'passport.authorizations.deny',
    'passport.token',
    'passport.token.refresh',
];

/**
 * Passport 12 has no device flow, but always publishes its JSON API on top of the above.
 * Passport 13 put that block behind `$registersJsonApiRoutes`, off by default.
 */
const PASSPORT_12_JSON_API_ROUTES = [
    'passport.clients.destroy',
    'passport.clients.index',
    'passport.clients.store',
    'passport.clients.update',
    'passport.personal.tokens.destroy',
    'passport.personal.tokens.index',
    'passport.personal.tokens.store',
    'passport.scopes.index',
    'passport.tokens.destroy',
    'passport.tokens.index',
];

// Passport keeps all of this in process-global statics, so every case starts from
// Passport's own defaults and leaves them that way.
$resetPassport = function (): void {
    if (passportHasDeviceGrant()) {
        Passport::$deviceCodeGrantEnabled = true;
    }

    Passport::$registersRoutes = true;
    Passport::$tokensExpireIn = null;
    Passport::$refreshTokensExpireIn = null;
    Passport::$personalAccessTokensExpireIn = null;
};

beforeEach($resetPassport);
afterEach($resetPassport);

it('registers no device authorization route at all', function () {
    replayProviderBoot();

    // Asserted as a property, not against a list of names: a route added to this flow
    // by a future Passport release must fail this test, not slip past it.
    expect(passportRouteNames('passport.device'))->toBe([]);
});

it('answers 404 instead of 500 on the public device endpoint', function () {
    replayProviderBoot();

    // The reported symptom was a 500 on this exact URL, so assert over HTTP. The key is
    // what makes this the SAME 500: without one the `web` group dies on encryption first,
    // and the test would fail on unfixed code for an unrelated reason.
    config()->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));

    $this->get('/oauth/device')->assertNotFound();
});

it('leaves no route matching any URL of the device flow', function (string $method, string $uri) {
    replayProviderBoot();

    // Asked of the router itself: a 404 over HTTP can also come from a controller, and a
    // route left behind under another verb would answer 405 here instead.
    expect(fn () => app('router')->getRoutes()->match(Request::create($uri, $method)))
        ->toThrow(NotFoundHttpException::class);
})->with([
    ['GET', '/oauth/device'],
    ['POST', '/oauth/device/code'],
    ['GET', '/oauth/device/authorize'],
    ['POST', '/oauth/device/authorize'],
    ['DELETE', '/oauth/device/authorize'],
]);

it('publishes exactly the Passport routes that were reviewed', function () {
    replayProviderBoot();

    // The full list on purpose. A route a future Passport release adds is public surface
    // on every installation, so it has to fail here and be judged, not ship unnoticed.
    $expected = property_exists(Passport::class, 'registersJsonApiRoutes')
        ? PASSPORT_ROUTES
        : [...PASSPORT_ROUTES, ...PASSPORT_12_JSON_API_ROUTES];
    sort($expected);

    expect(passportRouteNames())->toBe($expected);
});

it('registers no Passport route when the app ignores them', function () {
    Passport::ignoreRoutes();

    replayProviderBoot();

    expect(passportRouteNames())->toBe([]);
});

it('leaves the routes channel B actually uses', function () {
    replayProviderBoot();

    expect(Route::has('passport.token'))->toBeTrue();
    expect(Route::has('passport.authorizations.authorize'))->toBeTrue();
});

it('removes the device surface instead of stubbing its views', function () {
    replayProviderBoot();

    expect(app()->bound(DeviceUserCodeViewResponse::class))->toBeFalse();
    expect(app()->bound(DeviceAuthorizationViewResponse::class))->toBeFalse();
});

it('binds the authorization view even though channel B is off', function () {
    // Passport publishes /oauth/authorize as soon as this package is installed,
    // so the binding may not depend on http.enabled.
    expect(config('mcp.http.enabled'))->toBeFalse();
    expect(app()->bound(AuthorizationViewResponse::class))->toBeTrue();
});

it('refuses the consent screen while channel B is off', function () {
    // The operator gate that enforces this screen is wired as part of channel B, so
    // an approvable screen without it would hand out tokens through a missing gate.
    expect(config('mcp.http.enabled'))->toBeFalse();

    $response = authorizationResponseFor(['redirect_uri' => MCP_CALLBACK]);

    expect($response->getStatusCode())->toBe(403);
});

it('refuses an allowlisted connector with channel B off even when the app has its own view', function () {
    // The fail-closed must come from the redirect being an MCP connector, NOT from the
    // app happening to lack `passport::authorize`. Without this case the previous test
    // passes for the wrong reason, and an app that ships that view would hand the
    // connector an approvable screen with no operator gate behind it.
    View::addNamespace('passport', __DIR__.'/../Fixtures/passport-views');
    expect(view()->exists('passport::authorize'))->toBeTrue();
    expect(config('mcp.http.enabled'))->toBeFalse();

    $response = authorizationResponseFor(['redirect_uri' => MCP_CALLBACK]);

    expect($response->getStatusCode())->toBe(403);
    expect($response->getContent())->not->toContain('APP OWN AUTHORIZE VIEW');
});

it('shows the MCP consent screen to an allowlisted connector once channel B is on', function () {
    config()->set('mcp.http.enabled', true);
    replayProviderBoot(); // the consent view links to Passport's approve/deny routes

    $response = authorizationResponseFor(['redirect_uri' => MCP_CALLBACK]);

    expect($response->getStatusCode())->toBe(200);
    expect($response->getContent())->toContain('is requesting');
});

it('refuses instead of rendering a view Passport 13 does not ship', function () {
    config()->set('mcp.http.enabled', true);

    // Passport 13 is headless: `passport::authorize` exists nowhere unless the app
    // defines it, so the old fallback answered 500 on a public route.
    expect(view()->exists('passport::authorize'))->toBeFalse();

    $response = authorizationResponseFor(['redirect_uri' => 'https://evil.example.com/callback']);

    expect($response->getStatusCode())->toBe(403);
});

it('defers to the app own authorize view when it has one', function () {
    config()->set('mcp.http.enabled', true);
    View::addNamespace('passport', __DIR__.'/../Fixtures/passport-views');

    $response = authorizationResponseFor(['redirect_uri' => 'https://app.example.com/callback']);

    expect($response->getStatusCode())->toBe(200);
    expect($response->getContent())->toContain('APP OWN AUTHORIZE VIEW');
});

it('recognises an MCP connector that omits redirect_uri', function () {
    // OAuth lets a client with exactly one registered redirect omit the parameter — the
    // shape of the claude.ai connector. Deciding on the parameter alone answered "not
    // MCP" for the very flow the allowlist exists to recognise, and the request fell
    // through to the app's approvable view.
    View::addNamespace('passport', __DIR__.'/../Fixtures/passport-views');
    expect(config('mcp.http.enabled'))->toBeFalse();

    $response = authorizationResponseFor([], [MCP_CALLBACK]);

    expect($response->getStatusCode())->toBe(403);
    expect($response->getContent())->not->toContain('APP OWN AUTHORIZE VIEW');
});

it('never launders an array-shaped redirect_uri into an allowlist match', function () {
    // The client here is NOT an MCP connector, so only the shape of the parameter can
    // decide — `redirect_uri[]=<allowlisted>` must not read as the allowlisted string.
    config()->set('mcp.http.enabled', true);
    View::addNamespace('passport', __DIR__.'/../Fixtures/passport-views');

    $response = authorizationResponseFor(
        ['redirect_uri' => [MCP_CALLBACK]],
        ['https://app.example.com/callback']
    );

    expect($response->getContent())->not->toContain('is requesting');
    expect($response->getContent())->toContain('APP OWN AUTHORIZE VIEW');
});

it('refuses an MCP client asking for a redirect outside the allowlist', function () {
    // A client may register the allowlisted callback ALONGSIDE its own address. Being an
    // MCP client is enough to be refused the app's view, but not enough to be offered an
    // approvable screen for some other destination.
    config()->set('mcp.http.enabled', true);
    View::addNamespace('passport', __DIR__.'/../Fixtures/passport-views');

    $response = authorizationResponseFor(
        ['redirect_uri' => 'https://evil.example.com/callback'],
        [MCP_CALLBACK, 'https://evil.example.com/callback']
    );

    expect($response->getStatusCode())->toBe(403);
    expect($response->getContent())->not->toContain('is requesting');
    expect($response->getContent())->not->toContain('APP OWN AUTHORIZE VIEW');
});

it('still lets a non-MCP client through to the app own view', function () {
    // The mirror image: hardening the MCP branch may not swallow the app's own clients.
    View::addNamespace('passport', __DIR__.'/../Fixtures/passport-views');

    $response = authorizationResponseFor([], ['https://app.example.com/callback']);

    expect($response->getStatusCode())->toBe(200);
    expect($response->getContent())->toContain('APP OWN AUTHORIZE VIEW');
});

// The cases above call the view callback directly. These go through HTTP and Passport's
// own controller, so a 500 from the session, the guard or the injection fails them too.

it('answers 400 to an authorize request without parameters', function () {
    bootAuthorizeRoute(passportTestKey());

    $this->get('/oauth/authorize')->assertStatus(400);
});

it('refuses a signed-in user on the connector authorize URL while channel B is off', function () {
    bootAuthorizeRoute(passportTestKey());
    expect(config('mcp.http.enabled'))->toBeFalse();

    $this->actingAs(new GenericUser(['id' => 1]))
        ->get(authorizeUrlFor(MCP_CALLBACK))
        ->assertForbidden();
});

it('serves the MCP consent screen on the connector authorize URL once channel B is on', function () {
    config()->set('mcp.http.enabled', true);
    bootAuthorizeRoute(passportTestKey());

    $this->actingAs(new GenericUser(['id' => 1]))
        ->get(authorizeUrlFor(MCP_CALLBACK))
        ->assertOk()
        ->assertViewIs('mcp::oauth-consent');
});

it('serves the app own authorize view to a client outside the allowlist', function () {
    bootAuthorizeRoute(passportTestKey());
    // Prepended, because Passport 12 has already registered its own views here.
    View::prependNamespace('passport', __DIR__.'/../Fixtures/passport-views');

    $this->actingAs(new GenericUser(['id' => 1]))
        ->get(authorizeUrlFor('https://app.example.com/callback'))
        ->assertOk()
        ->assertSee('APP OWN AUTHORIZE VIEW');
});

it('refuses a client outside the allowlist when there is no authorize view', function () {
    bootAuthorizeRoute(passportTestKey());
    // Passport 13 ships no views; emptying the namespace puts Passport 12 in the same state.
    View::replaceNamespace('passport', []);

    $this->actingAs(new GenericUser(['id' => 1]))
        ->get(authorizeUrlFor('https://app.example.com/callback'))
        ->assertForbidden();
});

it('answers 400 to an array-shaped parameter', function (string $name, bool $signedIn) {
    bootAuthorizeRoute(passportTestKey());
    parse_str((string) parse_url(authorizeUrlFor('https://app.example.com/callback'), PHP_URL_QUERY), $query);

    if ($signedIn) {
        $this->actingAs(new GenericUser(['id' => 1]));
    }

    $response = $this->get('/oauth/authorize?'.http_build_query([$name => ['x' => 'y']] + $query));

    // The message tells our refusal from the OAuth server's own 400, which Passport 13 gives
    // for some of these and Passport 12 does not.
    $response->assertStatus(400);
    expect($response->exception?->getMessage())->toBe('Malformed authorization request.');
})->with(['response_type', 'client_id', 'scope', 'state', 'code_challenge', 'code_challenge_method', 'prompt'])
    ->with(['guest' => false, 'signed in' => true]);

it('answers 400 when only one of the two readings of a parameter is an array', function (array $query, array $body) {
    // On a GET with a JSON body, input() prefers the body while query() sees only the URL, so
    // each case is caught by one of the two checks alone.
    bootAuthorizeRoute(passportTestKey());
    parse_str((string) parse_url(authorizeUrlFor('https://app.example.com/callback'), PHP_URL_QUERY), $valid);

    $response = $this->actingAs(new GenericUser(['id' => 1]))
        ->json('GET', '/oauth/authorize?'.http_build_query($query + $valid), $body);

    $response->assertStatus(400);
    expect($response->exception?->getMessage())->toBe('Malformed authorization request.');
})->with([
    'array in the JSON body only' => [[], ['prompt' => ['x']]],
    'array in the query only' => [['prompt' => ['x']], ['prompt' => 'consent']],
]);

it('still issues a code once the consent screen is approved', function () {
    config()->set('mcp.http.enabled', true);
    bootAuthorizeRoute(passportTestKey());
    migratePassportTables();
    $this->actingAs(new GenericUser(['id' => 1]));

    $consent = $this->get(authorizeUrlFor(MCP_CALLBACK))->assertOk();
    $approval = $this->post('/oauth/authorize', ['auth_token' => $consent->viewData('authToken')]);

    expect($approval->headers->get('Location'))->toStartWith(MCP_CALLBACK.'?code=');
    expect(DB::table('oauth_auth_codes')->count())->toBe(1);
});

it('leaves no authorization request behind a refusal', function (string $redirect) {
    // Passport stores the request before it asks for the view, and Passport 12 approves a
    // POST without `auth_token`: the refusal has to take the stored request away.
    bootAuthorizeRoute(passportTestKey());
    View::replaceNamespace('passport', []);
    migratePassportTables(); // so that an approval would succeed: without tables it fails either way
    $this->actingAs(new GenericUser(['id' => 1]));

    // Asserted before the POST: Passport 13 clears both keys there on its own.
    $this->get(authorizeUrlFor($redirect))
        ->assertForbidden()
        ->assertSessionMissing('authRequest')
        ->assertSessionMissing('authToken');

    expect($this->post('/oauth/authorize')->headers->get('Location'))->toBeNull();
    expect(DB::table('oauth_auth_codes')->count())->toBe(0);
})->with(['connector, channel B off' => MCP_CALLBACK, 'any other client' => 'https://app.example.com/callback']);

it('leaves an array-shaped prompt on any other route alone', function () {
    bootAuthorizeRoute(passportTestKey());
    Route::get('/elsewhere', fn (): string => 'ok');

    $this->get('/elsewhere?prompt[]=x')->assertOk();
});

it('renders the consent screen with an array-shaped state', function () {
    // The package answers 400 to such a request before Passport's controller runs, so the
    // view is rendered directly: it must not depend on that check.
    config()->set('mcp.http.enabled', true);
    bootAuthorizeRoute(passportTestKey());

    $response = authorizationResponseFor(['redirect_uri' => MCP_CALLBACK, 'state' => ['x']], [MCP_CALLBACK]);

    expect($response->getStatusCode())->toBe(200);
    expect($response->getContent())->toContain('name="state" value=""');
});

it('answers 400 to an array-shaped state on the connector authorize URL', function () {
    config()->set('mcp.http.enabled', true);
    bootAuthorizeRoute(passportTestKey());

    $response = $this->actingAs(new GenericUser(['id' => 1]))
        ->get(str_replace('state=', 'state%5B%5D=', authorizeUrlFor(MCP_CALLBACK)));

    $response->assertStatus(400);
    expect($response->exception?->getMessage())->toBe('Malformed authorization request.');
});

it('redirects a guest from the authorize URL to the login route', function () {
    bootAuthorizeRoute(passportTestKey());
    Route::get('/login', ['as' => 'login', 'uses' => fn (): string => 'login']);

    $this->get(authorizeUrlFor(MCP_CALLBACK))->assertRedirect(route('login'));
});

it('puts the operator gate in front of Passport own authorize route', function (bool $allowed) {
    // The gate finds the route by Passport's name for it, and OperatorGateTest uses a
    // stand-in route. This is the one place where a renamed route, or a gate that runs
    // after the controller, would show.
    config()->set('database.connections.mcp_ctl', ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
    config()->set('mcp.migration_connection', 'mcp_ctl');
    DB::purge('mcp_ctl');
    $this->artisan('migrate', ['--database' => 'mcp_ctl'])->run();
    $account = McpServiceAccount::create(['name' => 'diag']);

    config()->set('auth.providers.mcp_service', ['driver' => 'eloquent', 'model' => McpServiceAccount::class]);
    config()->set('auth.guards.mcp_web', ['driver' => 'session', 'provider' => 'mcp_service']);
    config()->set('passport.guard', 'mcp_web');
    config()->set('mcp.http.enabled', true);
    config()->set('mcp.oauth.account', 'diag');
    config()->set('mcp.oauth.operator_check', 'test.operator-check');
    app()->instance('test.operator-check', new class($allowed) implements McpOperatorCheck
    {
        public function __construct(private bool $allowed) {}

        public function authorize(Request $request): bool
        {
            return $this->allowed;
        }

        public function serviceAccountId(): ?int
        {
            return null;
        }
    });
    // Through the kernel, as an app's bootstrap/app.php does: it owns the groups and would
    // overwrite one changed on the router.
    app(HttpKernel::class)->appendMiddlewareToGroup('web', EnsureMcpOperator::class);
    bootAuthorizeRoute(passportTestKey());

    // Without `prompt`: the gate is what has to force the screen.
    $response = $this->get(str_replace('&prompt=consent', '', authorizeUrlFor(MCP_CALLBACK)));

    if (! $allowed) {
        $response->assertForbidden();
        expect(Auth::guard('mcp_web')->check())->toBeFalse();

        return;
    }

    $response->assertOk()->assertViewIs('mcp::oauth-consent')->assertSee(MCP_CALLBACK);
    expect($response->viewData('user')->is($account))->toBeTrue();
    expect($response->viewData('request')->query('prompt'))->toBe('consent');
})->with(['operator refused' => false, 'operator allowed' => true]);

it('answers 500 to a guest without a login route: a deployment requirement, not desired behaviour', function () {
    // Characterises a known limitation: Passport sends the guest to log in before any view
    // is chosen, and Laravel has nowhere to send them.
    bootAuthorizeRoute(passportTestKey());

    $response = $this->get(authorizeUrlFor(MCP_CALLBACK));

    $response->assertStatus(500);
    expect($response->exception)->toBeInstanceOf(RouteNotFoundException::class);
});

it('answers 500 without Passport keys: a deployment requirement, not desired behaviour', function () {
    // Characterises a known limitation: Passport builds its OAuth server, key included,
    // before it looks at the request. Deploying the keys is what prevents this.
    bootAuthorizeRoute(null);
    expect(file_exists(Passport::keyPath('oauth-private.key')))->toBeFalse();

    $response = $this->get('/oauth/authorize');

    $response->assertStatus(500);
    expect($response->exception)->toBeInstanceOf(LogicException::class);
    expect($response->exception->getMessage())->toContain('Invalid key supplied');
});

it('leaves Passport token lifetimes alone while channel B is off', function () {
    expect(config('mcp.http.enabled'))->toBeFalse();

    (new McpServiceProvider(app()))->boot();

    expect(Passport::$tokensExpireIn)->toBeNull();
    expect(Passport::$refreshTokensExpireIn)->toBeNull();
});

it('shortens Passport token lifetimes once channel B is on', function () {
    config()->set('mcp.http.enabled', true);

    (new McpServiceProvider(app()))->boot();

    expect(Passport::$tokensExpireIn)->not->toBeNull();
    expect(Passport::$refreshTokensExpireIn)->not->toBeNull();
});

it('turns the device flow on for the literal true only', function (?string $value, bool $expected) {
    expect(deviceGrantConfigFor($value))->toBe($expected);
})->with([
    'true' => ['true', true],
    '(true)' => ['(true)', true],
    'not set' => [null, false],
    'empty' => ['', false],
    'false' => ['false', false],
    'off' => ['off', false],
    'no' => ['no', false],
    'zero' => ['0', false],
    'one' => ['1', false],
    'typo' => ['ture', false],
]);

it('keeps the device flow off for a truthy value that is not true', function (mixed $value) {
    // A published config/mcp.php may still carry a cast-less env() and hand over a string.
    config()->set('mcp.oauth.device_grant_enabled', $value);

    replayProviderBoot();

    expect(passportRouteNames('passport.device'))->toBe([]);
})->with(['off', '1', 1]);

it('lets an authorization view bound in the app boot() win', function () {
    // App providers boot after package providers, so the later bind is the app's.
    (new McpServiceProvider(app()))->boot();
    app()->register(new class(app()) extends ServiceProvider
    {
        public function boot(): void
        {
            Passport::authorizationView(fn (array $parameters) => response('BOUND BY THE APP'));
        }
    });

    $response = authorizationResponseFor(['redirect_uri' => MCP_CALLBACK]);

    expect($response->getContent())->toBe('BOUND BY THE APP');
});

it('refuses a connector from an app own view written as the README shows', function () {
    // Channel B is on, because the package's own view would then answer 200: the 403 can only
    // come from the app's callback.
    config()->set('mcp.http.enabled', true);
    bootAuthorizeRoute(passportTestKey());
    migratePassportTables(); // so that an approval would succeed: without tables it fails either way
    bindAuthorizationViewFromReadme();
    $this->actingAs(new GenericUser(['id' => 1]));

    // Asserted before the POST: Passport 13 clears both keys there on its own.
    $this->get(authorizeUrlFor(MCP_CALLBACK))
        ->assertForbidden()
        ->assertSessionMissing('authRequest')
        ->assertSessionMissing('authToken');

    expect($this->post('/oauth/authorize')->headers->get('Location'))->toBeNull();
    expect(DB::table('oauth_auth_codes')->count())->toBe(0);
});

it('lets any other client through an app own view written as the README shows', function () {
    bootAuthorizeRoute(passportTestKey());
    bindAuthorizationViewFromReadme();

    $this->actingAs(new GenericUser(['id' => 1]))
        ->get(authorizeUrlFor('https://app.example.com/callback'))
        ->assertOk()
        ->assertSee('APP OWN VIEW');
});

it('keeps the device flow when the app opts back in', function () {
    config()->set('mcp.oauth.device_grant_enabled', true);

    replayProviderBoot();

    expect(passportRouteNames('passport.device'))->not->toBeEmpty();
})->skip(fn (): bool => ! passportHasDeviceGrant(), 'Passport 12 has no device grant');

it('keeps the device flow when the app manages Passport itself', function () {
    config()->set('mcp.oauth.manage_passport', false);

    replayProviderBoot();

    expect(passportRouteNames('passport.device'))->not->toBeEmpty();
})->skip(fn (): bool => ! passportHasDeviceGrant(), 'Passport 12 has no device grant');
