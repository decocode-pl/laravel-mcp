<?php

declare(strict_types=1);

use Decocode\LaravelMcp\PublicServer\Http\EnsurePublicServerEnabled;
use Decocode\LaravelMcp\PublicServer\Http\LimitPublicCalls;
use Decocode\LaravelMcp\PublicServer\Http\RecordPublicCall;
use Decocode\LaravelMcp\PublicServer\Http\RefuseUnsafeRequests;
use Decocode\LaravelMcp\PublicServer\PublicMcp;
use Decocode\LaravelMcp\PublicServer\PublicMcpServer;
use Decocode\LaravelMcp\PublicServer\PublicServerMisconfigured;
use Decocode\LaravelMcp\Tests\Fixtures\ScriptedTool;
use Decocode\LaravelMcp\Tests\Fixtures\SecondShopServer;
use Decocode\LaravelMcp\Tests\InteractsWithPublicServer;
use Decocode\LaravelMcp\Tests\TestCase;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Routing\Middleware\SubstituteBindings;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Route;
use Laravel\Mcp\Server\Middleware\ValidateMcpHeaders;

uses(InteractsWithPublicServer::class);

beforeEach(function () {
    $this->setUpShop();
    $this->freezeSecond();
});

afterEach(fn () => TrustProxies::flushState());

/** @param array<string, mixed> $limits */
function limits(array $limits): void
{
    foreach ($limits as $name => $value) {
        config()->set("mcp.public.limits.{$name}", $value);
    }
}

/** How many of $tries calls from an address get through. */
function passing(string $ip, int $tries): int
{
    return collect(range(1, $tries))
        ->filter(fn (): bool => test()->withServerVariables(['REMOTE_ADDR' => $ip])->search()->status() === 200)
        ->count();
}

it('ships the limits of the contract', function () {
    expect(config('mcp.public.limits'))->toBe(['per_address' => 60, 'per_range' => 1200, 'total' => 3000, 'ranges' => []]);
    expect(passing('192.0.2.1', 61))->toBe(60);
});

it('lets one address make exactly its number of calls a minute', function () {
    limits(['per_address' => 3]);

    expect(passing('192.0.2.1', 5))->toBe(3)
        ->and(ScriptedTool::$runs)->toBe(3)
        ->and(passing('192.0.2.2', 5))->toBe(3);

    $this->travel(59)->seconds();
    expect(passing('192.0.2.1', 1))->toBe(0);
    $this->travel(2)->seconds();
    expect(passing('192.0.2.1', 5))->toBe(3);
});

it('counts an IPv6 subscriber, not each of their addresses', function () {
    limits(['per_address' => 2]);

    expect(passing('2001:db8:1:1::1', 1))->toBe(1)
        ->and(passing('2001:db8:1:1:ffff:ffff:ffff:ffff', 1))->toBe(1)
        ->and(passing('2001:db8:1:1::2', 1))->toBe(0)
        ->and(passing('2001:db8:1:2::1', 3))->toBe(2);
});

it('counts an IPv4 address written as IPv6 with the plain one, and only with it', function () {
    limits(['per_address' => 2]);

    expect(passing('192.0.2.1', 1))->toBe(1)
        ->and(passing('::ffff:192.0.2.1', 3))->toBe(1)
        ->and(passing('::ffff:192.0.2.2', 3))->toBe(2);
});

it('gives a group of ranges one counter of its own', function () {
    limits(['per_address' => 1, 'per_range' => 4, 'ranges' => [
        'vendor' => ['198.51.100.0/24', '2001:db8:a::/48'],
        'overlap' => ['198.51.100.7', '203.0.113.0/24'],
    ]]);

    // Four addresses of the group together; none is held to the limit of one address.
    expect(passing('198.51.100.1', 2))->toBe(2)
        ->and(passing('198.51.100.7', 1))->toBe(1)          // in both groups: counted by the first
        ->and(passing('2001:db8:a:5::1', 2))->toBe(1)
        ->and(passing('::ffff:198.51.100.9', 1))->toBe(0)
        ->and(passing('203.0.113.1', 5))->toBe(4)           // the second group is untouched
        ->and(passing('192.0.2.1', 2))->toBe(1);
});

it('does not charge the whole server for calls refused to one caller', function (string $caller, array $limits) {
    limits([...$limits, 'total' => 5]);

    expect(passing($caller, 50))->toBe(2)
        ->and(passing('192.0.2.2', 2))->toBe(2)
        ->and(passing('192.0.2.3', 2))->toBe(1);
})->with([
    'an address' => ['192.0.2.1', ['per_address' => 2]],
    'a group' => ['198.51.100.1', ['per_address' => 2, 'per_range' => 2, 'ranges' => ['vendor' => ['198.51.100.0/24']]]],
]);

it('counts two servers separately', function () {
    PublicMcp::web('/mcp/second', SecondShopServer::class);
    limits(['per_address' => 2, 'total' => 2]);

    expect(passing('192.0.2.1', 3))->toBe(2);
    foreach ([200, 200, 429] as $status) {
        $this->mcp('/mcp/second', TestCase::MODERN, 'tools/list')->assertStatus($status);
    }
});

it('counts the last second in the singular', function () {
    limits(['per_address' => 1]);
    $this->search()->assertOk();
    $this->travel(59)->seconds();

    $this->search()->assertStatus(429)->assertJsonPath('error.message', 'Too many requests. Try again in 1 second.');
});

it('answers over the limit with 429, when to come back and a JSON-RPC error', function (string $version, array $limits) {
    limits($limits);
    $this->search($version)->assertOk();
    $this->travel(20)->seconds();

    $this->search($version)
        ->assertStatus(429)
        ->assertHeader('Retry-After', '40')
        ->assertExactJson(['jsonrpc' => '2.0', 'id' => 1, 'error' => [
            'code' => -32000, 'message' => 'Too many requests. Try again in 40 seconds.',
        ]]);

    expect(ScriptedTool::$runs)->toBe(1)->and($this->reported)->toBe([]);
})->with([TestCase::MODERN, ...TestCase::LEGACY])->with([
    'address' => [['per_address' => 1]],
    'whole server' => [['total' => 1]],
]);

it('counts requests of any kind, malformed ones too', function () {
    limits(['per_address' => 4]);

    $this->call('POST', '/mcp/shop', content: '{broken')->assertStatus(400);
    $this->call('POST', '/mcp/shop', content: '[1]')->assertStatus(400);
    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/list', headers: ['Mcp-Method' => 'other'])->assertStatus(400);
    $this->get('/mcp/shop')->assertStatus(405);
    $this->search()->assertStatus(429);
    $this->call('POST', '/mcp/shop', content: '{broken')->assertStatus(429)->assertJsonPath('id', null);
});

it('counts nothing while switched off', function () {
    limits(['per_address' => 1]);
    config()->set('mcp.public.enabled', false);
    $this->search()->assertNotFound();
    config()->set('mcp.public.enabled', true);
    $this->search()->assertOk();
});

it('is not fooled by a forged X-Forwarded-For', function () {
    limits(['per_address' => 2]);
    TrustProxies::at(['10.0.0.1']);
    app(Illuminate\Contracts\Http\Kernel::class)->prependMiddleware(TrustProxies::class);

    $from = fn (string $peer, string $forwarded): int => $this
        ->withServerVariables(['REMOTE_ADDR' => $peer])
        ->search(headers: ['X-Forwarded-For' => $forwarded])->status();

    // Straight to the server: the header is ignored.
    expect([$from('192.0.2.1', '1.1.1.1'), $from('192.0.2.1', '2.2.2.2'), $from('192.0.2.1', '3.3.3.3')])->toBe([200, 200, 429]);
    // Through the trusted proxy: the address it saw, whatever stands before it.
    expect([$from('10.0.0.1', '4.4.4.4, 192.0.2.9'), $from('10.0.0.1', '5.5.5.5, 192.0.2.9'), $from('10.0.0.1', '6.6.6.6, 192.0.2.9')])
        ->toBe([200, 200, 429]);
});

it('takes the default for a limit that is not a whole number above 0, and says so once a minute', function (mixed $value) {
    limits(['per_address' => $value]);

    expect(passing('192.0.2.1', 61))->toBe(60);
    expect($this->reported)->toHaveCount(1)
        ->and($this->reported[0])->toBeInstanceOf(PublicServerMisconfigured::class)
        ->and($this->reported[0]->getMessage())->toContain('mcp.public.limits.per_address', '60');

    $this->travel(61)->seconds();
    passing('192.0.2.1', 2);
    expect($this->reported)->toHaveCount(2);
})->with([0, -5, null, '', '0', 'many', '60.5', '1e3', ' 5', "5\n", true, 2.5, [[5]], '99999999999999999999']);

it('takes a limit written as text in .env', function () {
    limits(['per_address' => '3']);

    expect(passing('192.0.2.1', 5))->toBe(3)->and($this->reported)->toBe([]);
});

it('takes the default of the other two limits as well', function () {
    limits(['total' => 'x', 'per_range' => 0, 'ranges' => ['vendor' => ['198.51.100.0/24']]]);

    expect(passing('198.51.100.1', 3))->toBe(3);
    expect(collect($this->reported)->map->getMessage()->implode(' '))->toContain('limits.total', '3000', 'limits.per_range', '1200');
});

it('skips a wrong range, keeps the others and says so', function (mixed $wrong) {
    limits(['per_address' => 1, 'ranges' => ['vendor' => [$wrong, '198.51.100.0/24']]]);

    expect(passing('198.51.100.1', 3))->toBe(3)
        ->and(passing('192.0.2.1', 3))->toBe(1)
        ->and($this->reported)->toHaveCount(1)
        ->and($this->reported[0]->getMessage())->toContain('limits.ranges.vendor');
})->with(['nonsense', '', '192.0.2.0/33', '192.0.2.0/', '192.0.2.0/-1', '192.0.2.0/x', '2001:db8::/129', '192.0.2/24', 5, null, [['192.0.2.0/24']]]);

it('works on without ranges that are not a list of groups', function (mixed $ranges, int $reports) {
    limits(['per_address' => 1, 'ranges' => $ranges]);

    expect(passing('192.0.2.1', 2))->toBe(1)->and($this->reported)->toHaveCount($reports);
})->with(['text' => ['192.0.2.0/24', 1], 'null' => [null, 0], 'an empty group' => [['vendor' => []], 0]]);

it('counts requests without an address together', function (?string $ip) {
    limits(['per_address' => 2]);
    $this->withServerVariables(['REMOTE_ADDR' => $ip]);

    expect([$this->search()->status(), $this->search()->status(), $this->search()->status()])->toBe([200, 200, 429]);
})->with([null, '']);

it('runs no tool when requests cannot be counted', function (Closure $increment) {
    config()->set('app.debug', true);

    // The failure is put into the store, so the real limiter and our handling of it run.
    $store = new class($increment) extends ArrayStore
    {
        public function __construct(private Closure $onIncrement)
        {
            parent::__construct();
        }

        public function increment($key, $value = 1)
        {
            return ($this->onIncrement)();
        }
    };
    Cache::extend('failing', fn () => Cache::repository($store));
    config()->set('cache.stores.failing', ['driver' => 'failing']);
    config()->set('cache.default', 'failing');
    app()->forgetInstance(RateLimiter::class);
    Illuminate\Support\Facades\RateLimiter::clearResolvedInstances();

    $this->search()
        ->assertStatus(500)
        ->assertExactJson(['jsonrpc' => '2.0', 'id' => 1, 'error' => ['code' => -32603, 'message' => PublicMcpServer::FAILURE]]);

    expect(ScriptedTool::$runs)->toBe(0)->and($this->reported)->toHaveCount(1);
})->with([
    'an exception' => [fn () => throw new RuntimeException('Connection to cache.internal lost')],
    'a silent failure' => [fn (): bool => false],
]);

it('stands on the executed stack as: switch, journal, limits, the library', function () {
    // An application may order middleware by a priority list; ours must keep its place in it.
    app('router')->middlewarePriority = [ValidateMcpHeaders::class, SubstituteBindings::class];

    foreach (['POST', 'GET', 'DELETE'] as $method) {
        $route = collect(Route::getRoutes()->get($method))->first(fn ($route): bool => $route->uri() === 'mcp/shop');
        $stack = array_map(fn (string $name): string => explode(':', $name)[0], app('router')->gatherRouteMiddleware($route));

        expect(array_slice($stack, 0, 4))->toBe([
            EnsurePublicServerEnabled::class, RecordPublicCall::class, LimitPublicCalls::class, RefuseUnsafeRequests::class,
        ]);
    }

    expect($stack)->not->toContain('web');
});
