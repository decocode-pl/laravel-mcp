<?php

declare(strict_types=1);

use Decocode\LaravelMcp\PublicServer\PublicCall;
use Decocode\LaravelMcp\PublicServer\PublicMcp;
use Decocode\LaravelMcp\Tests\Fixtures\ScriptedRecogniser;
use Decocode\LaravelMcp\Tests\Fixtures\ScriptedTool;
use Decocode\LaravelMcp\Tests\Fixtures\SecondShopServer;
use Decocode\LaravelMcp\Tests\Fixtures\ShopServer;
use Decocode\LaravelMcp\Tests\InteractsWithPublicServer;
use Decocode\LaravelMcp\Tests\TestCase;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\Request as HttpRequest;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Laravel\Mcp\Request;
use Laravel\Mcp\Response;

uses(InteractsWithPublicServer::class);

beforeEach(fn () => $this->setUpShop());

dataset('protocols', [TestCase::MODERN, ...TestCase::LEGACY]);

/** @return array<string, mixed> one journal entry without what differs per run */
function entry(int $index = 0): array
{
    $row = (array) test()->journal()[$index];
    unset($row['id'], $row['created_at'], $row['duration_ms']);

    return $row;
}

it('writes a call down', function (string $version) {
    $this->freezeSecond();
    ScriptedTool::$handle = function (Request $request, PublicCall $call): Response {
        usleep(15_000);
        $call->countResults(12);

        return Response::text('12 products');
    };

    $this->search($version)->assertOk();

    expect($this->journal())->toHaveCount(1)
        ->and(entry())->toBe([
            'server' => 'shop-server', 'method' => 'tools/call', 'tool' => 'search_products',
            'assistant' => null, 'client' => null, 'outcome' => 'ok', 'results' => 12,
        ])
        ->and($this->journal()[0]->created_at)->toBe(now()->toDateTimeString())
        ->and($this->journal()[0]->duration_ms)->toBeGreaterThanOrEqual(15)->toBeLessThan(5000);
})->with('protocols');

it('writes down how a call ended', function (string $version, Closure $handle, string $outcome) {
    ScriptedTool::$handle = $handle;
    $this->search($version);

    expect($this->journal())->toHaveCount(1)
        ->and(entry())->toMatchArray(['tool' => 'search_products', 'outcome' => $outcome, 'results' => null]);
})->with('protocols')->with([
    'ok' => [fn () => Response::text('x'), 'ok'],
    'error of the tool' => [fn () => Response::error('No such category.'), 'tool_error'],
    'wrong arguments' => [fn (Request $request) => $request->validate(['phrase' => 'required']), 'tool_error'],
    'exception' => [fn () => throw new RuntimeException('x'), 'exception'],
    'an answer JSON cannot hold' => [fn () => Response::text("\xFF"), 'exception'],
]);

it('writes down how a streamed call ended, and how long it took', function (string $version, Closure $handle, string $outcome) {
    ScriptedTool::$handle = $handle;
    $this->searchStream($version);

    expect($this->journal())->toHaveCount(1)
        ->and(entry())->toMatchArray(['tool' => 'search_products', 'outcome' => $outcome])
        ->and($this->journal()[0]->duration_ms)->toBeGreaterThanOrEqual(15);
})->with('protocols')->with([
    'ok' => [function (): Generator {
        usleep(15_000);
        yield Response::text('x');
    }, 'ok'],
    'exception' => [function (): Generator {
        usleep(15_000);
        yield Response::notification('notifications/message');
        throw new RuntimeException('x');
    }, 'exception'],
]);

it('writes down initialize, where older clients name themselves', function (string $version) {
    $this->mcpConnect('/mcp/shop', $version, ['name' => 'claude-code', 'version' => '2.1']);

    expect(entry())->toBe([
        'server' => 'shop-server', 'method' => 'initialize', 'tool' => null,
        'assistant' => null, 'client' => 'claude-code', 'outcome' => 'ok', 'results' => null,
    ]);
})->with(TestCase::LEGACY);

it('reads the name of a current client from every request', function () {
    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/call', ['name' => 'search_products'], clientInfo: ['name' => 'claude-code']);

    expect(entry())->toMatchArray(['method' => 'tools/call', 'client' => 'claude-code']);
});

it('writes down nothing else', function (string $version) {
    $this->mcp('/mcp/shop', $version, 'tools/list');
    $this->mcp('/mcp/shop', $version, 'no/such');
    $this->mcp('/mcp/shop', TestCase::MODERN, 'server/discover');
    $this->get('/mcp/shop');
    $this->call('POST', '/mcp/shop', content: '{broken');
    config()->set('mcp.public.enabled', false);
    $this->search($version);

    expect($this->journal())->toBeEmpty();
})->with('protocols');

it('writes down a refusal with the tool it was for', function (string $version, string $method, array $params, array $expected) {
    config()->set('mcp.public.limits.per_address', 1);
    $this->mcp('/mcp/shop', $version, 'tools/list')->assertOk();

    $this->mcp('/mcp/shop', $version, $method, $params)->assertStatus(429);

    expect($this->journal())->toHaveCount(1)->and(entry())->toMatchArray(['outcome' => 'limit', ...$expected]);
})->with('protocols')->with([
    'a tool' => ['tools/call', ['name' => 'search_products'], ['method' => 'tools/call', 'tool' => 'search_products']],
    'a made-up tool' => ['tools/call', ['name' => 'anna'], ['method' => 'tools/call', 'tool' => null]],
    'a list' => ['tools/list', [], ['method' => 'tools/list', 'tool' => null]],
    'a made-up method' => ['anna/nowak', [], ['method' => null, 'tool' => null]],
]);

it('writes down a call that never reached the tool', function () {
    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/call', ['name' => 'anna.nowak']);                                    // no such tool
    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/call', ['name' => 'search_products', 'arguments' => [1]]);          // wrong shape
    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/call', ['name' => 'search_products'], ['Mcp-Method' => 'other']);   // refused by the library

    expect([entry(0), entry(1), entry(2)])->each->toMatchArray(['method' => 'tools/call', 'outcome' => 'tool_error'])
        ->and([entry(0)['tool'], entry(1)['tool'], entry(2)['tool']])->toBe([null, 'search_products', 'search_products']);
});

it('names the server that was called', function () {
    PublicMcp::web('/mcp/second', SecondShopServer::class);
    $this->mcp('/mcp/second', TestCase::MODERN, 'tools/call', ['name' => 'search_products']);

    expect(entry()['server'])->toBe('second-shop-server');
});

// ------------------------------------------------------------------------------------- assistant

it('lets the project recognise the assistant, for the journal and for the tool', function (string $version, string $method) {
    config()->set('mcp.public.assistant', ScriptedRecogniser::class);
    $given = null;
    ScriptedRecogniser::$recognise = function (HttpRequest $request, ?array $clientInfo) use (&$given): string {
        $given = [$request->userAgent(), $clientInfo['name'] ?? null];

        return 'shop-bot';
    };
    $seen = null;
    ScriptedTool::$handle = function (Request $request, PublicCall $call) use (&$seen): Response {
        $seen = $call->assistant;

        return Response::text('x');
    };

    $this->mcp('/mcp/shop', $version, $method, $method === 'tools/call' ? ['name' => 'search_products'] : [],
        ['User-Agent' => 'Shop-Bot/1.0'], ['name' => 'claude-code']);

    // An older client names itself in `initialize` only.
    $named = $version === TestCase::MODERN || $method === 'initialize';
    expect($given)->toBe(['Shop-Bot/1.0', $named ? 'claude-code' : null])
        ->and($seen)->toBe($method === 'tools/call' ? 'shop-bot' : null)
        ->and(entry()['assistant'])->toBe('shop-bot');
})->with([
    [TestCase::MODERN, 'tools/call'],
    ...array_map(fn (string $version): array => [$version, 'tools/call'], TestCase::LEGACY),
    ...array_map(fn (string $version): array => [$version, 'initialize'], TestCase::LEGACY),
]);

it('keeps the name of the program only for an assistant nobody recognised', function (?string $assistant, ?string $client) {
    config()->set('mcp.public.assistant', ScriptedRecogniser::class);
    ScriptedRecogniser::$recognise = fn (): ?string => $assistant;

    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/call', ['name' => 'search_products'], clientInfo: ['name' => 'claude-code']);

    expect(entry())->toMatchArray(['assistant' => $assistant, 'client' => $client]);
})->with([['claude', null], [null, 'claude-code']]);

it('takes only a short code for an assistant', function (?string $given, ?string $kept) {
    config()->set('mcp.public.assistant', ScriptedRecogniser::class);
    ScriptedRecogniser::$recognise = fn (): ?string => $given;
    $this->search();

    expect(entry()['assistant'])->toBe($kept);
})->with([
    ['a', 'a'], [str_repeat('a', 32), str_repeat('a', 32)], ['gpt-5', 'gpt-5'],
    [null, null], ['', null], [str_repeat('a', 33), null], ['Claude', null], ['a b', null], ["claude\n", null], ['anna@example.com', null],
]);

it('answers as usual when the assistant cannot be recognised', function (string $class) {
    config()->set('mcp.public.assistant', $class);
    ScriptedRecogniser::$recognise = fn () => throw new RuntimeException('list of assistants unavailable');

    $this->search()->assertOk()->assertJsonPath('result.isError', false);
    $this->search()->assertOk();

    expect(entry())->toMatchArray(['assistant' => null, 'outcome' => 'ok'])->and($this->reported)->toHaveCount(1);
})->with(['it throws' => ScriptedRecogniser::class, 'it is something else' => stdClass::class, 'no such class' => 'No\\Such\\Recogniser']);

it('gives a tool an empty call outside a public route', function () {
    $seen = null;
    ScriptedTool::$handle = function (Request $request, PublicCall $call) use (&$seen): Response {
        $call->countResults(3);
        $seen = [$call->assistant, $call->requestId];

        return Response::text('x');
    };

    ShopServer::tool(ScriptedTool::class)->assertOk();
    expect($seen)->toBe([null, null])->and($this->journal())->toBeEmpty();
});

// --------------------------------------------------------------------------------------- privacy

it('keeps nothing of the caller in any column', function (string $version, string $marker) {
    config()->set('mcp.public.limits.per_address', 4);
    $everywhere = [
        'phrase' => $marker, 'nested' => ['deep' => [$marker]],
    ];
    $headers = ['User-Agent' => "Agent {$marker}", 'X-Forwarded-For' => '198.51.100.77', 'Referer' => "https://example.com/{$marker}"];
    $clientInfo = ['name' => $marker, 'version' => $marker, 'title' => $marker, 'websiteUrl' => $marker];
    $this->withServerVariables(['REMOTE_ADDR' => '198.51.100.77']);

    ScriptedTool::$handle = fn (Request $request): Response => Response::error('No '.$request->get('phrase'));

    // Reached the tool, no such tool, connecting, broken shape — then the same again, refused by the limit.
    foreach ([1, 2] as $ignored) {
        $this->mcp('/mcp/shop', $version, 'tools/call', ['name' => 'search_products', 'arguments' => $everywhere], $headers, $clientInfo);
        $this->mcp('/mcp/shop', $version, 'tools/call', ['name' => $marker, 'arguments' => $everywhere], [...$headers, 'Mcp-Name' => 'x'], $clientInfo);
        $this->mcp('/mcp/shop', $version, 'initialize', [], $headers, $clientInfo);
        $this->mcp('/mcp/shop', $version, 'tools/call', ['name' => 'search_products', 'arguments' => [$marker]], $headers, $clientInfo);
        $this->mcp('/mcp/shop', $version, $marker, $everywhere, [...$headers, 'Mcp-Method' => 'x'], $clientInfo);
    }

    $rows = $this->journal();
    expect($rows->count())->toBeGreaterThanOrEqual(8)
        ->and($rows->pluck('outcome')->unique()->values()->all())->toContain('limit', 'tool_error');

    $written = json_encode($rows, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    foreach ([$marker, '198.51.100.77', 'Agent', 'example.com'] as $trace) {
        expect($written)->not->toContain($trace);
    }
    // Nor its digits, whatever stood between them.
    $digits = preg_replace('/\D/', '', $marker);
    if (strlen($digits) > 2) {
        expect(preg_replace('/\D/', '', $rows->map(fn (stdClass $row): string => "{$row->method}{$row->tool}{$row->client}{$row->assistant}")->implode('')))
            ->toBe('');
    }
})->with([TestCase::MODERN, '2025-06-18'])->with([
    'e-mail' => 'anna.nowak@example.org',
    'phone' => '+48600700800',
    'phone with spaces' => '600 700 800',
    'IPv4' => '203.0.113.45',
    'IPv6' => '2001:db8::ff00:42:8329',
    'IPv6 of letters' => 'fe80::abcd:ef',
    'control characters' => "an\u{1}na\u{7}\u{202E}",
]);

// -------------------------------------------------------------------------------------- failures

it('does not change the answer when it cannot be written, and says so once a minute', function (string $version, Closure $break) {
    $break();

    $this->search($version)->assertOk()->assertJsonPath('result.content.0.text', '2 products');
    $this->search($version)->assertOk();
    expect($this->reported)->toHaveCount(1);

    $this->travel(61)->seconds();
    $this->search($version)->assertOk();
    expect($this->reported)->toHaveCount(2);
})->with('protocols')->with([
    'no table' => [fn () => Schema::connection('shop')->drop('mcp_public_calls')],
    'no connection' => [fn () => config()->set('mcp.public.journal.connection', 'elsewhere')],
]);

it('is written after the answer', function () {
    $kernel = app(Kernel::class);
    $request = HttpRequest::create('/mcp/shop', 'POST', content: json_encode([
        'jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/call', 'params' => ['name' => 'search_products'],
    ]));

    $response = $kernel->handle($request);
    expect($response->getStatusCode())->toBe(200)->and($this->journal())->toBeEmpty();

    $kernel->terminate($request, $response);
    expect($this->journal())->toHaveCount(1);
});

it('writes on the connection and in the table of the configuration', function () {
    config()->set('database.connections.stats', ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
    config()->set('mcp.public.journal', [...config('mcp.public.journal'), 'connection' => 'stats', 'table' => 'assistant_calls']);
    $migration = require glob(__DIR__.'/../../../database/public-migrations/*.php')[0];
    $migration->up();

    $this->search()->assertOk();

    expect(DB::connection('stats')->table('assistant_calls')->count())->toBe(1)->and($this->journal())->toBeEmpty();

    $migration->down();
    expect(Schema::connection('stats')->hasTable('assistant_calls'))->toBeFalse();
});

it('does not turn a flood of refusals into a flood of writes', function (mixed $configured, int $written) {
    config()->set('mcp.public.limits.per_address', 1);
    config()->set('mcp.public.journal.refusals_per_minute', $configured);
    PublicMcp::web('/mcp/second', SecondShopServer::class);
    $this->freezeSecond();

    $refusals = fn (): int => $this->journal()->where('outcome', 'limit')->where('server', 'shop-server')->count();
    foreach (range(1, 8) as $ignored) {
        $this->search();
    }
    expect($refusals())->toBe($written);

    // Another server has a count of its own, and so does the next minute.
    $this->mcp('/mcp/second', TestCase::MODERN, 'tools/list');
    $this->mcp('/mcp/second', TestCase::MODERN, 'tools/list')->assertStatus(429);
    expect($this->journal()->where('server', 'second-shop-server'))->toHaveCount(1);

    $this->travel(61)->seconds();
    $this->search()->assertOk();
    $this->search()->assertStatus(429);
    expect($refusals())->toBe($written + 1);
})->with(['three' => [3, 3], 'one' => [1, 1], 'wrong: the default' => [0, 7]]);

it('ships the contract values', function () {
    expect(config('mcp.public.journal'))->toBe([
        'connection' => null, 'table' => 'mcp_public_calls', 'refusals_per_minute' => 300, 'keep_days' => 90,
    ]);
});
