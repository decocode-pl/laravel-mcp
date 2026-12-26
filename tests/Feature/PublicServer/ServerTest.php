<?php

declare(strict_types=1);

use Decocode\LaravelMcp\PublicServer\Failure;
use Decocode\LaravelMcp\PublicServer\PublicMcpServer;
use Decocode\LaravelMcp\PublicServer\PublicServerMisconfigured;
use Decocode\LaravelMcp\Tests\Fixtures\ScriptedTool;
use Decocode\LaravelMcp\Tests\Fixtures\ShopServer;
use Decocode\LaravelMcp\Tests\Fixtures\UndescribedTool;
use Decocode\LaravelMcp\Tests\InteractsWithPublicServer;
use Decocode\LaravelMcp\Tests\TestCase;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Support\Testing\Fakes\ExceptionHandlerFake;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Database\Eloquent\ModelNotFoundException;
use Illuminate\Database\RecordNotFoundException;
use Illuminate\Foundation\Exceptions\Handler;
use Illuminate\Http\Request as HttpRequest;
use Illuminate\Support\Facades\Route;
use Illuminate\Validation\ValidationException;
use Laravel\Mcp\Exceptions\JsonRpcException;
use Laravel\Mcp\Request;
use Laravel\Mcp\Response;
use Laravel\Mcp\Server\Attributes\Title;
use Laravel\Mcp\Server\Methods\CallTool;
use Laravel\Mcp\Server\Tools\Annotations\IsDestructive;
use Laravel\Mcp\Server\Tools\Annotations\IsReadOnly;
use Symfony\Component\HttpKernel\Exception\HttpException;

uses(InteractsWithPublicServer::class);

beforeEach(fn () => $this->setUpShop());

dataset('protocols', [TestCase::MODERN, ...TestCase::LEGACY]);

/** In every exception a test throws; it must never be seen outside. */
const MARKER = 'SQLSTATE secret-marker /var/www';

const GENERAL_ERROR = ['code' => -32603, 'message' => PublicMcpServer::FAILURE];

/** Named classes, so that a title made from the class name is told from a given one. */
#[IsReadOnly]
class TitledByProperty extends UndescribedTool
{
    protected string $title = 'Titled By Property';
}

#[IsDestructive]
class TitledByMethod extends UndescribedTool
{
    public function title(): string
    {
        return 'Titled By Method';
    }
}

#[Title('Titled By Attribute')]
#[IsReadOnly(false)]
class TitledByAttribute extends UndescribedTool {}

#[IsReadOnly]
class WithoutTitle extends UndescribedTool {}

#[Title('Without hint')]
class WithoutHint extends UndescribedTool {}

class IsUnavailable
{
    public function handle(): never
    {
        abort(503, MARKER, ['Retry-After' => '120']);
    }
}

class RefusesEveryone
{
    public function handle(): never
    {
        abort(403, 'Not from here.');
    }
}

it('serves plain tools of the library to a client of protocol', function (string $version) {
    $connected = $this->mcpConnect('/mcp/shop', $version)->assertOk()->json('result');
    expect($connected['protocolVersion'] ?? $connected['supportedVersions'][0])->toBe($version)
        ->and($connected['instructions'])->toBe('Finds products of the example shop.')
        ->and($connected['capabilities'])->toBe(['tools' => ['listChanged' => false]]);

    $this->mcp('/mcp/shop', $version, 'tools/list')->assertOk()
        ->assertJsonPath('result.tools.0.name', 'search_products')
        ->assertJsonPath('result.tools.0.title', 'Search products')
        ->assertJsonPath('result.tools.0.annotations.readOnlyHint', true);

    ScriptedTool::$handle = fn (Request $request): Response => Response::text('found '.$request->get('phrase'));
    $this->search($version, ['phrase' => 'lamp'])->assertOk()
        ->assertJsonPath('result.content.0.text', 'found lamp')
        ->assertJsonPath('result.isError', false);

    ScriptedTool::$handle = fn (): Response => Response::error('No such category.');
    $this->search($version)->assertOk()
        ->assertJsonPath('result.content.0.text', 'No such category.')
        ->assertJsonPath('result.isError', true);

    expect($this->reported)->toBe([]);
})->with('protocols');

// ---------------------------------------------------------------------------------- descriptions

it('takes a title from a property, a method or an attribute, also one equal to the class name', function (string $tool) {
    ShopServer::$boot = function () use ($tool): void {
        $this->tools = [$tool];
    };

    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/list')->assertOk();
    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/call', ['name' => 'undescribed'])->assertOk();
    expect($this->reported)->toBe([]);
})->with([TitledByProperty::class, TitledByMethod::class, TitledByAttribute::class]);

it('tells the programmer in tests what a tool lacks', function (string $tool, array $says, array $silent) {
    ShopServer::$boot = function () use ($tool): void {
        $this->tools = [ScriptedTool::class, $tool];
    };
    $this->withoutExceptionHandling();

    $list = fn () => $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/list');
    $call = fn () => $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/call', ['name' => 'undescribed']);
    // How a project tests its tools without HTTP.
    $direct = fn () => ShopServer::tool($tool);

    foreach ([$list, $call, $direct] as $attempt) {
        try {
            $attempt();
            $message = 'no exception';
        } catch (PublicServerMisconfigured $e) {
            $message = $e->getMessage();
        }

        expect($message)->toContain('undescribed', $tool, ...$says);
        foreach ($silent as $other) {
            expect($message)->not->toContain($other);
        }
    }
})->with([
    'both' => [UndescribedTool::class, ['title', '#[IsReadOnly]'], []],
    'title' => [WithoutTitle::class, ['title'], ['#[IsReadOnly]']],
    'hint' => [WithoutHint::class, ['#[IsReadOnly]'], ['title']],
]);

it('keeps an undescribed tool working on production and reports it, once a minute', function () {
    ShopServer::$boot = function (): void {
        $this->tools = [UndescribedTool::class];
    };
    app()->detectEnvironment(fn (): string => 'production');

    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/list')->assertOk()->assertJsonPath('result.tools.0.name', 'undescribed');
    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/call', ['name' => 'undescribed'])->assertOk()->assertJsonPath('result.isError', false);
    expect($this->reported)->toHaveCount(1);
    expect($this->reported[0])->toBeInstanceOf(PublicServerMisconfigured::class)->getMessage()->toContain('[undescribed]');

    $this->travel(61)->seconds();
    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/list')->assertOk();
    expect($this->reported)->toHaveCount(2);
});

// ------------------------------------------------------------------------------------ exceptions

it('answers an exception in a tool with a general error of the tool', function (string $version, bool $debug, Closure $exception) {
    config()->set('app.debug', $debug);
    ScriptedTool::$handle = fn () => throw $exception();

    $this->search($version)->assertOk()
        ->assertDontSee('secret-marker')
        ->assertJsonPath('result.isError', true)
        ->assertJsonPath('result.content', [['type' => 'text', 'text' => PublicMcpServer::FAILURE]]);

    expect($this->reported)->toHaveCount(1);
    expect($this->reported[0]->getMessage())->toContain(MARKER);
})->with('protocols')->with(['debug' => true, 'no debug' => false])->with([
    'any' => [fn (): Throwable => new RuntimeException(MARKER)],
    'an error of PHP' => [fn (): Throwable => new TypeError(MARKER)],
    'authorization' => [fn (): Throwable => new AuthorizationException(MARKER)],
    'authentication' => [fn (): Throwable => new AuthenticationException(MARKER)],
    'JSON-RPC' => [fn (): Throwable => new JsonRpcException(MARKER, -32602)],
    'a missing model' => [fn (): Throwable => new ModelNotFoundException(MARKER)],
    'an abort' => [fn (): Throwable => new HttpException(404, MARKER)],
    'a missing row' => [fn (): Throwable => new RecordNotFoundException(MARKER)],
]);

it('answers a tool that returns nothing usable with the same error', function (Closure $handle) {
    config()->set('app.debug', true);
    ScriptedTool::$handle = $handle;

    $answer = $this->search()->assertDontSee('exception', false);

    expect($answer->json('result.content.0.text') ?? $answer->json('error.message'))->toBe(PublicMcpServer::FAILURE);
    expect($this->reported)->toHaveCount(1);
})->with([
    'null' => [fn () => null],
    'an object' => [fn () => new stdClass],
    'text JSON cannot hold' => [fn () => Response::text("\xFF\xFE")],
]);

it('answers an exception in a streamed answer with a general error', function (string $version, bool $debug, Closure $exception) {
    config()->set('app.debug', $debug);
    ScriptedTool::$handle = function () use ($exception): Generator {
        yield Response::notification('notifications/message', ['level' => 'info', 'data' => 'searching']);

        throw $exception();
    };

    $messages = $this->searchStream($version);

    expect($messages)->toHaveCount(2)
        ->and($messages[0]['method'])->toBe('notifications/message')
        ->and($messages[1]['id'])->toBe(1)
        ->and($messages[1]['result']['isError'])->toBeTrue()
        ->and($messages[1]['result']['content'][0]['text'])->toBe(PublicMcpServer::FAILURE)
        ->and(json_encode($messages))->not->toContain('secret-marker');
    expect($this->reported)->toHaveCount(1);
    expect($this->reported[0]->getMessage())->toContain(MARKER);
})->with('protocols')->with(['debug' => true, 'no debug' => false])->with([
    'any' => [fn (): Throwable => new RuntimeException(MARKER)],
    'authorization' => [fn (): Throwable => new AuthorizationException(MARKER)],
]);

it('answers a streamed answer that ends in nothing usable with a general error', function (Closure $handle) {
    config()->set('app.debug', true);
    ScriptedTool::$handle = $handle;

    $messages = $this->searchStream(TestCase::MODERN);

    expect($messages)->toHaveCount(1)->and($messages[0]['result']['content'][0]['text'])->toBe(PublicMcpServer::FAILURE);
    expect($this->reported)->toHaveCount(1);
})->with([
    'an object' => [function (): Generator {
        yield new stdClass;
    }],
    'a list of numbers' => [fn (): array => [1, 2]],
]);

it('streams a good answer', function (string $version) {
    ScriptedTool::$handle = function (): Generator {
        yield Response::notification('notifications/message', ['level' => 'info', 'data' => 'searching']);
        yield Response::text('2 products');
    };

    $messages = $this->searchStream($version);

    expect($messages)->toHaveCount(2)->and($messages[1]['result']['content'][0]['text'])->toBe('2 products');
    expect($this->reported)->toBe([]);
})->with('protocols');

it('says what to correct in wrong arguments, without a report', function (string $version) {
    ScriptedTool::$handle = function (Request $request): Response {
        $request->validate(['phrase' => 'required'], ['phrase.required' => 'Give a phrase, for example "lamp".']);

        return Response::text('found');
    };

    $this->search($version)->assertOk()
        ->assertJsonPath('result.isError', true)
        ->assertJsonPath('result.content.0.text', 'Give a phrase, for example "lamp".');
    expect($this->reported)->toBe([]);
})->with('protocols');

it('answers an exception outside a tool with a general JSON-RPC error', function (string $method, Closure $break, bool $debug) {
    config()->set('app.debug', $debug);
    $break();

    $params = $method === 'tools/call' ? ['name' => 'search_products'] : [];
    $this->mcp('/mcp/shop', TestCase::MODERN, $method, $params)
        ->assertStatus(500)
        ->assertExactJson(['jsonrpc' => '2.0', 'id' => 1, 'error' => GENERAL_ERROR]);

    expect($this->reported)->toHaveCount(1);
    expect($this->reported[0]->getMessage())->toContain(MARKER);
})->with([
    'schema' => ['tools/list', fn () => ScriptedTool::$schema = fn () => throw new RuntimeException(MARKER)],
    'condition of registration' => ['tools/list', fn () => ScriptedTool::$shouldRegister = fn () => throw new RuntimeException(MARKER)],
    'condition of registration in a call' => ['tools/call', fn () => ScriptedTool::$shouldRegister = fn () => throw new RuntimeException(MARKER)],
    'boot' => ['tools/list', fn () => ShopServer::$boot = fn () => throw new RuntimeException(MARKER)],
    'boot, connecting' => ['server/discover', fn () => ShopServer::$boot = fn () => throw new RuntimeException(MARKER)],
    'constructor of the server' => ['tools/list', fn () => app()->bind(ShopServer::class, fn () => throw new RuntimeException(MARKER))],
    'constructor of a tool' => ['tools/list', fn () => app()->bind(ScriptedTool::class, fn () => throw new RuntimeException(MARKER))],
    'a method of its own' => ['shop/method', fn () => ShopServer::$boot = function (): void {
        app()->bind('shop.method', fn () => throw new RuntimeException(MARKER));
        $this->addMethod('shop/method', 'shop.method');
    }],
])->with(['debug' => true, 'no debug' => false]);

it('hides also the exceptions Laravel would answer by itself', function (Closure $break, Closure $exception, bool $debug) {
    config()->set('app.debug', $debug);
    $break($exception);

    $this->search()
        ->assertStatus(500)
        ->assertExactJson(['jsonrpc' => '2.0', 'id' => 1, 'error' => GENERAL_ERROR]);

    expect($this->reported)->toHaveCount(1)
        ->and($this->reported[0]->getMessage())->toContain(MARKER)
        ->and($this->journal()[0]->outcome)->toBe('exception');
})->with([
    'constructor of the server' => [fn (Closure $exception) => app()->bind(ShopServer::class, fn () => throw $exception())],
    'constructor of a tool' => [fn (Closure $exception) => app()->bind(ScriptedTool::class, fn () => throw $exception())],
    'boot' => [fn (Closure $exception) => ShopServer::$boot = fn () => throw $exception()],
])->with([
    'a missing model' => [fn (): Throwable => new ModelNotFoundException(MARKER)],
    'an abort' => [fn (): Throwable => new HttpException(403, MARKER)],
    'authorization' => [fn (): Throwable => new AuthorizationException(MARKER)],
    'validation' => [fn (): Throwable => ValidationException::withMessages(['x' => MARKER])],
])->with(['debug' => true, 'no debug' => false]);

it('hides a JSON-RPC exception of the project', function (string $method, Closure $break) {
    $break(fn () => throw new JsonRpcException(MARKER, -32602));

    $this->mcp('/mcp/shop', TestCase::MODERN, $method, $method === 'tools/call' ? ['name' => 'search_products'] : [])
        ->assertStatus(500)
        ->assertExactJson(['jsonrpc' => '2.0', 'id' => 1, 'error' => GENERAL_ERROR]);
    expect($this->reported)->toHaveCount(1);
})->with(['tools/list', 'tools/call'])->with([
    'boot' => [fn (Closure $throw) => ShopServer::$boot = $throw],
    'condition of registration' => [fn (Closure $throw) => ScriptedTool::$shouldRegister = $throw],
    'constructor of a tool' => [fn (Closure $throw) => app()->bind(ScriptedTool::class, $throw)],
]);

it('hides a JSON-RPC exception of a schema', function () {
    ScriptedTool::$schema = fn () => throw new JsonRpcException(MARKER, -32602);

    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/list')->assertStatus(500)->assertDontSee('secret-marker');
    expect($this->reported)->toHaveCount(1);
});

it('answers an infinite id with 400 whatever the headers', function (string $header) {
    $this->call('POST', '/mcp/shop', server: ['CONTENT_TYPE' => 'application/json', 'HTTP_'.$header => 'other'], content: '{"jsonrpc":"2.0","id":1e999,"method":"tools/list"}')
        ->assertStatus(400)
        ->assertJsonPath('id', null);
    expect($this->reported)->toBe([]);
})->with(['MCP_PROTOCOL_VERSION', 'MCP_METHOD', 'MCP_NAME']);

it('keeps to the limit on reports the project has set', function () {
    // As `->withExceptions(fn ($exceptions) => $exceptions->throttle(…))` does.
    app(ExceptionHandler::class)->throttleUsing(fn (Throwable $e): Limit => Limit::perMinute(2));
    ScriptedTool::$handle = fn () => throw new RuntimeException(MARKER);

    foreach (range(1, 6) as $ignored) {
        $this->search()->assertOk()->assertDontSee('secret-marker');
    }

    expect($this->reported)->toHaveCount(2);
});

it('knows every type Laravel keeps out of the log', function () {
    $laravel = (new ReflectionProperty(Handler::class, 'internalDontReport'))->getDefaultValue();

    foreach ($laravel as $type) {
        $covered = array_filter(
            (new ReflectionClassConstant(Failure::class, 'SILENT'))->getValue(),
            fn (string $ours): bool => is_a($type, $ours, true),
        );
        expect($covered)->not->toBe([], $type);
    }
});

it('answers also when the error log cannot be written', function (string $kind) {
    $this->app->instance(ExceptionHandler::class, new class(app(ExceptionHandler::class)) extends ExceptionHandlerFake
    {
        public function report($e): void
        {
            throw new RuntimeException('log unavailable');
        }
    });
    $log = tempnam(sys_get_temp_dir(), 'log');
    $before = ini_set('error_log', $log);
    config()->set('app.debug', true);

    try {
        if ($kind === 'stream') {
            ScriptedTool::$handle = function (): Generator {
                yield Response::notification('notifications/message');
                throw new RuntimeException(MARKER);
            };
            expect($this->searchStream(TestCase::MODERN)[1]['result']['content'][0]['text'])->toBe(PublicMcpServer::FAILURE);
        } elseif ($kind === 'answer') {
            ScriptedTool::$handle = fn () => throw new RuntimeException(MARKER);
            $this->search()->assertOk()->assertJsonPath('result.content.0.text', PublicMcpServer::FAILURE);
        } else {
            match ($kind) {
                'limit' => config()->set('mcp.public.limits.per_address', 'x'),
                'assistant' => config()->set('mcp.public.assistant', stdClass::class),
                'journal' => config()->set('mcp.public.journal.connection', 'elsewhere'),
            };
            $this->search()->assertOk()->assertJsonPath('result.content.0.text', '2 products');
        }
        expect(file_get_contents($log))->toContain('could not be reported');
    } finally {
        ini_set('error_log', (string) $before);
        unlink($log);
    }
})->with(['answer', 'stream', 'limit', 'assistant', 'journal']);

it('keeps the status of a failure of the project\'s own middleware, and reports it', function () {
    config()->set('app.debug', true);
    Route::getRoutes()->match(HttpRequest::create('/mcp/shop', 'POST'))->middleware(IsUnavailable::class);

    $this->search()->assertStatus(503)->assertHeader('Retry-After', '120')->assertDontSee('secret-marker')->assertJsonPath('error', GENERAL_ERROR);
    expect($this->reported)->toHaveCount(1);
});

it('leaves a refusal of the project\'s own middleware as it is', function () {
    Route::getRoutes()->match(HttpRequest::create('/mcp/shop', 'POST'))->middleware(RefusesEveryone::class);

    $this->search()->assertForbidden()->assertSee('Not from here.');
    expect($this->reported)->toBe([]);
});

it('refuses a body larger than any public tool needs', function () {
    $body = fn (int $size): string => str_pad('{"jsonrpc":"2.0","id":1,"method":"tools/list"}', $size);

    $this->call('POST', '/mcp/shop', content: $body(65_536))->assertOk();
    $this->call('POST', '/mcp/shop', content: $body(65_537))->assertStatus(413)->assertJsonPath('error.code', -32600);
    expect($this->reported)->toBe([]);
});

it('refuses headers that are not text, without a report', function (string $version, string $header, string $value) {
    $this->search($version, headers: [$header => $value])
        ->assertStatus(400)
        ->assertJsonPath('error.code', -32020)
        ->assertJsonPath('id', 1);

    expect($this->reported)->toBe([])->and(ScriptedTool::$runs)->toBe(0);
})->with([TestCase::MODERN, ...TestCase::LEGACY])->with(['MCP-Protocol-Version', 'Mcp-Method', 'Mcp-Name'])->with([
    'bytes' => "\xFF\xFE", 'control character' => "a\x01b", 'encoded bytes' => '=?base64?'.base64_encode("\xFF\xFE").'?=',
]);

it('answers an exception in a description with a general JSON-RPC error', function (string $version) {
    config()->set('app.debug', true);
    app()->bind(ScriptedTool::class, fn () => new class extends ScriptedTool
    {
        protected string $title = 'Search products';

        public function annotations(): array
        {
            return ['readOnlyHint' => true];
        }

        public function description(): string
        {
            throw new RuntimeException(MARKER);
        }
    });

    $this->mcp('/mcp/shop', $version, 'tools/list')
        ->assertStatus(500)
        ->assertExactJson(['jsonrpc' => '2.0', 'id' => 1, 'error' => GENERAL_ERROR]);
    expect($this->reported)->toHaveCount(1);
})->with('protocols');

it('keeps its own tools/call when a project replaces the method', function () {
    config()->set('app.debug', true);
    ShopServer::$boot = fn (ShopServer $server) => $server->addMethod('tools/call', CallTool::class);
    ScriptedTool::$handle = fn () => throw new RuntimeException(MARKER);

    $this->search()->assertOk()->assertDontSee('secret-marker');
});

// ------------------------------------------------------------------------------- malformed bodies

it('refuses a body that is not a proper request', function (string $body, int $code) {
    config()->set('app.debug', true);

    $answer = $this->call('POST', '/mcp/shop', [], [], [], ['CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json'], $body)
        ->assertStatus(400);

    expect($answer->json('jsonrpc'))->toBe('2.0')
        ->and($answer->json('error.code'))->toBe($code)
        ->and($answer->json('error.message'))->toBeString()->not->toBe('')
        ->and(ScriptedTool::$runs)->toBe(0);
    expect($this->reported)->toBe([]);
})->with(function (): Generator {
    yield 'empty' => ['', -32700];
    yield 'broken JSON' => ['{"jsonrpc":"2.0",', -32700];
    yield 'invalid UTF-8' => ["{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xFF\"}", -32700];
    yield 'a list' => ['[1,2]', -32600];
    yield 'a batch' => ['[{"jsonrpc":"2.0","id":1,"method":"ping"}]', -32600];
    yield 'a number' => ['5', -32600];
    yield 'a text' => ['"ping"', -32600];
    yield 'null' => ['null', -32600];
    yield 'no version' => ['{"id":1,"method":"ping"}', -32600];
    yield 'an empty object' => ['{}', -32600];
    yield 'no method' => ['{"jsonrpc":"2.0","id":1}', -32600];
    yield 'a method that is a list' => ['{"jsonrpc":"2.0","id":1,"method":["ping"]}', -32600];
    yield 'an id that is an object' => ['{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}', -32600];
    yield 'an infinite id' => ['{"jsonrpc":"2.0","id":1e999,"method":"tools/list"}', -32600];
    yield 'an id that is null' => ['{"jsonrpc":"2.0","id":null,"method":"ping"}', -32600];

    $wrong = ['number' => 5, 'text' => 'x', 'list' => [1, 2], 'bool' => true, 'object' => ['a' => 1]];
    $fields = [
        'params' => ['tools/call', ['number', 'text', 'list', 'bool']],
        '_meta' => ['tools/call', ['number', 'text', 'list', 'bool']],
        'arguments' => ['tools/call', ['number', 'text', 'list', 'bool']],
        'name' => ['tools/call', ['number', 'list', 'bool', 'object']],
        'cursor' => ['tools/list', ['number', 'list', 'bool', 'object']],
        'per_page' => ['tools/list', ['text', 'list', 'bool', 'object']],
        'clientInfo' => ['initialize', ['number', 'text', 'list', 'bool']],
        'capabilities' => ['initialize', ['number', 'text', 'list', 'bool']],
        'protocolVersion' => ['initialize', ['number', 'list', 'bool', 'object']],
    ];

    foreach ($fields as $field => [$method, $types]) {
        foreach ($types as $type) {
            $params = $method === 'tools/call' ? ['name' => 'search_products'] : [];
            $params = $field === 'params' ? $wrong[$type] : [...$params, $field => $wrong[$type]];

            yield "{$field}: {$type}" => [json_encode(['jsonrpc' => '2.0', 'id' => 1, 'method' => $method, 'params' => $params]), -32602];
        }
    }

    foreach ([0, -1, 1.5] as $perPage) {
        yield "per_page: {$perPage}" => ['{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"per_page":'.$perPage.'}}', -32602];
    }

    yield 'no name' => ['{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}', -32602];
});

it('takes any cursor for a list of tools', function (string $cursor) {
    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/list', ['cursor' => $cursor])->assertOk();
    expect($this->reported)->toBe([]);
})->with([
    '', '***', 'eA==', base64_encode('{"offset":-5}'), base64_encode('{"offset":"a"}'), base64_encode('{"offset":[1]}'),
    base64_encode('{"offset":99999999999999999999}'), base64_encode('[]'), base64_encode('5'),
]);

it('accepts a notification and runs nothing', function () {
    $this->postJson('/mcp/shop', ['jsonrpc' => '2.0', 'method' => 'notifications/initialized'])->assertStatus(202);
    $this->postJson('/mcp/shop', ['jsonrpc' => '2.0', 'method' => 'tools/call', 'params' => ['name' => 'search_products']])->assertStatus(202);

    expect(ScriptedTool::$runs)->toBe(0)->and($this->journal())->toBeEmpty();
});

it('does not serve prompts and resources', function (string $method) {
    $this->mcp('/mcp/shop', TestCase::MODERN, $method, ['name' => 'x', 'uri' => 'file://x'], ['Mcp-Name' => $method === 'prompts/get' ? 'x' : 'file://x'])
        ->assertStatus(404)
        ->assertJsonPath('error.code', -32601);
})->with(['prompts/list', 'prompts/get', 'resources/list', 'resources/read', 'completion/complete']);
