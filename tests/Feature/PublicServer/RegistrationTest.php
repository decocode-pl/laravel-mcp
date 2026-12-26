<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Capabilities\CapabilityResolver;
use Decocode\LaravelMcp\McpServiceProvider;
use Decocode\LaravelMcp\PublicServer\PublicMcp;
use Decocode\LaravelMcp\PublicServer\PublicMcpServer;
use Decocode\LaravelMcp\PublicServer\PublicServerMisconfigured;
use Decocode\LaravelMcp\Servers\DiagnosticsServer;
use Decocode\LaravelMcp\Tests\Fixtures\ScriptedTool;
use Decocode\LaravelMcp\Tests\Fixtures\ShopServer;
use Decocode\LaravelMcp\Tests\InteractsWithPublicServer;
use Decocode\LaravelMcp\Tests\TestCase;
use Decocode\LaravelMcp\Tools\ReadQueryTool;
use Illuminate\Routing\CompiledRouteCollection;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\ServiceProvider;
use Laravel\Mcp\Facades\Mcp;
use Laravel\Mcp\Request;
use Laravel\Mcp\Server;

uses(InteractsWithPublicServer::class);

class OwnReadQueryTool extends ReadQueryTool {}

it('adds no route and no migration to an application that only installs the package', function () {
    expect(collect(Route::getRoutes()->getRoutes())->filter(
        fn ($route): bool => str_contains(implode(',', $route->gatherMiddleware()), 'PublicServer')
    ))->toBeEmpty();

    // What `migrate` runs: the four tables' migrations of the diagnostics, nothing of the journal.
    $migrations = collect(app('migrator')->paths())
        ->flatMap(fn (string $path): array => glob($path.'/*.php'))
        ->map(fn (string $file): string => basename($file, '.php'))
        ->filter(fn (string $name): bool => str_contains($name, 'mcp_'));

    expect($migrations->sort()->values()->all())->toBe([
        '2026_01_01_000000_create_mcp_accounts_table',
        '2026_01_01_000100_create_mcp_abilities_table',
        '2026_01_01_000200_create_mcp_audit_log_table',
        '2026_01_01_000300_add_created_at_index_to_mcp_audit_log_table',
    ]);

    // The journal's own migration only by its own tag, not along with the others.
    $published = fn (string $tag): array => array_map(basename(...), array_map(
        realpath(...),
        array_keys(ServiceProvider::pathsToPublish(McpServiceProvider::class, $tag)),
    ));
    expect($published('mcp-public-migrations'))->toBe(['public-migrations'])
        ->and($published('mcp-migrations'))->toBe(['migrations']);
});

it('shares no configuration key with laravel/mcp, which merges its own under the same name', function () {
    $ours = require __DIR__.'/../../../config/mcp.php';
    $theirs = require dirname((new ReflectionClass(Server::class))->getFileName(), 2).'/config/mcp.php';

    expect(array_intersect_key($ours, $theirs))->toBe([]);
});

it('is switched on by nothing but true', function (?string $value, bool $expected) {
    try {
        if ($value !== null) {
            $_SERVER['MCP_PUBLIC_ENABLED'] = $_ENV['MCP_PUBLIC_ENABLED'] = $value;
        }

        $config = require __DIR__.'/../../../config/mcp.php';
    } finally {
        unset($_SERVER['MCP_PUBLIC_ENABLED'], $_ENV['MCP_PUBLIC_ENABLED']);
    }

    expect($config['public']['enabled'])->toBe($expected);
})->with([
    ['true', true], ['(true)', true], [null, false], ['', false], ['false', false], ['off', false],
    ['no', false], ['0', false], ['1', false], ['yes', false], ['ture', false],
]);

it('answers only while switched on, with the routes left as they are', function (mixed $enabled, int $status) {
    $this->setUpShop();
    config()->set('mcp.public.enabled', $enabled);

    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/list')->assertStatus($status);
    $this->get('/mcp/shop')->assertStatus($status === 200 ? 405 : 404);
    $this->delete('/mcp/shop')->assertStatus($status === 200 ? 405 : 404);

    // Read per request: the other way round on the same routes.
    config()->set('mcp.public.enabled', $enabled !== true);
    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/list')->assertStatus($status === 200 ? 404 : 200);
})->with([
    'true' => [true, 200], 'false' => [false, 404], 'null' => [null, 404],
    '"true" from a published config' => ['true', 404], '1' => [1, 404], '"on"' => ['on', 404],
]);

it('works without Passport keys, the diagnostics connections and their tables', function () {
    $this->setUpShop();

    expect(array_keys(config('database.connections')))->toBe(['shop'])
        ->and(config('passport.private_key'))->toBeNull()
        ->and(Schema::connection('shop')->hasTable('mcp_audit_log'))->toBeFalse();

    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/list')->assertOk()->assertJsonPath('result.tools.0.name', 'search_products');
    $this->search()->assertOk()->assertJsonPath('result.content.0.text', '2 products');
});

it('refuses to register anything but a public server', function (string $class) {
    expect(fn () => PublicMcp::web('/mcp/open', $class))->toThrow(PublicServerMisconfigured::class, $class);
    expect(collect(Route::getRoutes()->getRoutes())->map->uri())->not->toContain('mcp/open');
})->with([
    'the diagnostics' => DiagnosticsServer::class,
    'a server of the library' => (new class(new Server\Transport\FakeTransporter) extends Server {})::class,
    'the base class itself' => PublicMcpServer::class,
    'no server' => stdClass::class,
    'no class' => 'No\\Such\\Server',
]);

it('gives a configuration error, not data, for a diagnostic tool on a public server', function (Closure $tools) {
    $this->setUpShop();
    ShopServer::$boot = function () use ($tools): void {
        $this->tools = $tools();
    };

    // To the programmer, in tests: the exception itself.
    $this->withoutExceptionHandling();
    foreach (['tools/list' => [], 'tools/call' => ['name' => 'read_query', 'arguments' => ['sql' => 'SHOW TABLES']]] as $method => $params) {
        expect(fn () => $this->mcp('/mcp/shop', TestCase::MODERN, $method, $params))
            ->toThrow(PublicServerMisconfigured::class, 'ReadQueryTool');
    }

    // To the caller, on production: a general error.
    $this->withExceptionHandling();
    app()->detectEnvironment(fn (): string => 'production');
    $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/call', ['name' => 'read_query', 'arguments' => ['sql' => 'SHOW TABLES']])
        ->assertStatus(500)
        ->assertExactJson(['jsonrpc' => '2.0', 'id' => 1, 'error' => ['code' => -32603, 'message' => PublicMcpServer::FAILURE]]);
})->with([
    'by class' => [fn (): array => [ScriptedTool::class, ReadQueryTool::class]],
    'by instance' => [fn (): array => [app(ReadQueryTool::class)]],
    'by a class of its own' => [fn (): array => [OwnReadQueryTool::class]],
]);

it('refuses a diagnostic tool hidden behind an alias of the container', function () {
    $this->setUpShop();
    app()->bind('shop.tool', fn () => new class(...array_map(app(...), array_map(
        fn (ReflectionParameter $parameter): string => $parameter->getType()->getName(),
        (new ReflectionClass(ReadQueryTool::class))->getConstructor()?->getParameters() ?? [],
    ))) extends ReadQueryTool
    {
        public function shouldRegister(Request $request, CapabilityResolver $resolver): bool
        {
            return true;
        }
    });
    ShopServer::$boot = function (): void {
        $this->tools = ['shop.tool'];
    };
    $this->withoutExceptionHandling();

    foreach (['tools/list' => [], 'tools/call' => ['name' => 'read_query', 'arguments' => ['sql' => 'SHOW TABLES']]] as $method => $params) {
        expect(fn () => $this->mcp('/mcp/shop', TestCase::MODERN, $method, $params))->toThrow(PublicServerMisconfigured::class, 'Diagnostic tool');
    }
});

it('refuses to work on a route that lacks the switch, the limits and the journal', function (bool $enabled) {
    $this->setUpShop();
    config()->set('mcp.public.enabled', $enabled);
    Mcp::web('/mcp/plain', ShopServer::class);

    $this->withoutExceptionHandling();
    expect(fn () => $this->mcp('/mcp/plain', TestCase::MODERN, 'tools/list'))->toThrow(PublicServerMisconfigured::class, 'PublicMcp::web()');

    $this->withExceptionHandling();
    app()->detectEnvironment(fn (): string => 'production');
    $this->mcp('/mcp/plain', TestCase::MODERN, 'tools/call', ['name' => 'search_products'])->assertStatus(500);
    expect(ScriptedTool::$runs)->toBe(0);
})->with([true, false]);

it('works from cached routes', function () {
    $this->setUpShop();

    // What `route:cache` does: every route compiled into a PHP array, closures as strings.
    foreach (Route::getRoutes() as $route) {
        $route->prepareForSerialization();
    }
    $cached = eval('return '.var_export(Route::getRoutes()->compile(), true).';');
    app('router')->setCompiledRoutes($cached);
    expect(Route::getRoutes())->toBeInstanceOf(CompiledRouteCollection::class);

    $this->search()->assertOk()->assertJsonPath('result.content.0.text', '2 products');

    app()->bind(ShopServer::class, fn () => throw new RuntimeException('secret-marker'));
    $this->search()->assertStatus(500)->assertDontSee('secret-marker');
});

it('refuses what it does not serve', function (Closure $change, string $message) {
    $this->setUpShop();
    ShopServer::$boot = $change;

    $this->withoutExceptionHandling();
    expect(fn () => $this->mcp('/mcp/shop', TestCase::MODERN, 'tools/list'))->toThrow(PublicServerMisconfigured::class, $message);
})->with([
    'ToolSearch' => [function (): void {
        $this->tools = [Server\Tools\ToolSearch::class => [ScriptedTool::class]];
    }, 'ToolSearch'],
    'prompts' => [function (): void {
        $this->prompts = ['App\\Mcp\\SomePrompt'];
    }, 'tools only'],
]);
