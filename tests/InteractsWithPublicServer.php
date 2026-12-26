<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Tests;

use Decocode\LaravelMcp\PublicServer\PublicMcp;
use Decocode\LaravelMcp\Tests\Fixtures\ScriptedRecogniser;
use Decocode\LaravelMcp\Tests\Fixtures\ScriptedTool;
use Decocode\LaravelMcp\Tests\Fixtures\ShopServer;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use Throwable;

/**
 * An application that has only a public server: its own database, no Passport keys and none of the
 * diagnostics' connections or tables.
 */
trait InteractsWithPublicServer
{
    /** @var list<Throwable> what reached the application's error log */
    public array $reported = [];

    public function setUpShop(): void
    {
        ScriptedTool::reset();
        ShopServer::$boot = null;
        ScriptedRecogniser::$recognise = null;

        config()->set('mcp.public.enabled', true);
        config()->set('database.default', 'shop');
        config()->set('database.connections', ['shop' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']]);
        DB::purge('shop');
        $this->artisan('migrate', ['--path' => __DIR__.'/../database/public-migrations', '--realpath' => true])->run();

        PublicMcp::web('/mcp/shop', ShopServer::class);

        $this->reported = [];
        app(ExceptionHandler::class)->reportable(function (Throwable $e): bool {
            $this->reported[] = $e;

            return false;   // keep the log quiet
        });
    }

    /** @param  array<string, mixed>  $arguments */
    public function search(string $version = self::MODERN, array $arguments = [], array $headers = []): TestResponse
    {
        return $this->mcp('/mcp/shop', $version, 'tools/call', ['name' => 'search_products', 'arguments' => (object) $arguments], $headers);
    }

    /** @return Collection<int, \stdClass> */
    public function journal(): Collection
    {
        return DB::connection('shop')->table('mcp_public_calls')->orderBy('id')->get();
    }

    /**
     * A streamed tool call the way a web server runs it: the answer sent first, the request terminated after.
     *
     * @return list<array<string, mixed>> the messages sent
     */
    public function searchStream(string $version): array
    {
        [$body, $headers] = $this->mcpMessage($version, 'tools/call', ['name' => 'search_products', 'arguments' => (object) []], null);
        $request = Request::create('/mcp/shop', 'POST', server: $this->transformHeadersToServerVars(
            $headers + ['Content-Type' => 'application/json'],
        ), content: (string) json_encode($body));

        $kernel = $this->app->make(Kernel::class);
        $response = $kernel->handle($request);
        $sent = '';

        // The transport flushes every message, so the inner buffer collects them.
        ob_start(function (string $chunk) use (&$sent): string {
            $sent .= $chunk;

            return '';
        });
        $response->sendContent();
        ob_end_clean();

        $kernel->terminate($request, $response);

        return array_map(
            static fn (string $event): array => json_decode(substr($event, strlen('data: ')), true),
            array_values(array_filter(explode("\n\n", $sent))),
        );
    }
}
