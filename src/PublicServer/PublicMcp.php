<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

use Closure;
use Decocode\LaravelMcp\PublicServer\Http\EnsurePublicServerEnabled;
use Decocode\LaravelMcp\PublicServer\Http\LimitPublicCalls;
use Decocode\LaravelMcp\PublicServer\Http\RecordPublicCall;
use Decocode\LaravelMcp\PublicServer\Http\RefuseUnsafeRequests;
use Illuminate\Routing\Route;
use Illuminate\Support\Facades\Route as Router;
use Laravel\Mcp\Facades\Mcp;
use Throwable;

final class PublicMcp
{
    /**
     * Register a public MCP server. Use it in place of `Mcp::web()`: the switch, the journal and
     * the limits come with the route, ahead of the library's own checks, so a malformed request
     * is counted too. Register it unconditionally — `mcp.public.enabled` is read per request.
     *
     * @param  class-string<PublicMcpServer>  $server
     */
    public static function web(string $path, string $server): Route
    {
        // The one thing that must never answer without a login is the diagnostics server.
        if (! is_subclass_of($server, PublicMcpServer::class)) {
            throw new PublicServerMisconfigured(
                "[{$server}] cannot be a public MCP server: it must extend [".PublicMcpServer::class.'].'
            );
        }

        $route = null;

        Router::middleware([
            EnsurePublicServerEnabled::class,
            RecordPublicCall::class.':'.$server,
            LimitPublicCalls::class.':'.$server,
            RefuseUnsafeRequests::class,
        ])->group(function () use ($path, $server, &$route): void {
            $route = Mcp::web($path, $server);
        });

        // Around the library's action only: an exception of the server's constructor would otherwise be
        // rendered by the framework, some of them as a 4xx with their own message and no report.
        $start = $route->getAction('uses');

        // Not Route::uses(): it files a closure as the controller too, and `route:cache` cannot take that.
        return $route->setAction([...$route->getAction(), 'uses' => static fn (): mixed => self::guard($start)]);
    }

    /** @internal public only for the cached route */
    public static function guard(Closure $start): mixed
    {
        try {
            return $start();
        } catch (Throwable $e) {
            if ($e instanceof PublicServerMisconfigured && app()->runningUnitTests()) {
                throw $e;
            }

            $call = PublicCall::current();
            $call->settle(CallOutcome::Exception);
            Failure::report($e);

            return Failure::response($call->requestId);
        }
    }
}
