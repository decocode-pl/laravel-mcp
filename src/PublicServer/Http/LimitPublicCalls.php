<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer\Http;

use Closure;
use Decocode\LaravelMcp\PublicServer\CallerPool;
use Decocode\LaravelMcp\PublicServer\PublicCall;
use Decocode\LaravelMcp\PublicServer\PublicMcpServer;
use Decocode\LaravelMcp\PublicServer\Settings;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use RuntimeException;
use Symfony\Component\HttpFoundation\Response;

/**
 * Three pools a minute: the caller (its address, or its group of ranges) and then the whole server.
 * A request refused by the first never reaches the second, so one caller cannot use up the server
 * for everybody else.
 *
 * A failing cache is a 500, as in Laravel's `throttle`: no counting, no tool.
 */
final class LimitPublicCalls
{
    /** JSON-RPC leaves -32000…-32099 to servers; MCP has no code of its own for this. */
    private const TOO_MANY_REQUESTS = -32000;

    /** @param  class-string<PublicMcpServer>  $server */
    public function handle(Request $request, Closure $next, string $server): Response
    {
        $caller = CallerPool::of($request);
        $prefix = 'mcp-public:'.sha1($server).':';

        $retryAfter = $this->take($prefix.$caller->id(), $caller->limit)
            ?? $this->take($prefix.'total', Settings::positive('limits.total'));

        return $retryAfter === null ? $next($request) : $this->refuse($request, $retryAfter);
    }

    /** Count the request in; seconds to wait when the pool is empty, null when it fits. */
    private function take(string $key, int $limit): ?int
    {
        $count = RateLimiter::hit($key, 60);

        // Some stores answer a failed increment with `false` instead of an exception.
        if ($count < 1) {
            throw new RuntimeException('The cache store did not count a request to the public MCP server.');
        }

        return $count > $limit ? max(1, RateLimiter::availableIn($key)) : null;
    }

    private function refuse(Request $request, int $retryAfter): Response
    {
        $call = PublicCall::current($request);
        $call->refused();

        return response()->json([
            'jsonrpc' => '2.0',
            'id' => $call->requestId,
            'error' => [
                'code' => self::TOO_MANY_REQUESTS,
                'message' => sprintf('Too many requests. Try again in %d %s.', $retryAfter, Str::plural('second', $retryAfter)),
            ],
        ], 429, ['Retry-After' => (string) $retryAfter]);
    }
}
