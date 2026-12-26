<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer\Http;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/** The switch of the public server: strictly `true`, or the address does not exist. */
final class EnsurePublicServerEnabled
{
    public function handle(Request $request, Closure $next): Response
    {
        abort_unless(config('mcp.public.enabled') === true, 404);

        return $next($request);
    }
}
