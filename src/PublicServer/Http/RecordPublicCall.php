<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer\Http;

use Closure;
use Decocode\LaravelMcp\PublicServer\CallJournal;
use Decocode\LaravelMcp\PublicServer\CallOutcome;
use Decocode\LaravelMcp\PublicServer\Failure;
use Decocode\LaravelMcp\PublicServer\PublicCall;
use Decocode\LaravelMcp\PublicServer\PublicMcpServer;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/**
 * Around everything else on the route: notes the call, and writes it down once the answer is sent.
 */
final class RecordPublicCall
{
    public function __construct(private readonly CallJournal $journal) {}

    /** @param  class-string<PublicMcpServer>  $server */
    public function handle(Request $request, Closure $next, string $server): Response
    {
        $call = PublicCall::begin($request, $server);

        $response = $next($request);

        $call->finish();

        if ($response->getStatusCode() >= 500) {
            $call->settle(CallOutcome::Exception);

            // What failed outside the server (the cache, a middleware of the project) was rendered by
            // the framework: as a page, and with `app.debug` with a trace. It was reported there as
            // well, except for the types Laravel keeps quiet about.
            if (($e = $response->exception ?? null) instanceof Throwable) {
                if (Failure::isSilent($e)) {
                    Failure::report($e);
                }

                return Failure::response($call->requestId, $response->getStatusCode())
                    ->withHeaders(array_filter(['Retry-After' => $response->headers->get('Retry-After')]))
                    ->withException($e);
            }
        }

        return $response;
    }

    public function terminate(Request $request, Response $response): void
    {
        $this->journal->write(PublicCall::current($request));
    }
}
