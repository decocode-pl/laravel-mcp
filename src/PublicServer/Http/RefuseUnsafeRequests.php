<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer\Http;

use Closure;
use Decocode\LaravelMcp\PublicServer\PublicCall;
use Decocode\LaravelMcp\PublicServer\RequestShape;
use Illuminate\Http\Request;
use Laravel\Mcp\Enums\ErrorCode;
use Laravel\Mcp\Enums\RequestHeader;
use Laravel\Mcp\Exceptions\JsonRpcException;
use Laravel\Mcp\Transport\HeaderValue;
use Symfony\Component\HttpFoundation\Response;

/**
 * Turns away, before the library reads it, a request that would end in a crash rather than an answer
 * — for anyone who cares to send one.
 */
final class RefuseUnsafeRequests
{
    public function handle(Request $request, Closure $next): Response
    {
        // Decoded, a body of nested lists takes hundreds of times its size of memory.
        if (strlen((string) $request->getContent()) > PublicCall::MAX_BODY_BYTES) {
            return $this->refuse($request, 413, ErrorCode::INVALID_REQUEST, 'Invalid Request: the body is too large.');
        }

        if ($request->isMethod('POST')) {
            try {
                RequestShape::check((string) $request->getContent());
            } catch (JsonRpcException $e) {
                return response()->json($e->toJsonRpcResponse()->toArray(), 400);
            }
        }

        // laravel/mcp 1.1 quotes these in a JSON answer, which bytes outside UTF-8 turn into a 500.
        foreach (RequestHeader::cases() as $header) {
            $value = (string) $request->header($header->value);

            // A name may be sent base64-encoded, so what it decodes to counts as well.
            if (preg_match('/\A[\x20-\x7E\t]*\z/', $value) !== 1 || ! mb_check_encoding(HeaderValue::fromHeader($value)->value, 'UTF-8')) {
                return $this->refuse(
                    $request,
                    400,
                    ErrorCode::HEADER_MISMATCH,
                    "Header mismatch: The [{$header->value}] header value contains invalid characters.",
                );
            }
        }

        return $next($request);
    }

    private function refuse(Request $request, int $status, ErrorCode $code, string $message): Response
    {
        return response()->json([
            'jsonrpc' => '2.0',
            'id' => PublicCall::current($request)->requestId,
            'error' => ['code' => $code->value, 'message' => $message],
        ], $status);
    }
}
