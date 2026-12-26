<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Database\MultipleRecordsFoundException;
use Illuminate\Database\RecordNotFoundException;
use Illuminate\Database\RecordsNotFoundException;
use Illuminate\Http\Exceptions\HttpResponseException;
use Illuminate\Http\JsonResponse;
use Illuminate\Routing\Exceptions\BackedEnumCaseNotFoundException;
use Illuminate\Session\TokenMismatchException;
use Illuminate\Validation\ValidationException;
use Laravel\Mcp\Enums\ErrorCode;
use RuntimeException;
use Symfony\Component\HttpFoundation\Exception\RequestExceptionInterface;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Throwable;

/**
 * A fault of ours: into the error log with everything, to the caller in one general sentence.
 *
 * @internal
 */
final class Failure
{
    /**
     * Laravel keeps these out of the log as a visitor's business: a missing model, an abort(), a refused
     * permission. Listed, not asked of the handler: shouldReport() also says no to what the project
     * throttles, uses up that throttle by being asked, and would have us log it all the same.
     */
    private const SILENT = [
        AuthenticationException::class,
        AuthorizationException::class,
        BackedEnumCaseNotFoundException::class,
        HttpExceptionInterface::class,
        HttpResponseException::class,
        MultipleRecordsFoundException::class,
        RecordNotFoundException::class,
        RecordsNotFoundException::class,
        RequestExceptionInterface::class,
        TokenMismatchException::class,
        ValidationException::class,
    ];

    public static function report(Throwable $e): void
    {
        match (true) {
            // Repeats on every request until somebody deploys a fix.
            $e instanceof PublicServerMisconfigured => ReportsOnce::report('misconfigured', $e),
            // The caller was told that something broke on our side, so the log has to know what.
            self::isSilent($e) => self::log(new RuntimeException(
                sprintf('A public MCP server failed with [%s]: %s', $e::class, $e->getMessage()),
                0,
                $e,
            )),
            default => self::log($e),
        };
    }

    /** The only call of report() in this module: a log that cannot be written must not take the answer with it. */
    public static function log(Throwable $e): void
    {
        try {
            report($e);
        } catch (Throwable $broken) {
            error_log(sprintf('Public MCP server: [%s] could not be reported: %s', $e::class, $broken->getMessage()));
        }
    }

    /** Whether Laravel leaves an exception of this type out of the log. */
    public static function isSilent(Throwable $e): bool
    {
        foreach (self::SILENT as $type) {
            if ($e instanceof $type) {
                return true;
            }
        }

        return false;
    }

    public static function response(int|string|null $requestId, int $status = 500): JsonResponse
    {
        return response()->json([
            'jsonrpc' => '2.0',
            'id' => $requestId,
            'error' => ['code' => ErrorCode::INTERNAL_ERROR->value, 'message' => PublicMcpServer::FAILURE],
        ], $status);
    }
}
