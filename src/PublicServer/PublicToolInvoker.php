<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

use Generator;
use Illuminate\Validation\ValidationException;
use Laravel\Mcp\Response;
use Laravel\Mcp\Server\Tool;
use Laravel\Mcp\Server\ToolInvoker;
use Laravel\Mcp\Transport\JsonRpcRequest;
use Laravel\Mcp\Transport\JsonRpcResponse;
use Throwable;

/**
 * Runs a tool so that nothing of an exception reaches the caller. The library sends its message with
 * `app.debug` on, and the message of an authorization exception always.
 *
 * @internal
 */
final class PublicToolInvoker extends ToolInvoker
{
    public function __construct(private readonly PublicCall $call)
    {
        parent::__construct();
    }

    public function invoke(Tool $tool, JsonRpcRequest $request): Generator|JsonRpcResponse
    {
        try {
            $response = parent::invoke($tool, $request);
        } catch (Throwable $e) {
            // The tool returned, but not something that makes an answer.
            $response = $this->failure($e, $tool, $request);
        }

        return $response instanceof Generator
            ? $this->stream($response, $tool, $request)
            : $this->settled($response);
    }

    /**
     * A streamed answer runs after the response headers are out, beyond any handler of ours.
     *
     * @param  Generator<JsonRpcResponse>  $messages
     * @return Generator<JsonRpcResponse>
     */
    private function stream(Generator $messages, Tool $tool, JsonRpcRequest $request): Generator
    {
        try {
            foreach ($messages as $message) {
                yield $this->settled($message);
            }
        } catch (Throwable $e) {
            yield $this->settled($this->failure($e, $tool, $request));
        } finally {
            $this->call->finish();
        }
    }

    protected function toErrorResponse(Throwable $e): Response
    {
        if ($e instanceof ValidationException) {
            return parent::toErrorResponse($e);
        }

        Failure::report($e);
        $this->call->settle(CallOutcome::Exception);

        return Response::error(PublicMcpServer::FAILURE);
    }

    private function failure(Throwable $e, Tool $tool, JsonRpcRequest $request): JsonRpcResponse
    {
        return $this->toJsonRpcResponse($request, $this->toErrorResponse($e), $this->serializable($tool));
    }

    private function settled(JsonRpcResponse $response): JsonRpcResponse
    {
        $result = $response->content['result'] ?? null;

        // A notification on the way has no result and settles nothing.
        if (is_array($result)) {
            $this->call->settle(($result['isError'] ?? false) === true ? CallOutcome::ToolError : CallOutcome::Ok);
        }

        return $response;
    }
}
