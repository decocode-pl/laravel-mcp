<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

use Generator;
use Laravel\Mcp\Enums\ErrorCode;
use Laravel\Mcp\Exceptions\JsonRpcException;
use Laravel\Mcp\Server\Methods\CallTool;
use Laravel\Mcp\Server\ServerContext;
use Laravel\Mcp\Server\Tool;
use Laravel\Mcp\Transport\JsonRpcRequest;
use Laravel\Mcp\Transport\JsonRpcResponse;
use Symfony\Component\HttpFoundation\HeaderBag;

/**
 * `tools/call` of a public server: the library's, with {@see PublicToolInvoker} running the tool.
 *
 * @internal
 */
final class CallPublicTool extends CallTool
{
    public function handle(JsonRpcRequest $request, ServerContext $context): Generator|JsonRpcResponse
    {
        $call = PublicCall::current();
        $name = $request->get('name');

        if (! is_string($name)) {
            throw new JsonRpcException('Missing [name] parameter.', ErrorCode::INVALID_PARAMS->value, $request->id);
        }

        $tool = $context->tools()->first(fn (Tool $tool): bool => $tool->name() === $name);
        $call->resolved($tool?->name());

        if ($tool === null) {
            throw new JsonRpcException("Tool [{$name}] not found.", ErrorCode::INVALID_PARAMS->value, $request->id);
        }

        PublicMcpServer::assertOfferable($tool);

        // laravel/mcp 1.1 has neither the headers in the context nor this check.
        if (method_exists($this, 'validateMirroredHeaders') && $context->headers instanceof HeaderBag) {
            $this->validateMirroredHeaders($tool, $request, $context->headers);
        }

        return (new PublicToolInvoker($call))->invoke($tool, $request);
    }
}
