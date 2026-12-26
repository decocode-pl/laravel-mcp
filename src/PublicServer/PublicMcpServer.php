<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

use Decocode\LaravelMcp\Tools\AbstractDiagnosticTool;
use Illuminate\Support\Arr;
use Illuminate\Support\Str;
use Laravel\Mcp\Enums\ErrorCode;
use Laravel\Mcp\Exceptions\JsonRpcException;
use Laravel\Mcp\Server;
use Laravel\Mcp\Server\Methods\Discover;
use Laravel\Mcp\Server\Methods\Initialize;
use Laravel\Mcp\Server\Methods\Listen;
use Laravel\Mcp\Server\Methods\ListTools;
use Laravel\Mcp\Server\Methods\Ping;
use Laravel\Mcp\Server\ServerContext;
use Laravel\Mcp\Server\Tool;
use Laravel\Mcp\Server\Tools\ToolSearch;
use Laravel\Mcp\Server\Transport\FakeTransporter;
use Laravel\Mcp\Server\Transport\HttpTransport;
use Laravel\Mcp\Transport\JsonRpcRequest;
use Laravel\Mcp\Transport\JsonRpcResponse;
use ReflectionClass;
use Throwable;

/**
 * Base of an MCP server without a login. A project gives it a name, a version, instructions and tools
 * (plain `Laravel\Mcp\Server\Tool` classes) and registers it with {@see PublicMcp::web()}.
 *
 * It serves tools only. Whatever breaks on our side is reported and answered with {@see FAILURE},
 * also with `app.debug` on: the address is public, and so is every word it sends.
 */
abstract class PublicMcpServer extends Server
{
    public const FAILURE = 'The request failed because of an error on our side. Try again once, and if it still fails, try later.';

    protected array $capabilities = [
        self::CAPABILITY_TOOLS => ['listChanged' => false],
    ];

    protected array $methods = [
        'initialize' => Initialize::class,
        'server/discover' => Discover::class,
        'ping' => Ping::class,
        'subscriptions/listen' => Listen::class,
        'tools/list' => ListTools::class,
        'tools/call' => CallPublicTool::class,
    ];

    private ?Throwable $startFailure = null;

    private ?PublicServerMisconfigured $misconfigured = null;

    /** The name in the journal's `server` column. */
    public static function journalName(): string
    {
        return Str::limit(Str::kebab(class_basename(static::class)), 64, '');
    }

    /**
     * Whether the server has a tool of that name, for the caller of the current request.
     *
     * @internal
     */
    public static function offers(string $tool): bool
    {
        $server = app()->make(static::class, ['transport' => new FakeTransporter]);
        $server->start();

        return $server->startFailure === null
            && $server->createContext()->tools()->contains(fn (Tool $offered): bool => $offered->name() === $tool);
    }

    public function start(): void
    {
        try {
            // `Mcp::web()` would serve it without the switch, the limits and the journal.
            if ($this->transport instanceof HttpTransport && PublicCall::current()->server() === null) {
                throw new PublicServerMisconfigured('Register a public MCP server ['.static::class.'] with PublicMcp::web(), not Mcp::web().');
            }

            parent::start();
            $this->assertPublic();
        } catch (Throwable $e) {
            // Told to the caller, in general words, once there is a request to answer.
            $this->startFailure = $e;
            $this->transport->onReceive($this->handle(...));
        }

        // Last, so that neither boot() nor a redeclared list brings back the method that shows exceptions.
        $this->methods['tools/call'] = CallPublicTool::class;
    }

    public function handle(string $rawMessage): void
    {
        try {
            parent::handle($rawMessage);
        } catch (Throwable $e) {
            if ($e !== $this->misconfigured) {
                $this->transport->send($this->failure($e, PublicCall::current()->requestId)->toJsonRpcResponse()->toJson());
            }
        }

        if ($this->misconfigured !== null) {
            throw $this->misconfigured;
        }
    }

    /** @return iterable<JsonRpcResponse>|JsonRpcResponse */
    protected function runMethodHandle(JsonRpcRequest $request, ServerContext $context): iterable|JsonRpcResponse
    {
        $call = PublicCall::current();
        $call->runs($request->method);

        // Whatever its type: a JsonRpcException of the project is not an answer of the protocol.
        if ($this->startFailure !== null) {
            throw $this->failure($this->startFailure, $request->id);
        }

        try {
            if ($request->method === 'tools/list') {
                $context->tools()->each(self::assertOfferable(...));
            }

            $response = parent::runMethodHandle($request, $context);
        } catch (Throwable $e) {
            throw self::isAnswer($e) ? $e : $this->failure($e, $request->id);
        }

        if ($request->method === 'initialize') {
            $call->settle(CallOutcome::Ok);
        }

        return $response instanceof JsonRpcResponse ? $response : $this->guarded($response, $request);
    }

    protected function send(JsonRpcResponse $response, ServerContext $context, ?JsonRpcRequest $request = null): void
    {
        try {
            // laravel/mcp 1.1 sends an empty body for what JSON cannot hold, 1.4 an exception's message.
            json_encode($response->toArray(), JSON_THROW_ON_ERROR);

            parent::send($response, $context, $request);
        } catch (Throwable $e) {
            $failure = $this->failure($e, $request?->id);

            // A notification on the way: the answer itself is still to come.
            if (! array_key_exists('method', $response->content)) {
                $this->transport->send($failure->toJsonRpcResponse()->toJson());
            }
        }
    }

    /**
     * @param  iterable<JsonRpcResponse>  $messages
     * @return iterable<JsonRpcResponse>
     */
    private function guarded(iterable $messages, JsonRpcRequest $request): iterable
    {
        try {
            yield from $messages;
        } catch (Throwable $e) {
            yield $this->failure($e, $request->id)->toJsonRpcResponse();
        }
    }

    /**
     * An error the protocol itself defines, as opposed to an exception of the same class from the
     * project's code — of its client of another MCP server, say. They differ only in who threw them.
     */
    private static function isAnswer(Throwable $e): bool
    {
        $library = dirname((string) (new ReflectionClass(Server::class))->getFileName());

        // Not the library as a whole: its client lives there too.
        $ours = [__DIR__.DIRECTORY_SEPARATOR, $library.DIRECTORY_SEPARATOR.'Server', $library.DIRECTORY_SEPARATOR.'Transport'];

        return $e instanceof JsonRpcException && Str::startsWith($e->getFile(), $ours);
    }

    /**
     * Report what broke and turn it into the general answer.
     *
     * @throws PublicServerMisconfigured in tests, where the programmer is the one to tell
     */
    private function failure(Throwable $e, int|string|null $requestId): JsonRpcException
    {
        if ($e instanceof PublicServerMisconfigured && app()->runningUnitTests()) {
            throw $this->misconfigured = $e;
        }

        Failure::report($e);
        PublicCall::current()->settle(CallOutcome::Exception);

        return new JsonRpcException(self::FAILURE, ErrorCode::INTERNAL_ERROR->value, $requestId);
    }

    /**
     * The checks of a resolved tool, before it is listed or run.
     *
     * @internal
     *
     * @throws PublicServerMisconfigured
     */
    public static function assertOfferable(Tool $tool): void
    {
        // Once more: the list may have named it by an alias of the container.
        self::assertNotDiagnostic($tool);
        ToolDescription::check($tool);
    }

    private static function assertNotDiagnostic(Tool|string $tool): void
    {
        if (is_a($tool, AbstractDiagnosticTool::class, true)) {
            throw new PublicServerMisconfigured(sprintf(
                'Diagnostic tool [%s] cannot be offered on a public MCP server.',
                is_object($tool) ? $tool::class : $tool,
            ));
        }
    }

    /** @throws PublicServerMisconfigured */
    private function assertPublic(): void
    {
        foreach ($this->tools as $key => $entry) {
            // Its search and execute tools run the others on their own, past the handling of exceptions here.
            if ($key === ToolSearch::class) {
                throw new PublicServerMisconfigured('A public MCP server does not support ToolSearch: list the tools one by one.');
            }

            foreach (Arr::wrap($entry) as $tool) {
                self::assertNotDiagnostic($tool);
            }
        }

        if ($this->resources !== [] || $this->prompts !== [] || ($this->skills ?? []) !== []) {
            throw new PublicServerMisconfigured('A public MCP server serves tools only, not resources, prompts or skills.');
        }
    }
}
