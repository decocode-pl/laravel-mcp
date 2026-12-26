<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

use Decocode\LaravelMcp\PublicServer\Contracts\RecognisesAssistant;
use Illuminate\Http\Request;
use Laravel\Mcp\Enums\MetaKey;
use Throwable;

/**
 * One request to a public MCP server. A tool that type-hints it in handle() learns which assistant
 * calls ({@see $assistant}) and may say how many results it returned ({@see countResults()}).
 *
 * It lives in the attributes of the HTTP request, so nothing outlasts the request in a
 * long-running worker. Outside a public server's route a tool gets an empty one.
 */
final class PublicCall
{
    /** A larger body is not read at all, and refused after the limits ({@see Http\RefuseUnsafeRequests}). */
    public const MAX_BODY_BYTES = 65_536;

    /** The method is caller's text too: any other one is journalled as null. */
    private const METHODS = [
        'initialize', 'server/discover', 'ping', 'subscriptions/listen', 'tools/list', 'tools/call',
        'resources/list', 'resources/read', 'resources/templates/list', 'prompts/list', 'prompts/get', 'completion/complete',
    ];

    private const JOURNALLED = ['tools/call', 'initialize'];

    private ?string $method = null;

    /** Tool name as sent, not yet known to be one of the server's. */
    private ?string $requestedTool = null;

    private ?string $tool = null;

    private ?CallOutcome $outcome = null;

    private ?int $results = null;

    private bool $journalled = false;

    private readonly int $startedAt;

    private ?int $finishedAt = null;

    /**
     * @param  class-string<PublicMcpServer>|null  $server
     * @param  string|null  $assistant  code given by the project's {@see RecognisesAssistant}
     */
    private function __construct(
        private readonly ?string $server = null,
        public readonly ?string $assistant = null,
        private readonly ?string $client = null,
        public readonly int|string|null $requestId = null,
    ) {
        $this->startedAt = hrtime(true);
    }

    /** How many results the tool returned, for the journal. */
    public function countResults(int $results): void
    {
        $this->results = max(0, $results);
    }

    /** @internal */
    public static function current(?Request $request = null): self
    {
        $attributes = ($request ?? request())->attributes;

        if (! $attributes->get(self::class) instanceof self) {
            $attributes->set(self::class, new self);
        }

        return $attributes->get(self::class);
    }

    /**
     * @internal
     *
     * @param  class-string<PublicMcpServer>  $server
     */
    public static function begin(Request $request, string $server): self
    {
        $content = (string) $request->getContent();
        $body = strlen($content) <= self::MAX_BODY_BYTES ? json_decode($content, true) : null;
        $body = is_array($body) ? $body : [];

        $id = $body['id'] ?? null;
        $method = $body['method'] ?? null;
        $params = is_array($body['params'] ?? null) ? $body['params'] : [];
        $clientInfo = self::clientInfo($method, $params);

        $call = new self(
            server: $server,
            assistant: self::recognise($request, $clientInfo),
            client: ClientName::clean($clientInfo['name'] ?? null),
            requestId: is_int($id) || is_string($id) ? $id : null,
        );

        $call->method = in_array($method, self::METHODS, true) ? $method : null;
        // Without an id it is a notification, which runs nothing.
        $call->journalled = array_key_exists('id', $body) && in_array($method, self::JOURNALLED, true);
        $call->requestedTool = $method === 'tools/call' && is_string($params['name'] ?? null) ? $params['name'] : null;

        $request->attributes->set(self::class, $call);

        return $call;
    }

    /** @internal the server runs this method */
    public function runs(string $method): void
    {
        $this->method = in_array($method, self::METHODS, true) ? $method : null;
        $this->journalled = in_array($method, self::JOURNALLED, true);
    }

    /** @internal the server looked the tool up: its name, or null when there is no such tool */
    public function resolved(?string $tool): void
    {
        $this->tool = $tool;
        $this->requestedTool = null;
    }

    /** @internal a failure on our side is never overwritten by the error answer that follows it */
    public function settle(CallOutcome $outcome): void
    {
        if ($this->outcome !== CallOutcome::Exception) {
            $this->outcome = $outcome;
        }
    }

    /** @internal refused by a limit: journalled whatever the method */
    public function refused(): void
    {
        $this->outcome = CallOutcome::Limit;
        $this->journalled = true;
    }

    /** @internal called again when a streamed answer ends */
    public function finish(): void
    {
        $this->finishedAt = hrtime(true);
    }

    /** @internal */
    public function isJournalled(): bool
    {
        return $this->server !== null && $this->journalled;
    }

    /** @internal */
    public function isRefusal(): bool
    {
        return $this->outcome === CallOutcome::Limit;
    }

    /** @internal @return class-string<PublicMcpServer>|null */
    public function server(): ?string
    {
        return $this->server;
    }

    /**
     * @internal
     *
     * @return array<string, int|string|null>
     */
    public function row(): array
    {
        return [
            'server' => $this->server::journalName(),
            'method' => $this->method,
            'tool' => $this->toolName(),
            'assistant' => $this->assistant,
            // Kept only to learn which programs the project does not recognise yet.
            'client' => $this->assistant === null ? $this->client : null,
            // Nothing settled it: answered with an error before the server ran the method.
            'outcome' => ($this->outcome ?? CallOutcome::ToolError)->value,
            'duration_ms' => intdiv(($this->finishedAt ?? hrtime(true)) - $this->startedAt, 1_000_000),
            'results' => $this->results,
        ];
    }

    /** Only a name the server really has: a made-up one is the caller's text. */
    private function toolName(): ?string
    {
        // After a failure of ours the lookup is what may have failed, so it is not tried again.
        if ($this->tool === null && $this->requestedTool !== null && $this->outcome !== CallOutcome::Exception) {
            try {
                $this->resolved($this->server::offers($this->requestedTool) ? $this->requestedTool : null);
            } catch (Throwable $e) {
                ReportsOnce::report('journal-tool', $e);
            }
        }

        return $this->tool === null ? null : mb_substr($this->tool, 0, 128);
    }

    /**
     * @param  array<string, mixed>  $params
     * @return array<string, mixed>|null
     */
    private static function clientInfo(mixed $method, array $params): ?array
    {
        $meta = is_array($params['_meta'] ?? null) ? $params['_meta'] : [];
        $info = $meta[MetaKey::CLIENT_INFO->value] ?? ($method === 'initialize' ? $params['clientInfo'] ?? null : null);

        return is_array($info) ? $info : null;
    }

    /** @param  array<string, mixed>|null  $clientInfo */
    private static function recognise(Request $request, ?array $clientInfo): ?string
    {
        $class = config('mcp.public.assistant');

        if ($class === null) {
            return null;
        }

        try {
            $recogniser = app($class);

            if (! $recogniser instanceof RecognisesAssistant) {
                throw new PublicServerMisconfigured(
                    'Config [mcp.public.assistant] must name a class implementing ['.RecognisesAssistant::class.'].'
                );
            }

            $assistant = $recogniser->recognise($request, $clientInfo);
        } catch (Throwable $e) {
            // Knowing who asks is a statistic; it must not cost the answer.
            ReportsOnce::report('assistant', $e);

            return null;
        }

        return $assistant !== null && preg_match('/\A[a-z0-9-]{1,32}\z/', $assistant) === 1 ? $assistant : null;
    }
}
