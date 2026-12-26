<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Tests;

use Decocode\LaravelMcp\McpServiceProvider;
use Illuminate\Testing\TestResponse;
use Laravel\Mcp\Server\McpServiceProvider as LaravelMcpServiceProvider;
use Orchestra\Testbench\TestCase as Orchestra;

class TestCase extends Orchestra
{
    /** The current protocol: no handshake, everything in `_meta` and headers of each request. */
    public const MODERN = '2026-07-28';

    /** Protocols that start with `initialize`. */
    public const LEGACY = ['2025-03-26', '2025-06-18', '2025-11-25'];

    protected function getPackageProviders($app): array
    {
        return [
            LaravelMcpServiceProvider::class,
            McpServiceProvider::class,
        ];
    }

    /**
     * One MCP request over HTTP, written the way a client of that protocol version writes it.
     *
     * @param  array<string, mixed>  $params
     * @param  array<string, string>  $headers  added to the client's own
     * @param  array<string, mixed>|null  $clientInfo
     */
    public function mcp(
        string $uri,
        string $version,
        string $method,
        array $params = [],
        array $headers = [],
        ?array $clientInfo = null,
    ): TestResponse {
        [$body, $own] = $this->mcpMessage($version, $method, $params, $clientInfo);

        return $this->postJson($uri, $body, $headers + $own);
    }

    /**
     * @param  array<string, mixed>  $params
     * @param  array<string, mixed>|null  $clientInfo
     * @return array{array<string, mixed>, array<string, string>} body and headers
     */
    protected function mcpMessage(string $version, string $method, array $params, ?array $clientInfo): array
    {
        $headers = ['Accept' => 'application/json, text/event-stream'];

        if (! in_array($version, self::LEGACY, true)) {
            $params['_meta'] = [
                'io.modelcontextprotocol/protocolVersion' => $version,
                'io.modelcontextprotocol/clientCapabilities' => (object) [],
                ...$clientInfo === null ? [] : ['io.modelcontextprotocol/clientInfo' => $clientInfo],
                ...$params['_meta'] ?? [],
            ];
            $headers += ['MCP-Protocol-Version' => $version, 'Mcp-Method' => $method];
            $headers += isset($params['name']) ? ['Mcp-Name' => $params['name']] : [];
        } elseif ($method === 'initialize') {
            $params += [
                'protocolVersion' => $version,
                'capabilities' => (object) [],
                'clientInfo' => $clientInfo ?? ['name' => 'test', 'version' => '1.0'],
            ];
        } else {
            $headers += ['MCP-Protocol-Version' => $version];
        }

        return [
            ['jsonrpc' => '2.0', 'id' => 1, 'method' => $method, ...$params === [] ? [] : ['params' => $params]],
            $headers,
        ];
    }

    /** The first request of a client: `server/discover` or `initialize`. */
    public function mcpConnect(string $uri, string $version, ?array $clientInfo = null): TestResponse
    {
        return $this->mcp($uri, $version, $version === self::MODERN ? 'server/discover' : 'initialize', clientInfo: $clientInfo);
    }
}
