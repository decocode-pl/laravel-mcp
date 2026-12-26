<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

use Laravel\Mcp\Enums\ErrorCode;
use Laravel\Mcp\Enums\MetaKey;
use Laravel\Mcp\Exceptions\JsonRpcException;

/**
 * Refuses a body the library would fail on, with a TypeError or while writing its own refusal: how much it checks by itself depends
 * on its version, and on a public address anyone could fill the error log that way all day.
 *
 * @internal
 */
final class RequestShape
{
    /** @throws JsonRpcException */
    public static function check(string $rawMessage): void
    {
        $message = json_decode($rawMessage, true);

        if (json_last_error() !== JSON_ERROR_NONE) {
            throw new JsonRpcException('Parse error: the body is not valid JSON.', ErrorCode::PARSE_ERROR->value);
        }

        if (! self::isObject($message)) {
            throw new JsonRpcException(
                'Invalid Request: the body must be one JSON-RPC object.',
                ErrorCode::INVALID_REQUEST->value,
            );
        }

        $id = $message['id'] ?? null;

        // Also `1e999`: infinity, which the library cannot write back into its answer.
        if ($id !== null && ! is_int($id) && ! is_string($id)) {
            throw new JsonRpcException('Invalid Request: the [id] must be text or a whole number.', ErrorCode::INVALID_REQUEST->value);
        }

        $params = $message['params'] ?? [];

        if (! self::isObject($params)) {
            throw self::invalid('params', 'an object', $id);
        }

        $meta = $params['_meta'] ?? [];

        if (! self::isObject($meta)) {
            throw self::invalid('_meta', 'an object', $id);
        }

        $clientInfo = MetaKey::CLIENT_INFO->value;

        foreach (['arguments' => $params, 'clientInfo' => $params, 'capabilities' => $params, $clientInfo => $meta] as $name => $holder) {
            if (! self::isObject($holder[$name] ?? [])) {
                throw self::invalid($name, 'an object', $id);
            }
        }

        foreach (['name', 'uri', 'cursor', 'protocolVersion'] as $name) {
            if (! is_string($params[$name] ?? '')) {
                throw self::invalid($name, 'a string', $id);
            }
        }

        $perPage = $params['per_page'] ?? 1;

        if (! is_int($perPage) || $perPage < 1) {
            throw self::invalid('per_page', 'a whole number above 0', $id);
        }
    }

    /** An empty JSON object and an empty list look the same once decoded, so both pass. */
    private static function isObject(mixed $value): bool
    {
        return is_array($value) && ($value === [] || ! array_is_list($value));
    }

    private static function invalid(string $name, string $expected, mixed $id): JsonRpcException
    {
        return new JsonRpcException("Invalid params: [{$name}] must be {$expected}.", ErrorCode::INVALID_PARAMS->value, $id);
    }
}
