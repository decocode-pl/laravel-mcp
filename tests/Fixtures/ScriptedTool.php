<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Tests\Fixtures;

use Closure;
use Decocode\LaravelMcp\PublicServer\PublicCall;
use Illuminate\Contracts\JsonSchema\JsonSchema;
use Laravel\Mcp\Request;
use Laravel\Mcp\Response;
use Laravel\Mcp\Server\Attributes\Description;
use Laravel\Mcp\Server\Attributes\Title;
use Laravel\Mcp\Server\Tool;
use Laravel\Mcp\Server\Tools\Annotations\IsReadOnly;

/** A plain, well described tool of a fictional shop; a test scripts what each part of it does. */
#[Title('Search products')]
#[Description('Finds products of the shop.')]
#[IsReadOnly]
class ScriptedTool extends Tool
{
    protected string $name = 'search_products';

    /** @var (Closure(Request, PublicCall): mixed)|null */
    public static ?Closure $handle = null;

    public static ?Closure $schema = null;

    public static ?Closure $shouldRegister = null;

    public static int $runs = 0;

    public static function reset(): void
    {
        self::$handle = self::$schema = self::$shouldRegister = null;
        self::$runs = 0;
    }

    public function handle(Request $request, PublicCall $call): mixed
    {
        self::$runs++;

        return self::$handle === null ? Response::text('2 products') : (self::$handle)($request, $call);
    }

    public function schema(JsonSchema $schema): array
    {
        return self::$schema === null ? ['phrase' => $schema->string()] : (self::$schema)($schema);
    }

    public function shouldRegister(): bool
    {
        return self::$shouldRegister === null || (self::$shouldRegister)();
    }
}
