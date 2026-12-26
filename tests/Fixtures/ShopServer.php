<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Tests\Fixtures;

use Closure;
use Decocode\LaravelMcp\PublicServer\PublicMcpServer;

class ShopServer extends PublicMcpServer
{
    protected string $name = 'Example Shop';

    protected string $version = '1.0.0';

    protected string $instructions = 'Finds products of the example shop.';

    protected array $tools = [ScriptedTool::class];

    /** @var (Closure(self): void)|null changes the server while it boots */
    public static ?Closure $boot = null;

    protected function boot(): void
    {
        if (self::$boot !== null) {
            (self::$boot)->call($this, $this);
        }
    }
}
