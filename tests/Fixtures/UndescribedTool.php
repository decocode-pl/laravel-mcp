<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Tests\Fixtures;

use Laravel\Mcp\Response;
use Laravel\Mcp\Server\Tool;

/** Neither a title of its own nor a hint; works all the same. */
class UndescribedTool extends Tool
{
    protected string $name = 'undescribed';

    public function handle(): Response
    {
        return Response::text('works');
    }
}
