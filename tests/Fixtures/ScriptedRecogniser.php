<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Tests\Fixtures;

use Closure;
use Decocode\LaravelMcp\PublicServer\Contracts\RecognisesAssistant;
use Illuminate\Http\Request;

class ScriptedRecogniser implements RecognisesAssistant
{
    /** @var (Closure(Request, ?array<string, mixed>): ?string)|null */
    public static ?Closure $recognise = null;

    public function recognise(Request $request, ?array $clientInfo): ?string
    {
        return self::$recognise === null ? null : (self::$recognise)($request, $clientInfo);
    }
}
