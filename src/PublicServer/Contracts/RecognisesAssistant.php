<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer\Contracts;

use Illuminate\Http\Request;

/**
 * Tells which AI assistant a request comes from — set the class in `mcp.public.assistant`.
 */
interface RecognisesAssistant
{
    /**
     * A short code of the assistant (`[a-z0-9-]`, up to 32 characters), or null when not recognised;
     * any other shape counts as null. Called once per request, before the limits, so keep it cheap.
     *
     * @param  array<string, mixed>|null  $clientInfo  what the program says about itself, if it does:
     *                                                 every request of protocol 2026-07-28, only `initialize` before it
     */
    public function recognise(Request $request, ?array $clientInfo): ?string;
}
