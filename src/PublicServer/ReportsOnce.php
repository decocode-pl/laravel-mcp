<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

use Illuminate\Support\Facades\Cache;
use Throwable;

/**
 * report(), at most once a minute per reason. A fault of the journal or the configuration
 * repeats on every request, and anyone can send requests to a public server all day.
 *
 * Best effort while the default cache store is down. If it throws, the last report is remembered by
 * this process only, which under PHP-FPM means for one request; if it answers `false`, nothing is reported.
 *
 * @internal
 */
final class ReportsOnce
{
    /** @var array<string, int> the last report per reason, for when the cache is what failed */
    private static array $reported = [];

    public static function report(string $reason, Throwable $e): void
    {
        try {
            $first = Cache::add('mcp-public:reported:'.$reason, 1, 60);
        } catch (Throwable) {
            $first = (self::$reported[$reason] ?? 0) <= time() - 60;
            self::$reported[$reason] = $first ? time() : self::$reported[$reason];
        }

        if ($first) {
            Failure::log($e);
        }
    }
}
