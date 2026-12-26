<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

use Illuminate\Support\Arr;
use Symfony\Component\HttpFoundation\IpUtils;

/**
 * Reads `mcp.public`. A wrong value never lifts a limit and never closes the server: it counts
 * as the default, a wrong address range is skipped, and both are reported.
 *
 * @internal
 */
final class Settings
{
    private const DEFAULTS = [
        'limits.per_address' => 60,
        'limits.per_range' => 1200,
        'limits.total' => 3000,
        'journal.refusals_per_minute' => 300,
        'journal.keep_days' => 90,
    ];

    /** @param  key-of<self::DEFAULTS>  $key */
    public static function positive(string $key): int
    {
        $value = config("mcp.public.{$key}");
        $number = self::wholeNumber($value);

        if ($number !== null) {
            return $number;
        }

        self::complain($key, 'must be a whole number above 0; using '.self::DEFAULTS[$key]);

        return self::DEFAULTS[$key];
    }

    /** A whole number above 0, as an int or as digits (that is how `.env` gives it), else null. */
    public static function wholeNumber(mixed $value): ?int
    {
        // 9 digits: far above any sensible value and safely an int.
        $valid = is_int($value) || (is_string($value) && preg_match('/\A\d{1,9}\z/', $value) === 1);

        return $valid && (int) $value > 0 ? (int) $value : null;
    }

    /** Name of the first configured group of ranges the address belongs to. */
    public static function rangeOf(string $ip): ?string
    {
        $groups = config('mcp.public.limits.ranges') ?? [];

        if (! is_array($groups)) {
            self::complain('limits.ranges', 'must be an array of groups; ignored');

            return null;
        }

        foreach ($groups as $name => $ranges) {
            foreach (Arr::wrap($ranges) as $range) {
                if (! self::isRange($range)) {
                    self::complain("limits.ranges.{$name}", 'has an entry that is not an address or a CIDR range; skipped');

                    continue;
                }

                if (IpUtils::checkIp($ip, $range)) {
                    return (string) $name;
                }
            }
        }

        return null;
    }

    private static function isRange(mixed $range): bool
    {
        if (! is_string($range)) {
            return false;
        }

        [$address, $prefix] = explode('/', $range, 2) + [1 => null];
        $bits = match (true) {
            filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false => 32,
            filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false => 128,
            default => null,
        };

        return $bits !== null
            && ($prefix === null || (preg_match('/\A\d{1,3}\z/', $prefix) === 1 && (int) $prefix <= $bits));
    }

    private static function complain(string $key, string $problem): void
    {
        ReportsOnce::report("config:{$key}", new PublicServerMisconfigured("Config [mcp.public.{$key}] {$problem}."));
    }
}
