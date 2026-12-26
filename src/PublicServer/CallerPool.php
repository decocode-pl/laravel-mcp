<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

use Illuminate\Http\Request;

/**
 * Who a request is counted with: a named group of address ranges, or its own address. The address
 * is `$request->ip()`, so it is as trustworthy as the project's trusted-proxy list.
 *
 * @internal
 */
final readonly class CallerPool
{
    private function __construct(public string $key, public int $limit) {}

    public static function of(Request $request): self
    {
        $ip = self::plain((string) $request->ip());
        $group = $ip === '' ? null : Settings::rangeOf($ip);

        return $group !== null
            ? new self("range:{$group}", Settings::positive('limits.per_range'))
            : new self('address:'.self::subscriber($ip), Settings::positive('limits.per_address'));
    }

    /** For a cache key: a plain hash of an IPv4 address is undone by trying them all. */
    public function id(): string
    {
        return hash_hmac('sha256', $this->key, (string) config('app.key'));
    }

    /** An IPv4 address written as IPv6 (`::ffff:192.0.2.1`) is the same caller as the plain one. */
    private static function plain(string $ip): string
    {
        $packed = @inet_pton($ip);

        return $packed !== false && strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10)."\xFF\xFF")
            ? (string) inet_ntop(substr($packed, 12))
            : $ip;
    }

    /** One subscriber holds a whole IPv6 /64, so counting full addresses would give them 2^64 counters. */
    private static function subscriber(string $ip): string
    {
        $packed = @inet_pton($ip);

        return $packed !== false && strlen($packed) === 16
            ? bin2hex(substr($packed, 0, 8)).'/64'
            : ($ip === '' ? 'unknown' : $ip);
    }
}
