<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

/**
 * The name a client program gives itself, made fit to store. It is free text from anyone, so only
 * listed characters survive, and what could identify a person is dropped rather than recognised.
 *
 * @internal
 */
final class ClientName
{
    public const MAX_LENGTH = 64;

    public static function clean(mixed $name): ?string
    {
        // An e-mail address is recognisable even without its `@`, so nothing of it is kept.
        if (! is_string($name) || preg_match('/[@\x{FF20}\x{FE6B}]|%40/u', $name) !== 0) {
            return null;
        }

        // Hex digits of an IPv6 address are partly letters, so dropping digits would leave a piece of it.
        // No program needs two colons in its name.
        if (preg_match('/[:\x{FF1A}\x{FE55}].*[:\x{FF1A}\x{FE55}]/su', $name) !== 0) {
            return null;
        }

        // More than two digits may be a phone number or an address, whatever separates them.
        $digits = preg_match_all('/\p{Nd}/u', $name) > 2 ? '' : '0-9';
        $kept = preg_replace(["~[^\\p{L}{$digits} _/-]~u", '/ +/'], ['', ' '], $name);

        // trim() twice: the cut may leave a space at the end.
        $kept = trim(mb_substr(trim((string) $kept), 0, self::MAX_LENGTH));

        return $kept === '' ? null : $kept;
    }
}
