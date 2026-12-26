<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

use DateTimeInterface;
use Illuminate\Support\Carbon;
use InvalidArgumentException;
use JsonException;
use RuntimeException;

/**
 * A short signed text for a URL: a tool hands it to an assistant, the website trusts what comes back
 * without a row in the database.
 *
 * SIGNED, NOT SECRET: anyone holding the text can read the data. It is also reusable until it
 * expires; where once matters, the project has to remember it.
 *
 * The text is `base64url(json).base64url(hmac)`. The key is derived from APP_KEY and the purpose, so
 * a text issued for one purpose is invalid for any other; texts signed with a key moved to
 * APP_PREVIOUS_KEYS stay valid until they expire.
 */
final readonly class SignedPayload
{
    private const CONTEXT = 'decocode/laravel-mcp signed payload v1:';

    /**
     * @param  string  $purpose  what the text is for, e.g. `cart`; part of the key
     * @param  int  $maxLength  longest text issued and read; checked before any cryptography
     */
    public function __construct(private string $purpose, private int $maxLength = 2000)
    {
        if ($purpose === '') {
            throw new InvalidArgumentException('A signed payload needs a purpose.');
        }
    }

    /**
     * @param  array<array-key, mixed>  $data
     *
     * @throws InvalidArgumentException the data does not fit in JSON or in the length limit
     * @throws RuntimeException there is no APP_KEY
     */
    public function issue(array $data, DateTimeInterface $expiresAt): string
    {
        $key = $this->keys()[0] ?? throw new RuntimeException('A signed payload cannot be issued without APP_KEY.');

        try {
            $json = json_encode([$expiresAt->getTimestamp(), $data], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION);
        } catch (JsonException $e) {
            throw new InvalidArgumentException('The data of a signed payload cannot be written as JSON: '.$e->getMessage(), 0, $e);
        }

        $body = self::encode($json);
        $text = $body.'.'.self::sign($body, $key);

        if (strlen($text) > $this->maxLength) {
            throw new InvalidArgumentException(sprintf(
                'The signed payload would have %d characters; the limit is %d.',
                strlen($text),
                $this->maxLength,
            ));
        }

        return $text;
    }

    /** Never throws, whatever it is given: the text comes from a URL, so also as an array. */
    public function read(mixed $text): ReadPayload
    {
        if (! is_string($text)
            || strlen($text) > $this->maxLength
            || preg_match('/\A([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\z/', $text, $parts) !== 1
            || ! $this->isSigned($parts[1], $parts[2])) {
            return ReadPayload::invalid();
        }

        $content = json_decode((string) base64_decode(strtr($parts[1], '-_', '+/'), true), true);

        if (! is_array($content) || ! is_int($content[0] ?? null) || ! is_array($content[1] ?? null)) {
            return ReadPayload::invalid();
        }

        return $content[0] <= Carbon::now()->getTimestamp()
            ? ReadPayload::expired()
            : ReadPayload::valid($content[1]);
    }

    /** Compared as text: decoding would accept several spellings of one signature. */
    private function isSigned(string $body, string $signature): bool
    {
        foreach ($this->keys() as $key) {
            if (hash_equals(self::sign($body, $key), $signature)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Keys of this purpose, the current one first; none without APP_KEY, whatever the previous ones are.
     *
     * @return list<string>
     */
    private function keys(): array
    {
        $current = config('app.key');

        if (! is_string($current) || self::raw($current) === '') {
            return [];
        }

        $keys = array_filter(
            array_map(self::raw(...), array_filter([$current, ...(array) config('app.previous_keys', [])], is_string(...))),
            static fn (string $key): bool => $key !== '',
        );

        return array_values(array_map(
            fn (string $key): string => hash_hkdf('sha256', $key, 32, self::CONTEXT.$this->purpose),
            $keys,
        ));
    }

    private static function raw(string $key): string
    {
        return str_starts_with($key, 'base64:') ? (string) base64_decode(substr($key, 7), true) : $key;
    }

    private static function sign(string $body, string $key): string
    {
        return self::encode(hash_hmac('sha256', $body, $key, true));
    }

    private static function encode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
