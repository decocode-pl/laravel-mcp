<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Security;

use Illuminate\Http\Request;

/**
 * The single reader of `mcp.oauth.redirect_allowlist`.
 *
 * Client registration is public, so the allowlist is what pins an authorization code
 * to the claude.ai connector. The policy lived in two places — the operator middleware
 * and the authorization-view callback — and they had already drifted: one treated a
 * missing or array-shaped `redirect_uri` as "no match" (fail-closed), the other let it
 * fall through to a screen that could be approved. Same class of bug as a second reader
 * of the table blocklist would be, so there is one implementation and both call it.
 */
final class RedirectAllowlist
{
    /** @return list<string> */
    private static function all(): array
    {
        return array_values(array_filter(
            (array) config('mcp.oauth.redirect_allowlist', []),
            static fn (mixed $uri): bool => is_string($uri) && $uri !== ''
        ));
    }

    /**
     * The requested `redirect_uri`, but only when it is a plain string. `redirect_uri[]=`
     * arrives as an array and the parameter may be omitted entirely — both mean "no value
     * to compare", never a match.
     */
    public static function requested(Request $request): ?string
    {
        $redirect = $request->query('redirect_uri');

        return is_string($redirect) ? $redirect : null;
    }

    /** Exact match only — a trailing slash or a different case is a different endpoint. */
    public static function allows(?string $redirect): bool
    {
        return $redirect !== null && in_array($redirect, self::all(), true);
    }

    /**
     * Whether this authorization request belongs to an MCP connector — decided by the
     * CLIENT, not by the spelling of one parameter. OAuth lets a request omit
     * `redirect_uri` when the client registered exactly one (which is the claude.ai
     * connector's shape), so a check on the parameter alone answered "not MCP" for the
     * very flow it exists to recognise.
     */
    public static function isMcpClient(?object $client, ?string $requested = null): bool
    {
        if (self::allows($requested)) {
            return true;
        }

        $registered = self::registeredRedirects($client);

        // A shape nobody recognises is treated as a connector: that answer only ever
        // refuses, while "not MCP" would hand the client to the app's approvable view.
        if ($registered === null) {
            return true;
        }

        foreach ($registered as $uri) {
            if (self::allows($uri)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return list<string>|null Passport 13 exposes `redirect_uris` (array); 12 has
     *                           `redirect` (a comma-separated string). Null = the value is
     *                           there but its shape is unknown.
     */
    private static function registeredRedirects(?object $client): ?array
    {
        if ($client === null) {
            return [];
        }

        $raw = $client->redirect_uris ?? $client->redirect ?? null;

        // A custom client model may store the array without a cast, so the value arrives
        // as JSON text. Decode it rather than splitting it on commas.
        if (is_string($raw) && preg_match('/^\s*[\[{"]/', $raw) === 1) {
            $raw = json_decode($raw, true) ?? false;
        }

        $uris = match (true) {
            $raw === null => [],
            is_array($raw) => $raw,
            is_string($raw) => explode(',', $raw),
            default => null,
        };

        if ($uris === null || array_filter($uris, is_string(...)) !== $uris) {
            return null;
        }

        return array_values(array_filter(array_map(trim(...), $uris), static fn (string $uri): bool => $uri !== ''));
    }
}
