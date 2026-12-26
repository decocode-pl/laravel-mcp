<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Security\RedirectAllowlist;
use Illuminate\Http\Request;

const ALLOWED_CALLBACK = 'https://claude.ai/api/mcp/auth_callback';

beforeEach(function () {
    config()->set('mcp.oauth.redirect_allowlist', [ALLOWED_CALLBACK]);
});

/** Stands in for a Passport 13 client (cast `redirect_uris`) without touching the database. */
function clientWith(mixed $registered): object
{
    return new class($registered)
    {
        public function __construct(public mixed $redirect_uris) {}
    };
}

/** Stands in for a Passport 12 client, which has only `redirect` (comma-separated). */
function legacyClientWith(string $registered): object
{
    return new class($registered)
    {
        public function __construct(public string $redirect) {}
    };
}

it('matches only an exact address', function (?string $candidate, bool $expected) {
    expect(RedirectAllowlist::allows($candidate))->toBe($expected);
})->with([
    'exact' => [ALLOWED_CALLBACK, true],
    'trailing slash' => [ALLOWED_CALLBACK.'/', false],
    'different case' => ['https://CLAUDE.ai/api/mcp/auth_callback', false],
    'prefix' => ['https://claude.ai/api/mcp', false],
    'attacker suffix' => [ALLOWED_CALLBACK.'.evil.example', false],
    'empty' => ['', false],
    'absent' => [null, false],
]);

it('reads a redirect_uri only when it is a plain string', function () {
    $string = Request::create('/oauth/authorize?redirect_uri='.urlencode(ALLOWED_CALLBACK));
    $arrayShaped = Request::create('/oauth/authorize?redirect_uri[]='.urlencode(ALLOWED_CALLBACK));
    $missing = Request::create('/oauth/authorize');

    expect(RedirectAllowlist::requested($string))->toBe(ALLOWED_CALLBACK);
    // An array is "no value to compare", never a match — the shape that slipped past a
    // check written against the parameter alone.
    expect(RedirectAllowlist::requested($arrayShaped))->toBeNull();
    expect(RedirectAllowlist::requested($missing))->toBeNull();
});

it('recognises the connector by what the client registered, not by the parameter', function () {
    // A request may legally omit redirect_uri when the client registered exactly one.
    expect(RedirectAllowlist::isMcpClient(clientWith([ALLOWED_CALLBACK]), null))->toBeTrue();
    expect(RedirectAllowlist::isMcpClient(clientWith([ALLOWED_CALLBACK]), 'https://other.example'))->toBeTrue();
    expect(RedirectAllowlist::isMcpClient(clientWith(['https://app.example/cb']), null))->toBeFalse();
    // Passport 12 has no `redirect_uris` at all — only `redirect`, comma-separated.
    expect(RedirectAllowlist::isMcpClient(legacyClientWith('https://app.example/cb,'.ALLOWED_CALLBACK), null))->toBeTrue();
    expect(RedirectAllowlist::isMcpClient(legacyClientWith('https://app.example/cb'), null))->toBeFalse();
    // A client model that stores the array without a cast hands us JSON text.
    expect(RedirectAllowlist::isMcpClient(clientWith('["'.ALLOWED_CALLBACK.'"]'), null))->toBeTrue();
    // No client or no registered redirects: fall back to the parameter.
    expect(RedirectAllowlist::isMcpClient(null, ALLOWED_CALLBACK))->toBeTrue();
    expect(RedirectAllowlist::isMcpClient(null, null))->toBeFalse();
    expect(RedirectAllowlist::isMcpClient(clientWith(null), null))->toBeFalse();
    expect(RedirectAllowlist::isMcpClient(clientWith([]), null))->toBeFalse();
});

it('treats redirects of an unknown shape as a connector, which only ever refuses', function (mixed $registered) {
    expect(RedirectAllowlist::isMcpClient(clientWith($registered), null))->toBeTrue();
})->with([
    'number' => 42,
    'broken JSON' => '[not json',
    'list of objects' => [[['uri' => 'https://app.example/cb']]],
    'list with a null' => [['https://app.example/cb', null]],
    'object' => fn () => new ArrayObject(['https://app.example/cb']),
    'collection' => fn () => collect(['https://app.example/cb']),
]);

it('ignores non-string entries in the configured allowlist', function () {
    config()->set('mcp.oauth.redirect_allowlist', [null, '', 42, ALLOWED_CALLBACK]);

    expect(RedirectAllowlist::allows(ALLOWED_CALLBACK))->toBeTrue();
    // An empty entry must not turn "no redirect_uri at all" into a match.
    expect(RedirectAllowlist::allows(''))->toBeFalse();
    expect(RedirectAllowlist::isMcpClient(null, null))->toBeFalse();
});
