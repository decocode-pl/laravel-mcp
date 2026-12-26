<?php

declare(strict_types=1);

it('loads package config with safe read-only defaults', function () {
    expect(config('mcp.masking.placeholder'))->toBe('[masked]');
    expect(config('mcp.http.enabled'))->toBeFalse();
    expect(config('mcp.ip_allowlist.enabled'))->toBeTrue();
    expect(config('mcp.commands.enabled'))->toBeFalse();
});

it('keeps every package command inside the artisan-channel denylist pattern', function () {
    // The commands read and write the control plane — accounts, tokens, grants and, since
    // 0.3.6, the audit trail itself, whose report carries production SQL. Their protection
    // is the `mcp:*` entry in `commands.denylist`, which today has no reader in `src/`
    // because the artisan-over-MCP channel is not implemented. This test pins the half that
    // CAN be asserted now: every command this package registers is named so the pattern
    // covers it. Whoever builds that channel must enforce the denylist — and if a command
    // is ever named outside `mcp:`, this fails rather than shipping an exposed one.
    expect(config('mcp.commands.denylist'))->toContain('mcp:*');

    // Enumerated from the package's own classes, NOT by filtering the kernel for names that
    // already start with `mcp:` — that shape cannot fail on what it claims to check, because
    // a command named outside the pattern simply would not be in the list it asserts over.
    $ours = array_filter(
        glob(__DIR__.'/../../src/Console/*Command.php') ?: [],
        fn (string $file): bool => ! str_contains($file, 'Concerns')
    );

    expect($ours)->not->toBeEmpty();

    // Read from the declared `$signature`, so this holds without booting the command.
    $names = array_map(function (string $file): string {
        $defaults = (new ReflectionClass('Decocode\\LaravelMcp\\Console\\'.basename($file, '.php')))
            ->getDefaultProperties();

        return strtok(trim((string) ($defaults['signature'] ?? '')), " \t\n");
    }, $ours);

    foreach ($names as $name) {
        expect($name)->toStartWith('mcp:');
    }

    // And the two that carry the most: grants/account management, and the reader whose
    // output contains production SQL.
    expect($names)->toContain('mcp:audit:report')->toContain('mcp:masking:audit');
});

it('ships a non-empty table blocklist that hides control-plane tables', function () {
    $blocked = config('mcp.read.blocked_tables');

    expect($blocked)->toBeArray()->not->toBeEmpty();
    expect($blocked)->toContain('mcp_*');
    expect($blocked)->toContain('oauth_*');
});

it('registers the dedicated control-plane and read-only connections', function () {
    expect(config('database.connections.mcp_ctl'))->toBeArray();
    expect(config('database.connections.mcp_ro'))->toBeArray();

    // Write connection is absent until a write user is provisioned.
    expect(config('database.connections.mcp_rw'))->toBeNull();
});

it('registers the ip-allowlist middleware alias', function () {
    expect(app('router')->getMiddleware())->toHaveKey('mcp.ip-allowlist');
});

it('registers the channel-B operator middleware alias', function () {
    expect(app('router')->getMiddleware())->toHaveKey('mcp.operator');
});

it('ships OAuth defaults that expose nothing until channel B is enabled', function () {
    // Redirect allowlist is pre-pointed at the claude.ai callbacks.
    expect(config('mcp.oauth.redirect_allowlist'))
        ->toContain('https://claude.ai/api/mcp/auth_callback');

    // The package manages Passport by default. Two parts of that bootstrap apply even
    // with channel B off, because Passport publishes its routes regardless: the device
    // grant is turned off, and the authorization view is bound (the consent SCREEN and
    // the token lifetimes stay behind http.enabled — see PassportRoutesTest).
    expect(config('mcp.oauth.manage_passport'))->toBeTrue();
    expect(config('mcp.oauth.device_grant_enabled'))->toBeFalse();
    expect(config('mcp.http.enabled'))->toBeFalse();
});

it('ships the namespaced consent view', function () {
    expect(view()->exists('mcp::oauth-consent'))->toBeTrue();
});
