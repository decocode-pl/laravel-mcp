<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Models;

use Illuminate\Auth\AuthenticationException;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Laravel\Passport\HasApiTokens;
use Laravel\Passport\TransientToken;

/**
 * Dedicated MCP identity — NOT a real application user. The OAuth guard `mcp`
 * authenticates against this model; the audit log ties each call to it.
 * Capabilities are resolved from the mcp_abilities table (control-plane).
 */
class McpServiceAccount extends Authenticatable
{
    use HasApiTokens {
        withAccessToken as private attachAccessToken;
    }

    protected $connection = 'mcp_ctl';

    protected $table = 'mcp_accounts';

    protected $fillable = [
        'name',
        'description',
        'revoked_at',
    ];

    protected $casts = [
        'revoked_at' => 'datetime',
    ];

    /**
     * Only a Bearer token authenticates an MCP account. Passport's guard also resolves
     * accounts from a cookie derived from the app's session (`TransientToken`); that is
     * refused here, in the model, because a middleware would protect only the apps that
     * wire it.
     *
     * Untyped to fit both Passport 12 and 13, whose signatures differ.
     *
     * @throws AuthenticationException
     */
    public function withAccessToken($accessToken): static
    {
        if ($accessToken instanceof TransientToken) {
            throw new AuthenticationException;
        }

        return $this->attachAccessToken($accessToken);
    }

    public function abilities(): HasMany
    {
        return $this->hasMany(McpAbility::class, 'account_id');
    }

    /**
     * True when this account holds the given capability for the given scope.
     * A null / empty ability scope means "unrestricted".
     */
    public function hasCapability(string $capability, ?string $scope = null): bool
    {
        if ($this->revoked_at !== null) {
            return false;
        }

        return $this->abilities()
            ->where('capability', $capability)
            ->get()
            ->contains(fn (McpAbility $ability): bool => $ability->coversScope($scope));
    }
}
