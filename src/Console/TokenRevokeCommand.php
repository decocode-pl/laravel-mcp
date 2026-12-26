<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Console;

use Decocode\LaravelMcp\Console\Concerns\ResolvesMcpAccount;
use Illuminate\Console\Command;

/**
 * Revoke access tokens issued to an MCP account — by label (default) or all of
 * them. Complements mcp:token:issue; disabling the whole account
 * (mcp:account:revoke --disable) additionally stops capability resolution.
 */
class TokenRevokeCommand extends Command
{
    use ResolvesMcpAccount;

    protected $signature = 'mcp:token:revoke
        {account : MCP account id or name}
        {--name=mcp : Revoke only tokens with this label}
        {--all : Revoke every token for the account}';

    protected $description = 'Revoke Passport access tokens for an MCP account.';

    public function handle(): int
    {
        $account = $this->resolveAccount((string) $this->argument('account'));

        if ($account === null) {
            $this->components->error('MCP account not found.');

            return self::FAILURE;
        }

        $query = $account->tokens();

        if (! $this->option('all')) {
            $query->where('name', (string) $this->option('name'));
        }

        $revoked = 0;

        foreach ($query->get() as $token) {
            $token->revoke();
            $revoked++;
        }

        $this->components->info($revoked > 0
            ? "Revoked {$revoked} token(s) for account #{$account->getKey()} ({$account->name})."
            : "No matching tokens for account #{$account->getKey()}.");

        // An operator cutting off access reads this output, not the README.
        $this->components->warn(
            'This does not cut off a claude.ai connector: its refresh token stays valid. For that, set revoked on '
            .'its row in oauth_clients and on its tokens, see the README. Only if the app has the operator gate and '
            ."passport.guard is mcp_web, you can run mcp:account:revoke {$account->getKey()} --disable instead. It cuts "
            .'off every client of this account, Claude Code included, and no command turns the account back on.'
        );

        return self::SUCCESS;
    }
}
