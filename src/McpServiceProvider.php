<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp;

use Decocode\LaravelMcp\Capabilities\CapabilityResolver;
use Decocode\LaravelMcp\Capabilities\DatabaseCapabilityResolver;
use Decocode\LaravelMcp\Console\AccountCreateCommand;
use Decocode\LaravelMcp\Console\AccountGrantCommand;
use Decocode\LaravelMcp\Console\AccountListCommand;
use Decocode\LaravelMcp\Console\AccountRevokeCommand;
use Decocode\LaravelMcp\Console\AuditReportCommand;
use Decocode\LaravelMcp\Console\GrantsDiffCommand;
use Decocode\LaravelMcp\Console\GrantsPrintCommand;
use Decocode\LaravelMcp\Console\InstallCommand;
use Decocode\LaravelMcp\Console\MaskingAuditCommand;
use Decocode\LaravelMcp\Console\PublicPruneCommand;
use Decocode\LaravelMcp\Console\TokenIssueCommand;
use Decocode\LaravelMcp\Console\TokenRevokeCommand;
use Decocode\LaravelMcp\Http\Middleware\EnsureIpAllowed;
use Decocode\LaravelMcp\Http\Middleware\EnsureMcpOperator;
use Decocode\LaravelMcp\PublicServer\PublicCall;
use Decocode\LaravelMcp\Security\ColumnMasker;
use Decocode\LaravelMcp\Security\RedirectAllowlist;
use Decocode\LaravelMcp\Security\TableBlocklist;
use Decocode\LaravelMcp\Support\ConnectionRegistrar;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Routing\Events\RouteMatched;
use Illuminate\Support\Carbon;
use Illuminate\Support\ServiceProvider;
use Laravel\Passport\Passport;

class McpServiceProvider extends ServiceProvider
{
    /** Shown to any OAuth client this package is not configured to serve. Deliberately
     * generic: naming the product would make this response an allowlist oracle. */
    private const UNAUTHORIZED_CLIENT = 'This client is not authorized here.';

    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/mcp.php', 'mcp');

        $this->app->bind(CapabilityResolver::class, DatabaseCapabilityResolver::class);

        // Security layers are config-derived; bind so tools can type-hint them.
        $this->app->bind(ColumnMasker::class, fn (): ColumnMasker => ColumnMasker::fromConfig());
        $this->app->bind(TableBlocklist::class, fn (): TableBlocklist => TableBlocklist::fromConfig());

        // The public call in progress, for tools that type-hint it.
        $this->app->bind(PublicCall::class, fn (): PublicCall => PublicCall::current());

        // MUST run in register(): every provider registers before any boots, and
        // Passport defines its routes in its own boot().
        $this->disableUnusedPassportGrants();
    }

    public function boot(): void
    {
        // Register the dedicated read-only / control-plane DB connections.
        ConnectionRegistrar::register($this->app);

        $this->loadMigrationsFrom(__DIR__.'/../database/migrations');
        $this->loadViewsFrom(__DIR__.'/../resources/views', 'mcp');

        // IP allowlist guard for the MCP web route (see routes/ai.php snippet in the README).
        $this->app['router']->aliasMiddleware('mcp.ip-allowlist', EnsureIpAllowed::class);
        // Channel B operator gate for /oauth/authorize (register in the `web` group).
        $this->app['router']->aliasMiddleware('mcp.operator', EnsureMcpOperator::class);

        $this->bootPassportForMcp();

        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__.'/../config/mcp.php' => config_path('mcp.php'),
            ], 'mcp-config');

            $this->publishes([
                __DIR__.'/../database/migrations' => database_path('migrations'),
            ], 'mcp-migrations');

            // Publish-only, never loaded: a project without a public server must not get its table.
            $this->publishes([
                __DIR__.'/../database/public-migrations' => database_path('migrations'),
            ], 'mcp-public-migrations');

            $this->publishes([
                __DIR__.'/../resources/views' => resource_path('views/vendor/mcp'),
            ], 'mcp-oauth-views');

            $this->commands([
                InstallCommand::class,
                GrantsPrintCommand::class,
                GrantsDiffCommand::class,
                MaskingAuditCommand::class,
                AuditReportCommand::class,
                AccountCreateCommand::class,
                AccountListCommand::class,
                AccountGrantCommand::class,
                AccountRevokeCommand::class,
                TokenIssueCommand::class,
                TokenRevokeCommand::class,
                PublicPruneCommand::class,
            ]);
        }
    }

    /**
     * Configure Passport for MCP. Runs whenever the app has not opted out via
     * `mcp.oauth.manage_passport`, because Passport publishes its routes as soon
     * as this package is installed — including on channel-A-only deployments.
     * Unconditional: only the authorization view BINDING (without it the route 500s).
     * Gated on `http.enabled`: the MCP consent screen itself, and the token lifetimes.
     */
    private function bootPassportForMcp(): void
    {
        if (! $this->managesPassport()) {
            return;
        }

        // Passport injects the AuthorizationViewResponse as a method dependency on the
        // authorize controller, so it MUST be bound or the endpoint 500s — and the
        // route exists even on a channel-A-only deployment, hence an unconditional
        // bind. An app that drives its own Passport overrides it from AppServiceProvider,
        // whose boot() runs after package providers; a bind in the app's register()
        // would be overwritten by this one instead.
        Passport::authorizationView(function (array $parameters) {
            $client = $parameters['client'] ?? null;
            $request = $parameters['request'] ?? null;
            $requested = $request instanceof Request ? RedirectAllowlist::requested($request) : null;

            // Two decisions, deliberately asymmetric — the broad predicate only ever
            // CLOSES, the narrow one OPENS:
            //
            //   • Is this an MCP flow at all? Asked of the CLIENT (its registered
            //     redirects), because a request may legally omit `redirect_uri` and
            //     `redirect_uri[]=` arrives as an array. Whatever answers yes must never
            //     fall through to the app's own authorize view: that view is approvable,
            //     while the gate guarding this flow (`mcp.operator`) is wired by the app
            //     as part of channel B.
            //   • May an approvable consent screen be shown? Only for a requested
            //     redirect that is itself on the allowlist, and only with channel B on —
            //     the same predicate `EnsureMcpOperator` applies, so the screen can never
            //     be more permissive than the gate. Everything else in this branch is
            //     refused rather than rendered.
            if (RedirectAllowlist::isMcpClient(is_object($client) ? $client : null, $requested)) {
                return (bool) config('mcp.http.enabled', false) && RedirectAllowlist::allows($requested)
                    ? response()->view('mcp::oauth-consent', $parameters)
                    : self::refuseAuthorization($request);
            }

            // Any other client is one this package knows nothing about. Passport 13 is
            // headless and ships NO views, so rendering `passport::authorize` blind turns
            // a public route into a 500; refuse unless the app defined that view.
            if (! view()->exists('passport::authorize')) {
                return self::refuseAuthorization($request);
            }

            return response()->view('passport::authorize', $parameters);
        });

        // Passport and its OAuth server cast these to strings before any view is chosen, so an
        // array there is a public 500 (which ones depends on the Passport version). A listener
        // rather than middleware: it needs no wiring in the app and also works on cached routes.
        // `redirect_uri` is not listed: the OAuth server answers 400 to that shape by itself,
        // and the operator gate, where wired, refuses it before with 403.
        $this->app['router']->matched(static function (RouteMatched $event): void {
            if (! $event->route->named('passport.authorizations.authorize')) {
                return;
            }

            foreach (['response_type', 'client_id', 'scope', 'state', 'code_challenge', 'code_challenge_method', 'prompt'] as $name) {
                // The OAuth server reads the query, Passport's controller reads input().
                if (is_array($event->request->query($name)) || is_array($event->request->input($name))) {
                    abort(400, 'Malformed authorization request.');
                }
            }
        });

        // Token lifetimes are channel-B policy, so they only apply once it is on.
        if (! (bool) config('mcp.http.enabled', false)) {
            return;
        }

        // A leaked read-only MCP token should not be usable for a year (Passport's
        // default). claude.ai refreshes access tokens transparently. NOTE: these are
        // GLOBAL Passport lifetimes (all clients in the app) — channel B assumes
        // Passport is dedicated to MCP here (see the README prerequisite). NOTE(Octane):
        // now() is evaluated at boot; under Octane worker reuse freezes the expiry, so
        // move these to a per-request hook there.
        Passport::tokensExpireIn(Carbon::now()->addDays((int) config('mcp.oauth.token_ttl_days', 1)));
        Passport::refreshTokensExpireIn(Carbon::now()->addDays((int) config('mcp.oauth.refresh_ttl_days', 30)));
        Passport::personalAccessTokensExpireIn(Carbon::now()->addDays((int) config('mcp.oauth.personal_ttl_days', 90)));
    }

    /**
     * Turn off the Passport grants MCP never uses. Passport 13 registers the device
     * authorization flow by default and binds no view contract for it, so
     * GET /oauth/device answers 500 in every app that installs this package.
     * Opt back in with `mcp.oauth.device_grant_enabled` (strictly `true`, so a config
     * published with a string value stays off); the CHANGELOG entry says why the
     * surface is dropped rather than stubbed.
     *
     * The same Passport flag gates more than the routes: with the grant off,
     * `passport:purge` stops pruning `oauth_device_codes`, `passport:client` stops
     * offering the device flow, and `route('passport.device')` throws.
     */
    private function disableUnusedPassportGrants(): void
    {
        if (! $this->managesPassport() || config('mcp.oauth.device_grant_enabled', false) === true) {
            return;
        }

        // A public static property, not a setter — Passport exposes no API for this.
        // Absent on Passport 12, which has no device grant at all (composer allows ^12).
        if (property_exists(Passport::class, 'deviceCodeGrantEnabled')) {
            Passport::$deviceCodeGrantEnabled = false;
        }
    }

    /**
     * Refuse, and drop the request Passport has already stored. Its controller saves it in
     * the session before it calls the view, and Passport 12 approves a POST that carries no
     * `auth_token`, so a 403 alone would still leave the client one POST away from a code.
     */
    private static function refuseAuthorization(mixed $request): Response
    {
        if ($request instanceof Request && $request->hasSession()) {
            $request->session()->forget(['authToken', 'authRequest']);
        }

        return response(self::UNAUTHORIZED_CLIENT, 403);
    }

    /** Whether this package, rather than the app, configures Passport here. */
    private function managesPassport(): bool
    {
        // class_exists is defensive only — Passport is currently a hard dependency.
        return (bool) config('mcp.oauth.manage_passport', true) && class_exists(Passport::class);
    }
}
