<?php

declare(strict_types=1);

return [

    /*
    |--------------------------------------------------------------------------
    | Database connections (data-plane + control-plane)
    |--------------------------------------------------------------------------
    | The package registers dedicated MySQL connections backed by table-scoped
    | users. `read` (mcp_ro) is SELECT-only — the HARD read-only guarantee.
    | `control` (mcp_ctl) owns only the mcp_, oauth_ and audit tables. `write`
    | (mcp_rw) is provisioned later, only when write capability is enabled.
    */
    'db' => [
        'host' => env('MCP_DB_HOST', '127.0.0.1'),
        'port' => env('MCP_DB_PORT', '3306'),
        'database' => env('MCP_DB_DATABASE'),
        'charset' => 'utf8mb4',
        'collation' => 'utf8mb4_unicode_ci',

        'control' => [
            'username' => env('MCP_DB_CTL_USERNAME'),
            'password' => env('MCP_DB_CTL_PASSWORD'),
        ],
        'read' => [
            'username' => env('MCP_DB_RO_USERNAME'),
            'password' => env('MCP_DB_RO_PASSWORD'),
        ],
        'write' => [
            'username' => env('MCP_DB_RW_USERNAME'),
            'password' => env('MCP_DB_RW_PASSWORD'),
        ],
    ],

    // Connection used for the package's own migrations (null = default connection,
    // i.e. same database as the app). Point elsewhere for a physically separate MCP DB.
    'migration_connection' => env('MCP_MIGRATION_CONNECTION'),

    /*
    |--------------------------------------------------------------------------
    | Capabilities
    |--------------------------------------------------------------------------
    | Global kill-switches for `delete` and `write`: even an account granted
    | the capability cannot exercise it until the matching switch is explicitly
    | turned on. Both default to OFF.
    */
    'capabilities' => [
        'delete_enabled' => (bool) env('MCP_DELETE_ENABLED', false),
        'write_enabled' => (bool) env('MCP_WRITE_ENABLED', false),
    ],

    /*
    |--------------------------------------------------------------------------
    | Read restriction — Layer A: table blocklist (deny-list)
    |--------------------------------------------------------------------------
    | Whole tables never readable via MCP (queries + schema introspection).
    | Package ships safe defaults; extend per project via MCP_READ_BLOCKED_TABLES
    | or in the published config. Wildcards (prefix*) supported. The system
    | tables that hold values or statements are blocked in code, whatever this list says.
    */
    'read' => [
        'blocked_tables' => array_values(array_unique(array_merge([
            'mcp_*', 'oauth_*',
            'sessions', 'password_resets', 'password_reset_tokens', 'personal_access_tokens',
            'failed_jobs', 'jobs', 'job_batches', 'cache', 'cache_locks', 'telescope_*',
        ], array_filter(array_map('trim', explode(',', (string) env('MCP_READ_BLOCKED_TABLES', ''))))))),

        // Connection tools read through — SELECT-only mcp_ro by default.
        'connection' => env('MCP_READ_CONNECTION', 'mcp_ro'),

        'max_rows' => (int) env('MCP_READ_MAX_ROWS', 500),
        'timeout_seconds' => (int) env('MCP_READ_TIMEOUT', 10),
    ],

    /*
    |--------------------------------------------------------------------------
    | Read restriction — Layer B: column masking (always ON, deny-by-default)
    |--------------------------------------------------------------------------
    | Columns whose name matches a pattern are masked in output regardless of
    | which tool/query surfaced them. `allowlist` un-masks specific columns;
    | `partial` maps a column to a partial masker (recognisable, not readable).
    */
    'masking' => [
        'patterns' => [
            // Credentials & secrets
            '*password*', '*passwd*', '*secret*', 'remember_token', '*token*',
            '*api_key*', '*apikey*', '*api_secret*',
            // Financial / national identifiers
            '*bank*', '*iban*', '*pesel*', '*nip*', '*passport*', '*ssn*',
            '*tax_id*', '*card*', '*cvv*', '*cvc*',
            // Direct PII present in virtually every app — masked by default to
            // honour deny-by-default. Un-mask a field a project needs for
            // diagnosis via `allowlist`, or soften it via `partial` (which is
            // keyed by EXACT column name, not a pattern — see below). Categories
            // that CAN be matched broadly are, so no column-name variant slips
            // through: address (`*address*` — masks FK/morph `address_id` /
            // `addressable_type` too; allowlist the ones you need for joins),
            // ssn, zip, dob, birth. Person names CANNOT go broad — a bare
            // `*name*` collides with entity/lookup names (event/category), and
            // the masker is column-name only (no table context) — so names are
            // enumerated for common variants (with/without underscore). This is
            // best-effort: a bare `name`, `city`, or an unlabelled person column
            // (e.g. `applicant`, `holder`) is NOT auto-masked — review your
            // schema and add project-specific patterns for anything unusual.
            '*email*', '*phone*', '*mobile*', '*first_name*', '*firstname*',
            '*last_name*', '*lastname*', '*surname*', '*full_name*', '*fullname*',
            '*middle_name*', '*maiden_name*', '*given_name*', '*family_name*',
            '*street*', '*address*', '*postal*', '*postcode*', 'post_code',
            '*zip*', '*birth*', '*dob*', '*user_agent*',
        ],
        // Un-masked even though they match a pattern: verification timestamps
        // carry no PII (just "when verified") but match `*email*` / `*phone*` /
        // `*mobile*`. Also keeps them freely filterable (an un-masked column is).
        'allowlist' => ['email_verified_at', 'phone_verified_at', 'mobile_verified_at'],
        // Keyed by EXACT column name (NOT a pattern): `'email' => 'email'` softens
        // only a column literally named `email`; `customer_email` still matches
        // `*email*` and is fully redacted. List each concrete column you want softened.
        //
        // Maskers: 'email' (j***@domain) | 'last4' (****1234, DIGITS only — useless on
        // a hex/alphanumeric code, which it would strip to whatever digits it happens to
        // contain) | 'fingerprint' ([fp:9a3c1f2b7d04], a keyed HMAC of the value).
        //
        // 'fingerprint' answers "are these two rows the same value?" without revealing
        // it — two vouchers sharing a code, a repeated external reference, a duplicated
        // invoice number all show an EQUAL fingerprint. The key is derived from APP_KEY,
        // so nobody can confirm a candidate value offline and nothing correlates across
        // deployments (no APP_KEY → falls back to the full placeholder). It reveals the
        // column's equivalence classes, which is the point for an identifier and a
        // linkage leak for personal data — use it on codes/references, not on `email`
        // or `date_of_birth`.
        'partial' => [],     // e.g. 'email' => 'email', 'voucher_code' => 'fingerprint'
        'placeholder' => '[masked]',

        // Table-qualified masking (0.3.0): the same column name can be PII in one
        // table and a harmless label in another — `customers.name` is a person,
        // `tracks.name` an entity; `revisions.old`/`new` hold values that in other
        // tables are not PII. Name-based patterns above cannot tell them apart
        // (they see only the column name), so these two maps add per-table
        // precision on top. Applied ONLY when the tool knows the source table
        // (schema_describe, count_rows, order_inspect, and single-table SELECTs in
        // read_query — a JOIN result has no single source table and stays
        // name-based). Keys AND column entries are glob patterns (`*` wildcard);
        // a `'*'` table key applies to every table.
        //
        // table_patterns — mask these columns within matching tables:
        'table_patterns' => [
            // 'customers' => ['name'],            // person name in this table only
            // 'revisions' => ['old', 'new'],      // audit before/after values
            // '*'         => ['ip', 'ip_forwarded'],  // any table with a raw IP
        ],
        // table_allowlist — un-mask these columns within matching tables. This is
        // the most specific rule and wins over everything, so it can expose a
        // globally-masked column in ONE table without exposing it everywhere — e.g.
        // a FK the broad `*address*` pattern masks, needed for joins in one table.
        // CAUTION: a glob table key (`'*'`, `orders*`) lifts the mask across EVERY
        // matching table (and view) — keep keys specific. `mcp:masking:audit` will
        // flag anything you accidentally leave un-masked.
        'table_allowlist' => [
            // 'orders' => ['address_id'],
        ],

        // filterable (0.3.4; extended to read_query in 0.3.5) — columns that stay FULLY
        // MASKED in output but may be referenced in a `count_rows` predicate OR in a
        // `read_query` WHERE clause. Read the difference before opting a column in:
        // count_rows answers with an INTEGER, read_query returns the matching ROW — so a
        // caller holding the value learns the record it belongs to, not just how many rows
        // carry it. That is usually the point (the order behind a voucher code from a
        // customer's ticket) and it is also the extra disclosure. ORDER BY / GROUP BY /
        // HAVING never accept a masked column, filterable or not. Masking hides a value; this decides
        // whether the caller may ASK about a value it already has from elsewhere (a
        // voucher code quoted in a customer ticket, an order reference from an e-mail).
        // Without it the only way to make a column filterable is to un-mask it, i.e. to
        // start printing credentials into transcripts — the wrong trade.
        //
        // Allowed shapes ONLY: `col = 'value'`, `col IN ('a','b')`, `col IS [NOT] NULL`
        // (MaskedPredicateGuard), value QUOTED, at most 50 values per call. LIKE/REGEXP,
        // ranges, arithmetic/bitwise operators, casts, functions and comparisons to
        // another column are refused — those turn a masked value into something
        // SEARCHABLE rather than confirmable. A bare number is refused too: MySQL would
        // compare a string column numerically and match on its leading digits.
        //
        // WHEN IT IS SAFE — measure, do not eyeball. The cap of 50 values per call is
        // NOT a cap on how many values a caller may test: with the shipped throttle of
        // 60 requests/minute that is 3 000 per minute, ~4.3 MILLION per day. So the
        // domain has to be too large to walk:
        //   SAFE      ≳2^40 — a 10+ character hex/base32 code, a UUID, a hash.
        //   NOT SAFE  ≤10^8 or sequential — an 8-digit reference falls in ~23 days, a
        //             6-digit code in ~4 HOURS, and a sequential id needs no guessing.
        //   NEVER     low-entropy personal data: `email` (guessable from a list →
        //             membership oracle in ONE call), `date_of_birth` (~29k values),
        //             `postcode` (~30k), `phone`. There the count alone answers "is this
        //             person in your database", which is exactly what masking was for.
        // Order numbers, invoice numbers and external references are usually sequential
        // or short — do NOT list them here on the assumption that they are "references".
        // (They are fine for `partial => fingerprint` above: that involves no predicate.)
        // Note the throttle is a MANUAL step in routes/ai.php, not enforced by this
        // package — without it the numbers above are unbounded.
        //
        // The compared value is sent to MySQL as a literal in the statement text, so it
        // can also land in general_log / slow_query_log / performance_schema and in any
        // APM that records SQL (Sentry, Telescope). Before enabling this, confirm those
        // sinks are off or scrubbed for this connection.
        //
        // Same shape as the maps above (table-pattern => column-patterns), EXCEPT that a
        // wildcard TABLE key is dropped rather than honoured — it would make a column
        // filterable in every table, including ones you have not reviewed, and
        // filterability is a judgement about one column in one table. Name the table
        // outright; column-side globs are fine. `mcp:masking:audit` reports ignored keys.
        'filterable' => [
            // 'gift_card_items' => ['voucher_code'],   // 10-char hex; equality only
        ],

        // PR-001: recursively mask PII nested inside JSON/serialized columns
        // (e.g. print_job_payloads) by key name, not just top-level columns.
        // (Nested keys carry no table context — they use the name-based rules.)
        'scrub_json' => (bool) env('MCP_MASK_SCRUB_JSON', true),
    ],

    /*
    |--------------------------------------------------------------------------
    | Artisan commands over MCP (deny-by-default allowlist)
    |--------------------------------------------------------------------------
    | Never expose "*". `denylist` is shipped by the package and cannot be
    | overridden by the allowlist. Each allowlisted command declares required
    | capability + per-tier argument policy (forced/blocked/allowed).
    */
    'commands' => [
        'enabled' => (bool) env('MCP_COMMANDS_ENABLED', false),

        // Hard denylist — allowlist can never re-enable these.
        'denylist' => [
            'mcp:*', 'migrate*', 'db:wipe', 'db:seed', 'tinker',
            'queue:flush', 'queue:clear', 'key:generate', 'config:*', 'schema:*',
        ],

        // Per-command policy. Empty by default — opt in explicitly per project.
        // 'orders:reconcile' => [
        //     'tiers' => [
        //         'read'  => ['options' => ['--dry-run' => ['force' => true], '--execute' => ['block' => true]]],
        //         'write' => ['options' => ['--execute' => ['allow' => true]]],
        //     ],
        //     'arguments' => ['order_id' => ['allow' => true, 'type' => 'int']],
        //     'timeout' => 60,
        // ],
        'allowlist' => [],
    ],

    /*
    |--------------------------------------------------------------------------
    | Authorization
    |--------------------------------------------------------------------------
    | Guard that authenticates the MCP identity. The `mcp` Passport guard is
    | wired in F3 (see the mcp:install snippet). Tools resolve the calling
    | account through it to gate capabilities.
    */
    'auth' => [
        'guard' => env('MCP_AUTH_GUARD', 'mcp'),
    ],

    /*
    |--------------------------------------------------------------------------
    | Domain tools (config-driven, ship nothing project-specific)
    |--------------------------------------------------------------------------
    | order.inspect only registers once configured for a project, so the public
    | package carries no client table names. Example:
    |
    | 'order_inspect' => [
    |     'table' => 'orders', 'id_column' => 'id',
    |     'related' => [['table' => 'order_items', 'foreign_key' => 'order_id', 'limit' => 50]],
    | ],
    */
    'tools' => [
        'order_inspect' => [],
    ],

    /*
    |--------------------------------------------------------------------------
    | Transport & exposure
    |--------------------------------------------------------------------------
    | Channel A (SSH/tunnel) is the default, infra-managed path — nothing to
    | toggle here. Channel B (public HTTPS for claude.ai) is OFF by default.
    */
    'http' => [
        'enabled' => (bool) env('MCP_HTTP_ENABLED', false),
        'domain' => env('MCP_HTTP_DOMAIN'),
        'prefix' => env('MCP_ROUTE_PREFIX', 'mcp'),

        // Rate limit for the public MCP route (requests/minute), applied via the
        // throttle middleware in the routes/ai.php snippet.
        'throttle' => (int) env('MCP_HTTP_THROTTLE', 60),
    ],

    'ip_allowlist' => [
        'enabled' => (bool) env('MCP_IP_ALLOWLIST_ENABLED', true),
        'allowed' => array_values(array_filter(array_map(
            'trim',
            explode(',', (string) env('MCP_IP_ALLOWLIST', '127.0.0.1,::1'))
        ))),
    ],

    /*
    |--------------------------------------------------------------------------
    | Channel B — claude.ai OAuth (operator gate + consent)
    |--------------------------------------------------------------------------
    | claude.ai connects via full OAuth 2.1 + PKCE. The package ships the whole
    | operator-authorization layer (the `mcp.operator` middleware + consent view
    | + Passport bootstrap); a project only wires it up and fills ONE hook —
    | "who may authorize a connector". Two ways to answer that:
    |
    |   • operator_gate  — a Gate ability checked against the operator guard's
    |     user (the simple, idiomatic path). Define it in a service provider:
    |         Gate::define('mcp-operator', fn ($u) => $u->hasRole('Super Admin'));
    |
    |   • operator_check — a class implementing Contracts\McpOperatorCheck
    |     (authorize(Request): bool + serviceAccountId(): ?int). Takes precedence
    |     over the gate when set; use it for logic a Gate can't express, or to
    |     pick the service account dynamically.
    |
    | Most of this block is inert until channel B is enabled (`http.enabled`).
    | Two exceptions, because Passport publishes its own routes as soon as this
    | package is installed: `device_grant_enabled` (below) and the binding of the
    | authorization view — without them `/oauth/device` and `/oauth/authorize`
    | answer 500 on a channel-A-only deployment. The consent SCREEN and the token
    | lifetimes stay behind `http.enabled`.
    */
    'oauth' => [
        // Service account whose id becomes the issued token's `sub` (resource
        // owner). Provision it with `mcp:account:create <name>` + grant `read`.
        'account' => env('MCP_OAUTH_ACCOUNT'),

        // Only these redirect_uri values may receive an authorization code —
        // client registration is public, so this pins the delivery channel to
        // claude.ai. (The consent screen, which the operator gate forces on every
        // request, pins the recipient.)
        'redirect_allowlist' => array_values(array_filter(array_map('trim', explode(',', (string) env(
            'MCP_OAUTH_REDIRECT_ALLOWLIST',
            'https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback'
        ))))),

        // Operator hook (see block above). operator_check wins over operator_gate.
        'operator_guard' => env('MCP_OAUTH_OPERATOR_GUARD', 'web'),
        'operator_gate' => env('MCP_OAUTH_OPERATOR_GATE'),       // e.g. 'mcp-operator'
        'operator_check' => null,                                // e.g. App\Mcp\SuperAdminOperator::class
        'operator_login_route' => env('MCP_OAUTH_OPERATOR_LOGIN_ROUTE', 'login'),

        // Session guard the service account is logged into as the OAuth resource
        // owner. Register it in config/auth.php (see `mcp:install --with-oauth`).
        'web_guard' => env('MCP_OAUTH_WEB_GUARD', 'mcp_web'),

        // Let the package configure Passport (authorization view binding + device
        // grant off always; consent view + short token lifetimes once channel B is on).
        // Forcing the consent screen is the operator gate's job. Turn OFF if your app
        // already manages Passport itself and you want full control.
        'manage_passport' => (bool) env('MCP_OAUTH_MANAGE_PASSPORT', true),

        // Passport's device authorization flow. Off by default: this package never
        // uses it and Passport 13 publishes it with no view bound, so /oauth/device
        // 500s. Turn ON only if the app itself drives that flow AND binds its device
        // views (see README). Only `true` turns it on: a `(bool)` cast would read
        // `off`, `no` or a typo as ON, because env() hands those over as strings.
        'device_grant_enabled' => env('MCP_OAUTH_DEVICE_GRANT_ENABLED', false) === true,

        'token_ttl_days' => (int) env('MCP_OAUTH_TOKEN_TTL_DAYS', 1),
        'refresh_ttl_days' => (int) env('MCP_OAUTH_REFRESH_TTL_DAYS', 30),
        'personal_ttl_days' => (int) env('MCP_OAUTH_PERSONAL_TTL_DAYS', 90),
    ],

    /*
    |--------------------------------------------------------------------------
    | Audit log (control-plane)
    |--------------------------------------------------------------------------
    */
    'audit' => [
        'connection' => 'mcp_ctl',
        'table' => 'mcp_audit_log',
    ],

    /*
    |--------------------------------------------------------------------------
    | Public MCP server (no login)
    |--------------------------------------------------------------------------
    | Settings of servers a project builds on PublicServer\PublicMcpServer and
    | registers with PublicMcp::web(). Unrelated to the diagnostics above: no
    | Passport, no mcp_* connection, no mcp_audit_log. Nothing here does anything
    | until the project registers such a route.
    */
    'public' => [
        // Only `true` switches it on; anything else, `1`, `on` and a typo included, is a 404.
        // Read on every request, so it does not depend on the route cache; a cached configuration
        // has to be cached again.
        'enabled' => env('MCP_PUBLIC_ENABLED', false) === true,

        // Requests per minute. A value that is not a whole number above 0 counts as the default
        // and is reported: a typo must neither lift a limit nor close the server.
        'limits' => [
            // One caller: an IPv4 address or an IPv6 /64.
            'per_address' => env('MCP_PUBLIC_LIMIT_PER_ADDRESS', 60),
            // One named group of `ranges`, all its addresses together.
            'per_range' => env('MCP_PUBLIC_LIMIT_PER_RANGE', 1200),
            // One server, all callers together. Refusals of the two above do not count here.
            'total' => env('MCP_PUBLIC_LIMIT_TOTAL', 3000),

            // Addresses many people share (an assistant vendor's egress): counted per group instead
            // of per address. The first matching group counts.
            'ranges' => [
                // 'vendor' => ['192.0.2.0/24', '2001:db8::/32'],
            ],
        ],

        // Class implementing PublicServer\Contracts\RecognisesAssistant, or null.
        'assistant' => null,

        // One row per tool call, `initialize` and refusal. Publish the migration with
        // `vendor:publish --tag=mcp-public-migrations`; schedule `mcp:public:prune` yourself.
        'journal' => [
            // null = the project's default connection.
            'connection' => env('MCP_PUBLIC_JOURNAL_CONNECTION'),
            'table' => 'mcp_public_calls',
            // Refusals written per server and minute; the rest of a flood leaves no row.
            'refusals_per_minute' => 300,
            // Default of `mcp:public:prune`.
            'keep_days' => 90,
        ],
    ],
];
