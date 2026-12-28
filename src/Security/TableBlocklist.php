<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Security;

/**
 * Layer A of the read restriction: whole tables that are never readable via
 * MCP (queries + schema introspection). Patterns support trailing/leading `*`.
 */
class TableBlocklist
{
    /**
     * Where the server itself keeps values of columns, or the text of other people's statements,
     * under names no masking rule recognises: histograms in MySQL (`column_statistics`), lock
     * data, full-text words and running transactions (`innodb_*`), statement samples and logs.
     * `mcp_ro` should have no right to most of them; this holds when it does. The system schemas
     * are named whole, because the next server version adds a table, not a schema; the tables of
     * `information_schema` have to be reviewed with every new server version.
     *
     * Not in the config file, because a published config replaces the defaults and an upgrade
     * would not reach it.
     */
    private const ALWAYS_BLOCKED = [
        'performance_schema', 'mysql', 'sys', 'column_statistics', 'column_stats', 'innodb_*', 'processlist',
        'slave_status', 'query_cache_info', 'optimizer_trace',
    ];

    /**
     * @param  list<string>  $patterns
     */
    public function __construct(private array $patterns) {}

    public static function fromConfig(): self
    {
        return new self([...self::ALWAYS_BLOCKED, ...array_values((array) config('mcp.read.blocked_tables', []))]);
    }

    public function isBlocked(string $table): bool
    {
        return $this->patternFor($table) !== null;
    }

    /**
     * WHICH configured pattern blocks this table — what the audit trail may name.
     *
     * Same distinction as `ColumnMasker::maskingRuleFor()`, for the same reason: the token
     * came from the caller and may BE the value (`mcp_<secret>` matches the shipped `mcp_*`),
     * while the pattern came from the deployment's config and cannot carry data. A refusal
     * message shows the caller their own token; the trail gets this.
     */
    public function patternFor(string $table): ?string
    {
        $table = strtolower($table);

        foreach ($this->patterns as $pattern) {
            if (PatternMatcher::matches(strtolower((string) $pattern), $table)) {
                return (string) $pattern;
            }
        }

        return null;
    }

    /**
     * Scan EVERY identifier in a SQL string against the blocklist — not just the
     * token after FROM/JOIN — so comma-joins, subqueries and any reference style
     * are covered (a blocked table must be named to be read). Literals and comments
     * are blanked, back-quoted names stay in, and a double quote is refused.
     * Deny-on-doubt: an identically named column is also flagged (safe direction), and so is
     * a name that CONTAINS a blocked one next to a `$` or a leading digit (`x$sessions`).
     *
     * @return string|null  the first blocked identifier, or null if none
     */
    public function firstBlockedReference(string $sql): ?string
    {
        // Fails CLOSED. Casting the result to string instead made an engine failure blank
        // the WHOLE statement, and a blank statement contains no blocked identifier — a
        // long enough literal turned this check into an unconditional "allowed". Verified:
        // `SELECT id FROM sessions WHERE x <> '<32 KB of backslashes>'` returned null.
        $scrubbed = Pcre::replace('/\'(?:[^\'\\\\]|\\\\.)*\'/', "''", $sql);

        // The scanner's reading as well, and it is the one to trust. The pattern above ends a
        // literal elsewhere than the server when a backslash stands before a line break, and then
        // takes the SQL up to the next apostrophe for a literal: `x = '\<LF>' OR sys.f(1) = '…'`
        // hid the `sys`. It stays so that nothing refused before gets through.
        $scrubbed = strtolower($scrubbed.' '.SqlQuoteScanner::mask($sql));

        // Whole names first: MySQL allows a leading digit and `$` in a bare name, and a scan
        // that knew neither read `pay$log` as `pay` and `log`, so blocking it had no effect.
        // Then the pieces the scan has always read, so nothing refused before gets through.
        foreach (['/[a-z0-9_$]+/', '/[a-z_][a-z0-9_]*/'] as $names) {
            preg_match_all($names, $scrubbed, $matches);

            // An engine failure here reads as "the statement names no tables", which is the
            // same unconditional allow the cast above used to produce. Refuse instead.
            Pcre::assertNoError();

            foreach (array_unique($matches[0]) as $identifier) {
                if ($this->isBlocked($identifier)) {
                    return $identifier;
                }
            }
        }

        return null;
    }
}
