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
     * @param  list<string>  $patterns
     */
    public function __construct(private array $patterns) {}

    public static function fromConfig(): self
    {
        return new self((array) config('mcp.read.blocked_tables', []));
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
     * are covered (a blocked table must be named to be read). Only single-quoted
     * literals are blanked (always strings in every sql_mode); double-quoted and
     * back-ticked tokens stay in, so an ANSI-quoted `"sessions"` is still caught.
     * Deny-on-doubt: an identically named column is also flagged (safe direction).
     *
     * @return string|null  the first blocked identifier, or null if none
     */
    public function firstBlockedReference(string $sql): ?string
    {
        // Fails CLOSED. Casting the result to string instead made an engine failure blank
        // the WHOLE statement, and a blank statement contains no blocked identifier — a
        // long enough literal turned this check into an unconditional "allowed". Verified:
        // `SELECT id FROM sessions WHERE x <> '<32 KB of backslashes>'` returned null.
        $scrubbed = strtolower(Pcre::replace('/\'(?:[^\'\\\\]|\\\\.)*\'/', "''", $sql));

        preg_match_all('/[a-z_][a-z0-9_]*/', $scrubbed, $matches);

        // An engine failure here reads as "the statement names no tables", which is the
        // same unconditional allow the cast above used to produce. Refuse instead.
        Pcre::assertNoError();

        foreach (array_unique($matches[0]) as $identifier) {
            if ($this->isBlocked($identifier)) {
                return $identifier;
            }
        }

        return null;
    }
}
