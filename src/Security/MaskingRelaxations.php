<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Security;

/**
 * What a masking audit found that is NOT a gap: the places a project deliberately
 * loosened the deny-by-default posture, plus the config keys that reach wider than
 * a reviewer might expect.
 *
 * Separate from the findings because the two answer different questions — findings
 * ask "did we miss something", these ask "is what we chose still what we want" — and
 * because a `--strict` gate must fail on the first and not the second. A typed object
 * rather than an array so the shapes are declared once instead of drifting across the
 * renderers that read them.
 */
final readonly class MaskingRelaxations
{
    /**
     * @param  array<string,list<string>>  $filterable  masked, yet usable in a predicate
     * @param  array<string,list<string>>  $partial  masked, yet softened rather than redacted
     * @param  list<string>  $ignoredFilterableTableKeys  wildcard keys DROPPED, so no rule is in force
     * @param  list<string>  $wildcardAllowlistKeys  wildcard keys HONOURED, un-masking across tables
     * @param  array<string,list<string>>  $fingerprintedButVisible  fingerprinted column => tables where the same name is readable in the clear
     * @param  list<string>  $unmatchedFilterableRules  `table.column` rules that matched nothing in the schema
     */
    public function __construct(
        public array $filterable = [],
        public array $partial = [],
        public array $ignoredFilterableTableKeys = [],
        public array $wildcardAllowlistKeys = [],
        public array $fingerprintedButVisible = [],
        public array $unmatchedFilterableRules = [],
    ) {}

    /**
     * Whether anything here is a DEFECT rather than a decision — something nobody chose,
     * which weakens masking and must therefore fail a `--strict` gate.
     *
     * Only `fingerprintedButVisible` qualifies today. A fingerprint whose plaintext is
     * readable elsewhere in the schema can be reversed with a value→digest dictionary and
     * WITHOUT the key, so the column is effectively unmasked while the config says it is
     * masked. That is a gap wearing a decision's clothes.
     *
     * `unmatchedFilterableRules` deliberately does NOT qualify: a rule matching nothing
     * grants nothing, so the failure is safe — it costs the operator a relaxation they
     * think they configured, not the reader a column they think is masked. It is warned
     * about, loudly, and left non-blocking.
     *
     * The distinction exists because these two arrived together and were added to the same
     * literal as the decisions above, silently inheriting an exemption ("recorded
     * decisions, so they do not fail --strict") that was written before either existed.
     */
    public function hasDefect(): bool
    {
        return $this->fingerprintedButVisible !== [];
    }
}
