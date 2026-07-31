# Changelog

All notable changes to `decocode/laravel-mcp` are documented here.
Format loosely follows [Keep a Changelog](https://keepachangelog.com/).

## [0.3.5] - 2026-07-31

### Fixed — a failed query left no audit trail, which made the trail itself an oracle
A tool that threw after handing its statement to the database returned an error **before** the audit
block, so only calls that SUCCEEDED were recorded. That inverts what the trail is for, because a
predicate can be made to fail exactly when it MATCHES: on MySQL 8.4.10,
`WHERE code = '<guess>' AND EXP(id*1000) > 0` overflows only if a row comes back, so a hit raises
SQLSTATE 22003 and a miss returns zero rows. A caller sweeping candidates got one bit per call while
`mcp_audit_log` filled with nothing but the misses. The trail is the compensating control for the whole
`filterable` relaxation, so "execute without a trace" is the one primitive it must not offer.
- Tools now declare the attempt immediately before executing, and every failure path records it with
  an `outcome` of `failed` or `rejected`. A hit and a miss both leave a trail — the entries are not
  byte-identical (the failing one carries `outcome` and no row count), which is deliberate: what the
  oracle needed was a MISSING entry, and an operator reading the log wants to see what happened.
- The success path stays **fail-closed** (data is about to be returned, so an unrecordable disclosure
  is refused); the failure path is best-effort, since the caller is already getting an error.
- `count_rows` and `read_query` now commit the trail at the same point, so the pair cannot drift.

### Fixed — `EXPLAIN` reached past the masked-column guards (present since 0.3.0)
A `SELECT` whose `WHERE` referenced a masked column was refused; the SAME statement under `EXPLAIN`
was not. Resolving the source table returned null for the whole `EXPLAIN` family, so masking was
consulted **without a table** — and a column masked only through `masking.table_patterns` then read as
unmasked. `guardProjection()` returned early for the same reason, so plans also skipped the aliasing
and single-table checks. MySQL answers the predicate while planning, which makes this a real oracle,
not a theoretical one: measured on 8.4.10, a hit plans as `type=const, rows=1` and a miss as
`Extra=no matching row in const table`, while `LIKE 'aa%'` and `LIKE 'qq%'` estimate 100 rows and 1.
That is a boolean oracle and a prefix oracle over a masked value.
- Columns masked by the global `masking.patterns` were never exposed (masking resolves without a table
  for those). **Deployments that mask per table should treat this as security-relevant.**
- `EXPLAIN` / `DESCRIBE` wrappers are now stripped before every guard that reads the SELECT's SHAPE
  (projection, single-table, DISTINCT), so a plan is held to the same rules. `enforceLimit()` still
  skips the family — a plan returns no rows, so there is nothing to cap.
- What may follow the wrapper is an **allow-list**: a `SELECT`, or a plain `DESCRIBE <table>`. Everything
  else is refused — `EXPLAIN ANALYZE` (which **executes** the query and reports real row counts),
  `EXPLAIN FORMAT=JSON` / `FORMAT=TREE` (which report more of the plan than these checks can read),
  `TABLE t ORDER BY c` (MySQL 8.0.19+, explainable and containing no `SELECT` at all) and
  `FOR CONNECTION`. Naming what is allowed cannot miss a keyword nobody thought of.

### Fixed — quoting is established before anything reads the SQL
Literal stripping assumed backslash escaping, which is only correct while `sql_mode` excludes
`NO_BACKSLASH_ESCAPES`. Under that mode MySQL pairs quotes differently, so a crafted value re-pairs the
literals the scanners see and a masked column can sit where none of them looks — no shape is checked at
all. 0.3.4 pinned the session (`pinSqlMode`), which closed the environmental half; this closes the
parser half, so the guards no longer rest on that pin having succeeded.
- **`SqlQuoteScanner`** decides literals, back-quoted identifiers and comments in ONE left-to-right
  pass, and scans the statement **twice — once under each escaping rule — refusing it when the two
  readings disagree**. Ambiguity is not guessed at. Measured: `note = 'x\' -- ' AND code = '…'` returns
  0 rows by default and 1 under `NO_BACKSLASH_ESCAPES`, because in the second reading the predicate is
  a *comment*. Write `''` rather than `\'` inside a literal.
- **Back-quoted identifiers are parsed, not neutralised.** `` `code = 'a'` `` is ONE identifier to
  MySQL, but blanking the back-ticks made the guard read a vouched-for equality — leaving the server's
  "unknown column" as the only thing refusing it. Their content must now be a plain identifier.
- **A double quote outside a string literal is refused.** Its meaning is mode-dependent in a way no
  single reading survives: with `ANSI_QUOTES` set `"x"` is an identifier, and without it — the default,
  and the mode the package pins for itself — `"x"` is a STRING whose apostrophes are ordinary bytes.
  Reading such a token as structure (as an earlier cut did, believing it conservative) let
  `WHERE "a'" IS NOT NULL AND code LIKE 'ab%' AND "'b" …` pair its two apostrophes across the predicate:
  MySQL executed the filter while every scanner saw a blank, so the masked column vanished from the
  oracle guard and the same trick hid `UNION`, a subquery and a blocklisted table. `'` (values) and
  back-ticks (identifiers) cover everything a diagnostic SELECT needs. A double quote INSIDE a literal
  is untouched, so JSON values are unaffected.
- Two older defects of the same kind: comments were stripped BEFORE literals were found, truncating an
  ordinary value containing `#` or `--`; and `--` was read as a comment regardless of what followed,
  though MySQL requires whitespace after it — in `WHERE a = 1--b`, `b` is a COLUMN, and deleting it hid
  a reference from the masked-column scan.
- **Control bytes are refused outright** (C0 except tab/newline/CR, plus `0x7F`), by a byte scan that
  runs before any parsing — the defence under the regex-based ones must not itself be a regex. MySQL
  ends `--` on "whitespace or a control character", and `0x7F` counted for the server but not for this
  scanner (found with a 256-byte differential sweep). One byte of drift was a full bypass: an apostrophe
  inside what MySQL treats as a comment opens a LITERAL here, which then runs across newlines and blanks
  the SQL between two of them — `… --<DEL>'\nUNION SELECT payload FROM sessions --<DEL>'` hid a UNION
  over a blocklisted table from every scan while the server executed it.

### Added — `read_query` may filter on a `filterable` masked column
`count_rows` took this relaxation in 0.3.4; `read_query` could not, because its guard scanned `WHERE`
and `ORDER BY` as one tail and `ORDER BY <masked>` must stay refused. The tail is now split, and only
the `WHERE` half is ever relaxed.
- `WHERE` accepts the same three shapes `count_rows` does, vetted by the same `MaskedPredicateGuard` —
  one implementation of the policy, so the two tools cannot drift apart.
- **`ORDER BY` / `GROUP BY` / `HAVING` take no exemption at all.** Filterability is an argument about
  equality against a value the caller already holds; ordering by a hidden value discloses that value's
  order across every row returned, and grouping discloses its cardinality. No per-column opt-in makes
  those safe.
- What this adds over `count_rows` is the ROW: the operator holding a code from a customer's ticket
  gets the record it belongs to, not just how many rows carry it. That is also the added disclosure, so
  the value is redacted from the audit trail — across the WHOLE statement, since a value repeated
  outside the `WHERE` clause (`ORDER BY note = 'S'`) is outside it by construction — and the columns
  asked about are recorded in `masked_predicate`, the same field `count_rows` writes. Note the limit of
  what that redaction is: against a HOSTILE caller it was never a boundary (anyone may write arbitrary
  text into a literal); it keeps the honest, accidental case from turning the audit table into another
  place the secret lives.
- **An upgrade changes no behaviour** unless a project has already opted a column into
  `masking.filterable`.

## [0.3.4] - 2026-07-30

### Added — visibility and filterability are no longer the same decision
Masking a column used to remove it from every predicate: the 0.3.3 oracle guards refuse any masked
column in a `WHERE`, because filtering on a secret turns a row count into an existence oracle. That
conflated two different questions — *may the caller SEE this value* and *may the caller ASK about a
value it already holds*. In practice the second is what diagnosis needs: a voucher code quoted in a
customer's ticket, an order reference from an e-mail. Until now the only way to make such a column
filterable was to un-mask it, i.e. to start printing credentials into session transcripts — the wrong
side of the trade, and the same leak class we open tickets about.
- **`masking.filterable`** (table-pattern => column-patterns) marks a column that stays **fully masked
  in output** but may be referenced in a `count_rows` predicate. Deny-by-default and table-qualified:
  nothing is filterable unless a project lists it, and never without table context. **An upgrade
  changes no behaviour** — the shipped map is empty.
- **`MaskedPredicateGuard`** restricts those references to `col = 'value'`, `col IN ('a','b')` and
  `col IS [NOT] NULL`, with the value **quoted**. `LIKE`/`REGEXP`/`MATCH`, ranges, `IS TRUE`, `NOT IN`,
  arithmetic and bitwise operators, casts like `BINARY`, any function wrapping the column, comparisons
  to another column, `COLLATE` and comments are all refused — those are what make a masked value
  *searchable* rather than confirmable, and they are the actual oracles. At most 50 values per call (an
  `OR` chain counts like an `IN`, and the cap spans columns, so group testing cannot dodge it).
- Two checks, both required, because **verifying a term in isolation is not enough** — an adversarial
  re-audit of the first cut broke it twice, and both holes had the same root cause: the term matched a
  vouched-for shape while its NEIGHBOURS changed what it meant.
  - `'379' = code >> 4` — a real literal equality, but MySQL binds `>>` tighter, so the comparison is
    against a *shifted* value. Bisection recovers the value in ~21 calls, and one masked `&` group-tests
    half the domain while counting as a single value against the cap.
  - `code = 'known' = other_code` — two individually-legal terms chained, so the first term's boolean
    RESULT becomes an operand of the second, i.e. a comparison to another masked column.

  So: **(a) allow-list by erasure** — every vouched-for term is replaced by a sentinel, and if the
  column's name still appears anywhere afterwards the reference sat in a context we do not vouch for, so
  an unanticipated operator fails CLOSED by its residue rather than by being enumerated; and **(b) a
  boolean-context check** — each erased term must be delimited by `AND`/`OR`/`XOR`/`NOT`, a parenthesis
  or the fragment's edge, so nothing else can bind to a comparison we vetted. (`&&`/`||` are not accepted
  as connectors: `||` is concatenation under `PIPES_AS_CONCAT`, so its meaning is environment-dependent.)
- **Bare numbers are refused as values.** On a string column MySQL coerces both sides to double and a
  non-numeric string coerces to its leading digits, so `code = 6069` is true for *every* value starting
  `6069`, and `code = 0` for every value starting with a non-digit — a prefix oracle wearing an
  equality's clothes. Nothing is lost by requiring quotes: `col = '12345'` compares exactly on a numeric
  column too, because there MySQL converts the literal to the column's type.
- The whole policy sits behind **one entry point** (`assertPredicate`), which collapses string literals
  itself and applies the steps in the only correct order, so a second caller — `read_query`, next — cannot
  assemble them wrongly or skip one. A wildcard table key in `masking.filterable` is **dropped, not
  honoured**: it would grant predicate access across every table in the schema, including unreviewed ones,
  and filterability is a judgement about one column in one table. `mcp:masking:audit` reports the drop.
- **Why `count_rows` first and `read_query` separately:** this tool's predicate is structurally the
  narrowest in the package — a pure boolean `WHERE`, with set operations, `GROUP BY`, `ORDER BY`,
  `HAVING` and subqueries already refused — so the shape allow-list has a small, auditable surface, and
  the response carries no row data to leak. `read_query` scans `WHERE` and `ORDER BY` as one tail; the
  same relaxation there requires splitting them first (an `ORDER BY` on a masked column stays an order
  oracle) and is a separate change. `read_query` is untouched here, by construction: the exemption is an
  explicit opt-in parameter that both of its call sites leave off.
- **Safe only where the value space is too large to walk (≳2^40)** — a 10+ character code, a UUID, a hash.
  The 50-value cap is per CALL, not per caller: at the shipped throttle of 60 req/min it still permits
  ~4.3 million guesses a day, so an 8-digit reference falls in ~23 days and a 6-digit code in ~4 hours.
  Order numbers, invoice numbers and external references are usually sequential or short — not candidates,
  despite reading like "references". **Never** for low-entropy personal data: `email` is a one-call
  membership oracle against a guessed address, `date_of_birth` has ~29k values, `postcode` ~30k. Entropy is
  schema-specific, which is why the policy lives in the project's config while the mechanism lives in the
  package. The compared value also reaches MySQL as a statement literal, so it can appear in `general_log`
  / `slow_query_log` / APM traces — check those sinks before enabling.
- Columns used this way are recorded in the audit trail as their own `masked_predicate` field — with a
  credential-shaped column, a greppable trail of who asked and when is worth more than the refusal we
  deliberately did not make. The **value** is stripped before the trail is written
  (`voucher_code = [redacted]`, while an ordinary column's literal like `status = 'paid'` is preserved):
  the audit table is persistent, so recording the plaintext would make the trail itself another place the
  secret lives. Losing "which value" costs detection of value-sweeping, which the call count on a column
  already signals.
- `schema_describe` now reports a **`filterable`** flag per column, so the capability is discoverable
  without provoking a rejection. `mcp:masking:audit` lists filterable masked columns as a recorded
  decision (not a gap — it does not fail `--strict`), so a reviewer sees them without reading the config.

### Added — `fingerprint` partial masker: prove a duplicate without revealing the value
`[masked]` destroys the answer to "are these two rows the same value?", which is exactly the question
behind a whole class of defects (one gift card issuing two identical voucher codes, a repeated external
reference, a duplicated invoice number). `'partial' => ['voucher_code' => 'fingerprint']` emits a
keyed, truncated HMAC — `[fp:9a3c1f2b7d04]` — so equal values read as equal fingerprints while the
value never leaves the server. **No predicate relaxation is involved**, which makes it the cheapest way
to settle a duplicate report.
- Keyed off `APP_KEY` under a purpose-bound label: a caller holding a candidate value cannot confirm it
  (unlike an unsalted hash, which is brute-forced offline for a short code), and fingerprints never
  correlate across deployments. **Fail-closed**: less than 16 bytes of decoded key material → the full
  placeholder, never a weak fingerprint (the key's strength *is* the fingerprint's strength, so
  "non-empty" is not a sufficient test).
- **Precondition:** never fingerprint a column whose values appear un-masked anywhere else in the exposed
  schema (a copy under another name, a table outside `table_patterns`, a view). The message is the bare
  value — deliberately, so equal values link across columns — but one visible plaintext occurrence then
  lets a caller build a value→fingerprint dictionary and lift the mask without ever learning the key.
  `mcp:masking:audit` lists fingerprinted columns so this stays reviewable.
- 12 hex characters (48 bits) so a collision inside one table is ~1e-4 at 300k distinct values —
  "same fingerprint" reads as "same value" in practice. Applies to nested JSON keys too.
- Residual and accepted: a fingerprint reveals the column's **equivalence classes**. For an identifier
  that is the point; for `email`/`date_of_birth` it links rows to the same person — hence opt-in per
  exact column name. Note `last4` is digits-only and produces garbage on an alphanumeric code
  (`a1b2c3d4e5` → `****2345`, the digits it happens to contain); `fingerprint` is the masker for codes.

### Hardened — the read session no longer *assumes* a standard `sql_mode`
Every SQL guard in this package reads quotes the standard way: literal stripping assumes backslash
escaping, and a double-quoted token is treated as a string, never an identifier. `NO_BACKSLASH_ESCAPES`
and `ANSI_QUOTES` invert both, and under them a crafted literal can re-pair the quotes a scanner sees —
hiding a masked column from the oracle guard entirely, so no shape check runs at all. That was a premise
the package only hoped for; it now **pins it on its own read session** (`NO_BACKSLASH_ESCAPES` and
`ANSI_QUOTES` removed from `sql_mode` before each query, surgically — the current mode is read and only
those two flags dropped, so STRICT modes and `ONLY_FULL_GROUP_BY` are untouched; best-effort, MySQL-only).
This closes the environmental half of a residuum that predates the change and affects the blanket refusal
too; the quote-agnostic stripper that fixes the parsing side at the source follows with the `read_query`
predicate work, in one adversarial re-audit pass rather than two.

### Fixed — a regex that did not RUN was being read as a regex that matched NOTHING
**This one reaches back to 0.3.3 and earlier: upgrade rather than pin.** Every scanner in this package
answers "does this SQL contain something we refuse", and `preg_*` reports an engine failure with
`null`/`false`. The package cast that away — `(string) null` is `''` — so a subject the engine could not
finish handed the scanners an EMPTY string, in which nothing matches and everything is therefore allowed.
Reproduced with ~16 KB of backslashes inside a properly closed literal (legal SQL, parsed happily by
MySQL), which exhausts the PCRE JIT stack:
- in `count_rows`, the masked-column policy read `''` → no set-operation scan, no subquery check, no
  masked identifier, no shape check. **The blanket refusal shipped in 0.3.3 fails the same way**, so this
  was not confined to the 0.3.4 relaxation;
- in `read_query`, `TableBlocklist::firstBlockedReference()` scrubbed the statement to `''` and reported
  **no blocked table** — verified: `SELECT id FROM sessions WHERE x <> '<32 KB>'` returned `null` where
  the short form correctly returns `sessions`. `read_query` caps no lengths, so this was reachable with
  one ordinary tool call.
- **`Pcre::replace()` / `replaceCallback()` / `matches()` / `assertNoError()`** now refuse instead of
  returning a degraded subject, and every scan in `QueryGuard`, `ColumnMasker`, `TableBlocklist`,
  `PatternMatcher`, `JsonScrubber` and `MaskedPredicateGuard` goes through them.
- The same trap exists in `preg_match`, in the opposite direction from how it reads. Almost every check
  here is written *"if the pattern MATCHES, refuse"* — and on an engine failure `false === 1` is `false`,
  so the refusal does not happen. `=== 1` therefore fails **open**, not closed, for the shape this package
  writes most: the C0-control-character check, the RESIDUE check (the whole basis for "an operator nobody
  anticipated fails closed"), the comment ban, the set-operation scan, `PatternMatcher::matches()`
  (`false` = "this column is NOT masked" — the single predicate all masking rests on), `JsonScrubber`
  (an unrecognised payload is returned **un-scrubbed**), `QueryGuard::filterClauses()` (`''` = "no
  WHERE/ORDER tail", leaving the oracle guard nothing to scan) and `distinctProjection()`. All now go
  through `Pcre::matches()`. `preg_match_all` is in the same family — its `false` is indistinguishable
  from "no matches" once the result array is read.
- A predicate is additionally capped at **4096 bytes** (`MaskedPredicateGuard::MAX_LENGTH`), a defence
  that cannot itself fail because it runs before any pattern touches the text, and `assertPredicate()`
  refuses a non-empty predicate that collapses to nothing — by definition the state in which the guard
  checked nothing.
- The two paths that read a predicate's text now share **one length-preserving normalisation**. They had
  drifted twice: verification read back-ticks as spaces while redaction read them raw, so
  `` `voucher_code`IN('secret') `` — one character away from a spelling that WAS covered — passed the
  guard and wrote the credential to `mcp_audit_log` in the clear. Redaction now locates vetted terms in
  the normalised reading and cuts them out of the original by offset, instead of matching the raw text a
  second time with its own idea of the rules. The audit trail keeps the operator's own spelling, minus the
  values.
- C0 control characters are refused at `redactMaskedLiterals()` as well as `assertPredicate()`: the
  marker-forgery argument was stated in a comment and enforced in only one of the two public entry points.
- A value the predicate compared a masked column against is now redacted **everywhere it appears** in the
  recorded fragment, not only inside the vetted term: `voucher_code = 'S' AND note = 'S'` used to write
  the secret out in full under the ordinary column, defeating the redaction with one extra `AND`.
  Absorbing an identifier's back-ticks no longer fuses tokens either (`…ANDpin_code`), so the trail stays
  parseable.

### Fixed — `mcp:masking:audit --strict` exited 0 on a defect it had just printed in red
A fingerprinted column whose plaintext is readable elsewhere is reversible with a value→digest dictionary
and no key — the command detects it and prints it with `error()`, but the exit code counted only findings
and skipped tables, in both renderers. A text run also signed off with a green
"No unmasked PII-suspect columns found" as its LAST line. The two detections added in this release had
inherited an exemption ("recorded decisions, so they do not fail `--strict`") written for their
neighbours. Now: a reversible fingerprint **fails** `--strict` and the green summary is replaced by a
warning when the config contradicts itself. An unmatched `filterable` rule stays non-blocking on purpose —
it grants nothing, so it fails safe — and the message now says plainly that the check compares column
NAMES, so the same values under a different name are not covered.

### Fixed — a failed `sql_mode` pin was reported on two of three paths, and never de-duplicated
Two of the three ways pinning can quietly fail returned from inside the `try`, jumping over the reporting
block entirely, while the docblock promised the opposite; the exception path reported twice. The
"report once" flag lived on the tool INSTANCE, and tools are resolved from the container on every
`tools/call` — so it suppressed nothing, which is the flood it was added to prevent. Reporting is now
de-duplicated per connection per process, from a single exit point.

### Fixed — `scripts/sync-public.sh` could never complete a release (maintainer-facing)
The ticket-ID gate ran as a pipeline assignment under `set -euo pipefail`: when every match was
allow-listed — i.e. on a CLEAN tree — the filtering `grep` exited 1 and the script died silently, after
wiping and re-exporting the public tree but BEFORE committing. A gate whose success path never succeeds
gets worked around by hand, past both gates. The gate now judges the scan's status explicitly, carries a
**self-test of its own success and failure paths on every run**, matches ids in FILE NAMES as well as file
contents (a test named after a ticket was invisible to a content scan), and no longer excuses `BY`/`SA`/`NC`/`ND`
as prefixes — those are the shape of a real two-letter tracker key, and the licence spelling they were
added for is handled by the pattern's look-behind instead.

## [0.3.3] - 2026-07-09

### Fixed — `read_query` closes the WHERE/ORDER-BY oracle on masked columns (PR-001)
- Masking redacts a column in the **projection**, but `read_query` placed no guard on the filter/sort
  clauses — so `SELECT id FROM t WHERE api_token LIKE 'ab%'` (or `ORDER BY pesel`) turned the returned
  row set into an **existence/order oracle**, letting a caller reconstruct a masked value bit-by-bit even
  though it is never displayed. `count_rows` already blocked this on its WHERE fragment; `read_query` now
  applies the same guard to its whole filter/sort tail (WHERE / GROUP BY / HAVING / ORDER BY), refusing any
  reference to a masked column **before** the query runs. Uses the same resolved source table as row
  masking, so per-table rules (e.g. `customers.name`) are honoured; filtering on ordinary columns
  (id, status, timestamps) is unaffected.
- The oracle affected any column masked only in output — notably live credentials like `api_token` and
  `remember_token`, which many apps do not shield with a column-level DB grant. Found by holistic pr-review
  during a field deployment, confirmed e2e; the fix protects every deployment at once.
- Shared helper `ColumnMasker::firstMaskedIdentifier()` backs both tools (DRY); `QueryGuard::filterClauses()`
  isolates the tail. Tests: oracle refusal (WHERE/ORDER/GROUP/HAVING, per-table), non-masked filters still
  work, plus unit coverage for both helpers.

### Also in read_query — closing the same oracle class through other references
Adversarial re-audit of the guard above surfaced three further ways a masked column could influence the
result without being caught by a plain name scan; all are now refused before execution:
- **Positional sort** — `ORDER BY 2` / `GROUP BY 2` names no column, so a name scan can't see it, yet MySQL
  still orders by that (possibly masked) projection column. `QueryGuard::hasPositionalSort()` rejects bare
  integer sort terms; sort by an explicit column name instead.
- **No-space clause boundaries** — `WHERE(email …)` (no space after the keyword) and `` `t`WHERE … `` (no
  space before it, after a closing back-tick) both once produced an empty scanned tail. `filterClauses()`
  now uses a `\b` boundary and neutralises back-ticks; `GROUP`/`ORDER` require their `BY` so a back-ticked
  table named after a clause keyword is not mistaken for one.
- **Subqueries** — a subquery in WHERE queries another table, but the guard resolves masking under the outer
  table, so a per-table masked column (`customers.name`) referenced in a subquery over another table slipped
  past. `read_query` is a single-table tool: `guardProjection` now rejects every `(SELECT …)` (like it
  already rejected subqueries in FROM). Trade-off: no subqueries in WHERE — run the inner query on its own.
- **Window functions** — `WINDOW w AS (PARTITION BY password) ORDER BY SUM(id) OVER w` orders/partitions
  rows by a masked value from a region outside the scanned tail. `guardProjection` now rejects `OVER` /
  `WINDOW` outright (deny-on-doubt) — read_query needs no window analytics.
- **SELECT DISTINCT on a masked column** — DISTINCT dedups by the real value before masking, so `row_count`
  leaks the column's cardinality (the sister leak of `GROUP BY <masked>`, already refused). The oracle guard
  now scans the DISTINCT projection too, and `DISTINCT *` / `DISTINCT t.*` (which dedups on the whole row,
  masked columns included, without naming them) is refused outright.

  Every region where a column can influence the result set — projection (incl. DISTINCT and `*`),
  WHERE/HAVING/GROUP BY/ORDER BY, and window/partition clauses — is now guarded or refused; several rounds
  of adversarial re-audit drove these out.

### count_rows — same oracle closed on its WHERE fragment
`count_rows` accepts a user WHERE fragment and had the sister leak: a cross-table subquery
(`count_rows(orders, "customer_id IN (SELECT id FROM customers WHERE name LIKE 'a%')")`) is an oracle for a
per-table masked column (`customers.name`), since masking there is resolved under the counted table. The
shared `QueryGuard::assertNoSubquery()` now rejects any `(SELECT …)` in the fragment, and an injected
`GROUP BY` / `ORDER BY` / `HAVING` / set operation is refused too — the fragment must be a plain boolean
condition. Both tools now enforce the same rule.

## [0.3.2] - 2026-07-08

### Improved — diagnostic tools now surface the real reason a query failed
- The shared `handle()` catch-all turned **every** execution error into a generic
  `The diagnostic tool failed to run.`, sending the real cause only to `laravel.log`. For a
  *diagnostic* tool that is poor DX — an operator writing SELECTs must see why a query was rejected.
  Two error classes are now returned to the caller; everything else is unchanged:
  - **Missing/ill-typed argument** (e.g. `read_query` called without `sql`) → the framework's
    field-level validation message (`The sql field is required.`) instead of the generic failure.
  - **Database errors** → `Query failed: {reason}`, gated by SQLSTATE (`DatabaseErrorReason`). Only
    **structural** errors (SQLSTATE class 42 — unknown column/table, syntax) are surfaced verbatim:
    their text is statement/schema-derived and never a row value. Every other class collapses to a
    generic `The database rejected the statement.` — notably data exceptions (class 22) and runtime
    errors (HY000) where a driver can embed a **column value** in the message (e.g. MySQL's `Truncated
    incorrect value: '<row value>'`). This closes the gap the masker cannot: masking only runs on the
    success path over result rows, so a value it would hide must not leak through the error path. The
    reason is read from the driver (PDO) message, which never carries the bound SQL, and the class-42
    discriminator is MySQL behaviour (SQLite reports these as HY000 → generic; verified against
    synthetic SQLSTATE codes in `DatabaseErrorReasonTest`, to be confirmed on the pilot DB at deploy).
- `QueryGuard` rejections (`Query rejected: …`) and all other throwables (generic message + `report()`)
  are unchanged. Centralised in `AbstractDiagnosticTool::handle()`, so all four tools benefit.

## [0.3.1] - 2026-07-06

### Fixed — `read_query` now rejects JOINs (PII leak)
- A JOIN (or comma-join) in `read_query` produced a flat result whose columns come from more than one
  table. Table-qualified masking (`table_patterns` / `table_allowlist`) keys on a **single** source
  table, so it could not attribute a JOINed column and silently fell back to name-based masking —
  letting a column masked **only** per-table (e.g. `customers.name`) surface raw through a trivial
  `SELECT c.name FROM customers c JOIN orders o …`. `QueryGuard::guardProjection` now **rejects JOINs
  and comma-joins** outright, the same way it already rejects UNION / CTEs / `FROM`-subqueries /
  aliasing (all evade name-based masking). `read_query` is single-table by design; `count_rows` and
  `order_inspect` own their SQL and are unaffected. **Any deployment using `table_patterns` should
  upgrade.**

### Improved — `PiiHeuristic` now flags secrets & crypto material
- `mcp:masking:audit` missed key/secret columns a name-based review also misses (`hmac_key`,
  Web-Push `p256dh_key`/`auth_key`, `laravel_session_id`). Added: `hmac`, `session`, `hash`, `cipher`,
  `nonce`, `credential` (substring) and whole-token `key`, `salt`, `jwt`, `otp` (so `*_key` is flagged
  without swallowing `monkey`/`turkey`). Heuristic only — a hit is an audit suggestion to confirm.

## [0.3.0] - 2026-07-06

### Added — table-qualified masking
- The same column name can be PII in one table and a harmless label in another (`customers.name` is a
  person, `tracks.name` an entity; `revisions.old`/`new` hold audit values that elsewhere are not PII).
  Name-based patterns cannot tell them apart, so two per-table maps now layer on top:
  **`masking.table_patterns`** (`table.column` → mask) and **`masking.table_allowlist`**
  (`table.column` → un-mask, so a globally-masked column such as a FK can be exposed in one table
  only). Keys and column entries are glob patterns; a `'*'` table key applies to every table.
- Applied wherever the tool knows the source table: `schema_describe`, `count_rows` (oracle guard),
  `order_inspect`, and **single-table `read_query` SELECTs** (`QueryGuard::singleTableFrom` resolves
  the table; a JOIN / comma-join / non-SELECT yields no table and masking falls back to name-based —
  never weaker than before). Nested JSON keys have no table context and stay name-based.
- **Backwards compatible:** `ColumnMasker::shouldMask/maskValue/maskRow` take an optional `?string
  $table` (default `null` → exactly the pre-0.3.0 name-based behaviour). No config change required.

### Added — `mcp:masking:audit`
- Full-schema masking audit: scans every readable table and flags columns that **look** like PII
  (`PiiHeuristic`, deliberately broader than the masking patterns, incl. Polish/legacy spellings)
  but are **not** masked (table-aware). This is the answer to a hard lesson — reviewing masking
  against a diff or a hand-built list passes gaps a full scan catches (a legacy mail/phone column
  under a non-obvious name, `revisions.old/new`, a bare `ip`). Meant to be part of a deployment's
  Definition of Done.
- `--json` for machine-readable output; `--strict` exits non-zero on any gap (CI / DoD gate). Read-only
  (introspects `information_schema` — MySQL-only — never any data).

## [0.2.0] - 2026-07-05

### Added — channel B (claude.ai OAuth) scaffolding
- The operator-authorization layer for claude.ai connectors now ships with the package, so a project
  no longer hand-writes it. Previously channel B required app-side glue (an operator middleware, a
  consent view, a redirect allowlist, Passport bootstrap); those are now built in.
- **`EnsureMcpOperator` middleware** (alias `mcp.operator`) guards `/oauth/authorize`: it authorizes
  the operator, enforces the `redirect_uri` allowlist, and logs the read-only service account in as the
  OAuth resource owner (its id becomes the token `sub`). Register it in the `web` group.
- **"Who may authorize a connector"** is the one project-specific decision, answered two ways: a Gate
  ability (`mcp.oauth.operator_gate`, the simple path) or an `McpOperatorCheck` class
  (`mcp.oauth.operator_check`, which wins when set — for logic a Gate can't express or a dynamically
  chosen service account).
- **Consent view** (`mcp::oauth-consent`) is shipped and shown by default — always, never auto-approved
  (public + dynamic client registration makes a silent approve a phishing vector). Override via
  `php artisan vendor:publish --tag=mcp-oauth-views`.
- **Passport bootstrap** for channel B (consent view binding + short token lifetimes) is applied
  automatically when `http.enabled` is on; opt out with `mcp.oauth.manage_passport=false` if the app
  manages Passport itself.
- **`mcp:install --with-oauth`** publishes the consent view and prints the channel-B wiring (the
  `mcp_web` session guard, the operator middleware, and the operator hook).
- New config block `mcp.oauth.*` (account, redirect allowlist, operator hook, web guard, token TTLs).
  Backwards compatible: everything is inert unless channel B is enabled.

### Security (channel B hardening)
- **Consent is now enforced by the package, not assumed.** The operator middleware forces
  `prompt=consent` on every authorize, so Passport cannot skip the screen via a persisted grant on
  the shared service account (`skipsAuthorization` / `hasGrantedScopes`) — closing an auto-approve
  path that a client reusing a stable `client_id` could otherwise exploit.
- **The operator gate fails closed.** With neither `operator_gate` nor `operator_check` configured,
  channel B refuses (403) instead of letting any authenticated user connect a connector.
- **Consent view is scoped to MCP connectors.** Bound as a callback, so only clients whose redirect is
  on the allowlist get the MCP screen; other Passport clients keep the default authorize view.
- Revoked service accounts are treated as absent (never become an OAuth resource owner).

## [0.1.0] - 2026-07-04

First public release.

### Changed — default column masking now covers direct PII
- `masking.patterns` ships with direct-PII patterns by default (e-mail, phone/mobile, person-name
  columns — `first_name`/`firstname`/`surname`/… and variants — street/address incl. `ip_address`,
  postal/zip code, date of birth, user-agent) and broadens the national-id coverage (`passport`,
  `ssn`, `tax_id`) alongside the existing credential/financial ones. Previously only secrets were
  masked, so a fresh deployment surfaced e-mails, phones, names and addresses in the clear until each
  project added its own patterns — at odds with the stated deny-by-default posture. A project that
  needs a field for diagnosis can un-mask it via `allowlist` or soften it via `partial`.
- Matching is column-name based and best-effort: categories that can be matched broadly are
  (`*address*`, `*ssn*`, `*zip*`, `*dob*`, `*birth*`), but person names cannot (a broad `*name*`
  collides with entity/lookup columns and the masker has no table context), so names are enumerated
  for common variants. An unlabelled person column (`applicant`, `holder`) or a bare `name`/`city` is
  NOT auto-masked — review your schema and extend `masking.patterns` for project-specific columns.
- Address is matched broadly (`*address*`) so no address column name can slip through; this also masks
  FK/morph columns (`address_id`, `*_address_id`, `addressable_type`) — allowlist the specific ones a
  project needs for joins. `email_verified_at` / `phone_verified_at` / `mobile_verified_at` are
  un-masked by default (verification timestamps carry no PII but match `*email*` / `*phone*`).
- `partial` is keyed by EXACT column name (not a pattern): `'email' => 'email'` softens only a column
  literally named `email`; `customer_email` is still fully redacted by `*email*`.
- Note: because `count_rows` refuses a `WHERE` that references a masked column (existence-oracle
  guard), the wider default masking also narrows its filter surface — a masked column can't be
  filtered on until it is allowlisted.

### Changed — MySQL grant generation (per-table §13.7)
- `mcp:grants:print` reworked: introspects real tables (version-robust across Passport 11/12/13) and,
  by default (`--ro-mode=per-table`), grants `mcp_ro` `SELECT` on business tables ONLY — secret tables
  are excluded at the DB level, mirroring the blocklist. Replaces the previous `GRANT db.*` + per-table
  `REVOKE` (which is invalid MySQL — error 1147, you cannot subtract a table from a schema-wide grant).
  `--ro-mode=schema` keeps the old `GRANT db.*` for blocklist-only setups (does NOT meet DoD §13.7, and
  grants DB-level SELECT on auth/token/session tables — not for high-PII / pilot use).
- `mcp:grants:diff` (new): prints only the read grants `mcp_ro` is still missing (for newly added
  tables), read from `SHOW GRANTS` over the mcp_ro connection — one or two `GRANT` lines instead of the
  whole script. A hard `NEVER_READ` floor keeps secrets out of the read grant independent of the blocklist.
- Introspection is scoped to the target database (`Schema::getTables()` with no schema returns tables
  from every database the connection can see); shared logic lives in `Support\GrantPlanner`.

### Added — F3 (auth, tokens & exposure — package side)
- `mcp:token:issue` / `mcp:token:revoke` — Passport personal access tokens (scope `mcp:use`) as the
  Claude Code Bearer credential; issue guards against unknown/disabled accounts, plaintext shown once.
- `mcp:install` publishes + migrates automatically and now GUIDES the manual steps for Passport
  (`passport:install`, incl. personal access client), the `Mcp::oauthRoutes()` + `Mcp::web(...)`
  route registration (with `auth:mcp` + IP allowlist + throttle), and the account/token bootstrap.
  Sensitive files (`config/auth.php`, `routes/ai.php`) are printed, not auto-edited (hybrid install).
- `mcp.http.throttle` config (requests/minute) for the public route.
- README: authorization & exposure section (claude.ai OAuth vs Claude Code Bearer; channel B toggles).
- `ResolvesMcpAccount` trait deduplicates account lookup across the account/token commands.
- Live OAuth e2e (claude.ai connector + Claude Code) remains **pilot** scope (needs a running app with
  Passport) — see `docs/PLAN.md` §13.

### Added — F0 (scaffold)
- Package skeleton on top of `laravel/mcp`: service provider, publishable config,
  dedicated `mcp_ctl` / `mcp_ro` connection registrar, `mcp.ip-allowlist` middleware.
- `McpServiceAccount` / `McpAbility` models and `mcp_accounts`, `mcp_abilities`,
  `mcp_audit_log` migrations.
- Hybrid `mcp:install` and `mcp:grants:print` commands. `DiagnosticsServer` skeleton.

### Added — F1 (security core)
- Capability model: `Capability` registry, `CapabilityResolver` +
  `DatabaseCapabilityResolver` (unknown → deny, global `delete` kill-switch).
- Read guards: `QueryGuard` (SELECT-only, single-statement, file-exfiltration block,
  enforced LIMIT), `ColumnMasker` (deny-by-default column masking + email/last4 partial
  maskers), `TableBlocklist`.
- `AuditLogger` on the control-plane connection.
- Account management: `mcp:account:create|list|grant|revoke`.

### Added — F2 (read-only tools)
- MCP tools wired into `DiagnosticsServer`, each self-filtering by capability
  (conditional registration) and re-checking on execution:
  - `read_query` — `SELECT` over `mcp_ro` through `QueryGuard::sanitize()`, table blocklist and
    `ColumnMasker`. To stop masking being evaded, `QueryGuard::guardProjection` allows only
    `*` / `t.*` / bare columns / numeric literals in the projection and rejects function calls,
    expressions, aliasing, `UNION`/`INTERSECT`/`EXCEPT`, CTEs, subqueries/derived tables in `FROM`,
    and JSON extraction (`json_extract` / `json_table` / `->` / `->>`) — so a result column name
    always maps back to a real source column the masker can see (a function's auto-alias could be
    truncated or wrapped past the pattern). The blocklist scans every identifier (comma-joins,
    subqueries, back-ticked and ANSI-quoted names included), not just the token after `FROM`/`JOIN`.
    Aggregates are not available in the raw projection; use `count_rows`.
  - `count_rows` — aggregate row count for a table with an optional `WHERE`. The projection is
    fixed to `COUNT(*)` (so no column value is ever surfaced), the table must be a plain non-blocked
    identifier, and the assembled query passes `QueryGuard::validate` + the blocklist scan. The
    `WHERE` fragment may not reference a masked column or use a set operation — closing the
    count-as-oracle path for PII.
  - `schema_describe` — table / column introspection respecting the blocklist; flags masked columns
    and returns no row data.
  - `order_inspect` — config-driven example domain tool (`mcp.tools.order_inspect`), hidden until
    configured so the package ships no project-specific schema.
- `AbstractDiagnosticTool` base: identity resolution via the `mcp` guard, capability gate,
  and fail-closed audit around every call.
- **PR-001:** `JsonScrubber` recursively masks PII nested in JSON/serialized columns by key name;
  wired into `ColumnMasker::maskRow()` (toggle `masking.scrub_json`, default on).

### Security
- **PR-010:** `AuditLogger` is now fail-closed — an encode failure (invalid UTF-8 via
  `JSON_INVALID_UTF8_SUBSTITUTE`, or `INF`/`NAN`) or a persist failure raises `AuditException`, and
  tools return no data rather than leak an unlogged result.
- `read_query` closes several masking-evasion vectors surfaced in review: column aliasing /
  expressions / function calls (allow-list of `*` / `t.*` / bare column / numeric only), `UNION`
  grafting a sensitive column under the first SELECT's name, a derived-table alias
  (`FROM (SELECT password AS x …) t`) renaming PII, `json_extract` / `JSON_TABLE` pulling values
  past the JSON scrubber, and blocked tables smuggled through a comma-join or ANSI-quoted name.
- IP allowlist fails closed when enabled with an empty list.
- Query guard normalises whitespace (blocks padded `INTO  OUTFILE`) and anchors LIMIT
  detection to statement end (subquery `LIMIT` no longer suppresses the outer cap).

### Changed — PR review hardening
- PII masking patterns broadened to catch naming variants (`*nip*`, `*pesel*`, `*card*`, `*cvv*`, `*cvc*`).
- Capability scope is fail-closed: a scoped grant queried without a scope is denied.
- Added a `write` kill-switch (`MCP_WRITE_ENABLED`), symmetric to `delete`.
- `QueryGuard::sanitize()` returns a single validated, comment-free, LIMIT-capped statement; the
  FORBIDDEN scan ignores string literals (so `WHERE action = 'delete'` is allowed).
- `mcp:grants:print` defaults `--host` to `127.0.0.1` (later reworked to per-table grants — see below).
- Unique constraints on `mcp_accounts.name` and `mcp_abilities(account_id, capability)`.
