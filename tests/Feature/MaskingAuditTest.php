<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

beforeEach(function () {
    config()->set('database.connections.mcp_ctl', [
        'driver' => 'sqlite',
        'database' => ':memory:',
        'prefix' => '',
        'foreign_key_constraints' => false,
    ]);
    config()->set('database.default', 'mcp_ctl');
    config()->set('mcp.migration_connection', 'mcp_ctl');

    DB::purge('mcp_ctl');
    $this->artisan('migrate')->run();

    // A person table with a PII gap (name, ip — not masked by default), a masked
    // column (email), and plain columns; an entity table sharing the `name`
    // column; and a blocklisted table that must never be scanned.
    Schema::create('customers', function ($t) {
        $t->integer('id');
        $t->string('name');
        $t->string('email');
        $t->string('ip');
        $t->string('status');
    });
    Schema::create('tracks', function ($t) {
        $t->integer('id');
        $t->string('name');
    });
    Schema::create('sessions', function ($t) {   // blocklisted
        $t->integer('id');
        $t->string('ip_address');
    });
});

/** @return array<string,mixed> */
function auditJson(array $options = []): array
{
    Artisan::call('mcp:masking:audit', ['--json' => true] + $options);

    return json_decode(Artisan::output(), true);
}

it('flags PII-suspect columns that are not masked, per table', function () {
    $findings = auditJson()['findings'];

    expect($findings['customers'])->toContain('name')->toContain('ip');
    expect($findings['customers'])->not->toContain('email');   // masked by default → not a gap
    expect($findings['customers'])->not->toContain('status');  // not PII-suspect
    expect($findings['tracks'])->toContain('name');            // same name, still a suspect here
});

it('never scans blocklisted tables', function () {
    $findings = auditJson()['findings'];

    expect($findings)->not->toHaveKey('sessions');
});

it('closes a gap once a table_pattern masks the column, without affecting other tables', function () {
    config()->set('mcp.masking.table_patterns', ['customers' => ['name', 'ip']]);

    $findings = auditJson()['findings'];

    // customers.name / customers.ip are now masked → no longer flagged.
    expect($findings)->not->toHaveKey('customers');
    // tracks.name is untouched by the customers-scoped rule → still flagged.
    expect($findings['tracks'])->toContain('name');
});

it('exits non-zero under --strict when gaps remain', function () {
    $this->artisan('mcp:masking:audit', ['--strict' => true])->assertFailed();
});

it('exits zero under --strict when no gaps remain', function () {
    // Mask every suspect column across both tables.
    config()->set('mcp.masking.table_patterns', ['*' => ['name', 'ip']]);

    $this->artisan('mcp:masking:audit', ['--strict' => true])->assertOk();
});

it('reports the columns scanned and stays read-only', function () {
    $result = auditJson();

    expect($result['tables_scanned'])->toBeGreaterThanOrEqual(2);
    expect($result['columns_scanned'])->toBeGreaterThanOrEqual(7); // customers(5) + tracks(2)
});

it('fails clearly when the schema cannot be read', function () {
    config()->set('database.default', 'nonexistent_conn');

    $this->artisan('mcp:masking:audit')->assertFailed();
});

it('never reports green on zero readable tables (PR-001 — no false-green gate)', function () {
    // Block every business table → zero coverage. An empty findings list here must
    // NOT be read as "no PII" — the gate refuses to certify what it never scanned.
    config()->set('mcp.read.blocked_tables', ['*']);

    $this->artisan('mcp:masking:audit')->assertFailed();
});

it('exposes tables_skipped in the json contract', function () {
    expect(auditJson())->toHaveKey('tables_skipped');
});

it('surfaces masked-but-filterable columns as a recorded decision, not a gap (0.3.4)', function () {
    config()->set('mcp.masking.filterable', ['customers' => ['email']]);

    $result = auditJson();

    // A filterable column is one of only two places a masked value still influences what
    // the caller receives, so a reviewer must see it without reading the config.
    expect($result['filterable_masked']['customers'])->toBe(['email']);
    // It is a decision, not a gap — it never appears among findings.
    expect($result['findings']['customers'] ?? [])->not->toContain('email');
});

it('does not fail the strict gate on a filterable column alone', function () {
    config()->set('mcp.masking.filterable', ['customers' => ['email']]);
    config()->set('mcp.masking.table_patterns', ['*' => ['name', 'ip']]);   // close the real gaps

    $this->artisan('mcp:masking:audit', ['--strict' => true])->assertOk();
});

it('surfaces columns whose output is only softened by a partial masker (0.3.4)', function () {
    config()->set('mcp.masking.partial', ['email' => 'fingerprint']);

    $result = auditJson();

    // `fingerprint` is the other deliberate relaxation: the value is not readable, but
    // equal values are recognisable, which links rows. Same review as `filterable`.
    expect($result['partial_masked']['customers'])->toContain('email (fingerprint)');
    expect($result['findings']['customers'] ?? [])->not->toContain('email');
});

it('reports a filterable table key that was ignored for being a wildcard', function () {
    config()->set('mcp.masking.filterable', ['*' => ['email'], 'customers' => ['email']]);

    $result = auditJson();

    // The wildcard rule is dropped, not honoured — saying so prevents the project from
    // believing a rule is in force when it is not.
    expect($result['ignored_filterable_table_keys'])->toBe(['*']);
    expect($result['filterable_masked']['customers'])->toBe(['email']);
});

it('detects a fingerprinted column whose values are readable in the clear elsewhere', function () {
    // `partial` is keyed by column NAME globally and the HMAC message is the bare value,
    // so one plaintext copy of the same value anywhere in the exposed schema lets a caller
    // build a value→digest dictionary and lift the mask WITHOUT the key. The docblock
    // states this precondition and points here — so here has to actually check it.
    config()->set('mcp.masking.table_patterns', ['customers' => ['name']]);
    config()->set('mcp.masking.partial', ['name' => 'fingerprint']);

    // `name` is fingerprinted in customers, but `tracks.name` is not masked at all.
    expect(auditJson()['fingerprinted_but_visible']['name'])->toContain('tracks');
});

it('does not flag a fingerprinted column that is masked everywhere it appears', function () {
    config()->set('mcp.masking.table_patterns', ['*' => ['name']]);
    config()->set('mcp.masking.partial', ['name' => 'fingerprint']);

    expect(auditJson()['fingerprinted_but_visible'])->toBe([]);
});

/**
 * The command is documented as a DEPLOYMENT GATE, so what it PRINTS is only half of it —
 * CI reads the exit code. A reversible fingerprint was printed with `error()`, the loudest
 * level this command has, while both renderers exited 0 and the text run signed off with a
 * green "No unmasked PII-suspect columns found" as its LAST line. Detected defect, green
 * gate, green summary. These pin the rule: what prints as an error fails --strict.
 */
it('fails the strict gate on a reversible fingerprint, in BOTH renderers', function () {
    config()->set('mcp.masking.table_patterns', ['customers' => ['name']]);
    config()->set('mcp.masking.partial', ['name' => 'fingerprint']);

    // Precondition: the defect is detected at all (otherwise this would pass vacuously).
    expect(auditJson()['fingerprinted_but_visible']['name'])->toContain('tracks');

    $this->artisan('mcp:masking:audit', ['--strict' => true])->assertFailed();
    $this->artisan('mcp:masking:audit', ['--strict' => true, '--json' => true])->assertFailed();
});

it('does not sign off green in text mode while an error is on screen', function () {
    // The dangerous shape is a defect with NO heuristic findings to accompany it: that is
    // the run whose last line used to read "No unmasked PII-suspect columns found". Built
    // on `status`, which is not PII-suspect, so the heuristic stays silent while the
    // fingerprint on it is plainly reversible via the copy in `gift_cards`.
    Schema::create('gift_cards', function ($t) {
        $t->integer('id');
        $t->string('status');
    });

    config()->set('mcp.masking.table_patterns', ['*' => ['name', 'ip'], 'customers' => ['status']]);
    config()->set('mcp.masking.partial', ['status' => 'fingerprint']);

    expect(auditJson()['findings'])->toBe([]);
    expect(auditJson()['fingerprinted_but_visible']['status'])->toContain('gift_cards');

    $this->artisan('mcp:masking:audit')
        ->expectsOutputToContain('contradicts itself')
        ->assertOk();   // without --strict the exit code stays 0; the WORDS must not lie

    $this->artisan('mcp:masking:audit', ['--strict' => true])->assertFailed();
});

it('keeps a merely unmatched filterable rule non-blocking', function () {
    // Fails closed on its own (a rule matching nothing grants nothing), so it warns rather
    // than blocking a release. Pinned so the distinction is deliberate, not incidental.
    config()->set('mcp.masking.table_patterns', ['*' => ['name', 'ip', 'email']]);
    config()->set('mcp.masking.filterable', ['no_such_table' => ['no_such_column']]);

    expect(auditJson()['unmatched_filterable_rules'])->not->toBe([]);

    $this->artisan('mcp:masking:audit', ['--strict' => true])->assertOk();
});

it('reports a filterable rule that matches nothing in the schema', function () {
    // A rule firing on no column is indistinguishable from "not configured" at runtime —
    // both simply refuse. A typo, or the wrong shape, has to be visible somewhere.
    config()->set('mcp.masking.filterable', [
        'customers' => ['email', 'emial'],   // one real column, one typo'd column
        'custmers' => ['email'],             // typo'd table name
    ]);

    $unmatched = auditJson()['unmatched_filterable_rules'];

    expect($unmatched)->toContain('customers.emial')->toContain('custmers.email');
    // The rule that DOES match must not be reported — otherwise the warning is noise.
    expect($unmatched)->not->toContain('customers.email');
});

it('does not report a filterable rule that matches a real column', function () {
    config()->set('mcp.masking.filterable', ['customers' => ['email']]);

    expect(auditJson()['unmatched_filterable_rules'])->toBe([]);
});

it('reports no relaxations when a project opted into none', function () {
    $result = auditJson();

    expect($result['filterable_masked'])->toBe([]);
    expect($result['partial_masked'])->toBe([]);
    expect($result['ignored_filterable_table_keys'])->toBe([]);
});
