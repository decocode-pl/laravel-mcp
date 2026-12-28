<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Security\ColumnMasker;

it('masks sensitive columns from the default config and leaves plain ones', function () {
    $masker = ColumnMasker::fromConfig();

    expect($masker->shouldMask('password'))->toBeTrue();
    expect($masker->shouldMask('password_hash'))->toBeTrue();
    expect($masker->shouldMask('remember_token'))->toBeTrue();
    expect($masker->shouldMask('customer_bank_account'))->toBeTrue();
    expect($masker->shouldMask('pesel'))->toBeTrue();
    expect($masker->shouldMask('passport_number'))->toBeTrue();
    expect($masker->shouldMask('ssn'))->toBeTrue();
    expect($masker->shouldMask('customer_ssn'))->toBeTrue();      // *ssn*
    expect($masker->shouldMask('tax_id'))->toBeTrue();

    // Direct PII is masked by default (deny-by-default).
    expect($masker->shouldMask('email'))->toBeTrue();
    expect($masker->shouldMask('customer_email'))->toBeTrue();
    expect($masker->shouldMask('phone'))->toBeTrue();
    expect($masker->shouldMask('mobile_phone'))->toBeTrue();
    expect($masker->shouldMask('guest_first_name'))->toBeTrue();
    expect($masker->shouldMask('firstname'))->toBeTrue();         // no-underscore variant
    expect($masker->shouldMask('lastname'))->toBeTrue();
    expect($masker->shouldMask('fullname'))->toBeTrue();
    expect($masker->shouldMask('maiden_name'))->toBeTrue();
    expect($masker->shouldMask('last_name'))->toBeTrue();
    expect($masker->shouldMask('surname'))->toBeTrue();
    expect($masker->shouldMask('street'))->toBeTrue();
    expect($masker->shouldMask('address'))->toBeTrue();
    expect($masker->shouldMask('address1'))->toBeTrue();
    expect($masker->shouldMask('addresses'))->toBeTrue();
    expect($masker->shouldMask('billing_address'))->toBeTrue();
    expect($masker->shouldMask('ip_address'))->toBeTrue();       // *_address
    expect($masker->shouldMask('postcode'))->toBeTrue();
    expect($masker->shouldMask('post_code'))->toBeTrue();
    expect($masker->shouldMask('billing_zip'))->toBeTrue();       // *zip*
    expect($masker->shouldMask('zip_code'))->toBeTrue();
    expect($masker->shouldMask('date_of_birth'))->toBeTrue();
    expect($masker->shouldMask('member_dob'))->toBeTrue();        // *dob*

    // `*address*` is broad on purpose (no address column can leak) — it also
    // masks FK/morph columns, which a project un-masks via allowlist if needed.
    expect($masker->shouldMask('address_id'))->toBeTrue();
    expect($masker->shouldMask('addressable_type'))->toBeTrue();

    // Bare `name` / lookup `city` stay visible — they collide with entity/lookup
    // columns and the masker has no table context to tell a person from an event.
    expect($masker->shouldMask('name'))->toBeFalse();
    expect($masker->shouldMask('city'))->toBeFalse();
    // Verification timestamps carry no PII — un-masked via the default allowlist.
    expect($masker->shouldMask('email_verified_at'))->toBeFalse();
    expect($masker->shouldMask('phone_verified_at'))->toBeFalse();
    expect($masker->shouldMask('mobile_verified_at'))->toBeFalse();
    expect($masker->shouldMask('id'))->toBeFalse();
    expect($masker->shouldMask('status'))->toBeFalse();
    expect($masker->shouldMask('created_at'))->toBeFalse();
});

it('replaces masked values with the placeholder and keeps nulls', function () {
    $masker = ColumnMasker::fromConfig();

    expect($masker->maskValue('password', 'secret'))->toBe('[masked]');
    expect($masker->maskValue('password', null))->toBeNull();
    expect($masker->maskValue('email', 'a@b.pl'))->toBe('[masked]');
    expect($masker->maskValue('name', 'Jan'))->toBe('Jan');
});

it('honours the un-mask allowlist', function () {
    $masker = new ColumnMasker(['*token*'], ['api_token'], [], '[masked]');

    expect($masker->shouldMask('reset_token'))->toBeTrue();
    expect($masker->shouldMask('api_token'))->toBeFalse();
});

it('lets a project expose a masked FK for joins via the allowlist', function () {
    // The broad `*address*` masks `address_id`; allowlisting it restores joins
    // while the address text itself stays masked.
    $masker = new ColumnMasker(['*address*'], ['address_id'], [], '[masked]');

    expect($masker->shouldMask('address_id'))->toBeFalse();
    expect($masker->shouldMask('billing_address'))->toBeTrue();
});

it('applies partial maskers for email and last4', function () {
    $masker = new ColumnMasker(['email', 'card_number'], [], [
        'email' => 'email',
        'card_number' => 'last4',
    ], '[masked]');

    expect($masker->maskValue('email', 'jan.kowalski@decocode.pl'))->toBe('j***@decocode.pl');
    expect($masker->maskValue('card_number', '4111 1111 1111 1234'))->toBe('****1234');
});

it('masks a whole row by column name', function () {
    $masker = new ColumnMasker(['password'], [], [], '[masked]');

    expect($masker->maskRow(['id' => 5, 'name' => 'Jan', 'password' => 'x']))
        ->toBe(['id' => 5, 'name' => 'Jan', 'password' => '[masked]']);
});

it('scrubs PII nested in a JSON column whose own name is not sensitive (PR-001)', function () {
    // 'print_job_payloads' matches no pattern, but its JSON hides a pesel.
    $masker = new ColumnMasker(['*pesel*'], [], [], '[masked]', true);

    $row = $masker->maskRow([
        'id' => 1,
        'print_job_payloads' => json_encode(['buyer' => ['pesel' => '44051401359', 'name' => 'Jan']]),
    ]);

    $decoded = json_decode($row['print_job_payloads'], true);
    expect($decoded['buyer']['pesel'])->toBe('[masked]');
    expect($decoded['buyer']['name'])->toBe('Jan');
});

it('does not touch JSON columns when scrubbing is disabled', function () {
    $masker = new ColumnMasker(['*pesel*'], [], [], '[masked]', false);
    $json = json_encode(['pesel' => '44051401359']);

    expect($masker->maskRow(['payload' => $json])['payload'])->toBe($json);
});

// ---- Table-qualified masking (0.3.0) -------------------------------------

it('masks a per-table column only within its table, leaving the same name elsewhere', function () {
    // `name` is not a global pattern; table_patterns marks it PII in `customers`.
    $masker = new ColumnMasker(
        patterns: [], allowlist: [], partial: [], placeholder: '[masked]',
        scrubJson: false,
        tablePatterns: ['customers' => ['name']],
    );

    expect($masker->shouldMask('name', 'customers'))->toBeTrue();   // person
    expect($masker->shouldMask('name', 'tracks'))->toBeFalse();     // entity label
    expect($masker->shouldMask('name'))->toBeFalse();               // no table context → name-based only
    expect($masker->maskRow(['name' => 'Jan'], 'customers'))->toBe(['name' => '[masked]']);
    expect($masker->maskRow(['name' => 'Techno'], 'tracks'))->toBe(['name' => 'Techno']);
});

it('supports glob patterns on both the table and column side', function () {
    $masker = new ColumnMasker(
        patterns: [], allowlist: [], partial: [], placeholder: '[masked]',
        scrubJson: false,
        tablePatterns: ['*' => ['ip', 'ip_forwarded'], 'revisions' => ['old', 'new']],
    );

    expect($masker->shouldMask('ip', 'anything'))->toBeTrue();       // '*' table key
    expect($masker->shouldMask('old', 'revisions'))->toBeTrue();
    expect($masker->shouldMask('old', 'products'))->toBeFalse();
});

it('lets a table-scoped allowlist expose a globally-masked column in one table only', function () {
    // Broad `*address*` masks address_id everywhere; expose it in `orders` alone.
    $masker = new ColumnMasker(
        patterns: ['*address*'], allowlist: [], partial: [], placeholder: '[masked]',
        scrubJson: false,
        tableAllowlist: ['orders' => ['address_id']],
    );

    expect($masker->shouldMask('address_id', 'orders'))->toBeFalse();     // exposed here
    expect($masker->shouldMask('address_id', 'customers'))->toBeTrue();   // still masked elsewhere
    expect($masker->shouldMask('address_id'))->toBeTrue();                // and with no table context
    expect($masker->shouldMask('billing_address', 'orders'))->toBeTrue(); // allowlist is column-specific
});

it('gives table_allowlist precedence over table_patterns', function () {
    $masker = new ColumnMasker(
        patterns: [], allowlist: [], partial: [], placeholder: '[masked]',
        scrubJson: false,
        tablePatterns: ['customers' => ['*']],
        tableAllowlist: ['customers' => ['id']],
    );

    expect($masker->shouldMask('id', 'customers'))->toBeFalse();     // allowlist wins
    expect($masker->shouldMask('name', 'customers'))->toBeTrue();    // pattern still applies
});

it('reads table-qualified maps from config', function () {
    config()->set('mcp.masking', [
        'patterns' => [],
        'allowlist' => [],
        'partial' => [],
        'placeholder' => '[masked]',
        'scrub_json' => false,
        'table_patterns' => ['customers' => ['name']],
        'table_allowlist' => ['orders' => ['address_id']],
    ]);

    $masker = ColumnMasker::fromConfig();

    expect($masker->shouldMask('name', 'customers'))->toBeTrue();
    expect($masker->shouldMask('name', 'tracks'))->toBeFalse();
});

it('finds the first masked identifier in a SQL fragment (oracle guard helper)', function () {
    $masker = new ColumnMasker(['*email*', 'password'], [], [], '[masked]');

    // A masked column referenced anywhere in the fragment is reported.
    expect($masker->firstMaskedIdentifier("email like 'a%'"))->toBe('email');
    expect($masker->firstMaskedIdentifier('status = 1 and password is not null'))->toBe('password');

    // Nothing masked → null; empty fragment → null.
    expect($masker->firstMaskedIdentifier('id = 1 and status = 2'))->toBeNull();
    expect($masker->firstMaskedIdentifier(''))->toBeNull();
});

it('scans identifiers with a leading digit (back-ticked column names)', function () {
    // A back-ticked column may start with a digit; dropping it would miss an
    // exact-match pattern. Bare numbers are scanned but never match a column.
    $masker = new ColumnMasker(['2fa_secret'], [], [], '[masked]');

    expect($masker->firstMaskedIdentifier("where  2fa_secret = ''"))->toBe('2fa_secret');
    expect($masker->firstMaskedIdentifier('where id > 500'))->toBeNull();
});

it('scans a name with $ as one name (0.4.1)', function () {
    $masker = new ColumnMasker(['pay$code', 'code'], [], [], '[masked]');

    expect($masker->maskedIdentifiers('where t.pay$code = 1 and `PAY$CODE` > 2'))->toBe(['pay$code', 'PAY$CODE', 'code', 'CODE']);
    // The parts of a name still count, as before: refusing too much is the safe direction here.
    expect($masker->firstMaskedIdentifier('where x$code = 1'))->toBe('code');
    expect($masker->firstMaskedIdentifier('where code$x = 1'))->toBe('code');
    expect($masker->firstMaskedIdentifier('where x$codes = 1 or pay$x = 1'))->toBeNull();
    expect($masker->firstMaskedIdentifier('where x$code = code'))->toBe('code');
});

it('honours per-table masking when scanning a fragment', function () {
    // `name` is PII only in customers (a table pattern), plain elsewhere.
    $masker = new ColumnMasker(
        patterns: [],
        allowlist: [],
        partial: [],
        placeholder: '[masked]',
        scrubJson: false,
        tablePatterns: ['customers' => ['name']],
    );

    expect($masker->firstMaskedIdentifier('name = 1', 'customers'))->toBe('name');
    expect($masker->firstMaskedIdentifier('name = 1', 'tracks'))->toBeNull();
    expect($masker->firstMaskedIdentifier('name = 1'))->toBeNull();   // no table context
});

// ---- Filterability, split from visibility (0.3.4) -------------------------

it('keeps a filterable column fully masked in output — filterability is not exposure', function () {
    $masker = filterableMasker();

    expect($masker->shouldMask('voucher_code', 'gift_card_items'))->toBeTrue();
    expect($masker->maskValue('voucher_code', 'a1b2c3d4e5', 'gift_card_items'))->toBe('[masked]');
    expect($masker->maskRow(['id' => 1, 'voucher_code' => 'a1b2c3d4e5'], 'gift_card_items'))
        ->toBe(['id' => 1, 'voucher_code' => '[masked]']);
});

it('grants filterability only for the listed table, and never without table context', function () {
    $masker = filterableMasker();

    expect($masker->isFilterable('voucher_code', 'gift_card_items'))->toBeTrue();
    expect($masker->isFilterable('voucher_code', 'invoices'))->toBeFalse();
    // No table context → never granted: the rules are table-qualified and guessing
    // would be a guess in the unsafe direction.
    expect($masker->isFilterable('voucher_code'))->toBeFalse();
    // Deny-by-default: an unlisted masked column is not filterable anywhere.
    expect($masker->isFilterable('pesel', 'gift_card_items'))->toBeFalse();
});

it('exempts a filterable column from the identifier scan only when asked to', function () {
    $masker = filterableMasker();

    // Default (every pre-0.3.4 caller): the blanket refusal is unchanged, so a tool
    // that was never taught to shape-check its predicate cannot inherit the relaxation.
    expect($masker->firstMaskedIdentifier("voucher_code = ''", 'gift_card_items'))->toBe('voucher_code');

    // Opted in: the filterable column is skipped, others are still reported.
    expect($masker->firstMaskedIdentifier("voucher_code = ''", 'gift_card_items', allowFilterable: true))
        ->toBeNull();
    expect($masker->firstMaskedIdentifier("voucher_code = '' AND pesel = ''", 'gift_card_items', allowFilterable: true))
        ->toBe('pesel');
    // Filterable in `gift_card_items` only — counting another table still refuses it.
    expect($masker->firstMaskedIdentifier("voucher_code = ''", 'invoices', allowFilterable: true))
        ->toBe('voucher_code');
});

it('reports every masked identifier in a fragment, not just the first', function () {
    $masker = filterableMasker();

    expect($masker->maskedIdentifiers("voucher_code = '' AND id = 1 AND pesel IS NULL", 'gift_card_items'))
        ->toBe(['voucher_code', 'pesel']);
    expect($masker->maskedIdentifiers('id = 1', 'gift_card_items'))->toBe([]);
    expect($masker->maskedIdentifiers(''))->toBe([]);
});

// ---- `fingerprint` partial masker (0.3.4) --------------------------------

it('fingerprints a masked value so duplicates are visible without revealing it', function () {
    config()->set('app.key', 'base64:'.base64_encode(str_repeat('a', 32)));
    $masker = fingerprintMasker();

    $first = $masker->maskValue('voucher_code', 'a1b2c3d4e5');
    $second = $masker->maskValue('voucher_code', 'a1b2c3d4e5');
    $other = $masker->maskValue('voucher_code', 'ffffffffff');

    // Deterministic → two rows carrying the same code read as the same fingerprint.
    // This is the whole diagnostic capability: "one card issued two identical codes".
    expect($first)->toBe($second);
    expect($first)->not->toBe($other);

    // The value itself never appears, and the output is a short opaque token.
    expect($first)->toMatch('/^\[fp:[0-9a-f]{12}\]$/');
    expect($first)->not->toContain('a1b2c3d4e5');
});

it('keys the fingerprint to the app so it cannot be confirmed offline or correlated across deployments', function () {
    config()->set('app.key', 'base64:'.base64_encode(str_repeat('a', 32)));
    $before = fingerprintMasker()->maskValue('voucher_code', 'a1b2c3d4e5');

    // A different APP_KEY (another deployment) → a different fingerprint for the same
    // value, so fingerprints from two projects cannot be cross-referenced.
    config()->set('app.key', 'base64:'.base64_encode(str_repeat('b', 32)));
    $after = fingerprintMasker()->maskValue('voucher_code', 'a1b2c3d4e5');

    expect($after)->not->toBe($before);
});

it('falls back to the placeholder when there is no key strong enough to fingerprint with', function (mixed $key) {
    // A 48-bit fingerprint is only unguessable while the KEY is. With no key — or a
    // short/placeholder one an attacker can brute-force — the key itself becomes the
    // weak link and a low-entropy column could be dictionary-attacked offline. So the
    // floor is real key material, not merely "non-empty", and it is measured on the
    // DECODED key so `base64:` padding cannot fake the length.
    config()->set('app.key', $key);

    expect(fingerprintMasker()->maskValue('voucher_code', 'a1b2c3d4e5'))->toBe('[masked]');
})->with([
    'missing' => [''],
    'short raw' => ['short'],
    'empty base64' => ['base64:'],
    'short base64' => ['base64:'.base64_encode('0123456789')],   // 10 bytes decoded
]);

it('fingerprints once the decoded key carries enough material', function () {
    config()->set('app.key', 'base64:'.base64_encode(str_repeat('k', 16)));

    expect(fingerprintMasker()->maskValue('voucher_code', 'a1b2c3d4e5'))
        ->toMatch('/^\[fp:[0-9a-f]{12}\]$/');
});

it('reports which partial masker a column uses, for the audit to surface', function () {
    $masker = fingerprintMasker();

    expect($masker->partialMasker('voucher_code'))->toBe('fingerprint');
    expect($masker->partialMasker('VOUCHER_CODE'))->toBe('fingerprint');   // case-insensitive
    expect($masker->partialMasker('id'))->toBeNull();
});

it('refuses to grant filterability from a wildcard table key', function () {
    // A `'*'` key would make a credential-shaped column filterable in EVERY table,
    // including ones nobody reviewed — the one misconfiguration here with catastrophic
    // reach, and it has no legitimate use. Dropped rather than honoured, and reported
    // so the drop is never silent. Column-side globs stay allowed.
    $masker = new ColumnMasker(
        patterns: ['voucher_code', 'pin_code'],
        allowlist: [], partial: [], placeholder: '[masked]', scrubJson: false,
        filterable: ['*' => ['voucher_code'], 'gift_*' => ['voucher_code'], 'gift_card_items' => ['pin_*']],
    );

    expect($masker->isFilterable('voucher_code', 'gift_card_items'))->toBeFalse();
    expect($masker->isFilterable('voucher_code', 'anything'))->toBeFalse();
    // Exact table key + globbed column is honoured.
    expect($masker->isFilterable('pin_code', 'gift_card_items'))->toBeTrue();
    expect($masker->ignoredFilterableTableKeys())->toBe(['*', 'gift_*']);
});

it('fingerprints a nested JSON key too, keeping the placeholder for other PII', function () {
    config()->set('app.key', 'base64:'.base64_encode(str_repeat('a', 32)));

    $masker = new ColumnMasker(
        patterns: ['voucher_code', 'pesel'],
        allowlist: [],
        partial: ['voucher_code' => 'fingerprint'],
        placeholder: '[masked]',
        scrubJson: true,
    );

    $row = $masker->maskRow([
        'payload' => json_encode(['voucher_code' => 'a1b2c3d4e5', 'pesel' => '44051401359']),
    ]);
    $decoded = json_decode($row['payload'], true);

    expect($decoded['voucher_code'])->toMatch('/^\[fp:[0-9a-f]{12}\]$/');
    expect($decoded['pesel'])->toBe('[masked]');
});

it('reads filterable rules from config', function () {
    config()->set('mcp.masking', [
        'patterns' => ['voucher_code'],
        'allowlist' => [],
        'partial' => [],
        'placeholder' => '[masked]',
        'scrub_json' => false,
        'filterable' => ['gift_card_items' => ['voucher_code']],
    ]);

    $masker = ColumnMasker::fromConfig();

    expect($masker->isFilterable('voucher_code', 'gift_card_items'))->toBeTrue();
    expect($masker->isFilterable('voucher_code', 'invoices'))->toBeFalse();
    expect($masker->shouldMask('voucher_code', 'gift_card_items'))->toBeTrue();
});

it('never masks a column it cannot attribute to a rule', function () {
    // The trail writer leans on this. When a guard refuses a masked column it records the
    // config RULE; if `maskingRuleFor()` returned null for a column `shouldMask()` had just
    // called masked, the writer would fall through to storing the exception MESSAGE — which
    // names the token the CALLER wrote, and a token matching `*voucher_code*` may BE a
    // voucher code. Two readers of one precedence is how this package has drifted before, so
    // the agreement is asserted as a PROPERTY over the whole decision table rather than on
    // the handful of cases someone thought to list.
    $masker = new ColumnMasker(
        patterns: ['*email*', '*voucher_code*'],
        allowlist: ['public_email'],
        partial: [],
        placeholder: '[masked]',
        scrubJson: false,
        tablePatterns: ['customers' => ['name'], 'orders*' => ['gift_card']],
        // The un-mask has to name a GLOBALLY masked column, or it exercises nothing: with a
        // column no pattern matches anyway, both methods answer "not masked" whether or not
        // they consult the allowlist, and a mutation removing that consultation stays green.
        // Measured — the first version of this test used `tracks.name` and did exactly that.
        tableAllowlist: ['tracks' => ['*email*']],
    );

    $columns = [
        'email', 'public_email', 'name', 'gift_card', 'a1b2c3d4e5voucher_code',
        'id', 'NAME', 'Email', 'a1b2c3d4e5$voucher_code', 'address_2',
    ];

    $disagreements = [];

    foreach ([null, 'customers', 'tracks', 'orders_2026', 'other'] as $table) {
        foreach ($columns as $column) {
            $masked = $masker->shouldMask($column, $table);
            $rule = $masker->maskingRuleFor($column, $table);

            if ($masked !== ($rule !== null)) {
                $disagreements[] = ($table ?? 'null').'.'.$column.' masked='.var_export($masked, true)
                    .' rule='.var_export($rule, true);
            }
        }
    }

    expect($disagreements)->toBe([]);
});

function filterableMasker(): ColumnMasker
{
    return new ColumnMasker(
        patterns: ['voucher_code', 'pesel'],
        allowlist: [],
        partial: [],
        placeholder: '[masked]',
        scrubJson: false,
        filterable: ['gift_card_items' => ['voucher_code']],
    );
}

function fingerprintMasker(): ColumnMasker
{
    return new ColumnMasker(
        patterns: ['voucher_code'],
        allowlist: [],
        partial: ['voucher_code' => 'fingerprint'],
        placeholder: '[masked]',
    );
}
