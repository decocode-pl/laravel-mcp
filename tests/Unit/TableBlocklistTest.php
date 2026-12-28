<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Security\TableBlocklist;

it('blocks control-plane and framework tables from the default config', function () {
    $blocklist = TableBlocklist::fromConfig();

    expect($blocklist->isBlocked('mcp_accounts'))->toBeTrue();
    expect($blocklist->isBlocked('oauth_access_tokens'))->toBeTrue();
    expect($blocklist->isBlocked('sessions'))->toBeTrue();
    expect($blocklist->isBlocked('personal_access_tokens'))->toBeTrue();
});

it('allows ordinary business tables', function () {
    $blocklist = TableBlocklist::fromConfig();

    expect($blocklist->isBlocked('customers'))->toBeFalse();
    expect($blocklist->isBlocked('orders'))->toBeFalse();
});

it('blocks the system tables that hold values whatever the config says', function () {
    config()->set('mcp.read.blocked_tables', []);
    $blocklist = TableBlocklist::fromConfig();

    expect($blocklist->firstBlockedReference('SELECT histogram FROM information_schema.column_statistics'))->toBe('column_statistics');
    expect($blocklist->firstBlockedReference('SELECT max_value FROM `COLUMN_STATS`'))->toBe('column_stats');

    foreach ([
        'mysql.general_log' => 'mysql', '`performance_schema`.`data_locks`' => 'performance_schema', 'sys . innodb_lock_waits' => 'sys',
        'information_schema.INNODB_TRX' => 'innodb_trx', 'information_schema.innodb_ft_index_table' => 'innodb_ft_index_table',
        'information_schema.processlist' => 'processlist', 'information_schema.slave_status' => 'slave_status',
        'information_schema.QUERY_CACHE_INFO' => 'query_cache_info', 'information_schema.optimizer_trace' => 'optimizer_trace',
    ] as $table => $blocked) {
        expect($blocklist->firstBlockedReference("SELECT * FROM {$table}"))->toBe($blocked);
    }

    foreach (['information_schema.columns', 'information_schema.tables', 'system_settings', 'mysql_imports', "orders WHERE driver = 'mysql'"] as $table) {
        expect($blocklist->firstBlockedReference("SELECT * FROM {$table}"))->toBeNull();
    }

    config()->set('mcp.read.blocked_tables', ['custom' => 'sessions']);
    expect(TableBlocklist::fromConfig()->isBlocked('sessions'))->toBeTrue();
});

it('matches wildcards but not unrelated names', function () {
    $blocklist = new TableBlocklist(['telescope_*', 'sessions']);

    expect($blocklist->isBlocked('telescope_entries'))->toBeTrue();
    expect($blocklist->isBlocked('sessions'))->toBeTrue();
    expect($blocklist->isBlocked('session_reports'))->toBeFalse();
});

it('reads a name whole, with a leading digit and with $', function () {
    $blocklist = new TableBlocklist(['sessions', '9sessions', 'pay$log', '2fa_*']);

    expect($blocklist->firstBlockedReference('SELECT id FROM 9sessions'))->toBe('9sessions');
    expect($blocklist->firstBlockedReference('SELECT id FROM pay$log'))->toBe('pay$log');
    expect($blocklist->firstBlockedReference('SELECT id FROM `shop`.`PAY$LOG`'))->toBe('pay$log');
    expect($blocklist->firstBlockedReference('SELECT id FROM shop.2fa_codes'))->toBe('2fa_codes');
    expect($blocklist->firstBlockedReference('SELECT id FROM pay WHERE log = 2'))->toBeNull();

    // The parts of a name still count, as before: refusing too much is the safe direction here.
    expect($blocklist->firstBlockedReference('SELECT id FROM x$sessions'))->toBe('sessions');
});

it('finds a name behind a literal that ends after a backslash and a line break', function () {
    $blocklist = TableBlocklist::fromConfig();

    foreach (["'\\\n'", "'a\\\nb'", "'\\\r\n'", "''"] as $literal) {
        expect($blocklist->firstBlockedReference("SELECT id FROM t WHERE x = {$literal} OR sys.f(1) = 'y'"))->toBe('sys');
    }

    expect($blocklist->firstBlockedReference("SELECT id FROM t WHERE x = '' OR y = 'sys'"))->toBeNull();
    // Refused before 0.4.1 too: the older reading takes the last literal for a name. Too much is the safe direction.
    expect($blocklist->firstBlockedReference("SELECT id FROM t WHERE x = '\\\n' OR y = 'sys'"))->toBe('sys');
});
