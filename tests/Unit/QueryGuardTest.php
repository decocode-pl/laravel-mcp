<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Security\QueryGuard;
use Decocode\LaravelMcp\Security\QueryGuardException;
use Decocode\LaravelMcp\Security\SqlQuoteScanner;

beforeEach(function () {
    $this->guard = new QueryGuard;
});

it('allows plain SELECT and CTE and SHOW', function (string $sql) {
    $this->guard->validate($sql);
})->with([
    'SELECT * FROM customers WHERE id = 1',
    'WITH recent AS (SELECT id FROM orders) SELECT * FROM recent',
    'SHOW TABLES',
])->throwsNoExceptions();

it('does not false-positive on soft-delete / timestamp columns', function () {
    $this->guard->validate('SELECT id, created_at, deleted_at FROM orders WHERE deleted_at IS NULL');
})->throwsNoExceptions();

it('rejects mutating statements', function (string $sql) {
    expect(fn () => $this->guard->validate($sql))->toThrow(QueryGuardException::class);
})->with([
    'UPDATE customers SET email = "x" WHERE id = 1',
    'DELETE FROM customers WHERE id = 1',
    'INSERT INTO customers (email) VALUES ("x")',
    'DROP TABLE customers',
    'TRUNCATE customers',
]);

it('rejects multiple statements', function () {
    expect(fn () => $this->guard->validate('SELECT 1; DROP TABLE customers'))
        ->toThrow(QueryGuardException::class);
});

it('rejects file exfiltration', function () {
    expect(fn () => $this->guard->validate("SELECT * FROM customers INTO OUTFILE '/tmp/x.csv'"))
        ->toThrow(QueryGuardException::class);
});

it('enforces a LIMIT when absent and leaves a smaller existing one intact', function () {
    expect($this->guard->enforceLimit('SELECT * FROM customers', 500))
        ->toBe('SELECT * FROM customers LIMIT 500');

    expect($this->guard->enforceLimit('SELECT * FROM customers LIMIT 10', 500))
        ->toBe('SELECT * FROM customers LIMIT 10');
});

it('clamps an inline LIMIT above the ceiling (PR-102)', function () {
    expect($this->guard->enforceLimit('SELECT * FROM customers LIMIT 100000', 500))
        ->toBe('SELECT * FROM customers LIMIT 500');

    // Offset preserved, only the count is clamped.
    expect($this->guard->enforceLimit('SELECT * FROM t LIMIT 10 OFFSET 20', 500))
        ->toBe('SELECT * FROM t LIMIT 10 OFFSET 20');

    expect($this->guard->enforceLimit('SELECT * FROM t LIMIT 5, 100000', 500))
        ->toBe('SELECT * FROM t LIMIT 5, 500');
});

it('appends an outer LIMIT even when a subquery already has one', function () {
    expect($this->guard->enforceLimit('SELECT * FROM (SELECT id FROM orders LIMIT 5) t', 500))
        ->toBe('SELECT * FROM (SELECT id FROM orders LIMIT 5) t LIMIT 500');
});

it('allows SELECT using functions that share a name with DML keywords', function (string $sql) {
    $this->guard->validate($sql);
})->with([
    "SELECT REPLACE(name, 'a', 'b') FROM customers",
    'SELECT TRUNCATE(price, 2) FROM products',
    "SELECT INSERT(name, 1, 0, 'x') FROM customers",
])->throwsNoExceptions();

it('rejects whitespace-padded file exfiltration', function () {
    expect(fn () => $this->guard->validate("SELECT * FROM customers INTO  OUTFILE '/tmp/x'"))
        ->toThrow(QueryGuardException::class);
});

it('does not treat a forbidden keyword inside a string literal as mutating', function () {
    $this->guard->validate("SELECT * FROM audit WHERE action = 'delete'");
})->throwsNoExceptions();

it('still rejects a real mutating statement that shares that keyword', function () {
    expect(fn () => $this->guard->validate('DELETE FROM audit WHERE action = 1'))
        ->toThrow(QueryGuardException::class);
});

it('sanitize returns a single ready-to-run SQL with an enforced LIMIT', function () {
    expect($this->guard->sanitize('SELECT * FROM t', 100))
        ->toBe('SELECT * FROM t LIMIT 100');
});

it('sanitize rejects a mutating statement', function () {
    expect(fn () => $this->guard->sanitize('UPDATE t SET a = 1', 100))
        ->toThrow(QueryGuardException::class);
});

it('guardProjection allows plain columns, wildcards and bare function calls', function (string $sql) {
    $this->guard->guardProjection($sql);
})->with([
    'SELECT * FROM customers WHERE id = 1',
    'SELECT id, name, created_at FROM customers',
    'SELECT c.name FROM customers c WHERE c.id = 1',   // single-table alias: still fine
    'SELECT DISTINCT status FROM orders',
    'SELECT 1',
    'SELECT id, join_date FROM members WHERE join_date > 1', // `join_date` column is not a JOIN
    'SELECT * FROM `order` WHERE id = 1', // single table named after a reserved word: still one table
])->throwsNoExceptions();

it('guardProjection rejects aliasing and expressions that could evade masking', function (string $sql) {
    expect(fn () => $this->guard->guardProjection($sql))->toThrow(QueryGuardException::class);
})->with([
    'SELECT password AS x FROM users',            // explicit alias
    'SELECT password pw FROM users',              // implicit alias
    'SELECT COUNT(*) total FROM orders',          // aliased function
    'SELECT price * quantity FROM order_items',   // expression
    'WITH x AS (SELECT 1) SELECT * FROM x',       // CTE not supported
    'SELECT id FROM a UNION SELECT password FROM users',       // UNION grafts PII under col 1 name
    'SELECT id FROM a INTERSECT SELECT password FROM users',   // INTERSECT
    "SELECT json_extract(meta, '$.pesel') FROM customers",     // JSON extraction bypasses scrubber
    'SELECT data->>"$.card" FROM payments',                    // -> / ->> JSON operator
    'SELECT * FROM (SELECT password AS x FROM users) t',       // derived-table alias renames PII
    'SELECT * FROM (SELECT id FROM orders) t',                 // any FROM-subquery (deny-on-doubt)
    "SELECT * FROM JSON_TABLE(data, '$' COLUMNS(x VARCHAR PATH '$.password')) j", // JSON_TABLE renames PII
    'SELECT COUNT(*) FROM orders',                             // bare function call (no functions allowed)
    'SELECT lower(email) FROM customers',                      // function wrapping evades exact-pattern masking
    "SELECT if(length('aaaaaaaa') > 0, password, null) FROM users", // padded auto-alias truncation rename
]);

it('never suggests a form that it refuses as well', function () {
    // A CTE was answered with "inline them as subqueries", and a subquery is refused too.
    foreach (['WITH x AS (SELECT 1) SELECT * FROM x', 'SELECT id FROM (SELECT id FROM t) x'] as $sql) {
        expect(fn () => $this->guard->guardProjection($sql))->toThrow(QueryGuardException::class, 'query one table at a time');
    }

    // The whole sentence, so that the old advice cannot come back next to the right one.
    expect(fn () => $this->guard->guardProjection('WITH x AS (SELECT 1) SELECT * FROM x'))
        ->toThrow(QueryGuardException::class, 'CTEs (WITH) are not allowed in read_query; query one table at a time.');

    expect(fn () => $this->guard->validate('DELETE FROM t'))
        ->toThrow(QueryGuardException::class, 'Only read queries (SELECT/SHOW/DESCRIBE/EXPLAIN) are allowed.');
});

it('guardProjection rejects JOINs and comma-joins (evade table-qualified masking)', function (string $sql) {
    expect(fn () => $this->guard->guardProjection($sql))->toThrow(QueryGuardException::class);
})->with([
    'SELECT o.*, c.name FROM orders o JOIN customers c ON o.customer_id = c.id', // was previously allowed
    'SELECT c.name FROM customers c JOIN orders o ON o.customer_id = c.id',       // explicit JOIN
    'SELECT * FROM customers c LEFT JOIN orders o ON o.customer_id = c.id',       // LEFT JOIN
    'SELECT * FROM customers c INNER JOIN orders o ON o.id = c.id',               // INNER JOIN
    'SELECT * FROM customers CROSS JOIN orders',                                  // CROSS JOIN
    'SELECT a.id FROM a STRAIGHT_JOIN b ON a.id = b.id',                          // STRAIGHT_JOIN
    'SELECT * FROM customers, orders',                                            // comma-join
    'SELECT c.name, o.id FROM customers c, orders o WHERE c.id = o.customer_id',  // comma-join with WHERE
    // PR-001: first table named after a clause keyword (back-ticked reserved word)
    // must not let the JOIN slip past the clause-boundary split.
    'SELECT c.name FROM `order` JOIN customers c ON c.id = `order`.customer_id',
    'SELECT c.name FROM `group` STRAIGHT_JOIN customers c ON 1 = 1',
    'SELECT * FROM `limit`, customers',
]);

it('guardProjection rejects subqueries anywhere (table-context oracle)', function (string $sql) {
    expect(fn () => $this->guard->guardProjection($sql))->toThrow(QueryGuardException::class);
})->with([
    'subquery in WHERE'        => ["SELECT id FROM orders WHERE customer_id IN (SELECT id FROM customers WHERE name LIKE 'a%')"],
    'scalar subquery in WHERE' => ['SELECT id FROM customers WHERE id = (SELECT max(id) FROM customers)'],
    'subquery no space'        => ['SELECT id FROM customers WHERE id IN(SELECT id FROM orders)'],
    'derived table in FROM'    => ['SELECT * FROM (SELECT password AS x FROM customers) t'],
]);

it('guardProjection rejects window functions and the WINDOW clause (ordering oracle)', function (string $sql) {
    expect(fn () => $this->guard->guardProjection($sql))->toThrow(QueryGuardException::class);
})->with([
    'named WINDOW + OVER'   => ['SELECT id FROM users WINDOW w AS (PARTITION BY password) ORDER BY SUM(id) OVER w'],
    'inline OVER partition' => ['SELECT id FROM users ORDER BY SUM(id) OVER (PARTITION BY password)'],
    'RANK over named window' => ['SELECT id FROM users ORDER BY RANK() OVER w'],
]);

it('guardProjection does not trip on columns that merely contain over/window', function () {
    $this->guard->guardProjection('SELECT id FROM customers WHERE handover_date > 1');
    $this->guard->guardProjection('SELECT id FROM orders WHERE window_start = 1');

    expect(true)->toBeTrue();
});

it('assertNoSubquery rejects a subquery and passes a plain condition', function () {
    expect(fn () => $this->guard->assertNoSubquery('SELECT 1 WHERE id IN (SELECT id FROM users)'))
        ->toThrow(QueryGuardException::class);
    expect(fn () => $this->guard->assertNoSubquery('SELECT 1 WHERE id IN(SELECT id FROM users)'))
        ->toThrow(QueryGuardException::class);

    // A value list and a literal that merely contains "select" are fine.
    $this->guard->assertNoSubquery('SELECT 1 WHERE id IN (1, 2, 3)');
    $this->guard->assertNoSubquery("SELECT 1 WHERE note = '(select x)'");

    expect(true)->toBeTrue();
});

it('guardProjection allows an IN list and a literal that merely contains select', function () {
    // A value list is not a subquery; a string literal is stripped before the scan.
    $this->guard->guardProjection('SELECT id FROM customers WHERE id IN (1, 2, 3)');
    $this->guard->guardProjection("SELECT id FROM customers WHERE note = '(select x)'");

    expect(true)->toBeTrue();
});

it('rejects MySQL executable comments that hide SQL from the guard (SECURITY-001)', function (string $sql) {
    // Executed by MySQL, stripped by stripComments() — must be rejected at BOTH gates.
    expect(fn () => $this->guard->guardProjection($sql))->toThrow(QueryGuardException::class);
    expect(fn () => $this->guard->validate($sql))->toThrow(QueryGuardException::class);
    expect(fn () => $this->guard->sanitize($sql, 100))->toThrow(QueryGuardException::class);
})->with([
    'SELECT * FROM orders o /*!JOIN*/ customers c ON o.customer_id = c.id', // hidden JOIN → PII leak
    'SELECT * FROM orders o /*!50000 JOIN*/ customers c ON o.id = c.id',    // versioned executable comment
    'SELECT id FROM t /*!UNION SELECT password FROM users*/',               // hidden set operation
    'SELECT /*!12345 password */ FROM users',                              // hidden projection column
]);

it('still allows ordinary (non-executable) block comments', function () {
    $this->guard->validate('SELECT id /* just a note */ FROM customers');
    $this->guard->guardProjection('SELECT id /* just a note */ FROM customers');
})->throwsNoExceptions();

it('rejects an executable comment hidden by crafted quotes regardless of sql_mode (SECURITY-002)', function () {
    // `\'` reads as an escaped quote to backslash-based literal stripping (which would
    // swallow the whole span incl. the marker), but under NO_BACKSLASH_ESCAPES MySQL
    // closes the first literal and executes the comment. A raw byte scan rejects it.
    $sql = "SELECT id FROM orders WHERE note = 'x\\' /*!JOIN*/ customers c ON 1=1";
    expect(fn () => $this->guard->sanitize($sql, 100))->toThrow(QueryGuardException::class);
    expect(fn () => $this->guard->guardProjection($sql))->toThrow(QueryGuardException::class);
});

// ---- singleTableFrom: table context for masking (0.3.0) ------------------

it('resolves the single source table of a plain SELECT', function (string $sql, ?string $expected) {
    expect($this->guard->singleTableFrom($sql))->toBe($expected);
})->with([
    'bare table'          => ['SELECT * FROM customers', 'customers'],
    'with WHERE'          => ['SELECT id, name FROM customers WHERE id = 1', 'customers'],
    'back-ticked'         => ['SELECT * FROM `customers`', 'customers'],
    'alias'               => ['SELECT * FROM customers c WHERE c.id = 1', 'customers'],
    'alias with AS'       => ['SELECT * FROM customers AS c', 'customers'],
    'db-qualified'        => ['SELECT * FROM shop.customers', 'customers'],
    'trailing order/limit'=> ['SELECT * FROM customers ORDER BY id LIMIT 10', 'customers'],
    'table named orders'  => ['SELECT * FROM orders WHERE status = 1', 'orders'],
    'reserved-word table' => ['SELECT * FROM `order`', 'order'],
    'reserved-word + where' => ['SELECT * FROM `order` WHERE id = 1', 'order'],
]);

it('returns null when the source table is ambiguous or absent (deny-on-doubt)', function (string $sql) {
    expect($this->guard->singleTableFrom($sql))->toBeNull();
})->with([
    'explicit JOIN'   => ['SELECT * FROM customers c JOIN tracks t ON t.id = c.track_id'],
    'left join'       => ['SELECT * FROM customers LEFT JOIN orders ON orders.customer_id = customers.id'],
    'comma join'      => ['SELECT * FROM customers, orders'],
    'no from'         => ['SELECT 1'],
    'show'            => ['SHOW TABLES'],
    'describe table'  => ['DESCRIBE customers'],
]);

it('resolves the table a plan is built over (EXPLAIN oracle regression)', function (string $sql) {
    // Until 0.3.5 this returned null for the whole EXPLAIN family, so `shouldMask()` was
    // asked WITHOUT a table and a column masked only via `table_patterns` read as unmasked
    // — the tail guard then waved the plan through, while MySQL answered the WHERE during
    // optimisation (`no matching row in const table` on a miss, a row estimate for a LIKE
    // prefix). Resolving the table is what puts the plan back under the same guard.
    expect($this->guard->singleTableFrom($sql))->toBe('customers');
})->with([
    'explain'  => ['EXPLAIN SELECT * FROM customers'],
    'describe' => ['DESCRIBE SELECT id FROM customers WHERE id = 1'],
]);

it('refuses everything after an EXPLAIN except a SELECT or a plain DESCRIBE', function (string $sql) {
    // ANALYZE executes the query; FORMAT=JSON/TREE report more of the plan than these
    // checks can inspect. The first cut keyed this refusal on the word `select` being
    // present but not leading, which read as "a modifier is in the way" and missed the
    // explainable statements that contain no SELECT at all: `TABLE t ORDER BY c` (MySQL
    // 8.0.19+) fell straight through unguarded — verified on 8.4.10, where the server runs
    // all three TABLE variants. Naming what is ALLOWED cannot miss a keyword nobody
    // thought of; naming what is refused already did.
    expect(fn () => $this->guard->guardProjection($sql))
        ->toThrow(QueryGuardException::class, 'Only `EXPLAIN SELECT');
})->with([
    'analyze' => ['EXPLAIN ANALYZE SELECT id FROM customers'],
    'format json' => ['EXPLAIN FORMAT=JSON SELECT id FROM customers'],
    'format tree' => ['EXPLAIN FORMAT=TREE SELECT id FROM customers'],
    'table statement' => ['EXPLAIN TABLE customers ORDER BY name'],
    'analyze table' => ['EXPLAIN ANALYZE TABLE customers ORDER BY name'],
    'format json table' => ['EXPLAIN FORMAT=JSON TABLE customers ORDER BY name'],
    'for connection' => ['EXPLAIN FOR CONNECTION 42'],
    // No ORDER BY, so nothing but the allow-list itself can refuse these. The first cut
    // accepted them: it allowed "one or two identifiers" for the DESCRIBE form, and a
    // KEYWORD is an identifier to a pattern — so `TABLE customers` read as table `table`,
    // column `customers`. The datasets above all carried ORDER BY and so passed for the
    // wrong reason, which is how this survived the first fix.
    'bare table statement' => ['EXPLAIN TABLE customers'],
    'describe table statement' => ['DESCRIBE TABLE customers'],
    'desc table statement' => ['DESC TABLE customers'],
]);

it('still allows a plain DESCRIBE of a table', function (string $sql) {
    // The one non-SELECT form kept: ONE bare identifier, so it carries no predicate, sort
    // or projection, discloses no row, and the blocklist covers the table it names.
    // The column form (`DESCRIBE t c`) is deliberately NOT accepted — two tokens cannot be
    // told apart from `<keyword> <argument>` by a pattern. schema_describe covers it.
    $this->guard->guardProjection($sql);

    expect(true)->toBeTrue();
})->with([
    'describe table' => ['DESCRIBE customers'],
    'desc table' => ['DESC customers'],
    'back-quoted' => ['DESCRIBE `customers`'],
]);

// ---- filterRegions: WHERE vs ORDER/GROUP/HAVING (0.3.5, split of 0.3.3's tail) ----

/**
 * The WHERE region's masked text, trimmed — the reading the tools scan. Literal CONTENT
 * is blanked to spaces (length-preserving), so `'a%'` reads as `'  '`.
 */
function whereRegion(Decocode\LaravelMcp\Security\QueryGuard $guard, string $sql): ?string
{
    $where = $guard->filterRegions($sql)['where'];

    return $where === null ? null : trim($where['masked']);
}

it('separates the WHERE region from the sort/group region', function (string $sql, ?string $where, string $sort) {
    $regions = $this->guard->filterRegions($sql);

    expect(whereRegion($this->guard, $sql))->toBe($where);
    expect($regions['sort'])->toBe($sort);
})->with([
    'where'            => ["SELECT id FROM t WHERE email LIKE 'a%'", "email like '  '", ''],
    'order by'         => ['SELECT id FROM t ORDER BY pesel', null, 'order by pesel'],
    'group + having'   => ['SELECT city FROM t GROUP BY city HAVING count(*) > 1', null, 'group by city  having count(*) > 1'],
    'where + order'    => ['SELECT id FROM t WHERE id = 1 ORDER BY name', 'id = 1', 'order by name'],
    'no filter clause' => ['SELECT * FROM customers', null, ''],
    'limit only'       => ['SELECT * FROM customers LIMIT 10', null, 'limit 10'],
]);

it('keeps ORDER BY out of the relaxable WHERE region even when both are present', function () {
    // The whole point of the split: a filterable column may be tested in the WHERE half,
    // but the ORDER BY half must stay under the blanket refusal. If ORDER BY ever landed
    // inside the WHERE region, the predicate guard would vet it as a term and an order
    // oracle would become reachable.
    $regions = $this->guard->filterRegions("SELECT id FROM t WHERE voucher_code = 'x' ORDER BY voucher_code");

    expect($regions['where']['masked'])->not->toContain('order by');
    expect($regions['sort'])->toBe('order by voucher_code');
});

it('does not mistake a clause keyword inside a string literal for a real clause', function () {
    // The literal 'order by x' must be blanked, so the only clause is the real WHERE.
    $regions = $this->guard->filterRegions("SELECT id FROM t WHERE note = 'order by x'");

    expect(trim($regions['where']['masked']))->toBe("note = '          '");
    expect($regions['sort'])->toBe('');
});

it('does not mistake a back-ticked table named after a clause keyword for a clause', function () {
    // `order` in back-ticks is the table, not an ORDER clause: no filter tail here.
    expect($this->guard->filterRegions('SELECT * FROM `order`'))
        ->toBe(['where' => null, 'sort' => '']);
});

it('refuses a query with more than one WHERE region', function () {
    // A single SELECT has one WHERE; a second means the tail did not parse the way the
    // split assumes, and vetting one predicate while another goes unvetted is the hole
    // this must not leave.
    expect(fn () => $this->guard->filterRegions('SELECT id FROM t WHERE a = 1 WHERE b = 2'))
        ->toThrow(QueryGuardException::class, 'more than one WHERE');
});

it('isolates the DISTINCT projection (cardinality oracle guard)', function (string $sql, ?string $expected) {
    expect($this->guard->distinctProjection($sql))->toBe($expected);
})->with([
    'distinct one column'   => ['SELECT DISTINCT password FROM users', 'password'],
    'distinct with where'   => ["SELECT DISTINCT email FROM users WHERE created_at > '2020-01-01'", 'email'],
    'distinct many columns' => ['SELECT DISTINCT id, status FROM users', 'id, status'],
    'not distinct'          => ['SELECT password FROM users', null],
    'all modifier'          => ['SELECT ALL password FROM users', null],
    'show'                  => ['SHOW TABLES', null],
]);

it('detects a positional ORDER BY / GROUP BY (deny-on-doubt oracle)', function (string $sql, bool $expected) {
    expect($this->guard->hasPositionalSort($sql))->toBe($expected);
})->with([
    'order by position'         => ['SELECT id, x FROM t ORDER BY 2', true],
    'group by position'         => ['SELECT id, x FROM t GROUP BY 2', true],
    'position among names'      => ['SELECT id, x FROM t ORDER BY name, 2', true],
    'position with DESC'        => ['SELECT id, x FROM t ORDER BY 2 DESC', true],
    'order by name'             => ['SELECT id FROM t ORDER BY name', false],
    'order by name then limit'  => ['SELECT id FROM t ORDER BY name LIMIT 10', false],
    'integer only in LIMIT'     => ['SELECT id FROM t LIMIT 2', false],
    'integer only in WHERE'     => ['SELECT id FROM t WHERE id = 2 ORDER BY name', false],
    'no sort clause'            => ['SELECT * FROM customers', false],
    // The clause-keyword list used here and the one used by filterRegions() were written
    // separately and disagreed: this one did not know `procedure`/`lock`, so the sort clause
    // ran past its own end and the bare `2` stopped being the last term — a positional sort
    // went unseen. It was survivable only because enforceLimit() appends LIMIT after a
    // locking clause, which MySQL rejects; a defence resting on the order two unrelated
    // methods build a string in. Both now read one shared list.
    'position before lock clause'      => ['SELECT id, x FROM t ORDER BY 2 LOCK IN SHARE MODE', true],
    'position before procedure clause' => ['SELECT id, x FROM t ORDER BY 2 PROCEDURE ANALYSE()', true],
]);

it('captures a clause with no space around the keyword (oracle bypass regression)', function (string $sql, string $expected) {
    // MySQL needs no space AFTER the keyword (`WHERE(...)`) nor BEFORE it after a
    // closing back-tick (`` `t`WHERE ``). Either gap once produced an empty tail and
    // let a masked-column reference slip past the oracle guard — both must be caught.
    // The masked column must end up in ONE of the two regions, never in neither.
    $regions = $this->guard->filterRegions($sql);
    $scanned = trim(($regions['where']['masked'] ?? '').' '.$regions['sort']);

    expect($scanned)->toContain($expected);
})->with([
    'where(' => ["SELECT id FROM customers WHERE(email LIKE 'a%')", 'email like'],
    'having(' => ['SELECT id FROM customers HAVING(email > 0)', 'having(email > 0)'],
    'where( then order' => ["SELECT id FROM customers WHERE(email='x') ORDER BY id", 'order by id'],
    'back-tick table then where' => ["SELECT id FROM `customers`WHERE email = 'x'", 'email ='],
    'back-tick table then order by' => ['SELECT id FROM `agents`ORDER BY api_token', 'order by api_token'],
    // A FROM suffix ends in `)`, and MySQL needs no space before the clause keyword.
    'use index then where'  => ["SELECT * FROM users USE INDEX(PRIMARY)WHERE pesel = '1'", 'pesel ='],
    'force index then order' => ['SELECT * FROM users FORCE INDEX(idx)ORDER BY email', 'order by email'],
    'partition then where'  => ["SELECT * FROM users PARTITION(p0)WHERE pesel = '1'", 'pesel ='],
]);

// ---- query expressions that do not start with SELECT (0.3.7) ------------------------

/**
 * A subquery is `( <query expression> )`, and in MySQL 8.0.19+ a query expression starts
 * with SELECT, TABLE, VALUES or WITH — not only SELECT. `(TABLE t …)` returns every column
 * of `t` without naming one, so compared as a ROW against literals it is an order oracle
 * over columns no scanner can see: `(1,'a',…) < (TABLE histories ORDER BY id DESC LIMIT 1)`
 * bisects the full value of a masked column. Until 0.3.7 the guard only knew `(select`.
 */
dataset('non-select subqueries', [
    'table in where'            => ["SELECT id FROM customers WHERE (1,'a','b','c','d') < (TABLE customers ORDER BY id DESC LIMIT 1)"],
    'table with space'          => ["SELECT id FROM customers WHERE (1,'a') < ( TABLE customers LIMIT 1)"],
    'table after comment'       => ["SELECT id FROM customers WHERE (1,'a') < (/**/TABLE customers LIMIT 1)"],
    'table after newline'       => ["SELECT id FROM customers WHERE (1,'a') < (\nTABLE customers LIMIT 1)"],
    'table after tab and crlf'  => ["SELECT id FROM customers WHERE (1,'a') < (\t\r\nTABLE customers LIMIT 1)"],
    'table after line comment'  => ["SELECT id FROM customers WHERE (1,'a') < (-- x\nTABLE customers LIMIT 1)"],
    'table after hash comment'  => ["SELECT id FROM customers WHERE (1,'a') < (# x\nTABLE customers LIMIT 1)"],
    'table mixed case'          => ["SELECT id FROM customers WHERE (1,'a') < (TaBlE customers LIMIT 1)"],
    'table back-quoted name'    => ["SELECT id FROM customers WHERE (1,'a') < (TABLE `customers` LIMIT 1)"],
    'table nested parens'       => ["SELECT id FROM customers WHERE (1,'a') < ((TABLE customers LIMIT 1))"],
    'table in IN'               => ['SELECT id FROM customers WHERE (id, name) IN (TABLE customers)'],
    'table in EXISTS'           => ['SELECT id FROM customers WHERE EXISTS (TABLE customers)'],
    'table in EXISTS no space'  => ['SELECT id FROM customers WHERE EXISTS(TABLE customers)'],
    'table in ANY'              => ['SELECT id FROM customers WHERE id = ANY (TABLE orders)'],
    'table in projection'       => ['SELECT id, (TABLE orders LIMIT 1) FROM customers'],
    'table in order by'         => ['SELECT id FROM customers ORDER BY (TABLE orders LIMIT 1)'],
    'table in group by'         => ['SELECT id FROM customers GROUP BY (TABLE orders LIMIT 1)'],
    'table in having'           => ['SELECT id FROM customers HAVING (1) < (TABLE orders LIMIT 1)'],
    'table as derived table'    => ['SELECT * FROM (TABLE customers) t'],
    'values row'                => ['SELECT id FROM customers WHERE id IN (VALUES ROW(1), ROW(2))'],
    'values row mixed case'     => ['SELECT id FROM customers WHERE id IN ( vAlUeS ROW(1))'],
    'values mariadb tvc'        => ['SELECT id FROM customers WHERE id IN (VALUES (1), (2))'],
    'with in a subquery'        => ['SELECT id FROM customers WHERE id IN (WITH a AS (TABLE orders) TABLE a)'],
    'explain prefix'            => ["EXPLAIN SELECT id FROM customers WHERE (1,'a') < (TABLE customers LIMIT 1)"],
    'show where'                => ["SHOW TABLES WHERE (1,'a') < (TABLE customers LIMIT 1)"],
]);

it('assertNoSubquery rejects a query expression that does not start with SELECT', function (string $sql) {
    expect(fn () => $this->guard->assertNoSubquery($sql))
        ->toThrow(QueryGuardException::class, 'Subqueries are not allowed');
})->with('non-select subqueries');

it('guardProjection rejects a query expression that does not start with SELECT', function (string $sql) {
    expect(fn () => $this->guard->guardProjection($sql))->toThrow(QueryGuardException::class);
})->with('non-select subqueries');

it('does not mistake a literal or an identifier for a query expression', function (string $sql) {
    // A literal is located by SqlQuoteScanner and blanked before the scan, so a value that
    // spells a subquery is a value. A column whose name merely STARTS with a query keyword
    // is a different word to `\b`.
    $this->guard->validate($sql);
    $this->guard->guardProjection($sql);
    $this->guard->assertNoSubquery($sql);

    expect(true)->toBeTrue();
})->with([
    'literal (table'        => ["SELECT id FROM customers WHERE note = '(table customers)'"],
    'literal ( values'      => ["SELECT id FROM customers WHERE note = '( values row(1))'"],
    'literal (with'         => ["SELECT id FROM customers WHERE note = '(with x)'"],
    'literal procedure'     => ["SELECT id FROM customers WHERE note = 'procedure analyse()'"],
    'literal into'          => ["SELECT id FROM customers WHERE note = 'into @x'"],
    'doubled quote'         => ["SELECT id FROM customers WHERE note = 'it''s (table x)'"],
    'column table_id'       => ['SELECT id FROM customers WHERE (table_id = 1)'],
    'column values_count'   => ['SELECT id FROM customers WHERE (values_count > 1)'],
    'column with_vat'       => ['SELECT id FROM customers WHERE (with_vat = 1)'],
    'column tables'         => ['SELECT id FROM customers WHERE (tables = 1)'],
    'column procedure_code' => ['SELECT id FROM customers WHERE procedure_code = 1'],
    'column into_date'      => ['SELECT id FROM customers WHERE into_date IS NULL'],
    'comment (table'        => ['SELECT id /* (table x) */ FROM customers'],
]);

it('rejects PROCEDURE and INTO outside literals', function (string $sql) {
    // PROCEDURE ANALYSE (MariaDB, MySQL < 8.0) answers with each column's real min/max
    // under result columns named `Min_value` / `Max_value`, which no masking rule keys on.
    // INTO stores a row in a user variable instead of returning it — past the masker, and
    // readable from a later statement on the same connection.
    expect(fn () => $this->guard->validate($sql))
        ->toThrow(QueryGuardException::class, 'Forbidden keyword detected');
})->with([
    'procedure analyse'        => ['SELECT * FROM customers PROCEDURE ANALYSE()'],
    'procedure mixed case'     => ['SELECT * FROM customers LIMIT 10 pRoCeDuRe analyse(10, 2000)'],
    'procedure after comment'  => ['SELECT * FROM customers /**/PROCEDURE/**/ANALYSE()'],
    'explain procedure'        => ['EXPLAIN SELECT * FROM customers PROCEDURE ANALYSE()'],
    'into variable'            => ['SELECT password FROM customers LIMIT 1 INTO @x'],
    'into before from'         => ['SELECT password INTO @x FROM customers LIMIT 1'],
    'into after newline'       => ["SELECT password FROM customers LIMIT 1\nINTO @x"],
    'count where procedure'    => ['SELECT COUNT(*) AS aggregate FROM `customers` WHERE 1=1 PROCEDURE ANALYSE()'],
]);

it('assertNoSubquery reads WITH on its own, not only through the SELECT/TABLE it wraps', function () {
    // Every real CTE body opens with `(select|table|values`, so `with` is defence in depth;
    // this case carries none of the other three, so dropping `with` from the set fails it.
    expect(fn () => $this->guard->assertNoSubquery('SELECT id FROM customers WHERE id = (WITH x)'))
        ->toThrow(QueryGuardException::class, 'Subqueries are not allowed');
});

it('rejects PROCEDURE and INTO also as back-quoted names and in SHOW (documented cost)', function (string $sql) {
    // The scanner reads a back-quoted identifier by its bare name, so a column literally
    // named `procedure` / `into` is refused anywhere — the deny-on-doubt direction.
    expect(fn () => $this->guard->validate($sql))
        ->toThrow(QueryGuardException::class, 'Forbidden keyword detected');
})->with([
    'back-quoted procedure' => ['SELECT id FROM customers WHERE `procedure` = 1'],
    'back-quoted into'      => ['SELECT `into` FROM customers'],
    'show procedure status' => ['SHOW PROCEDURE STATUS'],
    'show create procedure' => ['SHOW CREATE PROCEDURE p'],
]);

// ---- a number glued to a keyword (0.3.7) --------------------------------------------

/**
 * MySQL's lexer ends a number literal that has a `.` or an exponent at the first letter,
 * so `1.0UNION` is `1.0` + `UNION` — but PCRE sees no `\b` inside it, so every keyword scan
 * missed the word. Measured on MySQL 8.4.13: `WHERE id = 1.0UNION TABLE customers` through
 * read_query returned the other table's rows, masked columns in clear.
 */
it('rejects a decimal or exponent number glued to the following word', function (string $sql) {
    expect(fn () => $this->guard->validate($sql))
        ->toThrow(QueryGuardException::class, 'A number glued to a following word');
})->with([
    'decimal union'        => ['SELECT id FROM orders WHERE id = 1.0UNION TABLE customers'],
    'trailing dot union'   => ['SELECT id FROM orders WHERE id = 1.UNION SELECT 9'],
    'leading dot union'    => ['SELECT id FROM orders WHERE id = .5UNION SELECT 9'],
    'exponent union'       => ['SELECT id FROM orders WHERE id = 1e0UNION SELECT 9'],
    'signed exponent'      => ['SELECT id FROM orders WHERE id = 1E+0union SELECT 9'],
    'decimal exponent'     => ['SELECT id FROM orders WHERE id = 1.0e1UNION SELECT 9'],
    'order by'             => ['SELECT id FROM orders WHERE id = 1.0ORDER BY status'],
    'into'                 => ['SELECT COUNT(*) AS aggregate FROM `orders` WHERE 1=1.0INTO @x'],
    'procedure'            => ['SELECT id FROM orders WHERE id = 1.0PROCEDURE ANALYSE()'],
    'limit'                => ['SELECT id FROM orders WHERE id=1.0LIMIT 1'],
    'in'                   => ['SELECT id FROM orders WHERE id = 1.0IN(1)'],
    'after a paren'        => ['SELECT id FROM orders WHERE (1.0)OR(.5AND 1)'],
    'underscore'           => ['SELECT id FROM orders WHERE id = 1.0_x'],
    'dollar'               => ['SELECT id FROM orders WHERE id = 1.0$x'],
    'comment does not hide'=> ['SELECT id FROM orders WHERE id = 1.0UNION/**/SELECT 9'],
    'non-ascii byte'       => ['SELECT id FROM orders WHERE id = 1.0éUNION SELECT 9'],
    // A second number glued to the first: the `.5` before UNION is shielded from the first
    // shape by the look-behind (it follows a digit), so it has a shape of its own.
    'number then .5'       => ['SELECT id FROM orders WHERE id = 1.0.5UNION SELECT 9'],
    'hex then .5'          => ['SELECT id FROM orders WHERE id = 0x1.5UNION SELECT 9'],
    'exponent then .5'     => ['SELECT id FROM orders WHERE id = 1e1.5UNION SELECT 9'],
    'decimal then .5'      => ['SELECT id FROM orders WHERE id = 1.5.5 OR 1'],
    'integer then .5'      => ['SELECT id FROM orders WHERE id = 1.5UNION SELECT 9 OR 2.5'],
    'binary then .5'       => ['SELECT id FROM orders WHERE id = 0b1.5UNION SELECT 9'],
    'leading dot then .5'  => ['SELECT id FROM orders WHERE id = .5.5UNION SELECT 9'],
    'trailing dot then .5' => ['SELECT id FROM orders WHERE id = 1..5UNION SELECT 9'],
    'dot dot .5'           => ['SELECT id FROM orders WHERE id = ..5UNION SELECT 9'],
    'qualifier dot .5'     => ['SELECT id FROM dual..5UNION SELECT 9'],
    'back-quoted 1e5x'     => ['SELECT `1e5x` FROM orders'],
]);

it('accepts numbers and qualified names that MySQL does not split', function (string $sql) {
    $this->guard->validate($sql);

    expect(true)->toBeTrue();
})->with([
    'spaced decimal'        => ['SELECT id FROM orders WHERE amount > 1.5 AND id = 2'],
    'spaced exponent'       => ['SELECT id FROM orders WHERE amount > 1e3 OR amount < .5'],
    // These two need the atomic group: without it `1.5e3 OR` backtracks to `1.5` + `e`.
    'decimal exponent OR'   => ['SELECT id FROM orders WHERE amount > 1.5e3 OR id = 1'],
    'dot exponent OR'       => ['SELECT id FROM orders WHERE amount > .5e3 OR id = 1'],
    'plain decimal'         => ['SELECT id FROM orders WHERE amount IN (1.5, .25, 3.)'],
    'digit-led identifier'  => ['SELECT id FROM orders WHERE 2fa_enabled = 1'],
    'qualified digit name'  => ['SELECT o.1e0col FROM orders o'],
    'qualified dot digit'   => ['SELECT orders.5col FROM orders'],
    'identifier with digit' => ['SELECT id FROM orders WHERE col1.5 = 1'],
    'literal'               => ["SELECT id FROM orders WHERE note = '1.0union'"],
    'comment'               => ['SELECT id /* 1.0union */ FROM orders'],
    'hex'                   => ['SELECT id FROM orders WHERE id = 0x1F'],
    'dollar identifier'     => ['SELECT a$1.5x FROM orders'],
]);

it('rejects MariaDB executable comments too', function (string $sql) {
    expect(fn () => $this->guard->validate($sql))
        ->toThrow(QueryGuardException::class, 'Executable comments');
})->with([
    'mariadb marker'          => ["SELECT COUNT(*) AS aggregate FROM `orders` WHERE 1=1 /*M! AND (SELECT 1) > 0 */"],
    'mariadb versioned'       => ['SELECT id FROM orders /*M!100500 UNION SELECT 9 */'],
    'mariadb lower-case'      => ['SELECT id FROM orders /*m! UNION SELECT 9 */'],
]);

it('rejects a backslash outside a string literal (MariaDB \\N)', function (string $sql) {
    // MariaDB and MySQL 5.7 read `\N` as NULL and end the token after two bytes, so
    // `\NUNION` is NULL + UNION — the same blind spot as a glued number, through a token
    // MySQL 8 rejects anyway.
    expect(fn () => $this->guard->validate($sql))
        ->toThrow(QueryGuardException::class, 'A backslash outside a string literal');
})->with([
    'null union'    => ['SELECT id FROM orders WHERE id = \\NUNION SELECT 9'],
    'null order by' => ['SELECT id FROM orders WHERE 1 OR \\NORDER BY 1'],
    'null into'     => ['SELECT COUNT(*) AS aggregate FROM `orders` WHERE 1=\\NINTO @x'],
    'spaced null'   => ['SELECT id FROM orders WHERE id = \\N'],
]);

it('still accepts a backslash inside a literal', function () {
    $this->guard->validate("SELECT id FROM orders WHERE note LIKE 'a\\\\%' ESCAPE '|'");

    expect(true)->toBeTrue();
});

it('refuses a glued number in every reader of the scanner, not only validate()', function () {
    // The refusal lives in SqlQuoteScanner, so a public guard method reached without
    // validate() first still cannot read `1.0UNION` as one word.
    $sql = 'SELECT id FROM orders WHERE id = 1.0UNION TABLE customers';

    expect(fn () => SqlQuoteScanner::mask($sql))->toThrow(QueryGuardException::class, 'A number glued');
    expect(fn () => SqlQuoteScanner::stripComments($sql))->toThrow(QueryGuardException::class, 'A number glued');
    expect(fn () => $this->guard->assertNoSubquery($sql))->toThrow(QueryGuardException::class, 'A number glued');
    expect(fn () => $this->guard->filterRegions($sql))->toThrow(QueryGuardException::class, 'A number glued');
});

// ---- a name is never read as syntax (0.4.1) ------------------------------------------

/** Every word the guard cuts a statement at. A NAME spelled like one of them is still a name. */
const CLAUSE_WORDS = [
    'from', 'where', 'group', 'having', 'order', 'limit', 'offset', 'union', 'for', 'into', 'window', 'lock',
    'fetch', 'procedure', 'join', 'on', 'using', 'as', 'partition', 'use',
];

/**
 * Everything read_query asks the guard, in its order. Returns the table the masking rules are
 * looked up under; a refusal throws. `null` never comes back for a SELECT with a FROM.
 */
function readTable(QueryGuard $guard, string $sql): ?string
{
    $safe = $guard->sanitize($sql, 500);
    $guard->guardProjection($safe);
    $guard->filterRegions($safe);

    if ($guard->hasPositionalSort($safe)) {
        throw new QueryGuardException('positional sort');
    }

    return $guard->singleTableFrom($safe);
}

/** The right table, or a refusal. Anything else is a table whose rules do not apply. */
function expectTableOrRefusal(QueryGuard $guard, string $sql, string $table): void
{
    try {
        $resolved = readTable($guard, $sql);
    } catch (QueryGuardException) {
        $resolved = $table;
    }

    expect($resolved)->toBe($table);
}

dataset('spellings of one table', [
    'bare' => ['order_notes'],
    'qualified' => ['shop.order_notes'],
    'spaces around the dot' => ['shop . order_notes'],
    'space before the dot' => ['shop .order_notes'],
    'space after the dot' => ['shop. order_notes'],
    'both quoted' => ['`shop`.`order_notes`'],
    'schema quoted' => ['`shop`.order_notes'],
    'table quoted' => ['shop.`order_notes`'],
    'both quoted, spaces' => ['`shop` . `order_notes`'],
    'comment before the dot' => ['shop/**/.order_notes'],
    'comment after the dot' => ['`shop`./* x */`order_notes`'],
    'tab and newline' => ["shop\n.\torder_notes"],
    'upper case' => ['SHOP.ORDER_NOTES'],
]);

it('resolves the table, never the schema, however the name is spelled', function (string $reference) {
    foreach (['', ' n', ' AS n', ' AS `where`', ' `limit` WHERE id = 1'] as $rest) {
        expect(readTable($this->guard, "SELECT name FROM {$reference}{$rest}"))->toBe('order_notes');
        expect(readTable($this->guard, "EXPLAIN SELECT name FROM {$reference}{$rest}"))->toBe('order_notes');
    }
})->with('spellings of one table');

it('resolves a table named after a keyword or starting with a digit', function (string $reference, string $table) {
    expect(readTable($this->guard, "SELECT name FROM {$reference}"))->toBe($table);
    expect(readTable($this->guard, "SELECT name FROM {$reference} WHERE id = 1 ORDER BY id"))->toBe($table);
})->with([
    ['`shop`.`order`', 'order'],
    ['shop.`group`', 'group'],
    ['shop.order', 'order'],
    ['shop.where', 'where'],
    ['`from`', 'from'],
    ['`shop`.`from`', 'from'],
    ['`where` `where`', 'where'],
    ['2fa_codes', '2fa_codes'],
    ['shop.2fa_codes', '2fa_codes'],
    ['`shop`.`2fa_codes`', '2fa_codes'],
    ['shop . 2fa_codes', '2fa_codes'],
    ['pay$log', 'pay$log'],
    ['shop.pay$log', 'pay$log'],
    ['where$a', 'where$a'],
    ['`pay$log` x$from', 'pay$log'],
]);

it('refuses a FROM it cannot read in full', function (string $from) {
    expect(fn () => $this->guard->guardProjection("SELECT name FROM {$from}"))->toThrow(QueryGuardException::class);
    expect($this->guard->singleTableFrom("SELECT name FROM {$from}"))->toBeNull();
})->with([
    'three parts' => ['a.b.c'],
    'three parts, quoted' => ['`a`.`b`.`c`'],
    'leading dot' => ['.customers'],
    'trailing dot' => ['customers.'],
    'keyword after a spaced dot' => ['shop . order'],
    'parentheses' => ['(customers)'],
    'odbc join' => ['{oj customers}'],
    'number' => ['5'],
    'two aliases' => ['customers a b'],
    'AS without a name' => ['customers AS'],
    'column list' => ['customers c (id, x)'],
    'unknown suffix' => ['customers TABLESAMPLE SYSTEM (50)'],
    'system versioning' => ['customers FOR SYSTEM_TIME ALL'],
    'system versioning and a comma' => ['customers FOR SYSTEM_TIME ALL, orders'],
    'fetch first' => ['customers FETCH FIRST 1 ROWS ONLY'],
    'variable' => ['@customers'],
    'nothing' => [''],
]);

it('sees a second table behind an alias spelled like a clause keyword', function (string $word) {
    $joins = [
        'JOIN customers', 'INNER JOIN customers', 'LEFT JOIN customers ON 1 = 1', 'RIGHT OUTER JOIN customers ON 1 = 1',
        'CROSS JOIN customers', 'NATURAL JOIN customers', 'STRAIGHT_JOIN customers', 'JOIN `shop`.`customers`',
        ', customers', ', LATERAL (customers)',
    ];

    foreach (["AS `{$word}`", "`{$word}`", "AS {$word}\$a", "{$word}\$a", "x\${$word}", "\${$word}"] as $alias) {
        foreach ($joins as $join) {
            foreach (['', ' WHERE 1 = 1', ' ORDER BY 1'] as $tail) {
                $sql = "SELECT * FROM orders {$alias} {$join}{$tail}";

                expect(fn () => $this->guard->guardProjection($sql))->toThrow(QueryGuardException::class);
                expect($this->guard->singleTableFrom($sql))->toBeNull();
            }
        }
    }
})->with(CLAUSE_WORDS);

it('sees a second table behind an index hint', function (string $hint) {
    foreach (['JOIN customers', ', customers', 'STRAIGHT_JOIN customers', 'LEFT JOIN customers ON 1 = 1'] as $join) {
        foreach (['', ' o', ' AS `where`'] as $alias) {
            expect(fn () => $this->guard->guardProjection("SELECT * FROM orders{$alias} {$hint} {$join}"))
                ->toThrow(QueryGuardException::class);
        }
    }

    // On its own the hint is an ordinary part of a single-table FROM.
    expect(readTable($this->guard, "SELECT * FROM orders {$hint}"))->toBe('orders');
    expect(readTable($this->guard, "SELECT * FROM shop.orders AS o {$hint} WHERE id = 1"))->toBe('orders');
})->with([
    'USE INDEX (PRIMARY)',
    'USE INDEX ()',
    'FORCE KEY (`a`, b$c)',
    'IGNORE INDEX(a)',
    'USE INDEX FOR JOIN (PRIMARY)',
    'FORCE INDEX FOR ORDER BY (PRIMARY)',
    'IGNORE KEY FOR GROUP BY (PRIMARY)',
    'USE INDEX (a) IGNORE INDEX FOR ORDER  BY (b)',
]);

it('still reads the ordinary suffixes of a single table', function (string $from) {
    expect(readTable($this->guard, "SELECT id FROM {$from}"))->toBe('orders');
    expect(readTable($this->guard, "SELECT id FROM {$from} WHERE id = 1 ORDER BY id LIMIT 5"))->toBe('orders');
})->with([
    'orders o', 'orders AS o', 'orders PARTITION (p0)', 'orders PARTITION (p0, `p1`) AS o USE INDEX (a)',
    'orders offset', '`orders`o', 'orders AS`o`',
]);

it('sees a join even where the FROM clause has already ended', function (string $sql) {
    expect($this->guard->singleTableFrom($sql))->toBeNull();
    expect(fn () => $this->guard->guardProjection($sql))->toThrow(QueryGuardException::class);
})->with([
    'SELECT id FROM orders WHERE id = 1 JOIN customers',
    'SELECT id FROM orders ORDER BY id STRAIGHT_JOIN customers',
]);

it('takes the FROM clause, not a FROM inside a function', function () {
    expect($this->guard->singleTableFrom('SELECT EXTRACT(YEAR FROM created_at), name FROM customers'))->toBe('customers');
    expect($this->guard->singleTableFrom('SELECT EXTRACT(YEAR FROM customers)'))->toBeNull();
});

it('does not take a column named from for the FROM clause', function (string $projection) {
    expectTableOrRefusal($this->guard, "SELECT {$projection} FROM customers t", 'customers');
    expectTableOrRefusal($this->guard, "EXPLAIN SELECT {$projection} FROM `shop`.`customers` t WHERE t.from = 'x'", 'customers');
})->with([
    't.from', 'name, t.from', 't.`from`', '`from`', 'name, `from`', '`t`.`from`', 'x$from', 'name, x$from', 'from$x',
    't.from, name', 't . `from`', 't.x$from',
]);

it('reads the table past an ordinary column named from', function () {
    expect(readTable($this->guard, 'SELECT name, t.from FROM customers t'))->toBe('customers');
    expect(readTable($this->guard, 'SELECT name, `from` FROM customers'))->toBe('customers');
    expect(readTable($this->guard, 'SELECT name, x$from FROM customers'))->toBe('customers');
});

it('sees a positional sort next to a column spelled like a clause keyword', function (string $word) {
    $columns = ["`{$word}`", "{$word}\$a", "x\${$word}", "t.{$word}", "t.`{$word}`", "@{$word}", "@a.{$word}"];

    foreach ($columns as $column) {
        foreach (['ORDER BY', 'GROUP BY', 'ORDER  BY'] as $clause) {
            foreach (['', ' DESC', ' LIMIT 5', ' LOCK IN SHARE MODE'] as $rest) {
                expect($this->guard->hasPositionalSort("SELECT id, name FROM t {$clause} id, {$column}, 2{$rest}"))->toBeTrue();
                expect($this->guard->hasPositionalSort("SELECT id, name FROM t {$clause} {$column} , 2{$rest}"))->toBeTrue();
                expect($this->guard->hasPositionalSort("SELECT id, name FROM t {$clause} id, {$column}{$rest}"))->toBeFalse();
            }
        }
    }
})->with(CLAUSE_WORDS);

it('sees a position however the number is written', function (string $terms) {
    expect($this->guard->hasPositionalSort("SELECT id, name FROM t ORDER BY {$terms}"))->toBeTrue();
    expect($this->guard->hasPositionalSort("SELECT id, name FROM t GROUP BY {$terms}"))->toBeTrue();
    expect($this->guard->hasPositionalSort("SELECT id, name FROM t GROUP BY id ORDER BY {$terms} LIMIT 5"))->toBeTrue();
})->with([
    // Each of these sorts by the second column (TRUE by the first) on MySQL 8.4, MariaDB 10.11 or both.
    '(2)', '((2))', '+2', '- -2', '{x 2}', 'TRUE', 'NOT FALSE', '2 WITH ROLLUP', '2 DESC WITH ROLLUP', 'ROLLUP(2)',
    'ROLLUP(id, 2)', 'ROLLUP (2, id)', 'id, (2)', 'id,2', '2 OFFSET 0 ROWS', '(2)OFFSET 0 ROWS', 'offset, 2', 'id, offset, 2',
    "2\tDESC", '2 ASC', '2 FETCH FIRST 5 ROWS ONLY',
    // A clause keyword inside a function does not end the sort clause.
    'SUBSTRING(status FROM 1 FOR 1), 2', 'GROUP_CONCAT(a ORDER BY b LIMIT 1), 2', 'GROUP_CONCAT(a ORDER BY 2)',
    // A keyword where a term belongs: the rest is not read, so it is refused.
    'lock, 2', 'id, for, 2',
]);

it('stays fast on a statement built to be slow', function (string $sql) {
    $start = hrtime(true);

    try {
        readTable($this->guard, $sql);
    } catch (QueryGuardException) {
        // Either answer is fine here; only the time is not.
    }

    // Tens of milliseconds in practice; each of these took from two to twenty seconds at first.
    expect((hrtime(true) - $start) / 1e9)->toBeLessThan(1.5);
})->with([
    'blanked comment' => fn () => 'SELECT id FROM orders /*'.str_repeat('x', 60000).'*/ JOIN c',
    'spaces' => fn () => 'SELECT id FROM orders'.str_repeat(' ', 60000).'o x',
    'nested rollup' => fn () => 'SELECT id FROM t GROUP BY '.str_repeat('rollup(', 7500).'2'.str_repeat(')', 7500),
    'nested sorts' => fn () => 'SELECT id FROM t ORDER BY '.str_repeat('f(a ORDER BY ', 4500).'b',
]);

it('does not take a number inside a sort expression for a position', function (string $terms) {
    expect($this->guard->hasPositionalSort("SELECT id FROM t ORDER BY {$terms}"))->toBeFalse();
})->with([
    'id', 'offset', 'id OFFSET 5 ROWS', 'FIELD(status, 2, 3)', 'id + 2', '2fa_code', 't.id DESC', "status = 'x'", 'id IS NULL, id',
    'id LIMIT 2', '`2`',
]);

it('finds the filter clauses behind names spelled like them', function (string $word) {
    // The masked column sits after the look-alike, so a clause cut short would lose it.
    $regions = $this->guard->filterRegions("SELECT id FROM t WHERE t.{$word} = 1 AND `{$word}` = 2 AND {$word}\$a = 3 AND `t`.`name` = 'x'");

    expect($regions['where']['masked'])->toContain('name');
    expect($regions['sort'])->toBe('');

    $regions = $this->guard->filterRegions("SELECT id FROM t ORDER BY `{$word}`, t.{$word}, {$word}\$a, `name`");

    expect($regions['where'])->toBeNull();
    expect($regions['sort'])->toContain('name');
})->with(CLAUSE_WORDS);

it('refuses a name outside ASCII, which the scans would read in pieces', function (string $sql) {
    $refused = fn (callable $call) => expect($call)->toThrow(QueryGuardException::class, 'ASCII letters');

    $refused(fn () => $this->guard->sanitize($sql, 500));
    $refused(fn () => $this->guard->guardProjection($sql));
    $refused(fn () => $this->guard->singleTableFrom($sql));
    $refused(fn () => $this->guard->filterRegions($sql));
})->with([
    'SELECT name FROM klienciż',
    'SELECT name FROM shop.żółw',
    'SELECT name FROM `klienciż`',
    "SELECT id FROM customers WHERE imię = 'x'",
    'SELECT id FROM orders whereż JOIN customers',
    "SELECT id\u{00A0}FROM customers",
]);

it('still accepts any character inside a literal or a comment', function () {
    expect(readTable($this->guard, "SELECT id FROM customers WHERE city = 'Łódź' -- żółw"))->toBe('customers');
});

it('decides DISTINCT from the modifier, not from a column of that name', function () {
    expect($this->guard->distinctProjection('SELECT DISTINCT`name` FROM t'))->toBe('name');
    expect($this->guard->distinctProjection('SELECT DISTINCT name, t.from FROM t'))->toBe('name, t.from');
    expect($this->guard->distinctProjection('SELECT DISTINCT name, `from`, x$from FROM t'))->toContain('x$from');
    expect($this->guard->distinctProjection('SELECT `distinct` FROM t'))->toBeNull();

    // A column called `distinct` with an alias would come back under the alias, past the masker.
    expect(fn () => $this->guard->guardProjection('SELECT `distinct` x FROM t'))->toThrow(QueryGuardException::class);
    expect(fn () => $this->guard->guardProjection('SELECT `all` x FROM t'))->toThrow(QueryGuardException::class);
});

it('refuses a first word that only starts like an allowed one', function (string $sql) {
    expect(fn () => (new QueryGuard)->validate($sql))->toThrow(QueryGuardException::class, 'Only read queries');
})->with(['EXPLAINx SELECT name FROM t', 'SELECTx', 'explain_1 SELECT 1', 'DESCRIBEx t', 'SHOW$ TABLES', 'WITHOUT x']);

it('refuses a SHOW that answers with statements or values (0.4.1)', function (string $sql) {
    expect(fn () => (new QueryGuard)->validate($sql))->toThrow(QueryGuardException::class, 'This SHOW is not allowed');
})->with([
    'SHOW ENGINE INNODB STATUS', 'SHOW PROCESSLIST', 'show full  processlist', 'SHOW PROFILES', 'SHOW PROFILE FOR QUERY 1',
    'SHOW BINLOG EVENTS', 'SHOW RELAYLOG EVENTS', 'SHOW GRANTS', 'SHOW GRANTS FOR CURRENT_USER', 'SHOW REPLICA STATUS', 'SHOW SLAVE STATUS',
    'SHOW ALL SLAVES STATUS', 'SHOW GLOBAL', 'SHOW', 'SHOW GRANTS FOR show tables', 'SHOW TABLES_x', 'SHOW `warnings`', 'SHOW EXPLAIN FOR 5', 'SHOW ANALYZE FOR 5', 'SHOW WARNINGS', "show\n warnings LIMIT 5", 'SHOW ERRORS', 'SHOW COUNT(*) WARNINGS', 'SHOW COUNT ( * )ERRORS', 'SHOW/**/WARNINGS']);

it('refuses GROUPING SETS as a sort that can hold a position', function () {
    expect((new QueryGuard)->hasPositionalSort('SELECT id FROM t GROUP BY GROUPING SETS ((id), (2))'))->toBeTrue();
    expect((new QueryGuard)->hasPositionalSort('SELECT id FROM t GROUP BY grouping, sets'))->toBeFalse();
});

it('still allows SHOW and DESCRIBE of the schema and of a table named like the messages', function (string $sql) {
    (new QueryGuard)->validate($sql);
})->with(['SHOW COLUMNS FROM errors', 'SHOW FULL COLUMNS FROM t', 'SHOW ENGINES', 'SHOW INDEX FROM t', 'SHOW INDEXES FROM t', 'SHOW KEYS FROM t', 'SHOW FIELDS FROM t', 'SHOW TABLE  STATUS LIKE \'a%\'', 'SHOW FULL TABLES',
    'SHOW OPEN TABLES', 'SHOW DATABASES', 'SHOW SCHEMAS', 'SHOW TRIGGERS', 'SHOW EVENTS', 'SHOW VARIABLES', 'show global variables', 'SHOW SESSION STATUS', 'SHOW LOCAL STATUS',
    'SHOW STATUS', 'SHOW COLLATION', 'SHOW CHARACTER SET', 'SHOW CHARSET', 'SHOW EXTENDED FULL COLUMNS FROM t', 'SHOW TABLES', 'DESCRIBE warnings', 'desc t', "SELECT*FROM t"])->throwsNoExceptions();

it('reads the whole sort clause next to an alias spelled like a keyword', function (string $word) {
    $guard = new QueryGuard;

    foreach (["status+{$word}.status, 2", "status + {$word}.status*0, 2 DESC", "status DIV {$word}.status, 2", "shop.{$word}.status, 2"] as $terms) {
        foreach (['ORDER BY', 'GROUP BY'] as $clause) {
            $sql = "SELECT id, name FROM customers `{$word}` {$clause} {$terms}";

            expect($guard->hasPositionalSort($sql))->toBeTrue();
            expect($guard->hasPositionalSort(str_replace(', 2', ', id', $sql)))->toBeFalse();
        }
    }

    // The name stays visible to the scan for masked columns, in the region it belongs to.
    $regions = $guard->filterRegions("SELECT id FROM customers `{$word}` WHERE {$word}.id = 1 AND {$word}.name = 'x' ORDER BY {$word}.id");
    expect($regions['where']['masked'])->toContain("{$word}.name");
    expect($regions['sort'])->toBe("order by {$word}.id");
})->with(['from', 'where', 'group', 'having', 'order', 'limit', 'union', 'for', 'into', 'window', 'lock', 'procedure', 'fetch', 'join']);

it('refuses a sort clause cut where no clause can start', function (string $terms) {
    expect((new QueryGuard)->hasPositionalSort("SELECT id, name FROM t ORDER BY {$terms}"))->toBeTrue();
})->with([
    'id + limit, 2', 'id DIV limit, 2', 'id AND lock, 2', 'id, status * for, 2', 'NOT limit, 2', 'id limit .x, 2', "id limit\n.x, 2", 'id = limit 5', 'id COLLATE limit, 2',
]);

it('still ends a sort clause at a real keyword', function (string $tail) {
    expect((new QueryGuard)->hasPositionalSort("SELECT id, name FROM t ORDER BY id{$tail}"))->toBeFalse();
})->with([' LIMIT 5', ' DESC LIMIT 5 OFFSET 2', ' FOR UPDATE', ' LOCK IN SHARE MODE', '+1 LIMIT 5', ' IS NULL LIMIT 5']);

it('ends the WHERE clause at FETCH', function () {
    // What follows belongs to the stricter region, the way LIMIT does.
    $regions = (new QueryGuard)->filterRegions("SELECT id FROM t WHERE status = 'x' FETCH FIRST 5 ROWS ONLY");

    expect($regions['where']['masked'])->toContain('status')->not->toContain('fetch');
    expect($regions['sort'])->toBe('fetch first 5 rows only');
});
