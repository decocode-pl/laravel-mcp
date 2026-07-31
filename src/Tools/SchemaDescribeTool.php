<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Tools;

use Decocode\LaravelMcp\Capabilities\Capability;
use Decocode\LaravelMcp\Security\ColumnMasker;
use Decocode\LaravelMcp\Security\QueryGuardException;
use Decocode\LaravelMcp\Security\TableBlocklist;
use Decocode\LaravelMcp\Security\TrailRedactor;
use Decocode\LaravelMcp\Support\GrantPlanner;
use Illuminate\Contracts\JsonSchema\JsonSchema;
use Illuminate\Support\Facades\Schema;
use Laravel\Mcp\Request;

/**
 * Schema introspection over the read connection. Respects both read-restriction
 * layers: blocked tables are never listed or described, and each column is
 * flagged with whether its VALUES would be masked — the schema itself carries
 * no data, so no PII is exposed here.
 */
class SchemaDescribeTool extends AbstractDiagnosticTool
{
    protected string $name = 'schema_describe';

    protected string $description = 'Describe the database schema: list tables, or the columns of one table. '
        .'Blocked tables are hidden; each column notes whether its values are masked, and whether it can be '
        .'filtered on — freely when un-masked, and for a masked column only as an equality test '
        .'in a WHERE clause (count_rows or read_query), never in ORDER BY / GROUP BY / HAVING. '
        .'No row data is returned.';

    public function __construct(
        private TableBlocklist $blocklist,
        private ColumnMasker $masker,
    ) {}

    public function schema(JsonSchema $schema): array
    {
        return [
            'table' => $schema->string()
                ->description('Optional table name. Omit to list all readable tables.'),
        ];
    }

    protected function capability(): string
    {
        return Capability::READ;
    }

    protected function channel(): string
    {
        return 'tool';
    }

    /**
     * The trail for a describe a guard refused. Same shape as the success path records, so a
     * refusal and a completed call answer the same question about the same field.
     */
    protected function rejectionAttempt(Request $request): array
    {
        $table = $request->get('table');

        return is_string($table)
            ? ['action' => 'describe', 'table' => TrailRedactor::identifier($table)]
            : ['action' => 'describe'];
    }

    protected function run(Request $request): array
    {
        $validated = $request->validate([
            // Capped like count_rows' `table` (0.3.6): the name reaches `mcp_audit_log` even
            // for a REFUSED describe, and the trail is fail-closed — filling it up stops every
            // tool. Measured before the cap: a 200 KB table name wrote a 200 KB audit row.
            'table' => ['nullable', 'string', 'max:255'],
        ]);

        $connection = (string) config('mcp.read.connection', 'mcp_ro');
        $table = $validated['table'] ?? null;

        return $table === null
            ? $this->listTables($connection)
            : $this->describeTable($connection, (string) $table);
    }

    /**
     * @return array<string,mixed>
     */
    private function listTables(string $connection): array
    {
        // Scope to the target database — getTables() with no schema returns
        // tables from every database the connection can see.
        $tables = collect(Schema::connection($connection)->getTables(GrantPlanner::targetSchema()))
            ->map(fn (array $t): string => (string) $t['name'])
            ->reject(fn (string $name): bool => $this->blocklist->isBlocked($name))
            ->sort()
            ->values()
            ->all();

        return [
            'payload' => ['tables' => $tables],
            'row_count' => count($tables),
            'audit_params' => ['action' => 'list_tables'],
        ];
    }

    /**
     * @return array<string,mixed>
     */
    private function describeTable(string $connection, string $table): array
    {
        // The name must be a bare identifier, and this check has to come FIRST.
        //
        // `Schema::getColumns()` compiles the name into raw SQL through
        // `Grammar::quoteString()`, which is `return "'$value'"` — no escaping, no binding.
        // So a name closing the quote is a UNION against `information_schema.columns`:
        //   x' union select password,'t','t','t','YES','t','t','t','t' from customers #
        // compiles to valid MySQL and returns the passwords as `columns[].name`. That path
        // reaches ANY table and ANY column the read account can see, past QueryGuard (it is
        // not the caller's SELECT), past the blocklist (the crafted name matches no pattern)
        // and past ColumnMasker (the values arrive as schema metadata, not as row data).
        // `count_rows` has had this check since it started interpolating a table name; this
        // tool interpolates one too, through a framework helper that looks safe and is not.
        if (preg_match('/^[a-zA-Z0-9_]+$/', $table) !== 1) {
            throw new QueryGuardException('Table must be a plain identifier.');
        }

        if ($this->blocklist->isBlocked($table)) {
            return [
                'payload' => ['error' => "Table [{$table}] is blocked from MCP access."],
                // `outcome: rejected`, set explicitly: this tool answers a refusal IN BAND
                // (an error payload, not an exception), so without it the trail's default
                // for a returning call — `ok` since 0.3.6 — would record probing a blocked
                // table as a successful describe, and `--outcome=rejected` would never show
                // it. Two of the four tools refuse this way.
                'audit_params' => ['action' => 'describe', 'table' => TrailRedactor::identifier($table), 'blocked' => true, 'outcome' => 'rejected'],
            ];
        }

        // Declared before the query, exactly as read_query/count_rows do. Without it a
        // `QueryException` from getColumns() wrote NOTHING: logAttempt() returns early on a
        // null attempt, so an error-based sweep through this tool left no trace at all — the
        // one shape the trail must not offer.
        $this->recordAttempt(['action' => 'describe', 'table' => TrailRedactor::identifier($table)]);

        $columns = array_map(function (array $column) use ($table): array {
            $name = (string) $column['name'];
            // Table-qualified (0.3.0): the described table is known, so
            // per-table rules are reflected in the reported mask flag.
            $masked = $this->masker->shouldMask($name, $table);

            return [
                'name' => $name,
                'type' => (string) ($column['type'] ?? $column['type_name'] ?? ''),
                'nullable' => (bool) ($column['nullable'] ?? false),
                'masked' => $masked,
                // "Can I filter on this?" (0.3.4) — the question an operator actually
                // has. True for every un-masked column, and for a masked one only where
                // the project marked it filterable (then: equality against a known value
                // only). Without this flag the capability would be undiscoverable — the
                // caller would have to provoke a rejection to find out.
                'filterable' => ! $masked || $this->masker->isFilterable($name, $table),
            ];
        }, Schema::connection($connection)->getColumns($table));

        return [
            'payload' => ['table' => $table, 'columns' => $columns],
            'row_count' => count($columns),
            'audit_params' => ['action' => 'describe', 'table' => TrailRedactor::identifier($table)],
        ];
    }
}
