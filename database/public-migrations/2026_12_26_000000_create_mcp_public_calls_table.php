<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Journal of a public MCP server. Not loaded by the package: a project publishes it with
 * `vendor:publish --tag=mcp-public-migrations` when it registers such a server.
 *
 * No column may hold an address, arguments or a raw User-Agent.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::connection($this->connection())->create($this->table(), function (Blueprint $table): void {
            $table->id();
            $table->string('server', 64);
            $table->string('method', 64)->nullable();
            $table->string('tool', 128)->nullable();
            $table->string('assistant', 32)->nullable();   // code given by the project's own class
            $table->string('client', 64)->nullable();      // the program's name for itself, cleaned
            $table->string('outcome', 16);                 // ok | tool_error | limit | exception
            $table->unsignedInteger('duration_ms');
            $table->unsignedInteger('results')->nullable();
            $table->timestamp('created_at')->index();
        });
    }

    public function down(): void
    {
        Schema::connection($this->connection())->dropIfExists($this->table());
    }

    private function connection(): ?string
    {
        return config('mcp.public.journal.connection');
    }

    private function table(): string
    {
        return config('mcp.public.journal.table') ?: 'mcp_public_calls';
    }
};
