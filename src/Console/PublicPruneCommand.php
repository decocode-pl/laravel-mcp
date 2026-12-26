<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\Console;

use Decocode\LaravelMcp\PublicServer\CallJournal;
use Decocode\LaravelMcp\PublicServer\Settings;
use Illuminate\Console\Command;
use Illuminate\Support\Carbon;

class PublicPruneCommand extends Command
{
    protected $signature = 'mcp:public:prune
        {--days= : Keep this many days (default: mcp.public.journal.keep_days)}
        {--chunk=1000 : Rows deleted by one statement}';

    protected $description = 'Delete old entries from the journal of the public MCP server';

    public function handle(): int
    {
        $given = $this->option('days');
        $days = $given === null ? Settings::positive('journal.keep_days') : Settings::wholeNumber($given);
        $chunk = Settings::wholeNumber($this->option('chunk'));

        if ($days === null || $chunk === null) {
            $this->error('--days and --chunk must be whole numbers above 0. Nothing was deleted.');

            return self::FAILURE;
        }

        // Fixed before the loop, so a busy server cannot keep it running.
        $before = Carbon::now()->subDays($days);
        $deleted = 0;

        do {
            $rows = CallJournal::table()->where('created_at', '<', $before)->limit($chunk)->delete();
            $deleted += $rows;
        } while ($rows === $chunk);

        $this->info("Deleted {$deleted} entries older than {$days} days.");

        return self::SUCCESS;
    }
}
