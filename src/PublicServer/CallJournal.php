<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\RateLimiter;
use Throwable;

/**
 * The journal of a public server: who uses it and how often, without data about people.
 *
 * The opposite of {@see \Decocode\LaravelMcp\Audit\AuditLogger}: that trail withholds data it could
 * not record, this one is a statistic and never changes the answer.
 *
 * @internal
 */
final class CallJournal
{
    public static function table(): Builder
    {
        return DB::connection(config('mcp.public.journal.connection'))
            ->table(config('mcp.public.journal.table') ?: 'mcp_public_calls');
    }

    public function write(PublicCall $call): void
    {
        if (! $call->isJournalled()) {
            return;
        }

        try {
            if ($call->isRefusal() && ! $this->hasRoomForRefusal($call)) {
                return;
            }

            self::table()->insert([...$call->row(), 'created_at' => Carbon::now()]);
        } catch (Throwable $e) {
            ReportsOnce::report('journal', $e);
        }
    }

    /** A flood of refusals must not become a flood of writes. */
    private function hasRoomForRefusal(PublicCall $call): bool
    {
        $written = RateLimiter::hit('mcp-public:'.sha1((string) $call->server()).':refusals', 60);

        return $written <= Settings::positive('journal.refusals_per_minute');
    }
}
