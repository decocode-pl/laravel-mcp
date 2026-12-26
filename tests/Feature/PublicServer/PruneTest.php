<?php

declare(strict_types=1);

use Decocode\LaravelMcp\Tests\InteractsWithPublicServer;
use Illuminate\Support\Facades\DB;

uses(InteractsWithPublicServer::class);

beforeEach(function () {
    $this->setUpShop();
    $this->freezeSecond();
});

function called(DateTimeInterface $at, int $times = 1): void
{
    DB::connection('shop')->table('mcp_public_calls')->insert(array_fill(0, $times, [
        'server' => 'shop-server', 'outcome' => 'ok', 'duration_ms' => 1, 'created_at' => $at,
    ]));
}

it('deletes entries older than the days to keep, to the second', function (array $options, int $days) {
    called(now()->subDays($days)->subSecond());
    called(now()->subDays($days));
    called(now());

    $this->artisan('mcp:public:prune', $options)
        ->expectsOutput("Deleted 1 entries older than {$days} days.")
        ->assertSuccessful();

    expect($this->journal()->pluck('created_at')->all())
        ->toBe([now()->subDays($days)->toDateTimeString(), now()->toDateTimeString()]);
})->with(['of the configuration' => [[], 90], 'given' => [['--days' => '7'], 7]]);

it('takes the days from the configuration', function () {
    config()->set('mcp.public.journal.keep_days', 10);
    called(now()->subDays(11));
    called(now()->subDays(9));

    $this->artisan('mcp:public:prune')->expectsOutput('Deleted 1 entries older than 10 days.')->assertSuccessful();
});

it('deletes in portions, all of them', function (int $rows, int $statements) {
    called(now()->subDays(100), $rows);
    called(now());
    $deletes = [];
    DB::connection('shop')->listen(function ($query) use (&$deletes): void {
        if (str_starts_with($query->sql, 'delete')) {
            $deletes[] = $query->sql;
        }
    });

    $this->artisan('mcp:public:prune', ['--chunk' => '10'])
        ->expectsOutput("Deleted {$rows} entries older than 90 days.")
        ->assertSuccessful();

    expect($deletes)->toHaveCount($statements)->each->toContain('limit 10')->and($this->journal())->toHaveCount(1);
})->with([[0, 1], [9, 1], [10, 2], [25, 3]]);

it('deletes nothing when told something that is not a number of days', function (array $options) {
    called(now()->subYears(5));

    $this->artisan('mcp:public:prune', $options)->assertFailed();

    expect($this->journal())->toHaveCount(1);
})->with([
    [['--days' => '0']], [['--days' => '-1']], [['--days' => '']], [['--days' => 'all']], [['--days' => '1.5']], [['--chunk' => '0']],
]);
