<?php

declare(strict_types=1);

use Decocode\LaravelMcp\PublicServer\ClientName;

it('keeps names of programs', function (string $name, string $expected) {
    expect(ClientName::clean($name))->toBe($expected);
})->with([
    ['claude-code', 'claude-code'],
    ['Anthropic/ClaudeAI', 'Anthropic/ClaudeAI'],
    ['my_client', 'my_client'],
    ['Asystent Żółw', 'Asystent Żółw'],
    ['GPT 4', 'GPT 4'],
    ['gpt-4 v2', 'gpt-4 v2'],
    ['  spaced   out  ', 'spaced out'],
    ['vendor: client', 'vendor client'],
]);

it('drops what a program name does not need', function (mixed $name, ?string $expected) {
    expect(ClientName::clean($name))->toBe($expected);
})->with([
    'e-mail address' => ['anna.nowak@example.com', null],
    'e-mail address in a name' => ['Client of anna.nowak@example.com', null],
    'e-mail address, full-width sign' => ['anna＠example.com', null],
    'e-mail address, escaped sign' => ['anna%40example.com', null],
    'phone number' => ['+48600700800', null],
    'phone number with spaces' => ['Anna 600 700 800', 'Anna'],
    'phone number with dots' => ['Anna 600.700.800', 'Anna'],
    'phone number in other digits' => ['Anna ٦٠٠٧٠٠٨٠٠', 'Anna'],
    'IPv4 address' => ['192.0.2.17', null],
    'IPv4 address in a name' => ['proxy 192.0.2.17', 'proxy'],
    'IPv6 address' => ['2001:db8::ff00:42:8329', null],
    'IPv6 address of letters' => ['fe80::abcd:ef', null],
    'IPv6 address after a label' => ['ip:fe80::abcd:ef', null],
    'full IPv6 address after a label' => ['ip:fe80:a:b:c:d:e:f:a', null],
    'IPv6 address, full-width colons' => ['fe80：：abcd：ef', null],
    'IPv6 address in brackets' => ['client [fe80::abcd:ef]:80', null],
    'a version' => ['client 2.1.355', 'client'],
    'control characters' => ["cli\0ent\n\t\e[1m", 'client1m'],
    'markup' => ['<b>client</b>', 'bclient/b'],
    'emoji only' => ['🤖🤖', null],
    'nothing' => ['', null],
    'spaces' => ['   ', null],
    'a number' => [5, null],
    'a list' => [['client'], null],
    'null' => [null, null],
    'broken UTF-8' => ["client\xFF", null],
]);

it('cuts a name to 64 characters, not bytes', function () {
    expect(ClientName::clean(str_repeat('ż', 100)))->toBe(str_repeat('ż', 64))
        ->and(ClientName::clean(str_repeat('a', 63).' bc'))->toBe(str_repeat('a', 63));
});

it('counts the digits before it cuts', function () {
    expect(ClientName::clean('12'.str_repeat('a', 70).'3'))->toBe(str_repeat('a', 64));
});

it('gives nothing but listed characters, for any input', function () {
    mt_srand(20261226);

    foreach (range(1, 3000) as $ignored) {
        $name = implode('', array_map(fn (): string => mb_chr(mt_rand(1, 0x2FF)) ?: '', range(1, mt_rand(1, 90))));
        $clean = ClientName::clean($name);

        if ($clean !== null) {
            expect($clean)->toMatch('~\A[\p{L}0-9 _/-]{1,64}\z~u')
                ->and(preg_match_all('/\d/', $clean))->toBeLessThanOrEqual(2);
        }
    }
});
