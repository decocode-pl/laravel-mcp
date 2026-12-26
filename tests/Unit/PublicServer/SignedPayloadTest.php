<?php

declare(strict_types=1);

use Decocode\LaravelMcp\PublicServer\SignedPayload;
use Decocode\LaravelMcp\PublicServer\SignedPayloadStatus;
use Illuminate\Support\Carbon;

const PAYLOAD_KEY = 'base64:a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=';   // 32 × "k"

beforeEach(function () {
    config()->set('app.key', PAYLOAD_KEY);
    config()->set('app.previous_keys', []);
    Carbon::setTestNow('2027-03-01 12:00:00');

    $this->payload = new SignedPayload('cart');
    $this->data = ['product' => 7, 'items' => [['id' => 3, 'quantity' => 2]], 'note' => 'żółty/✓', 'price' => 10.0];
});

afterEach(fn () => Carbon::setTestNow());

it('gives back the data it signed', function () {
    $read = $this->payload->read($this->payload->issue($this->data, now()->addHour()));

    expect($read->status)->toBe(SignedPayloadStatus::Valid)
        ->and($read->isValid())->toBeTrue()
        ->and($read->data)->toBe($this->data);
});

it('uses only characters safe in a URL', function () {
    foreach (range(1, 60) as $length) {
        $text = $this->payload->issue(['x' => str_repeat('ÿ?>', $length)], now()->addHour());

        expect($text)->toMatch('/\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/')->and(rawurlencode($text))->toBe($text);
    }
});

it('is valid until the second it expires, and then has no data', function () {
    $text = $this->payload->issue($this->data, now()->addMinutes(30));

    Carbon::setTestNow('2027-03-01 12:29:59');
    expect($this->payload->read($text)->status)->toBe(SignedPayloadStatus::Valid);

    foreach (['2027-03-01 12:30:00', '2027-03-01 12:30:01'] as $moment) {
        Carbon::setTestNow($moment);
        $read = $this->payload->read($text);

        expect($read->status)->toBe(SignedPayloadStatus::Expired)
            ->and($read->isValid())->toBeFalse()
            ->and($read->data)->toBeNull();
    }
});

it('refuses a text with any one character changed, removed or added', function () {
    $text = $this->payload->issue($this->data, now()->addHour());

    foreach (range(0, strlen($text) - 1) as $i) {
        foreach (['A', 'B', '_', '.'] as $other) {
            if ($text[$i] !== $other) {
                expect($this->payload->read(substr_replace($text, $other, $i, 1))->status)->toBe(SignedPayloadStatus::Invalid);
            }
        }

        expect($this->payload->read(substr_replace($text, '', $i, 1))->status)->toBe(SignedPayloadStatus::Invalid)
            ->and($this->payload->read(substr_replace($text, 'A', $i, 0))->status)->toBe(SignedPayloadStatus::Invalid);
    }
});

it('refuses every other spelling of the last character of the signature', function () {
    $text = $this->payload->issue($this->data, now()->addHour());

    // 256 bits leave two spare bits in the last character, so three others decode to the same bytes.
    foreach (str_split('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_') as $last) {
        $status = $this->payload->read(substr($text, 0, -1).$last)->status;

        expect($status)->toBe($last === substr($text, -1) ? SignedPayloadStatus::Valid : SignedPayloadStatus::Invalid);
    }
});

it('calls a changed text invalid also when it is past its time', function () {
    $text = $this->payload->issue($this->data, now()->subMinute());

    expect($this->payload->read($text)->status)->toBe(SignedPayloadStatus::Expired)
        ->and($this->payload->read('A'.substr($text, 1))->status)->toBe(SignedPayloadStatus::Invalid);
});

it('refuses a text issued for another purpose or with another key', function () {
    $text = $this->payload->issue($this->data, now()->addHour());

    expect((new SignedPayload('invoice'))->read($text)->status)->toBe(SignedPayloadStatus::Invalid);

    config()->set('app.key', 'base64:'.base64_encode(str_repeat('z', 32)));
    expect($this->payload->read($text)->status)->toBe(SignedPayloadStatus::Invalid);
});

it('keeps a text signed with a previous key valid until its time', function () {
    $text = $this->payload->issue($this->data, now()->addHour());

    config()->set('app.key', 'base64:'.base64_encode(str_repeat('z', 32)));
    config()->set('app.previous_keys', ['', PAYLOAD_KEY]);

    expect($this->payload->read($text)->data)->toBe($this->data);

    // New texts are signed with the current key only.
    $new = $this->payload->issue($this->data, now()->addHour());
    config()->set('app.previous_keys', []);
    expect($this->payload->read($new)->isValid())->toBeTrue();

    config()->set('app.previous_keys', [PAYLOAD_KEY]);
    Carbon::setTestNow(now()->addHour());
    expect($this->payload->read($text)->status)->toBe(SignedPayloadStatus::Expired);
});

it('reads a key with and without the base64 prefix as the bytes it stands for', function () {
    $text = $this->payload->issue($this->data, now()->addHour());

    config()->set('app.key', str_repeat('k', 32));

    expect($this->payload->read($text)->isValid())->toBeTrue();
});

it('answers anything else with invalid, never with an exception', function (mixed $text) {
    expect($this->payload->read($text)->status)->toBe(SignedPayloadStatus::Invalid);
})->with([
    'null' => [null], 'empty' => [''], 'array' => [['a' => 'b']], 'number' => [12], 'no dot' => ['abc'],
    'dots only' => ['.'], 'no signature' => ['abc.'], 'no body' => ['.abc'], 'three parts' => ['a.b.c'],
    'not base64url' => ['a+b.c/d'], 'newline' => ["abc.def\n"], 'invalid utf-8' => ["\xFF.\xFF"], 'null byte' => ["a\0.b"],
]);

it('refuses a signed body of another shape', function (string $json) {
    $encode = fn (string $bytes): string => rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    $key = hash_hkdf('sha256', str_repeat('k', 32), 32, 'decocode/laravel-mcp signed payload v1:cart');
    $sign = fn (string $body): string => $body.'.'.$encode(hash_hmac('sha256', $body, $key, true));

    // The control: signed this way, the right shape is valid.
    expect($this->payload->read($sign($encode('[4000000000,{"a":1}]')))->data)->toBe(['a' => 1])
        ->and($this->payload->read($sign($encode($json)))->status)->toBe(SignedPayloadStatus::Invalid);
})->with(['{', 'null', '7', '[]', '["4000000000",{}]', '[4000000000]', '[4000000000,"a"]', '{"a":1}']);

it('holds to the length limit both ways', function () {
    $text = $this->payload->issue(['x' => str_repeat('a', 100)], now()->addHour());
    $length = strlen($text);

    expect((new SignedPayload('cart', $length))->read($text)->isValid())->toBeTrue()
        ->and((new SignedPayload('cart', $length - 1))->read($text)->status)->toBe(SignedPayloadStatus::Invalid)
        ->and((new SignedPayload('cart', $length))->issue(['x' => str_repeat('a', 100)], now()->addHour()))->toBe($text)
        ->and(fn () => (new SignedPayload('cart', $length - 1))->issue(['x' => str_repeat('a', 100)], now()->addHour()))
        ->toThrow(InvalidArgumentException::class, "the limit is ".($length - 1));
});

it('tells the programmer about data JSON cannot hold and about a missing purpose', function () {
    expect(fn () => $this->payload->issue(['x' => "\xFF"], now()->addHour()))->toThrow(InvalidArgumentException::class)
        ->and(fn () => $this->payload->issue(['x' => NAN], now()->addHour()))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new SignedPayload(''))->toThrow(InvalidArgumentException::class);
});

it('neither issues nor accepts anything without APP_KEY', function (mixed $key) {
    $text = $this->payload->issue($this->data, now()->addHour());

    config()->set('app.key', $key);
    config()->set('app.previous_keys', [PAYLOAD_KEY]);

    expect(fn () => $this->payload->issue($this->data, now()->addHour()))->toThrow(RuntimeException::class)
        ->and($this->payload->read($text)->status)->toBe(SignedPayloadStatus::Invalid);
})->with(['null' => [null], 'empty' => [''], 'empty base64' => ['base64:'], 'broken base64' => ['base64:***']]);
