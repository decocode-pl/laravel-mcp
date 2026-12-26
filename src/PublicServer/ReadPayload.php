<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

/** What {@see SignedPayload::read()} made of a text. There is data only when it is valid. */
final readonly class ReadPayload
{
    /** @param  array<array-key, mixed>|null  $data */
    private function __construct(public SignedPayloadStatus $status, public ?array $data = null) {}

    /**
     * @internal
     *
     * @param  array<array-key, mixed>  $data
     */
    public static function valid(array $data): self
    {
        return new self(SignedPayloadStatus::Valid, $data);
    }

    /** @internal */
    public static function expired(): self
    {
        return new self(SignedPayloadStatus::Expired);
    }

    /** @internal */
    public static function invalid(): self
    {
        return new self(SignedPayloadStatus::Invalid);
    }

    public function isValid(): bool
    {
        return $this->status === SignedPayloadStatus::Valid;
    }
}
