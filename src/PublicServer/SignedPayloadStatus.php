<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

enum SignedPayloadStatus
{
    case Valid;

    /** Genuine, but past its time. Never said about a text whose signature does not match. */
    case Expired;

    case Invalid;
}
