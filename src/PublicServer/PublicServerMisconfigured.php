<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

use LogicException;

/** A mistake in how the project set up its public server, addressed to its programmer. */
class PublicServerMisconfigured extends LogicException {}
