<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

enum CallOutcome: string
{
    case Ok = 'ok';

    /** Answered with an error the caller can act on: by the tool, or before a tool was reached. */
    case ToolError = 'tool_error';

    /** Refused by a limit; no tool ran. */
    case Limit = 'limit';

    /** Something broke on our side; the details are in the application's error log. */
    case Exception = 'exception';
}
