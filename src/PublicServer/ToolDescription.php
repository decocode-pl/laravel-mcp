<?php

declare(strict_types=1);

namespace Decocode\LaravelMcp\PublicServer;

use Laravel\Mcp\Server\Attributes\Title;
use Laravel\Mcp\Server\Primitive;
use Laravel\Mcp\Server\Tool;
use ReflectionClass;
use ReflectionMethod;
use ReflectionProperty;

/**
 * What assistant directories require of every public tool: a title of its own and a hint whether it
 * only reads or may destroy. The library fills a missing title from the class name and says nothing.
 *
 * @internal
 */
final class ToolDescription
{
    /**
     * An exception in tests; on production the tool works and the gap is reported.
     *
     * @throws PublicServerMisconfigured
     */
    public static function check(Tool $tool): void
    {
        $missing = array_keys(array_filter([
            'an explicit title (#[Title])' => ! self::hasTitle($tool),
            'a hint whether it only reads (#[IsReadOnly]) or may destroy (#[IsDestructive])' => array_intersect_key(
                $tool->annotations(),
                ['readOnlyHint' => true, 'destructiveHint' => true],
            ) === [],
        ]));

        if ($missing === []) {
            return;
        }

        $problem = new PublicServerMisconfigured(sprintf(
            'Tool [%s] (%s) of a public MCP server lacks %s.',
            $tool->name(),
            $tool::class,
            implode(' and ', $missing),
        ));

        if (app()->runningUnitTests()) {
            throw $problem;
        }

        ReportsOnce::report('tool:'.$tool::class, $problem);
    }

    /** Asked of the class, not of title(): a title may well equal the one made from the class name. */
    private static function hasTitle(Tool $tool): bool
    {
        if ((new ReflectionMethod($tool, 'title'))->getDeclaringClass()->getName() !== Primitive::class) {
            return trim($tool->title()) !== '';
        }

        for ($class = new ReflectionClass($tool); $class !== false; $class = $class->getParentClass()) {
            if ($class->getAttributes(Title::class) !== []) {
                return trim($tool->title()) !== '';
            }
        }

        return trim((string) (new ReflectionProperty($tool, 'title'))->getValue($tool)) !== '';
    }
}
