<?php

declare(strict_types=1);

namespace NusaDB;

/**
 * Raw bytes to bind to a BYTEA parameter: `$stmt->execute([new Binary(file_get_contents($path))])`.
 *
 * A PHP string does not say whether it holds text or binary data, so binary data is marked.
 */
final class Binary
{
    /** @var string */
    private $bytes;

    public function __construct(string $bytes)
    {
        $this->bytes = $bytes;
    }

    public function bytes(): string
    {
        return $this->bytes;
    }
}
