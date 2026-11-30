<?php

declare(strict_types=1);

namespace DracoInsomnis\Core;

/** A CBOR byte string, kept apart from text (docs/adr/0009). */
final class CborBytes
{
    /** @var string */
    public $value;

    public function __construct(string $value)
    {
        $this->value = $value;
    }
}
