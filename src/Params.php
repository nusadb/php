<?php

declare(strict_types=1);

namespace NusaDB;

/**
 * Encodes statement parameters. Every value is sent as text together with the type it is meant as
 * (docs/wire-protocol.md §10.4): without one the server guesses from the text, and reads the string
 * "007" as the number 7.
 *
 * @internal
 */
final class Params
{
    /**
     * @param mixed $value
     * @param int   $type  the type tag the server gives the parameter, UNKNOWN if it cannot tell
     * @return array{0:?string,1:int} the text (null is SQL NULL) and the type tag to declare
     */
    public static function encode($value, int $type): array
    {
        if ($value === null) {
            return [null, Protocol::TAG_UNKNOWN];
        }
        if (is_string($value)) {
            return self::encodeString($value, $type);
        }
        if (is_bool($value)) {
            return [$value ? 'true' : 'false', $type === Protocol::TAG_JSON ? $type : Protocol::TAG_BOOL];
        }
        if (is_int($value)) {
            return [(string) $value, self::isTextual($type) ? $type : Protocol::TAG_INT];
        }
        if (is_float($value)) {
            return self::encodeFloat($value, $type);
        }
        if ($value instanceof Binary) {
            return ['\x' . bin2hex($value->bytes()), Protocol::TAG_BYTES];
        }
        if ($value instanceof \DateTimeInterface) {
            return self::encodeTime($value, $type);
        }
        if (is_array($value) && $type !== Protocol::TAG_JSON) {
            return self::encodeArray($value, $type);
        }
        if (is_array($value) || $value instanceof \JsonSerializable) {
            return [self::json($value), Protocol::TAG_JSON];
        }
        if (is_object($value) && method_exists($value, '__toString')) {
            return self::encodeString((string) $value, $type);
        }
        throw self::unsupported(is_object($value) ? get_class($value) : gettype($value), $type);
    }

    /** Whether a number bound to this type goes as the text of the number. */
    private static function isTextual(int $type): bool
    {
        return $type === Protocol::TAG_TEXT || $type === Protocol::TAG_JSON;
    }

    /** @return array{0:string,1:int} */
    private static function encodeString(string $value, int $type): array
    {
        switch ($type) {
            case Protocol::TAG_INT:
            case Protocol::TAG_FLOAT:
                // Declared as the number it is; a fraction compares with an INT column as a NUMERIC.
                if (preg_match('/^[+-]?[0-9]+$/D', $value) === 1) {
                    return [$value, $type];
                }
                return [$value, is_numeric(trim($value)) ? Protocol::TAG_NUMERIC : Protocol::TAG_TEXT];
            case Protocol::TAG_BOOL:
                $known = in_array(strtolower($value), ['true', 'false', 't', 'f'], true);
                return [$value, $known ? Protocol::TAG_BOOL : Protocol::TAG_TEXT];
            case Protocol::TAG_BYTES:
                if (preg_match('/^\\\\x(?:[0-9a-f]{2})*$/Di', $value) !== 1) {
                    throw new NusaException('nusadb: wrap binary data for a BYTEA parameter in NusaDB\Binary', '22P02');
                }
                return [$value, $type];
            case Protocol::TAG_RANGE:
            case Protocol::TAG_GEOMETRY:
                return [$value, Protocol::TAG_UNKNOWN]; // typed where it is used
            default:
                $convertible = $type > Protocol::TAG_TEXT && $type !== Protocol::TAG_ARRAY
                    && $type !== Protocol::TAG_VECTOR && $type < Protocol::TAG_ARRAY_OF;
                return [$value, $convertible || $type === Protocol::TAG_NUMERIC ? $type : Protocol::TAG_TEXT];
        }
    }

    /** @return array{0:string,1:int} */
    private static function encodeFloat(float $value, int $type): array
    {
        if (self::isTextual($type)) {
            return [self::floatText($value), $type];
        }
        if ($type === Protocol::TAG_INT && floor($value) === $value && abs($value) <= 9007199254740992.0) {
            return [sprintf('%d', $value), Protocol::TAG_INT]; // round() and division give whole floats
        }
        if ($type === Protocol::TAG_NUMERIC && is_finite($value)) {
            return [self::floatText($value), Protocol::TAG_NUMERIC];
        }
        return [self::floatText($value), Protocol::TAG_FLOAT];
    }

    /** The shortest text that reads back as the same float, whatever the precision and locale settings. */
    private static function floatText(float $value): string
    {
        if (is_nan($value)) {
            return 'NaN';
        }
        if (is_infinite($value)) {
            return $value > 0 ? 'Infinity' : '-Infinity';
        }
        $text = '';
        for ($digits = 14; $digits <= 16; $digits++) {
            $text = str_replace(',', '.', sprintf("%.{$digits}e", $value));
            if ((float) $text === $value) {
                break;
            }
        }
        [$mantissa, $exponent] = explode('e', $text);
        $mantissa = rtrim(rtrim($mantissa, '0'), '.');
        return (int) $exponent === 0 ? $mantissa : $mantissa . 'e' . (int) $exponent;
    }

    /**
     * A TIMESTAMPTZ gets the instant. The types without a zone get the date and clock time the value
     * shows in its own zone.
     *
     * @return array{0:string,1:int}
     */
    private static function encodeTime(\DateTimeInterface $value, int $type): array
    {
        switch ($type) {
            case Protocol::TAG_DATE:
                return [$value->format('Y-m-d'), $type];
            case Protocol::TAG_TIME:
                return [$value->format('H:i:s.u'), $type];
            case Protocol::TAG_TIMETZ:
                return [$value->format('H:i:s.uP'), $type];
            case Protocol::TAG_TIMESTAMP:
            case Protocol::TAG_TEXT:
                return [$value->format('Y-m-d H:i:s.u'), $type];
            default:
                return [$value->format('Y-m-d H:i:s.uP'), Protocol::TAG_TIMESTAMPTZ];
        }
    }

    /** @return array{0:string,1:int} */
    private static function encodeArray(array $value, int $type): array
    {
        if ($type === Protocol::TAG_VECTOR) {
            return ['[' . implode(',', array_map([self::class, 'element'], $value)) . ']', $type];
        }
        if ($type === Protocol::TAG_UNKNOWN || $type === Protocol::TAG_ARRAY || $type >= Protocol::TAG_ARRAY_OF) {
            return [self::arrayText($value), $type === Protocol::TAG_UNKNOWN ? Protocol::TAG_ARRAY : $type];
        }
        throw self::unsupported('array', $type);
    }

    private static function arrayText(array $value): string
    {
        return '{' . implode(',', array_map([self::class, 'element'], $value)) . '}';
    }

    /** @param mixed $value one element of an array */
    private static function element($value): string
    {
        if ($value === null) {
            return 'NULL';
        }
        if (is_array($value)) {
            return self::arrayText($value);
        }
        [$text] = self::encode($value, Protocol::TAG_UNKNOWN);
        return is_int($value) || is_float($value) || is_bool($value) ? $text : '"' . addcslashes($text, '"\\') . '"';
    }

    /** @param mixed $value */
    private static function json($value): string
    {
        $text = json_encode($value, JSON_PRESERVE_ZERO_FRACTION | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if ($text === false) {
            throw new NusaException('nusadb: cannot encode a parameter as JSON: ' . json_last_error_msg(), '22032');
        }
        return $text;
    }

    private static function unsupported(string $what, int $type): NusaException
    {
        $target = Protocol::typeName($type);
        return new NusaException("nusadb: cannot bind a value of type {$what} to a parameter of type {$target}", '42804');
    }
}
