<?php

declare(strict_types=1);

namespace DracoInsomnis\Guardia;

defined('ABSPATH') || exit;

/**
 * What downloads.wordpress.org itself answered, when another plugin stands in between.
 *
 * Some hosts add a must-use plugin that serves wordpress.org downloads from their own copy and turns any
 * answer that is not a package into an error (Hostinger's «Smart Auto Updates»). «Not on wordpress.org»
 * (404) then looks like a failed download, for ever, and what depends on it is never checked. WordPress
 * passes every real answer through «http_response», also the ones such a plugin discards.
 */
final class WpOrg
{
    /**
     * Runs $ask and listens to the answer to $url. Only that exact address counts: the answer of the
     * host's copy is not wordpress.org's.
     *
     * @param callable(): mixed $ask
     * @return array{0: mixed, 1: array<string, mixed>|null} what $ask returned, and the answer heard
     */
    public static function listen(string $url, callable $ask): array
    {
        $heard = null;
        $ear = static function ($response, $args = [], $from = '') use (&$heard, $url) {
            if ($from === $url && is_array($response)) {
                $heard = $response;
            }

            return $response;
        };
        add_filter('http_response', $ear, PHP_INT_MAX, 3);
        try {
            $result = $ask();
        } finally {
            remove_filter('http_response', $ear, PHP_INT_MAX);
        }

        return [$result, $heard];
    }
}
