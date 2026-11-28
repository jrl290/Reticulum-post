<?php

declare(strict_types=1);

namespace ReticulumPhp;

/**
 * The servers every Retichat should connect to first.
 *
 * James, 2026-11-28: "Or otherwise we set up our own daemon that just tracks
 * the servers every Retichat should connect to first", and then "The
 * gateway's list". The house gateway's rnsd keeps the public servers it is
 * connected to and that have worked (Reticulum-rust's
 * storage/discovery/working_interfaces). A phone on one of them reaches our
 * node through the gateway in one step, where a route through some other
 * server can go stale.
 *
 * The gateway's bridge sends the list as `servers` in an exchange at every
 * registration and whenever the list changes. The node stores it only from a
 * bridge whose registration was signed by the identity named in
 * [servers] gateway_identity_hash: anyone can register a bridge, and the list
 * steers every app. GET /v1/servers serves the newest list stored. An app
 * that gets no list uses its built-in servers, as before.
 */
final class GatewayServers
{
    /** More than a gateway holds (it holds two); a longer list is refused whole. */
    public const MAX = 8;

    /**
     * An exchange's `servers`: a list of "host:port" strings, as the gateway's
     * discovery writes them (Reticulum's reachable_on, a colon, the port). An
     * IPv6 host keeps its colons, so the port is after the last one. An empty
     * list is a list: the gateway is connected to no server.
     *
     * @return array{0: ?list<array{host: string, port: int}>, 1: string}
     *         the servers in the gateway's order without repeats, or null and
     *         why not
     */
    public static function parse(mixed $value): array
    {
        if (!is_array($value) || !array_is_list($value)) {
            return [null, 'not a list'];
        }
        if (count($value) > self::MAX) {
            return [null, 'more than ' . self::MAX . ' servers'];
        }
        $servers = [];
        foreach ($value as $entry) {
            if (!is_string($entry)) {
                return [null, 'a server is not a string'];
            }
            $colon = strrpos($entry, ':');
            if ($colon === false) {
                return [null, 'a server has no port'];
            }
            $host = substr($entry, 0, $colon);
            $port = substr($entry, $colon + 1);
            if (preg_match('/\A[1-9][0-9]{0,4}\z/', $port) !== 1 || (int) $port > 65535) {
                return [null, 'a server has a bad port'];
            }
            if (!self::isHost($host)) {
                return [null, 'a server has a bad host'];
            }
            $server = ['host' => strtolower($host), 'port' => (int) $port];
            if (!in_array($server, $servers, true)) {
                $servers[] = $server;
            }
        }

        return [$servers, ''];
    }

    /**
     * An IP address, or a DNS name of letter, digit and inner-hyphen labels.
     * \z, not $: $ also matches before a final line break.
     */
    private static function isHost(string $host): bool
    {
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return true;
        }

        return strlen($host) <= 253
            && preg_match('/\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\z/i', $host) === 1;
    }
}
