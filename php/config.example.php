<?php

/**
 * An example config for a PHP node run on this computer, on SQLite. Copy it
 * to config.php beside this file. Git ignores config.php and config.local.php,
 * and deploy.sh ships only php/src, so neither leaves the computer. A node on
 * a web host uses config.toml (README, Quick start).
 *
 * The node reads the first of config.local.toml, config.local.php,
 * config.toml and config.php that it finds in the folder of index.php or the
 * one above it. A PHP config is not merged with the defaults a TOML one is
 * (Config::load() in src/index.php), so keep every section below.
 * src/config.template.toml explains the settings.
 */

return [
    'host_url' => 'http://127.0.0.1:8080',
    'storage' => [
        'backend' => 'sqlite',
        'sqlite_path' => __DIR__ . '/var/reticulum-php.sqlite',
        'log_path' => __DIR__ . '/var/router.log',
    ],
    'swoole' => [
        'enable_swoole' => false,
    ],
    'http' => [
        'idle_exchange_interval_ms' => 1000,
        'max_batch_packets' => 64,
        'max_packet_bytes' => 516,
    ],
    'maintenance' => [
        'interface_stale_after_seconds' => 15,
        'batch_ttl_seconds' => 86400,
        'packet_hash_ttl_seconds' => 86400,
        'path_request_tag_ttl_seconds' => 86400,
        'reverse_path_ttl_seconds' => 480,
        'link_transport_ttl_seconds' => 900,
        'inbound_packet_ttl_seconds' => 3600,
        'outbound_packet_ttl_seconds' => 86400,
        'packet_storage_max_bytes' => 300000000,
    ],
    'transport' => [
        'rns_mtu' => 500,
        'pathfinder_max_hops' => 128,
        'path_expiry_default_seconds' => 604800,
        'path_expiry_access_point_seconds' => 86400,
        'path_expiry_roaming_seconds' => 21600,
        'max_random_blobs' => 64,
    ],
];
