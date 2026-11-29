<?php
/**
 * The node's packet size limit (spec/POST.md §2, "Sizes"), on a real node (a
 * copy of php/src under `php -S`, with its own SQLite) whose config sets no
 * [http] max_packet_bytes.
 *
 * The default is 516: the largest packet stock RNS 1.5.2 puts on the wire, a
 * packet packed to its MTU of 500, then given a 16-byte transport id by a
 * transport node on the way. A stock LXMF 1.1.1 sender's largest
 * opportunistic messages (288 to 295 bytes of content) reach the node through
 * a gateway as 515-byte packets. While the default was 512 the node refused
 * each upload holding one, whole, with everything else in it.
 *
 * Run: php php/tests/packet_size_limit_test.php
 */
declare(strict_types=1);

require_once __DIR__ . '/stubs/node_process.php';

$src = dirname(__DIR__) . '/src';
$pass = 0;
$fail = 0;
function check(string $label, bool $ok, string $detail = ''): void
{
    global $pass, $fail;
    if ($ok) {
        $pass++;
        echo "  ok   $label\n";
    } else {
        $fail++;
        echo "  FAIL $label" . ($detail !== '' ? "\n         $detail" : '') . "\n";
    }
}

function copyTree(string $from, string $to): void
{
    mkdir($to, 0775, true);
    foreach (scandir($from) ?: [] as $entry) {
        if ($entry === '.' || $entry === '..' || str_starts_with($entry, 'config.') || $entry === 'build.json') {
            continue;
        }
        $path = $from . '/' . $entry;
        is_dir($path) ? copyTree($path, $to . '/' . $entry) : copy($path, $to . '/' . $entry);
    }
}

/** A free loopback port, never one the private staging chain uses (8897-8899). */
function freePort(): int
{
    for ($attempt = 0; $attempt < 20; $attempt++) {
        $server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        $name = (string) stream_socket_get_name($server, false);
        fclose($server);
        $port = (int) substr($name, strrpos($name, ':') + 1);
        if (in_array($port, [8897, 8898, 8899], true)) {
            continue;
        }
        $held = [];
        exec('lsof -nP -iTCP:' . $port . ' -sTCP:LISTEN 2>/dev/null', $held);
        if ($held === []) {
            return $port;
        }
    }
    throw new RuntimeException('no free port');
}

/** @return array{0: int, 1: array} status, decoded body */
function http(string $method, string $url, ?array $body = null): array
{
    $context = stream_context_create(['http' => [
        'method' => $method,
        'header' => "Content-Type: application/json\r\n",
        'content' => $body === null ? '' : json_encode($body),
        'ignore_errors' => true,
        'timeout' => 5,
    ]]);
    $response = @file_get_contents($url, false, $context);
    $lines = function_exists('http_get_last_response_headers') ? (http_get_last_response_headers() ?? []) : ($http_response_header ?? []);
    $status = 0;
    foreach ($lines as $line) {
        if (preg_match('#^HTTP/\S+ (\d{3})#', $line, $m) === 1) {
            $status = (int) $m[1];
        }
    }
    $decoded = is_string($response) ? json_decode($response, true) : null;

    return [$status, is_array($decoded) ? $decoded : []];
}

$dir = sys_get_temp_dir() . '/reticulum-packet-size-' . bin2hex(random_bytes(4));
copyTree($src, $dir . '/src');
$port = freePort();
// No [http] max_packet_bytes: the node's own default is what is tested.
file_put_contents($dir . '/src/config.toml', implode("\n", [
    'host_url = "http://127.0.0.1:' . $port . '"',
    '[storage]',
    'backend = "sqlite"',
    'sqlite_path = "' . $dir . '/node.sqlite"',
    'log_path = "' . $dir . '/router.log"',
]) . "\n");
$proc = startNodeProcess($dir . '/src', $port, $dir . '/server.out');
register_shutdown_function(static function () use (&$proc, $dir): void {
    if (is_resource($proc)) {
        proc_terminate($proc);
        proc_close($proc);
    }
    exec('rm -rf ' . escapeshellarg($dir));
});
$base = 'http://127.0.0.1:' . $port;
for ($i = 0; $i < 50 && http('GET', $base . '/health')[0] !== 200; $i++) {
    usleep(100000);
}

// A gateway's poll-mode PostInterface, unsigned, as the Python one registers.
[$status, $reg] = http('POST', $base . '/v1/interfaces/register', [
    'name' => 'RNS PostInterface (size test)', 'bitrate' => 1000000, 'mtu' => 500,
    'metadata' => ['client' => 'rns-post-interface', 'implementation' => 'PostInterface', 'transport' => 'http-exchange'],
]);
check('a poll-mode gateway registers', $status === 200 && isset($reg['interface_id'], $reg['session_token']), $status . ' ' . json_encode($reg));
check('its registration answer says max_packet_bytes 516 when the config sets none',
    ($reg['max_packet_bytes'] ?? null) === 516, json_encode($reg));

$upload = static function (array $packets, string $batchId) use ($base, $reg): array {
    return http('POST', $base . '/v1/interfaces/exchange', [
        'interface_id' => (string) ($reg['interface_id'] ?? ''), 'session_token' => (string) ($reg['session_token'] ?? ''),
        'ack_batch_ids' => [], 'max_packets' => 8, 'batch_id' => $batchId,
        'packets' => array_map('base64_encode', $packets),
    ]);
};
// A data packet with a transport id (header type 2), as a transport node
// relays it: flags, hops, transport id, destination hash, context, data.
$packet = static fn (int $length): string => chr(0x50) . chr(1) . random_bytes(16) . random_bytes(16) . chr(0x00) . random_bytes($length - 35);

[$s, $a] = $upload([$packet(515)], 'size-515');
check('a 515-byte packet, stock LXMF\'s largest opportunistic message in transit, is taken',
    $s === 200 && ($a['accepted_packets'] ?? null) === 1, $s . ' ' . json_encode($a));
[$s, $a] = $upload([$packet(516)], 'size-516');
check('a 516-byte packet is taken', $s === 200 && ($a['accepted_packets'] ?? null) === 1 && ($a['accepted_bytes'] ?? null) === 516,
    $s . ' ' . json_encode($a));
[$s, $a] = $upload([$packet(517)], 'size-517');
check('a 517-byte packet is refused: 400 packet too large, at index 0',
    $s === 400 && ($a['error'] ?? null) === 'packet too large' && ($a['index'] ?? null) === 0, $s . ' ' . json_encode($a));
[$s, $a] = $upload([$packet(100), $packet(517)], 'size-mixed');
check('an upload holding a 517-byte packet is refused whole, naming that packet',
    $s === 400 && ($a['error'] ?? null) === 'packet too large' && ($a['index'] ?? null) === 1, $s . ' ' . json_encode($a));

proc_terminate($proc);
proc_close($proc);
exec('rm -rf ' . escapeshellarg($dir));

echo "\npacket_size_limit_test: $pass passed, $fail failed\n";
exit($fail === 0 ? 0 : 1);
