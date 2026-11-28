<?php
/**
 * The servers every Retichat should connect to first (GatewayServers): the
 * gateway's bridge sends `servers` in an exchange, the node keeps them only
 * from a bridge whose registration the gateway's identity signed, and GET
 * /v1/servers serves the newest list (James, 2026-11-28: "The gateway's
 * list").
 *
 * Three parts: the parser alone; the storage in process, with real signed
 * registrations for the gateway, a stranger and an unsigned bridge; and a
 * real node (php -S, SQLite) over HTTP, where an exchange that carries
 * servers must take the full path even when the idle shortcut (EmptyPoll)
 * would answer it, and a stranger's list never reaches the public answer.
 *
 * Run: php tests/gateway_servers_test.php
 */
declare(strict_types=1);

use ReticulumPhp\GatewayServers;

require_once __DIR__ . '/stubs/node_process.php';
$src = dirname(__DIR__) . '/src';
require_once $src . '/lib/database.php';
require_once $src . '/index.php';
require_once __DIR__ . '/stubs/registration_fixture.php';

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
        echo "  FAIL $label" . ($detail !== '' ? " — $detail" : '') . "\n";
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

function freePort(): int
{
    $server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    $name = (string) stream_socket_get_name($server, false);
    fclose($server);
    return (int) substr($name, strrpos($name, ':') + 1);
}

/** @return array{int, ?array} */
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
    $status = 0;
    foreach ($http_response_header ?? [] as $line) {
        if (preg_match('#^HTTP/\S+ (\d{3})#', $line, $m) === 1) {
            $status = (int) $m[1];
        }
    }
    $decoded = is_string($response) ? json_decode($response, true) : null;
    return [$status, is_array($decoded) ? $decoded : null];
}

echo "The parser\n";
$two = [['host' => '207.174.40.24', 'port' => 4242], ['host' => 'rns.reticulum.at', 'port' => 4242]];
check('two servers, in the order sent', GatewayServers::parse(['207.174.40.24:4242', 'rns.reticulum.at:4242']) === [$two, '']);
check('no servers is a list', GatewayServers::parse([]) === [[], '']);
check('an IPv6 host keeps its colons', GatewayServers::parse(['2001:db8::1:4242']) === [[['host' => '2001:db8::1', 'port' => 4242]], '']);
check('a repeat, in any case, is kept once',
    GatewayServers::parse(['RNS.Reticulum.at:4242', 'rns.reticulum.at:4242']) === [[['host' => 'rns.reticulum.at', 'port' => 4242]], '']);
check('eight are allowed', GatewayServers::parse(array_map(static fn (int $i): string => "s$i.example:4242", range(1, 8)))[0] !== null);
$refused = [
    'a string' => 'rns.reticulum.at:4242',
    'an object' => ['a' => 'rns.reticulum.at:4242'],
    'nine' => array_map(static fn (int $i): string => "s$i.example:4242", range(1, 9)),
    'a number' => [4242],
    'no port' => ['rns.reticulum.at'],
    'port 0' => ['rns.reticulum.at:0'],
    'port 65536' => ['rns.reticulum.at:65536'],
    'a leading zero' => ['rns.reticulum.at:04242'],
    'an empty host' => [':4242'],
    'a space' => ['rns reticulum.at:4242'],
    'a leading hyphen' => ['-rns.reticulum.at:4242'],
    'an underscore' => ['rns_1.reticulum.at:4242'],
    'a line break in the host' => ["rns.reticulum.at\n:4242"],
    'a line break after the port' => ["rns.reticulum.at:4242\n"],
];
foreach ($refused as $label => $value) {
    [$servers, $why] = GatewayServers::parse($value);
    check("refused whole: $label", $servers === null && $why !== '', $why);
}

echo "\nThe storage, with real signed registrations\n";
$storage = RegFixture::storage();
$db = RegFixture::db($storage);
$gateway = RegFixture::identity();
$stranger = RegFixture::identity();
$gatewayRow = (string) RegFixture::register($storage, $gateway, RegFixture::pollGatewayMetadata(), 'RNS PostInterface')['interface_id'];
$strangerRow = (string) RegFixture::register($storage, $stranger, RegFixture::pollGatewayMetadata(), 'RNS PostInterface')['interface_id'];
$unsignedRow = (string) $storage->registerFromBody(
    ['name' => 'RNS PostInterface', 'bitrate' => 1000000, 'mtu' => 500, 'metadata' => RegFixture::pollGatewayMetadata()]
)['interface_id'];
$g = $gateway['hash_hex'];
$one = [['host' => 'rns.reticulum.at', 'port' => 4242]];

check('nothing listed before the gateway sends', $storage->gatewayServers($g) === []);
check("the gateway's bridge is kept", $storage->storeGatewayServers($gatewayRow, $two, $g) === true);
check('and listed', $storage->gatewayServers($g) === $two);
check("a stranger's signed bridge is not kept", $storage->storeGatewayServers($strangerRow, $one, $g) === false);
check('an unsigned bridge is not kept', $storage->storeGatewayServers($unsignedRow, $one, $g) === false);
$kept = $db->query("SELECT COUNT(*) FROM interfaces WHERE gateway_servers_json IS NOT NULL")->fetchColumn();
check('only the gateway row holds a list', (int) $kept === 1, (string) $kept);
check('the list is unchanged by them', $storage->gatewayServers($g) === $two);
check("the stranger's identity lists its own nothing", $storage->gatewayServers($stranger['hash_hex']) === []);
check('no identity configured lists none', $storage->gatewayServers('') === []);
usleep(2000);
check('the same list sent again is kept again', $storage->storeGatewayServers($gatewayRow, $two, $g) === true);
check('an empty list replaces it', $storage->storeGatewayServers($gatewayRow, [], $g) === true && $storage->gatewayServers($g) === []);
$storage->storeGatewayServers($gatewayRow, $two, $g);
$storage->touchInterface($gatewayRow, 'offline');
check('a quiet bridge, marked offline, still lists', $storage->gatewayServers($g) === $two);
// A row that holds the gateway's hash without its signature (no code writes
// one; the condition is there in case one ever does): not kept, not listed.
$other = RegFixture::storage();
$forgedRow = (string) $other->registerFromBody(
    ['name' => 'RNS PostInterface', 'bitrate' => 1000000, 'mtu' => 500, 'metadata' => RegFixture::pollGatewayMetadata()]
)['interface_id'];
RegFixture::db($other)->prepare('UPDATE interfaces SET identity_hash = :g, gateway_servers_json = :s WHERE interface_id = :i')
    ->execute([':g' => $g, ':s' => json_encode($one), ':i' => $forgedRow]);
check("the gateway's hash without its signature is not kept", $other->storeGatewayServers($forgedRow, $two, $g) === false);
check('nor listed', $other->gatewayServers($g) === []);

echo "\nThe setting\n";
$configDir = sys_get_temp_dir() . '/reticulum-gateway-servers-config-' . bin2hex(random_bytes(4));
mkdir($configDir, 0775, true);
$writeConfig = static function (string $servers) use ($configDir): void {
    file_put_contents($configDir . '/config.toml', "[storage]\nbackend = \"sqlite\"\nsqlite_path = \"$configDir/n.sqlite\"\n$servers");
};
$writeConfig('');
check('absent: empty', \ReticulumPhp\loadRuntimeConfig($configDir)['servers']['gateway_identity_hash'] === '');
$writeConfig("[servers]\ngateway_identity_hash = \"$g\"\n");
check('a hash is kept', \ReticulumPhp\loadRuntimeConfig($configDir)['servers']['gateway_identity_hash'] === $g);
foreach (['upper case' => strtoupper($g), 'too short' => substr($g, 1), 'not hex' => str_repeat('z', 32)] as $label => $bad) {
    $writeConfig("[servers]\ngateway_identity_hash = \"$bad\"\n");
    try {
        \ReticulumPhp\loadRuntimeConfig($configDir);
        check("refused: $label", false, 'loaded');
    } catch (\RuntimeException $error) {
        check("refused: $label", str_contains($error->getMessage(), 'gateway_identity_hash'), $error->getMessage());
    }
}
exec('rm -rf ' . escapeshellarg($configDir));

echo "\nA real node over HTTP\n";
$dir = sys_get_temp_dir() . '/reticulum-gateway-servers-' . bin2hex(random_bytes(4));
copyTree($src, $dir . '/src');
$port = freePort();
$queryLog = $dir . '/queries.log';
file_put_contents($dir . '/src/config.toml', implode("\n", [
    'host_url = "http://127.0.0.1:' . $port . '"',
    '[storage]',
    'backend = "sqlite"',
    'sqlite_path = "' . $dir . '/node.sqlite"',
    'log_path = "' . $dir . '/router.log"',
    'query_log_path = "' . $queryLog . '"',
    '[maintenance]',
    'interface_stale_after_seconds = 30',
    '[servers]',
    'gateway_identity_hash = "' . $g . '"',
    '',
]));
$proc = startNodeProcess($dir . '/src', $port, $dir . '/server.out');
$base = 'http://127.0.0.1:' . $port;
for ($i = 0; $i < 50 && http('GET', $base . '/health')[0] !== 200; $i++) {
    usleep(100000);
}

/** Register signed over HTTP, as the bridge does; [interface_id, session token]. */
function connectBridge(string $base, array $identity): array
{
    [, $challenge] = http('POST', $base . '/v1/interfaces/challenge', ['public_key' => $identity['public_key_hex']]);
    $body = RegFixture::body($identity, (string) $challenge['challenge'], RegFixture::pollGatewayMetadata(), 'RNS PostInterface');
    [, $answer] = http('POST', $base . '/v1/interfaces/register', $body);
    return [(string) $answer['interface_id'], (string) RegFixture::decrypt((string) $answer['session_token_encrypted'], $identity)];
}

function queryLines(string $path): int
{
    return is_file($path) ? count(file($path, FILE_SKIP_EMPTY_LINES)) : 0;
}

/** An exchange with no packets, and whether it opened the database. @return array{int, ?array, bool} */
function exchange(string $base, array $bridge, array $extra = []): array
{
    global $queryLog;
    $before = queryLines($queryLog);
    [$status, $answer] = http('POST', $base . '/v1/interfaces/exchange',
        ['interface_id' => $bridge[0], 'session_token' => $bridge[1], 'packets' => []] + $extra);
    for ($i = 0; $i < 20 && queryLines($queryLog) === $before; $i++) {
        usleep(10000);
    }
    return [$status, $answer, queryLines($queryLog) > $before];
}

$gatewayBridge = connectBridge($base, $gateway);
$strangerBridge = connectBridge($base, $stranger);
check('both bridges registered signed', $gatewayBridge[1] !== '' && $strangerBridge[1] !== '');
[$status, $answer] = http('GET', $base . '/v1/servers');
check('GET /v1/servers before any list: none', $status === 200 && $answer === ['servers' => []], json_encode($answer));

[$status, $answer] = exchange($base, $gatewayBridge, ['servers' => ['207.174.40.24:4242', 'rns.reticulum.at:4242']]);
check("the gateway's exchange: 200, servers_stored true", $status === 200 && ($answer['servers_stored'] ?? null) === true, json_encode($answer));
[$status, $answer] = http('GET', $base . '/v1/servers');
check('GET lists them', $status === 200 && $answer === ['servers' => $two], json_encode($answer));

[$status, $answer] = exchange($base, $strangerBridge, ['servers' => ['evil.example:4242']]);
check("a stranger's exchange: 200, servers_stored false", $status === 200 && ($answer['servers_stored'] ?? null) === false, json_encode($answer));
[$status, $answer] = exchange($base, $gatewayBridge, ['servers' => ['no port here']]);
check("the gateway's bad list: 200, servers_stored false", $status === 200 && ($answer['servers_stored'] ?? null) === false, json_encode($answer));
check('GET still lists the good list', http('GET', $base . '/v1/servers')[1] === ['servers' => $two]);

// An acknowledgement sends an exchange down the full path, as a bridge's
// usually are; one without servers is answered without servers_stored.
[$status, $answer, $opened] = exchange($base, $gatewayBridge, ['ack_batch_ids' => ['no-such-batch']]);
check('a full exchange without servers has no servers_stored',
    $status === 200 && $opened === true && is_array($answer) && !array_key_exists('servers_stored', $answer), json_encode($answer));
[$status, $answer, $opened] = exchange($base, $gatewayBridge);
check('the next idle exchange is answered by the shortcut (no database)', $status === 200 && $opened === false);
[$status, $answer, $opened] = exchange($base, $gatewayBridge, ['servers' => ['rns.reticulum.at:4242']]);
check('one that carries servers takes the full path', $status === 200 && $opened === true && ($answer['servers_stored'] ?? null) === true, json_encode($answer));
check('and GET lists the new list', http('GET', $base . '/v1/servers')[1] === ['servers' => $one]);

$errorLog = (string) @file_get_contents($dir . '/server.out') . (string) @file_get_contents($dir . '/router.log');
check('the refusals say why', str_contains($errorLog, "[SERVERS-REFUSED] iface=" . substr($strangerBridge[0], 0, 8) . " not the gateway's bridge")
    && str_contains($errorLog, '[SERVERS-REFUSED] iface=' . substr($gatewayBridge[0], 0, 8) . ' a server has no port'));

proc_terminate($proc);
proc_close($proc);
exec('rm -rf ' . escapeshellarg($dir));

echo "\nResults: $pass passed, $fail failed\n";
exit($fail > 0 ? 1 : 0);
