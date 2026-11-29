<?php
/**
 * /health is public, so it publishes an explicit allowlist and nothing else.
 *
 * Until 2026-09-30 recentInterfacesByStatus() decoded each interface's
 * metadata_json verbatim into /health. For a PHP peer that metadata is the
 * registration body, whose peer_interface_id and peer_session_token are the
 * credentials exchangeWithPhpPeer() presents to the other node's
 * /v1/interfaces/exchange; for a web client it carries identity_hash, the key
 * registerInterface() re-binds a browser's row by. Both production nodes
 * served a 64-character peer_session_token that way (checked 2026-09-29, key
 * presence only). /v1/monitor/data had the same leak through the
 * peer_session_token column.
 *
 * The rows below are written by the real registerInterface() and
 * upsertConfiguredInterface(), as each kind of client writes them, plus
 * a metadata key nobody has invented yet: an allowlist must drop it too,
 * where a denylist would publish it.
 *
 * Browsers are counted, never listed. A browser's row keeps its interface_id,
 * created_at and rx/tx counters for as long as its identity re-registers, so
 * a listed row told anyone who polled /health when each Retichat identity was
 * online, under a stable pseudonym. Only nodes and gateways are listed, and
 * newer browser rows must not push them out of the list.
 *
 * It also pins what the consumers read, so a later trim cannot break them:
 *   test-harnesses/staging/staging.sh status, e2e-local/start.sh,
 *   OPNS-RNS-Post-Bridge/rnsd-redeploy.sh + RNSD_REDEPLOY.md, the storage
 *   budget notes (queues.storage_*), and verify-live-stamp.sh (build.commit).
 *
 * Stage 1 (archive/REGISTRATION-STAGE1.md §12) adds one object, `registration`, with
 * exactly version, schema_migrated, enforce_signed_registration,
 * browsers_online {signed, legacy} and hash_only_challenges, and still no
 * identity hash, token, key or browser row, a signed browser's included (e).
 *
 * `runtime` (2026-10-14) is exactly server (swoole or php), storage (mysql
 * or sqlite) and started_at (when a Swoole process loaded its code; null
 * here): what the config's swoole.enable_swoole and storage.backend asked
 * for, as running; `php index.php runtime` reads server and started_at back.
 *
 * Run: php tests/health_allowlist_test.php
 */
declare(strict_types=1);

$root = dirname(__DIR__);
require_once $root . '/src/lib/database.php';
require_once $root . '/src/index.php';

use ReticulumPhp\HttpApi;
use ReticulumPhp\Storage;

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

function call(object $obj, string $method, mixed ...$args): mixed
{
    return (new ReflectionMethod($obj, $method))->invoke($obj, ...$args);
}

$config = [
    'storage' => ['backend' => 'sqlite', 'sqlite_path' => ':memory:'],
    'http' => ['max_batch_packets' => 64, 'max_packet_bytes' => 512, 'idle_exchange_interval_ms' => 1000],
];
$storage = new Storage($config);
$storage->migrateIfNeeded();
$db = (new ReflectionProperty($storage, 'db'))->getValue($storage);

$hex = static fn (int $bytes): string => bin2hex(random_bytes($bytes));
$secrets = [];

// A web client (Retichat-js post_interface.js _register).
$webIdentity = $hex(16);
$web = $storage->registerInterface('Retichat Web', 1000000, 500, [
    'client' => 'rns-js', 'implementation' => 'PostInterface', 'mode' => 1, 'identity_hash' => $webIdentity,
]);
$secrets['web identity_hash'] = $webIdentity;
$secrets['web session_token'] = $web['session_token'];

// A PHP peer registering here (connectToPeer on the other node): its
// metadata carries the credentials for ITS exchange endpoint.
$peerIfaceId = $hex(16);
$peerToken = $hex(32);
$peer = $storage->registerInterface('selectivesubconscious.com', 1000000, 500, [
    'client' => 'reticulum-php', 'peer_url' => 'https://peer.example/reticulum',
    'peer_interface_id' => $peerIfaceId, 'peer_session_token' => $peerToken,
]);
$secrets['peer peer_interface_id'] = $peerIfaceId;
$secrets['peer peer_session_token'] = $peerToken;
$secrets['peer session_token'] = $peer['session_token'];

// The gateway bridge in wake mode (Reticulum-rust post_interface.rs
// register_with_remote), with a metadata key from the future.
$gwIfaceId = $hex(16);
$gwToken = $hex(32);
$gateway = $storage->registerInterface('RNS PostInterface (PostInterface Bridge)', 1000000, 500, [
    'client' => 'reticulum-php', 'implementation' => 'PostInterface', 'mode' => 6, 'transport' => null,
    'peer_url' => 'http://gateway.example:4371', 'peer_interface_id' => $gwIfaceId, 'peer_session_token' => $gwToken,
    'wake_url' => null, 'future_secret' => 'FUTURE-' . $hex(8),
]);
$secrets['gateway peer_interface_id'] = $gwIfaceId;
$secrets['gateway peer_session_token'] = $gwToken;
$secrets['gateway session_token'] = $gateway['session_token'];
$secrets['unlisted metadata key'] = 'FUTURE-';
$db->prepare("UPDATE interfaces SET status = 'offline' WHERE interface_id = :i")->execute([':i' => $gateway['interface_id']]);

// A peer this node configured and registered with (connectToPeer's own
// row): the peer_session_token column holds the other node's credential.
$configuredId = $hex(16);
$configuredToken = $hex(32);
$remoteId = $hex(16);
$remoteToken = $hex(32);
$storage->upsertConfiguredInterface($configuredId, 'retichat.com', $configuredToken, 1000000, 500,
    ['client' => 'reticulum-php', 'peer_url' => 'https://other.example/reticulum'],
    'https://other.example/reticulum', $remoteId, $remoteToken);
$secrets['configured session_token'] = $configuredToken;
$secrets['configured peer_interface_id'] = $remoteId;
$secrets['configured peer_session_token'] = $remoteToken;

// A gateway in poll mode (post_interface.rs / PostInterface.py, no wake_url).
$pollGateway = $storage->registerInterface('RNS PostInterface (Staging Poll Gateway)', 1000000, 500, [
    'client' => 'rns-post-interface', 'implementation' => 'PostInterface', 'mode' => 6, 'transport' => 'tcp-backbone-gateway',
]);
$secrets['poll gateway session_token'] = $pollGateway['session_token'];

// Eight more browsers, all seen after every node row: they must not push the
// nodes out of a five-row list, and none of them may be listed.
$browserIds = [$web['interface_id']];
for ($i = 0; $i < 7; $i++) {
    $b = $storage->registerInterface('Retichat Web', 1000000, 500, [
        'client' => 'rns-js', 'implementation' => 'PostInterface', 'mode' => 1, 'identity_hash' => $hex(16),
    ]);
    $browserIds[] = $b['interface_id'];
}
// One that carries the poll gateway's client string deeper in its metadata:
// the SQL narrows by text, the client itself must be what decides.
$nested = $storage->registerInterface('Retichat Web', 1000000, 500, [
    'client' => 'rns-js', 'identity_hash' => $hex(16), 'extra' => ['client' => 'rns-post-interface'],
]);
$browserIds[] = $nested['interface_id'];
$newer = $db->prepare('UPDATE interfaces SET last_seen_at = :t WHERE interface_id = :i');
foreach ($browserIds as $id) {
    $newer->execute([':t' => time() + 100, ':i' => $id]);
}

$api = new HttpApi($config, $storage);
$body = call($api, 'healthBody');
$json = json_encode($body, JSON_THROW_ON_ERROR);
$decoded = json_decode($json, true, flags: JSON_THROW_ON_ERROR);

// ── (a) nothing secret reaches /health ─────────────────────────────────
echo "(a) /health carries no credential, identity hash or unlisted key\n";
foreach ($secrets as $what => $value) {
    check("/health omits the $what", !str_contains($json, $value));
}
check('/health omits peer URLs', !str_contains($json, 'peer.example') && !str_contains($json, 'gateway.example') && !str_contains($json, 'other.example'));
$listedBrowsers = array_values(array_filter($browserIds, static fn (string $id): bool => str_contains($json, $id)));
check('/health lists no browser: none of the 9 browser interface_ids appears', $listedBrowsers === [], implode(',', $listedBrowsers));
check('/health has no row with client rns-js', !str_contains($json, '"rns-js"'));

// ── (b) the rows are exactly the allowlist ─────────────────────────────
echo "(b) interface rows are the allowlist, not a filtered copy\n";
$rowKeys = ['interface_id', 'name', 'bitrate', 'mtu', 'status', 'created_at', 'last_seen_at',
            'rx_packets', 'rx_bytes', 'tx_packets', 'tx_bytes', 'metadata'];
$metadataKeys = ['client', 'implementation', 'mode', 'transport'];
$registry = $decoded['php_interface_registry'] ?? [];
$rows = array_merge($registry['recent_online'] ?? [], $registry['recent_offline'] ?? []);
check('four node and gateway rows listed', count($rows) === 4, (string) count($rows));
foreach ($rows as $row) {
    $keys = array_keys($row);
    sort($keys);
    $want = $rowKeys;
    sort($want);
    check("row '{$row['name']}' has exactly the allowed keys", $keys === $want, implode(',', $keys));
    $extra = array_diff(array_keys($row['metadata'] ?? []), $metadataKeys);
    check("row '{$row['name']}' metadata has only allowed keys", $extra === [], implode(',', $extra));
}
$topKeys = array_keys($decoded);
sort($topKeys);
check('top level is status, transport_basis, environment, build, runtime, queues, php_interface_registry, registration',
    $topKeys === ['build', 'environment', 'php_interface_registry', 'queues', 'registration', 'runtime', 'status', 'transport_basis'], implode(',', $topKeys));
check('runtime is exactly server, storage and started_at, as this node runs (php, here)',
    ($decoded['runtime'] ?? null) === ['server' => 'php', 'storage' => \ReticulumPhp\Database::backend($config), 'started_at' => null],
    json_encode($decoded['runtime'] ?? null));
check('build is exactly commit and stamped_at (tests/build_stamp_test.php covers the stamp)',
    array_keys($decoded['build'] ?? []) === ['commit', 'stamped_at'], json_encode($decoded['build'] ?? null));

// ── (c) what the consumers read is still there ─────────────────────────
echo "(c) every field a consumer reads is still published\n";
$q = $decoded['queues'] ?? [];
foreach (['storage_bytes', 'storage_database_bytes', 'storage_database_free_bytes', 'storage_log_bytes',
          'storage_budget_bytes', 'interfaces', 'interfaces_online', 'validated_announces', 'known_destinations'] as $k) {
    check("queues.$k", array_key_exists($k, $q));
}
check('php_interface_registry.summary total/online/offline count browsers too',
    isset($registry['summary']['total'], $registry['summary']['online'], $registry['summary']['offline'])
    && $registry['summary']['total'] === 13 && $registry['summary']['online'] === 12 && $registry['summary']['offline'] === 1,
    json_encode($registry['summary'] ?? null));
check('queues.interfaces_online counts browsers too', ($q['interfaces_online'] ?? null) === 12, (string) ($q['interfaces_online'] ?? ''));
$byName = [];
foreach ($rows as $row) {
    $byName[$row['name']] = $row;
}
$onlineNames = array_column($registry['recent_online'] ?? [], 'name');
sort($onlineNames);
check('recent_online is the three online nodes and gateways, though 9 browsers were seen later',
    $onlineNames === ['RNS PostInterface (Staging Poll Gateway)', 'retichat.com', 'selectivesubconscious.com'], implode(',', $onlineNames));
$peerRow = $byName['selectivesubconscious.com'] ?? [];
check('PHP peer row: interface_id, rx/tx, last_seen_at (staging.sh, e2e-local)',
    ($peerRow['interface_id'] ?? null) === $peer['interface_id'] && isset($peerRow['rx_packets'], $peerRow['tx_packets'], $peerRow['last_seen_at']));
$pollRow = $byName['RNS PostInterface (Staging Poll Gateway)'] ?? [];
check('poll-mode gateway row: interface_id, metadata client, mode and transport',
    ($pollRow['interface_id'] ?? null) === $pollGateway['interface_id'] && ($pollRow['metadata']['client'] ?? null) === 'rns-post-interface'
    && ($pollRow['metadata']['mode'] ?? null) === 6 && ($pollRow['metadata']['transport'] ?? null) === 'tcp-backbone-gateway');
$gwRow = $byName['RNS PostInterface (PostInterface Bridge)'] ?? [];
check('bridge row: metadata.mode 6 and client (memory: gateway-transport-was-never-enabled)',
    ($gwRow['metadata']['mode'] ?? null) === 6 && ($gwRow['metadata']['client'] ?? null) === 'reticulum-php');
check('bridge row is listed under recent_offline', in_array('RNS PostInterface (PostInterface Bridge)', array_column($registry['recent_offline'] ?? [], 'name'), true));
check('metadata is a JSON object on every row (staging.sh calls .get on it)',
    !str_contains($json, '"metadata":[]'));

// ── (d) the admin page gets no more than /health ────────────────────────
// Its live view replaced /v1/monitor/data, which had the same leak, and its
// debug report replaced /debug; both were public wherever debug.enabled was
// set, until 2026-10-14. Behind the admin sign-in now, and still allowlisted.
echo "(d) the admin page's live view and debug report carry no credential either\n";
$liveJson = json_encode($storage->adminLiveData(), JSON_THROW_ON_ERROR);
foreach ($secrets as $what => $value) {
    check("the live view omits the $what", !str_contains($liveJson, $value));
}
$liveRows = $storage->adminLiveData()['interfaces'];
$peerUrls = array_values(array_filter(array_column($liveRows, 'peer_url')));
sort($peerUrls);
check('the live view still shows each PHP peer\'s peer_url (the page labels peers by it)',
    $peerUrls === ['http://gateway.example:4371', 'https://other.example/reticulum', 'https://peer.example/reticulum'], implode(',', $peerUrls));
$first = $liveRows[0] ?? [];
check('its rows keep name, status, rx/tx, last_seen_at, interface_id',
    isset($first['name'], $first['status'], $first['rx_packets'], $first['tx_packets'], $first['last_seen_at'], $first['interface_id']));

$debugJson = json_encode($storage->debugReport(20), JSON_THROW_ON_ERROR);
foreach ($secrets as $what => $value) {
    check("the debug report omits the $what", !str_contains($debugJson, $value));
}

// ── (e) Stage 1's registration object ───────────────────────────────────
echo "(e) registration: exactly §12's fields, and no identity, token, key or browser row\n";
require_once __DIR__ . '/stubs/registration_fixture.php';
$registration = $decoded['registration'] ?? null;
check('registration is exactly version, schema_migrated, enforce_signed_registration, browsers_online, hash_only_challenges',
    is_array($registration) && array_keys($registration) === ['version', 'schema_migrated', 'enforce_signed_registration', 'browsers_online', 'hash_only_challenges'],
    json_encode($registration));
check('version 1, the schema migrated, the switch off as loaded',
    ($registration['version'] ?? null) === 1 && ($registration['schema_migrated'] ?? null) === true
    && ($registration['enforce_signed_registration'] ?? null) === false, json_encode($registration));
check('browsers_online is exactly signed and legacy: no signed row yet, the 9 online legacy browsers with a claim',
    ($registration['browsers_online'] ?? null) === ['signed' => 0, 'legacy' => 9], json_encode($registration['browsers_online'] ?? null));
check('hash_only_challenges starts at 0', ($registration['hash_only_challenges'] ?? null) === 0);

$signer = RegFixture::identity();
[$signedAnswer, $signedToken] = RegFixture::connect($storage, $signer);
$storage->issueChallenge(['identity_hash' => $hex(16)]);                 // POST by hash: counted
$storage->issueChallenge(['identity_hash' => $hex(16)], false);          // GET by hash: not counted
$storage->issueChallenge(['public_key' => $signer['public_key_hex']]);   // by key: not counted
$signedJson = json_encode(call(new HttpApi($config, $storage), 'healthBody'), JSON_THROW_ON_ERROR);
$after = json_decode($signedJson, true, flags: JSON_THROW_ON_ERROR)['registration'] ?? [];
check('a signed browser is counted, not listed', ($after['browsers_online'] ?? null) === ['signed' => 1, 'legacy' => 9], json_encode($after));
check('hash_only_challenges counts the POST by identity_hash only', ($after['hash_only_challenges'] ?? null) === 1, json_encode($after));
$signedSecrets = $secrets + [
    'signed identity hash' => $signer['hash_hex'],
    'signed public key' => $signer['public_key_hex'],
    'signed interface_id' => (string) ($signedAnswer['interface_id'] ?? '-'),
    'signed session token' => $signedToken !== '' ? $signedToken : '-',
    'signed encrypted token' => (string) ($signedAnswer['session_token_encrypted'] ?? '-'),
    'node secret' => bin2hex(RegFixture::secret($storage)),
];
foreach ($signedSecrets as $what => $value) {
    check("/health omits the $what", !str_contains($signedJson, $value));
}
check('/health still has no row with client rns-js', !str_contains($signedJson, '"rns-js"'));
foreach (['signed identity hash', 'signed public key', 'signed session token', 'node secret'] as $what) {
    check("the admin page's live view and debug report omit the $what", !str_contains(json_encode($storage->adminLiveData(), JSON_THROW_ON_ERROR), $signedSecrets[$what])
        && !str_contains(json_encode($storage->debugReport(20), JSON_THROW_ON_ERROR), $signedSecrets[$what]));
}

echo "\n$pass passed, $fail failed\n";
exit($fail === 0 ? 0 : 1);
