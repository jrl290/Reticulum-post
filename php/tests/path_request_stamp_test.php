<?php
/**
 * The path requests the node makes itself (js/RETICULUM_BEHAVIOUR.md §6.4 and
 * §13.4): 64 bytes of data ending in a stamp worth 15.8. A node of RNS 1.6.2
 * neither answers nor passes on one without a stamp.
 *
 * On a real Storage (SQLite):
 *   (1) the target, and how this test cuts a request up, against
 *       js/vectors/stamp_vectors.json
 *   (2) both callers queue that form: a packet to relay (relay_path_request)
 *       and an LXMF message that waits for a path (lxmf_path_request). Each
 *       request has a tag of its own, and the packets for one destination
 *       bring at most one request in 20 s
 *   (3) with no time left to search, the request goes out without its last
 *       16 bytes
 *   (4) SwooleNode::answer(), which serves many HTTP requests in one process:
 *       the packets of one HTTP request share its 0.3 s, and the next HTTP
 *       request has 0.3 s again
 *   (5) a browser's own request is passed on with its stamp as it came, and
 *       is known by the 16 bytes of its tag
 *
 * Run: php php/tests/path_request_stamp_test.php
 */
declare(strict_types=1);

// respond() ends an HTTP request with exit, which Swoole turns into
// Swoole\ExitException. Without Swoole it would end this test, so the code
// under test is a copy of php/src whose respond() throws that itself.
$src = dirname(__DIR__) . '/src';
$work = sys_get_temp_dir() . '/path-request-stamp-' . bin2hex(random_bytes(4));
mkdir($work . '/src/lib', 0775, true);
register_shutdown_function(static function () use ($work): void {
    foreach ([$work . '/src/lib', $work . '/src', $work] as $dir) {
        array_map('unlink', array_filter(glob($dir . '/*') ?: [], 'is_file'));
        rmdir($dir);
    }
});
foreach (array_merge(glob($src . '/*.php') ?: [], glob($src . '/lib/*.php') ?: []) as $file) {
    copy($file, $work . '/src' . substr($file, strlen($src)));
}
$helper = $work . '/src/lib/request_http_api_helper_trait.php';
$code = str_replace('exit;', 'throw new \Swoole\ExitException();', (string) file_get_contents($helper), $exits);
file_put_contents($helper, $code);

final class EndOfHttpRequest extends Exception
{
}
if (!class_exists('Swoole\ExitException')) {
    class_alias(EndOfHttpRequest::class, 'Swoole\ExitException');
}

require_once $work . '/src/index.php';
require_once $work . '/src/lib/swoole_node.php';
require_once __DIR__ . '/stubs/registration_fixture.php';
require_once __DIR__ . '/stubs/announce_fixture.php';

use ReticulumPhp\LoadedCode;
use ReticulumPhp\PathRequestStamp;
use ReticulumPhp\Storage;
use ReticulumPhp\SwooleNode;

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

/** A path request's data, cut up as §6.4 lays it out. */
function parts(string $raw): array
{
    return [
        'destination' => bin2hex(substr($raw, 19, 16)),
        'transport_id' => bin2hex(substr($raw, 35, 16)),
        'tag' => bin2hex(substr($raw, 51, 16)),
        'mark' => bin2hex(substr($raw, 67, 2)),
        'stamp' => bin2hex(substr($raw, 69)),
    ];
}

/** Whether a request ends in a stamp worth the target over the destination, then the tag. */
function stamped(string $raw, string $targetHex): bool
{
    $p = parts($raw);

    return strlen($raw) === 19 + 64 && $p['mark'] === 'c100'
        && strcmp(hash('sha256', (string) hex2bin($p['destination'] . $p['tag'] . $p['stamp'])), $targetHex) <= 0;
}

echo "(1) against the vectors\n";
$vectors = json_decode((string) file_get_contents(dirname(__DIR__, 2) . '/js/vectors/stamp_vectors.json'), true, 512, JSON_THROW_ON_ERROR);
$vector = $vectors['path_request_stamp'];
$vectorRaw = (string) hex2bin($vector['raw']);
$target = '';
foreach ($vectors['stamp_targets']['examples'] as $example) {
    $target = $example['cost'] === 15.8 ? $example['target'] : $target;
}
check('the target is the vectors\' for 15.8', bin2hex(PathRequestStamp::TARGET) === $target, $target);
$cut = parts($vectorRaw);
check('this test cuts the vector\'s packet into the vector\'s parts, and takes its stamp',
    $cut['destination'] === $vector['destination_hash'] && $cut['transport_id'] === $vector['transport_id']
    && $cut['tag'] === $vector['tag'] && $cut['stamp'] === $vector['stamp'] && stamped($vectorRaw, $target));

$config = RegFixture::config([], $work . '/node.sqlite');
$config['http']['max_batch_packets'] = 128;
$config['http']['empty_poll_shortcut_seconds'] = 0; // no idle marks outside $work
$config['maintenance']['interface_stale_after_seconds'] = 3600;
$storage = new Storage($config);
$storage->migrateIfNeeded();
$db = RegFixture::db($storage);
[$browser, $token] = RegFixture::connect($storage, RegFixture::identity());
$browserId = $browser['interface_id'];
$storage->registerInterface('gateway', 1000000, 500, RegFixture::pollGatewayMetadata());

/** The Storage of a new HTTP request, with this long to search for stamps. */
$withTime = static function (int $nanoseconds) use ($config): Storage {
    $storage = new Storage($config);
    (new ReflectionProperty($storage, 'stampNanosecondsLeft'))->setValue($storage, $nanoseconds);

    return $storage;
};
$enough = 60_000_000_000; // a search that fails in 0.3 s by chance must not fail the test

/** Takes the packets queued for this reason out of the queue, oldest first. */
$take = static function (string $reason) use ($db): array {
    $rows = $db->prepare('SELECT packet_base64 FROM outbound_packets WHERE queue_reason = ? ORDER BY packet_id');
    $rows->execute([$reason]);
    $raws = array_map('base64_decode', $rows->fetchAll(PDO::FETCH_COLUMN));
    $db->prepare('DELETE FROM outbound_packets WHERE queue_reason = ?')->execute([$reason]);

    return $raws;
};

echo "\n(2) the node's own requests\n";
$wanted = bin2hex(random_bytes(16));
AnnounceFixture::ingest($withTime($enough), $browserId, AnnounceFixture::data($wanted));
$relay = $take('relay_path_request');
$withTime($enough)->handoffLxmfOutboxWire(base64_encode((string) hex2bin($wanted) . random_bytes(100)), true);
$lxmf = $take('lxmf_path_request');
$nodeId = (string) $db->query("SELECT state_value FROM transport_state WHERE state_key = 'identity_hash_hex'")->fetchColumn();
check('a packet to an unknown destination: one request, to the gateway', count($relay) === 1, count($relay) . ' queued');
check('an LXMF message that waits for a path: one request, to the browser and the gateway',
    count($lxmf) === 2 && $lxmf[0] === $lxmf[1], count($lxmf) . ' queued');
foreach (['relay_path_request' => $relay[0] ?? '', 'lxmf_path_request' => $lxmf[0] ?? ''] as $reason => $raw) {
    $p = parts($raw);
    check("$reason: 64 bytes of data behind the vector's header",
        strlen($raw) === 19 + 64 && substr($raw, 0, 19) === substr($vectorRaw, 0, 19), bin2hex($raw));
    check("$reason: the destination wanted, then the node's transport identity",
        $p['destination'] === $wanted && strlen($nodeId) === 32 && $p['transport_id'] === $nodeId, json_encode($p));
    check("$reason: c1 00 and a stamp worth 15.8 over the destination and the tag", stamped($raw, $target), json_encode($p));
}

AnnounceFixture::ingest($withTime($enough), $browserId, AnnounceFixture::data($wanted));
check('another packet to it within 20 s: no second request', $take('relay_path_request') === []);
$db->exec('UPDATE path_request_throttle SET last_requested_at = last_requested_at - 20');
AnnounceFixture::ingest($withTime($enough), $browserId, AnnounceFixture::data($wanted));
$later = $take('relay_path_request');
check('20 s later: one more, with a stamp', count($later) === 1 && stamped($later[0], $target));
$tags = array_map(static fn (string $raw): string => parts($raw)['tag'], [...$relay, $lxmf[0] ?? '', ...$later]);
check('each request has a tag of its own', count(array_unique($tags)) === 3, implode(' ', $tags));

echo "\n(3) no time left to search\n";
$wanted = bin2hex(random_bytes(16));
AnnounceFixture::ingest($withTime(0), $browserId, AnnounceFixture::data($wanted));
$short = $take('relay_path_request')[0] ?? '';
$p = parts($short);
check('the request goes out, and ends after its 16-byte tag',
    strlen($short) === 19 + 48 && substr($short, 0, 19) === substr($vectorRaw, 0, 19)
    && $p['destination'] === $wanted && $p['transport_id'] === $nodeId, bin2hex($short));

echo "\n(4) 0.3 s for each HTTP request, on the Swoole node\n";
check('the copy of respond() differs in one exit', $exits === 1, (string) $exits);
check('a new Storage has 0.3 s', (new ReflectionProperty(Storage::class, 'stampNanosecondsLeft'))->getValue(new Storage($config)) === 300_000_000);
$node = new SwooleNode($config, new LoadedCode($work . '/src'));
/** One exchange of this many packets, each to an unknown destination: the path requests it queued. */
$exchange = static function (int $packets) use ($node, $browserId, $token, $take): array {
    $raws = array_map(static fn (): string => base64_encode(AnnounceFixture::data(bin2hex(random_bytes(16)))), range(1, $packets));
    [$status, , $answer] = $node->answer(
        SwooleNode::serverVars(['request_method' => 'POST', 'request_uri' => '/v1/interfaces/exchange'], [], ''),
        json_encode(['interface_id' => $browserId, 'session_token' => $token, 'batch_id' => bin2hex(random_bytes(8)), 'packets' => $raws], JSON_THROW_ON_ERROR),
    );
    check("an exchange of $packets: 200", $status === 200, $status . ' ' . substr($answer, 0, 300));

    return $take('relay_path_request');
};
$raws = $exchange(128);
$lengths = array_map('strlen', $raws);
$with = count(array_filter($raws, static fn (string $raw): bool => stamped($raw, $target)));
check('128 packets to unknown destinations: 128 requests', count($raws) === 128, (string) count($raws));
check('they share the 0.3 s: the first ones have stamps until it runs out, and all after that have none',
    $with < 128 && $lengths === array_merge(array_fill(0, $with, 19 + 64), array_fill(0, 128 - $with, 19 + 48)),
    "$with with a stamp; lengths " . implode(' ', $lengths));
// On a slow computer one search may not finish in 0.3 s, so one stamp in 20
// HTTP requests will do. If the time ran on, none of them would have one.
$found = 0;
for ($n = 0; $n < 20 && $found === 0; $n++) {
    $found = count(array_filter($exchange(1), static fn (string $raw): bool => stamped($raw, $target)));
}
check('the next HTTP request has its own 0.3 s: a stamp again', $found === 1);

echo "\n(5) a browser's own request\n";
$forwarded = static function (string $raw) use ($config, $browserId, $take): array {
    AnnounceFixture::ingest(new Storage($config), $browserId, $raw);

    return $take('path_request_forward');
};
check('passed on with only the hop count changed', $forwarded($vectorRaw) === [AnnounceFixture::withHops($vectorRaw, 1)]);
check('the same tag with another stamp is the same request', $forwarded(substr($vectorRaw, 0, -1) . "\xff") === []);
$retagged = substr($vectorRaw, 0, 51) . random_bytes(16) . substr($vectorRaw, 67);
check('another tag is a new request', $forwarded($retagged) === [AnnounceFixture::withHops($retagged, 1)]);

echo "\n$pass passed, $fail failed\n";
exit($fail === 0 ? 0 : 1);
