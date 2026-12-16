<?php

declare(strict_types=1);

namespace ReticulumPhp;

use PDO;

// Reticulum-php is request-operated. These path and announce state helpers
// persist routing knowledge for later authenticated exchanges; they do not
// create a second background transport channel.

/**
 * The stamp of a path request (js/RETICULUM_BEHAVIOUR.md §13.4): 14 bytes
 * worth 15.8, which is what a node of RNS 1.6.2 requires. That means SHA-256
 * of the material followed by the stamp is at most TARGET (§13.1).
 */
final class PathRequestStamp
{
    /** The target of 15.8, as js/vectors/stamp_vectors.json has it. */
    public const TARGET = "\x00\x01\x25\xe8\x57\x11\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        . "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

    /** The 0.3 s one HTTP request gets for all its searches together. */
    public const SEARCH_NANOSECONDS = 300_000_000;

    /**
     * A stamp over $material, or null when hrtime(true) reaches $deadline
     * first. The clock is read once every 2048 tries.
     */
    public static function find(string $material, int $deadline): ?string
    {
        $random = random_bytes(6);
        for ($n = 0; $n % 2048 !== 0 || hrtime(true) < $deadline; $n++) {
            $stamp = $random . pack('J', $n);
            if (strcmp(hash('sha256', $material . $stamp, true), self::TARGET) <= 0) {
                return $stamp;
            }
        }

        return null;
    }
}

trait RequestPathStateTrait
{
    /** @var array<string,?string> per-request memo, cleared for a destination when its key is written */
    private array $knownDestinationKeyCache = [];
    /**
     * What this HTTP request has left of PathRequestStamp::SEARCH_NANOSECONDS.
     * A Storage lives for one request, so each starts with all of it.
     */
    private int $stampNanosecondsLeft = PathRequestStamp::SEARCH_NANOSECONDS;

    private function knownDestinationPublicKey(string $destinationHashHex): ?string
    {
        if (array_key_exists($destinationHashHex, $this->knownDestinationKeyCache)) {
            return $this->knownDestinationKeyCache[$destinationHashHex];
        }
        $stmt = $this->db->prepare(
            'SELECT public_key_hex FROM known_destinations WHERE destination_hash_hex = :destination_hash_hex'
        );
        $stmt->bindValue(':destination_hash_hex', $destinationHashHex, PDO::PARAM_STR);
        $row = $stmt->execute(); $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return $this->knownDestinationKeyCache[$destinationHashHex] = is_array($row) ? (string) $row['public_key_hex'] : null;
    }

    private function rememberKnownDestination(string $destinationHashHex, string $packetHashHex, array $announce): void
    {
        unset($this->knownDestinationKeyCache[$destinationHashHex]);
        $sql = 'INSERT INTO known_destinations (
                destination_hash_hex,
                packet_hash_hex,
                public_key_hex,
                identity_hash_hex,
                app_data_base64,
                ratchet_hex,
                updated_at
            ) VALUES (
                :destination_hash_hex,
                :packet_hash_hex,
                :public_key_hex,
                :identity_hash_hex,
                :app_data_base64,
                :ratchet_hex,
                :updated_at
            )
            ON CONFLICT(destination_hash_hex) DO UPDATE SET
                packet_hash_hex = excluded.packet_hash_hex,
                public_key_hex = excluded.public_key_hex,
                identity_hash_hex = excluded.identity_hash_hex,
                app_data_base64 = excluded.app_data_base64,
                ratchet_hex = excluded.ratchet_hex,
                updated_at = excluded.updated_at';
        $sql = Database::upsertSql($sql, $this->backend);
        $stmt = $this->db->prepare($sql);
        $stmt->bindValue(':destination_hash_hex', $destinationHashHex, PDO::PARAM_STR);
        $stmt->bindValue(':packet_hash_hex', $packetHashHex, PDO::PARAM_STR);
        $stmt->bindValue(':public_key_hex', (string) $announce['public_key_hex'], PDO::PARAM_STR);
        $stmt->bindValue(':identity_hash_hex', (string) $announce['identity_hash_hex'], PDO::PARAM_STR);
        $stmt->bindValue(':app_data_base64', $announce['app_data_base64'], $announce['app_data_base64'] === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
        $stmt->bindValue(':ratchet_hex', $announce['ratchet_hex'], $announce['ratchet_hex'] === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
        $stmt->bindValue(':updated_at', time(), PDO::PARAM_INT);
        $stmt->execute();
    }

    private function pathEntry(string $destinationHashHex): ?array
    {
        $normalized = strtolower($destinationHashHex);
        $stmt = $this->db->prepare('SELECT * FROM path_entries WHERE destination_hash_hex = :destination_hash_hex');
        $stmt->bindValue(':destination_hash_hex', $normalized, PDO::PARAM_STR);
        $stmt->execute(); $row = $stmt->fetch(PDO::FETCH_ASSOC);

        return is_array($row) ? $row : null;
    }

    private function usablePathEntry(string $destinationHashHex): ?array
    {
        $path = $this->pathEntry($destinationHashHex);
        if ($path === null) {
            return null;
        }

        if ((int) ($path['expires_at'] ?? 0) < time()) {
            return null;
        }

        $interfaceId = (string) ($path['interface_id'] ?? '');
        if ($interfaceId === '' || !$this->isInterfaceActive($interfaceId)) {
            return null;
        }

        return $path;
    }

    /**
     * Whether the next node on a path may have dropped it, as Reticulum 1.6
     * does when nothing was sent along it. A packet still goes out along the
     * path, but this node asks the network before it names it to a browser,
     * leaves it out of what a new interface is given (seedDestinations()),
     * and takes any route that it hears of instead. Paths to this node's own
     * browsers have no such node on them.
     */
    private function nextNodeMayHaveDroppedPath(array $path): bool
    {
        if (time() - (int) ($path['updated_at'] ?? 0) < TransportConstants::UNUSED_PATH_LINGER) {
            return false;
        }

        return !$this->isBrowserInterface((string) ($path['interface_id'] ?? ''));
    }

    private function deletePathEntry(string $destinationHashHex): void
    {
        $stmt = $this->db->prepare('DELETE FROM path_entries WHERE destination_hash_hex = :destination_hash_hex');
        $stmt->bindValue(':destination_hash_hex', $destinationHashHex, PDO::PARAM_STR);
        Database::executeWithRetry($stmt, 'deletePathEntries');
    }

    /**
     * The key a path request's tag is remembered under: Python's unique_tag,
     * the destination hash then the tag (Transport.py path_request_handler),
     * hashed to 16 bytes so it fits path_request_tags.tag_key_hex
     * (VARCHAR(32)). Until 2026-10-16 the key was those bytes in hex, 64
     * characters: MySQL's INSERT IGNORE cut it to 32, the destination hash
     * alone, so after one browser's path request every other request for
     * that destination, with any tag, was ignored as a duplicate for
     * path_request_tag_ttl_seconds (24 h). SQLite keeps the whole string.
     */
    private static function pathRequestTagKey(string $destinationHashHex, string $tagBytes): string
    {
        return bin2hex(substr(hash('sha256', hex2bin($destinationHashHex) . $tagBytes, true), 0, 16));
    }

    private function rememberPathRequestTag(string $tagKeyHex): bool
    {
        $stmt = $this->db->prepare(Database::insertOrSql($this->backend,
            'INSERT OR IGNORE INTO path_request_tags (tag_key_hex, created_at)
             VALUES (:tag_key_hex, :created_at)'
        ));
        $stmt->bindValue(':tag_key_hex', $tagKeyHex, PDO::PARAM_STR);
        $stmt->bindValue(':created_at', time(), PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->rowCount() > 0;
    }

    /**
     * Per-destination rate limit for path requests, returning true if the
     * caller may emit one now.
     *
     * The Python daemon holds this state in memory: Transport.path_requests
     * throttles automated requests to one per PATH_REQUEST_MI (Transport.py:81,
     * :490), and Transport.discovery_path_requests suppresses a repeat search
     * for a destination that already has one pending, for PATH_REQUEST_TIMEOUT
     * (Transport.py:2915-2918). This node is request-operated and keeps no
     * process memory between requests, so the same state lives in a table.
     *
     * Without it, tag deduplication is the only guard, and every retry carries
     * a fresh random tag (Transport.py:2669), so a destination with no path is
     * re-flooded to every local client on every single retry.
     */
    private function claimPathRequestSlot(string $throttleKey, int $minIntervalSeconds): bool
    {
        $now = time();

        $update = $this->db->prepare(
            'UPDATE path_request_throttle
                SET last_requested_at = :now
              WHERE throttle_key = :throttle_key
                AND last_requested_at <= :cutoff'
        );
        $update->bindValue(':now', $now, PDO::PARAM_INT);
        $update->bindValue(':throttle_key', $throttleKey, PDO::PARAM_STR);
        $update->bindValue(':cutoff', $now - $minIntervalSeconds, PDO::PARAM_INT);
        Database::executeWithRetry($update, 'updatePathRequestThrottle');

        if ($update->rowCount() > 0) {
            return true;
        }

        $insert = $this->db->prepare(Database::insertOrSql($this->backend,
            'INSERT OR IGNORE INTO path_request_throttle (throttle_key, last_requested_at)
             VALUES (:throttle_key, :now)'
        ));
        $insert->bindValue(':throttle_key', $throttleKey, PDO::PARAM_STR);
        $insert->bindValue(':now', $now, PDO::PARAM_INT);
        $insert->execute();

        return $insert->rowCount() > 0;
    }

    private function pathRequestControlHashHex(): string
    {
        $expanded = TransportConstants::APP_NAME
            . '.' . TransportConstants::PATH_REQUEST_ASPECT_1
            . '.' . TransportConstants::PATH_REQUEST_ASPECT_2;
        $nameHash = substr(hash('sha256', $expanded, true), 0, 10);

        return bin2hex(substr(hash('sha256', $nameHash, true), 0, 16));
    }

    /**
     * A path request the node makes itself (js/RETICULUM_BEHAVIOUR.md §6.4).
     * Its data is the hash of the destination wanted, the node's transport
     * id, a random tag, c1 00 and a stamp. When this HTTP request's time for
     * stamps runs out first, the packet ends after the tag: nodes of RNS 1.5
     * and older take that, nodes of 1.6.2 drop it, and a later packet for the
     * same destination asks again.
     */
    private function buildPathRequestPacket(string $destinationHashHex): string
    {
        $destinationHash = hex2bin($destinationHashHex);
        if (!is_string($destinationHash) || strlen($destinationHash) !== 16) {
            throw new \RuntimeException('path request destination hash must be 16 bytes');
        }

        $transportIdentity = hex2bin($this->transportIdentityHashHex());
        if (!is_string($transportIdentity) || strlen($transportIdentity) !== 16) {
            throw new \RuntimeException('Transport identity hash must be 16 bytes');
        }

        $tag = random_bytes(16);
        $startedAt = hrtime(true);
        $stamp = PathRequestStamp::find($destinationHash . $tag, $startedAt + $this->stampNanosecondsLeft);
        $this->stampNanosecondsLeft -= hrtime(true) - $startedAt;

        return chr(0x08) . chr(0x00) . hex2bin($this->pathRequestControlHashHex()) . chr(0x00)
            . $destinationHash . $transportIdentity . $tag
            . ($stamp === null ? '' : "\xc1\x00" . $stamp);
    }

    private function announceRawByPacketHash(string $packetHashHex): ?string
    {
        $record = $this->cachedAnnounceRecordByPacketHash($packetHashHex);
        if ($record === null) {
            return null;
        }

        $raw = base64_decode((string) $record['raw_base64'], true);
        return is_string($raw) ? $raw : null;
    }

    /**
     * Which stored copy of an announce stands for it, as ORDER BY keys, best
     * first: $copy is the inbound_packets alias, $path the path_entries row
     * LEFT JOINed on packet_hash_hex (NULL when no path keeps that announce).
     *
     * Copies of one emission that arrive over several routes, or as a
     * transport's retry, share packet_hash_hex: the hash leaves out the hop
     * count and the transport id. RNS keeps one packet per hash (its cache
     * file is named by it); this node stores a row per copy. Three readers
     * pick one of them: the path request answer (processAcceptedPathRequest,
     * through announceRawByPacketHash), the cache request replay
     * (replayCachedAnnouncePacket) and new-interface seeding
     * (seedInterfaceWithCachedAnnounces). Past the inbound TTL maintenance
     * keeps one copy per hash a path points at and deletes the rest
     * (deleteRedundantAnnounceCopies). All four rank with these keys, so the
     * copy maintenance keeps is the copy the readers would have used, and a
     * younger copy they prefer is one maintenance does not touch:
     *   1. a copy the readers can use: parsed, an announce, and not one the
     *      browser-row rule refused (archive/REGISTRATION-STAGE1.md §9), which no
     *      reader serves; so maintenance never keeps a refused copy in place
     *      of an accepted copy of the same announce;
     *   2. the path's copy: the hop count the path holds (inbound_packets.hops
     *      and path_entries.hops both count this node's inbound increment);
     *   3. received on the path's interface: the same emission can arrive at
     *      the same hop count over a second bridge, and the cache request
     *      replays a copy from the interface it came in on;
     *   4. the newest.
     * With no path every copy ties on 2 and 3 and the newest wins, which is
     * all the readers looked at until 2026-10-10.
     */
    private function announceCopyOrderSql(string $copy, string $path): string
    {
        return "CASE WHEN {$copy}.status = 'parsed' AND {$copy}.packet_type = 1"
            . " AND ({$copy}.announce_status IS NULL OR {$copy}.announce_status <> 'refused') THEN 0 ELSE 1 END, "
            . "CASE WHEN {$copy}.hops = {$path}.hops THEN 0 ELSE 1 END, "
            . "CASE WHEN {$copy}.interface_id = {$path}.interface_id THEN 0 ELSE 1 END, "
            . "{$copy}.packet_record_id DESC";
    }

    /**
     * The copy announceRawByPacketHash() answers a path request with. One
     * packet hash: idx_inbound_packets_hash finds its few copies and
     * idx_path_entries_packet_hash its path, if any.
     *
     * Any stored copy answers, also one whose interface row is gone: the
     * answer is that announce rebuilt as a PATH_RESPONSE at the path's hop
     * count, queued for the row that asked (buildPathResponsePacket()).
     * Nothing reads the row the copy came in on or runs the copy through
     * processAcceptedAnnounce(), and no path or known_destinations row
     * changes. A cache request replays its copy through that row, so it
     * reads cacheRequestCopySql(), which also needs the row.
     */
    private function cachedAnnounceByPacketHashSql(): string
    {
        return 'SELECT ip.interface_id AS received_interface_id, ip.raw_base64
             FROM inbound_packets ip
             LEFT JOIN path_entries pe ON pe.packet_hash_hex = ip.packet_hash_hex
             WHERE ip.packet_hash_hex = :packet_hash_hex
               AND ip.status = :status
               AND ip.packet_type = :packet_type
               AND (ip.announce_status IS NULL OR ip.announce_status <> :refused)
             ORDER BY ' . $this->announceCopyOrderSql('ip', 'pe') . '
             LIMIT 1';
    }

    private function cachedAnnounceRecordByPacketHash(string $packetHashHex): ?array
    {
        $stmt = $this->db->prepare($this->cachedAnnounceByPacketHashSql());
        $stmt->bindValue(':packet_hash_hex', $packetHashHex, PDO::PARAM_STR);
        $stmt->bindValue(':status', 'parsed', PDO::PARAM_STR);
        $stmt->bindValue(':packet_type', 1, PDO::PARAM_INT);
        // An announce the browser-row rule refused (archive/REGISTRATION-STAGE1.md
        // §9) is kept in inbound_packets as a diagnostic, like every packet,
        // but it is never the announce cache: no path response or cache
        // request serves it.
        $stmt->bindValue(':refused', 'refused', PDO::PARAM_STR);
        $row = $stmt->execute(); $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? $row : null;
    }

    /**
     * The copy a cache request replays: the one cachedAnnounceByPacketHashSql()
     * would pick, among the copies whose interface row is still there.
     *
     * The replay runs the copy through processAcceptedAnnounce() as if it had
     * just come in on that row (replayCachedAnnouncePacket()), so it can set a
     * path through the row, update known_destinations and relay to every other
     * row. A row removed with its inbound history kept
     * (archive/REGISTRATION-STAGE1.md §4.5's legacy rows claiming an identity that
     * signs) leaves its copies behind; a cache request answers them as not
     * cached. Maintenance does not look at the row, and can keep such a copy
     * as an announce's only one (when a link proof has set the path's hop
     * count to that copy's); a path request still answers with it.
     *
     * A row that goes after this read, before the replay reads it, is §9's:
     * announceGuardRefusal() refuses an announce whose row is gone.
     */
    private function cacheRequestCopySql(): string
    {
        return 'SELECT ip.interface_id AS received_interface_id, ip.raw_base64
             FROM inbound_packets ip
             JOIN interfaces i ON i.interface_id = ip.interface_id
             LEFT JOIN path_entries pe ON pe.packet_hash_hex = ip.packet_hash_hex
             WHERE ip.packet_hash_hex = :packet_hash_hex
               AND ip.status = :status
               AND ip.packet_type = :packet_type
               AND (ip.announce_status IS NULL OR ip.announce_status <> :refused)
             ORDER BY ' . $this->announceCopyOrderSql('ip', 'pe') . '
             LIMIT 1';
    }

    private function cacheRequestCopy(string $packetHashHex): ?array
    {
        $stmt = $this->db->prepare($this->cacheRequestCopySql());
        $stmt->bindValue(':packet_hash_hex', $packetHashHex, PDO::PARAM_STR);
        $stmt->bindValue(':status', 'parsed', PDO::PARAM_STR);
        $stmt->bindValue(':packet_type', 1, PDO::PARAM_INT);
        $stmt->bindValue(':refused', 'refused', PDO::PARAM_STR);
        $stmt->execute();
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        return is_array($row) ? $row : null;
    }

    private function buildPathResponsePacket(string $announceRaw, string $destinationHashHex, int $hops): string
    {
        $announce = PacketParser::parseRaw($announceRaw);
        $announcePayload = base64_decode((string) $announce['payload_base64'], true);
        if (!is_string($announcePayload)) {
            throw new RuntimeException('Cached announce payload is invalid');
        }

        $originalFlags = ord($announceRaw[0]);
        $newFlags = ($originalFlags & 0x20) | 0x40 | 0x10 | ($originalFlags & 0x0F);
        $transportIdentity = hex2bin($this->transportIdentityHashHex());
        $destinationHash = hex2bin($destinationHashHex);
        if (!is_string($transportIdentity) || strlen($transportIdentity) !== 16) {
            throw new RuntimeException('Transport identity hash is invalid');
        }

        if (!is_string($destinationHash) || strlen($destinationHash) !== 16) {
            throw new RuntimeException('Destination hash is invalid for PATH_RESPONSE');
        }

        $boundedHops = max(0, min(255, $hops));
        return chr($newFlags)
            . chr($boundedHops)
            . $transportIdentity
            . $destinationHash
            . chr(0x0B)
            . $announcePayload;
    }

    private function pathExpirySeconds(string $interfaceId): int
    {
        $metadata = $this->interfaceMetadata($interfaceId);
        $mode = $metadata['mode'] ?? $metadata['interface_mode'] ?? null;
        if ($mode === 'access_point') {
            return (int) ($this->config['transport']['path_expiry_access_point_seconds'] ?? 86400);
        }

        if ($mode === 'roaming') {
            return (int) ($this->config['transport']['path_expiry_roaming_seconds'] ?? 21600);
        }

        return (int) ($this->config['transport']['path_expiry_default_seconds'] ?? 604800);
    }

    private function randomBlobTimebase(array $randomBlobs): int
    {
        // Ignore emission times beyond a small clock-skew allowance: a single
        // announce carrying a far-future timestamp would otherwise raise the
        // baseline permanently and make every subsequent announce for this
        // destination look stale.
        $ceiling = time() + 86_400;
        $max = 0;
        foreach ($randomBlobs as $blobHex) {
            if (!is_string($blobHex)) {
                continue;
            }

            $blob = hex2bin($blobHex);
            if (!is_string($blob) || strlen($blob) !== 10) {
                continue;
            }

            $emitted = unpack('J', "\x00\x00\x00" . substr($blob, 5, 5))[1];
            if ($emitted > $ceiling) {
                continue;
            }

            $max = max($max, $emitted);
        }

        return $max;
    }
}