<?php

declare(strict_types=1);

namespace ReticulumPhp;

use PDO;

// Reticulum-php is request-operated. These announce and control-plane helpers
// validate state and queue responses for the next authenticated exchange;
// they do not create a separate always-on transport path.

trait RequestControlPlaneTrait
{
    private function processAcceptedAnnounce(string $interfaceId, array $packet): array
    {
        try {
            $knownPublicKeyHex = $this->knownDestinationPublicKey((string) $packet['destination_hash_hex']);
            $announce = AnnounceValidator::validate($packet, $knownPublicKeyHex);

            // archive/REGISTRATION-STAGE1.md §9: the browser-row announce rule runs
            // here, before anything is remembered, bound, routed, cached or
            // relayed. rememberKnownDestination() below overwrites the stored
            // ratchet, app_data and packet hash, so a dropped announce must
            // not reach it: its log line is its only trace. 'refused' is
            // neither 'validated' nor 'path_updated', so nothing relays it,
            // and the announce cache never serves it.
            $refusal = $this->announceGuardRefusal($interfaceId, $packet, $announce);
            if ($refusal !== null) {
                return ['refused', $refusal];
            }

            $this->rememberKnownDestination(
                (string) $packet['destination_hash_hex'],
                (string) $packet['packet_hash_hex'],
                $announce,
            );

            // Register as a local destination if the announce arrived on a non-relay interface
            // (e.g. the browser's HTTP exchange interface, not a backbone-facing transport)
            $this->registerLocalDestinationIfOwnInterface((string) $packet['destination_hash_hex'], $interfaceId);

            return $this->upsertPathFromAnnounce($interfaceId, $packet, $announce);
        } catch (\Throwable $error) {
            return ['invalid', $error->getMessage()];
        }
    }

    private function isPathRequestPacket(array $packet): bool
    {
        return (int) ($packet['packet_type'] ?? -1) === 0
            && (int) ($packet['destination_type'] ?? -1) === 2
            && (string) ($packet['destination_hash_hex'] ?? '') === $this->pathRequestControlHashHex();
    }

    /**
     * Return online local-client (rns-js) interface IDs excluding the given
     * source.  Used by the gateway procedure to forward transit path
     * requests to local clients only (Transport.py line 2930-2935).
     *
     * @return list<string>
     */
    private function onlineLocalClientInterfaceIds(string $excludeInterfaceId): array
    {
        $stmt = $this->db->prepare(
            "SELECT interface_id, metadata_json FROM interfaces
             WHERE status = 'online'
               AND interface_id != :exclude_id"
        );
        $stmt->bindValue(':exclude_id', $excludeInterfaceId, PDO::PARAM_STR);
        $stmt->execute();

        $ids = [];
        while (($row = $stmt->fetch(PDO::FETCH_ASSOC)) !== false) {
            $metadata = self::decodeJson((string) ($row['metadata_json'] ?? ''));
            if (((string) ($metadata['client'] ?? '')) === 'rns-js') {
                $ids[] = (string) $row['interface_id'];
            }
        }

        return $ids;
    }

    private function isBrowserInterface(string $interfaceId): bool
    {
        return ((string) ($this->interfaceMetadata($interfaceId)['client'] ?? '')) === 'rns-js';
    }

    private function processAcceptedPathRequest(string $interfaceId, string $rawBase64, array $packet): array
    {
        $payload = base64_decode((string) ($packet['payload_base64'] ?? ''), true);
        if (!is_string($payload) || strlen($payload) < 17) {
            return ['ignored', 'path_request_payload_too_short', 0];
        }

        $destinationHashHex = bin2hex(substr($payload, 0, 16));
        $requestorTransportHex = null;
        $tagBytes = null;

        if (strlen($payload) > 32) {
            $requestorTransportHex = bin2hex(substr($payload, 16, 16));
            $tagBytes = substr($payload, 32);
        } elseif (strlen($payload) > 16) {
            $tagBytes = substr($payload, 16);
        }

        if (!is_string($tagBytes) || $tagBytes === '') {
            return ['ignored', 'path_request_without_tag', 0];
        }

        if (strlen($tagBytes) > 16) {
            $tagBytes = substr($tagBytes, 0, 16);
        }

        if (!$this->rememberPathRequestTag(self::pathRequestTagKey($destinationHashHex, $tagBytes))) {
            return ['ignored', 'duplicate_path_request_tag', 0];
        }

        $path = $this->usablePathEntry($destinationHashHex);
        if ($path !== null) {
            $announceRaw = $this->announceRawByPacketHash((string) $path['packet_hash_hex']);
            if ($announceRaw === null) {
                // Known path, but the announce it cached has been purged, so
                // there is nothing to answer with. Treat it as no path at all
                // and let the discovery branches below ask the network, rather
                // than silently answering nothing until the entry expires.
                $path = null;
            }
        }

        $isLocalClient = $this->isBrowserInterface($interfaceId);
        if ($path !== null && $isLocalClient && $this->nextNodeMayHaveDroppedPath($path)) {
            $path = null;
        }

        if ($path === null) {
            // Python Transport.path_request() gateway procedure
            // (Transport.py lines 2910-2940):
            //
            //   1. From local client (rns-js): forward to ALL other
            //      interfaces: the gateway advertises the request to
            //      the wider network on behalf of its client.
            //
            //   2. From transit (PHP peer / backbone bridge): forward
            //      to LOCAL CLIENTS ONLY: ask local clients if they
            //      know the destination. Do NOT forward back to transit
            //      interfaces, as that creates amplification loops.
            //
            //   3. From transit with no local clients: ignore.
            if ($isLocalClient) {
                // Case 1: local client → forward to all interfaces
                $queued = $this->forwardPathRequestPacket($interfaceId, $rawBase64, $packet);
                if ($queued > 0) {
                    return ['forwarded', 'unknown_destination_forwarded', $queued];
                }

                return ['ignored', 'unknown_destination_path', 0];
            }

            // Case 2: transit → forward to local clients only
            //
            // Python reaches its equivalent branch only after the
            // should_search_for_unknown gate (Transport.py:2913-2918), which
            // refuses to start a second search while one is already pending for
            // the destination. Without that gate every retry (each carrying a
            // fresh random tag, so tag dedup never fires) re-floods every
            // local client.
            if (!$this->claimPathRequestSlot('discovery:' . $destinationHashHex, TransportConstants::PATH_REQUEST_TIMEOUT)) {
                return ['ignored', 'path_request_already_pending', 0];
            }

            $localClientIds = $this->onlineLocalClientInterfaceIds($interfaceId);
            if ($localClientIds !== []) {
                $relayPacketBase64 = $this->relayPacketBase64($rawBase64, $packet);
                $queued = 0;
                foreach ($localClientIds as $localIfaceId) {
                    $this->queueOutboundPacket($localIfaceId, $relayPacketBase64, 'path_request_forward', $interfaceId);
                    $queued++;
                }

                return ['forwarded', 'forwarded_to_local_clients', $queued];
            }

            // Case 3: transit with no local clients → ignore
            return ['ignored', 'unknown_destination_transit', 0];
        }

        $nextHopHex = (string) $path['next_hop_hex'];
        if ($requestorTransportHex !== null && hash_equals($requestorTransportHex, $nextHopHex)) {
            return ['ignored', 'requestor_is_next_hop', 0];
        }

        $responseRaw = $this->buildPathResponsePacket(
            $announceRaw,
            (string) $destinationHashHex,
            (int) $path['hops']
        );
        $this->queueOutboundPacket($interfaceId, base64_encode($responseRaw), 'path_response', $interfaceId);

        return ['response_queued', 'known_path_response', 1];
    }

    private function isCacheRequestPacket(array $packet): bool
    {
        return (int) ($packet['packet_type'] ?? -1) === 0
            && (int) ($packet['context'] ?? -1) === 0x08;
    }

    private function processAcceptedCacheRequest(string $rawBase64, array $packet): array
    {
        $payload = base64_decode((string) ($packet['payload_base64'] ?? ''), true);
        if (!is_string($payload) || strlen($payload) !== 32) {
            return ['ignored', 'cache_request_hash_length_invalid', 0, false];
        }

        $cachedAnnounce = $this->cacheRequestCopy(bin2hex($payload));
        if ($cachedAnnounce === null) {
            return ['miss', 'cached_announce_not_found', 0, false];
        }

        $queued = $this->replayCachedAnnouncePacket(
            (string) $cachedAnnounce['received_interface_id'],
            (string) $cachedAnnounce['raw_base64']
        );

        if ($queued === 0) {
            return ['miss', 'cached_announce_not_relayed', 0, false];
        }

        return ['replayed', 'cached_announce_replayed', $queued, true];
    }

    private function shouldRelayAcceptedPacket(array $packet): bool
    {
        // Announces: relay when the path was updated OR when it's time
        // for a periodic refresh. The Python reference re-relays announces
        // periodically to keep downstream path tables alive. Without this,
        // paths on downstream nodes (NAS, Meshchat) expire and destinations
        // become unreachable.
        if ((int) ($packet['packet_type'] ?? -1) === 1) {
            $status = (string) ($packet['announce_status'] ?? '');
            if ($status === 'path_updated') {
                return true;
            }
            if ($status === 'validated') {
                // Past the hop limit is never relayed, refresh or not: RNS
                // 1.5.2 does not even consider such an announce
                // (Transport.py:2211, hops < PATHFINDER_M+1). A private
                // staging run relayed a looped copy at hops 129 as a refresh.
                if ((string) ($packet['announce_reason'] ?? '') === 'announce_hops_exceeded') {
                    return false;
                }
                return $this->shouldRefreshAnnounceRelay($packet);
            }
            return false;
        }

        // Path requests are handled separately.
        if ($this->isPathRequestPacket($packet)) {
            return false;
        }

        // Data and link packets: relay if a usable path exists.
        // Proofs (type 3) are routed by reverse path, not generic relay.
        if ((int) ($packet['packet_type'] ?? -1) === 3) {
            return false;
        }

        return true;
    }

    private function shouldRefreshAnnounceRelay(array $packet): bool
    {
        // Re-relay validated announces no more than once every 5 minutes
        // per destination. This keeps downstream path tables alive without
        // flooding the network.
        $path = $this->pathEntry((string) ($packet['destination_hash_hex'] ?? ''));
        if ($path === null) {
            return false;
        }

        // The refresh re-sends THIS copy (relayPacketBase64 rebuilds it from
        // the copy's own payload and hop count), not the announce the path
        // keeps. So only the copy the path keeps may refresh: the same
        // emission (packet hash, which leaves out hops and transport id) at
        // no more hops. A copy the node chose not to use ('announce_ignored':
        // an older emission, or the same one looped back longer) would spread
        // a worse announce; a private staging run refreshed looped copies at
        // hops 69-128 to browsers. RNS 1.5.2 retransmits only an announce
        // it adds to its path table (Transport.py:2298, 2351-2373).
        if (!hash_equals((string) ($path['packet_hash_hex'] ?? ''), (string) ($packet['packet_hash_hex'] ?? ''))
            || $this->transportObservedHops($packet) > (int) ($path['hops'] ?? 0)
        ) {
            return false;
        }

        $updatedAt = (int) ($path['updated_at'] ?? 0);
        $now = time();
        $refreshInterval = (int) ($this->config['transport']['announce_refresh_seconds'] ?? 300);

        return ($now - $updatedAt) >= $refreshInterval;
    }

    private function touchPathEntryTimestamp(string $destinationHashHex): void
    {
        $now = time();
        $stmt = $this->db->prepare(
            'UPDATE path_entries SET updated_at = :now WHERE destination_hash_hex = :dest'
        );
        $stmt->bindValue(':now', $now, PDO::PARAM_INT);
        $stmt->bindValue(':dest', $destinationHashHex, PDO::PARAM_STR);
        $stmt->execute();
    }

    private function registerLocalDestinationIfOwnInterface(string $destinationHashHex, string $interfaceId): void
    {
        // PHP peer interfaces are transit pipes, not local endpoints.
        // Their announces represent destinations on the remote node.
        if ($this->isPhpPeerInterface($interfaceId)) {
            return;
        }

        // Only rns-js browser/client endpoints can register local destinations.
        // Bridge/post-interface tunnels (client=rns-post-interface or
        // client=reticulum-php) carry foreign announces that must NOT
        // overwrite real endpoint registrations.
        $metadata = $this->interfaceMetadata($interfaceId);
        $client = (string) ($metadata['client'] ?? '');
        if ($client !== 'rns-js') {
            // This is a bridge/tunnel: do NOT register its announces as local.
            return;
        }

        $mode = self::metadataMode($metadata); // default MODE_FULL

        // RNS mode constants: MODE_ACCESS_POINT=3, MODE_BOUNDARY=5, MODE_GATEWAY=6
        if ($mode === 3 || $mode === 5 || $mode === 6) {
            return; // Transit interface: announces represent remote peers, not local
        }

        // Endpoint registrations from actual browsers/clients take priority.
        // If the existing registration is also an endpoint, allow the new
        // endpoint to overwrite (browser re-registered on new interface).
        $existing = $this->localDestinationRaw($destinationHashHex);
        if ($existing !== null) {
            $existingIface = (string) ($existing['interface_id'] ?? '');
            if ($existingIface === $interfaceId) {
                // Same interface re-announcing: update timestamp below.
            } else {
                $existingIsTransit = $this->isPhpPeerInterface($existingIface)
                    || in_array((int) ($this->interfaceMode($existingIface)), [3, 5, 6], true);
                $newIsTransit = $this->isPhpPeerInterface($interfaceId)
                    || in_array($mode, [3, 5, 6], true);
                if (!$existingIsTransit && $newIsTransit) {
                    // Existing is a real endpoint, new is transit: keep existing.
                    return;
                }
                // Otherwise: endpoint→endpoint (re-registration), transit→endpoint,
                // or transit→transit: allow the update.
                $del = $this->db->prepare('DELETE FROM local_destinations WHERE destination_hash_hex = :dest');
                $del->bindValue(':dest', $destinationHashHex, PDO::PARAM_STR);
                $del->execute();
            }
        }

        $stmt = $this->db->prepare(Database::insertOrSql($this->backend,
            'INSERT OR IGNORE INTO local_destinations (destination_hash_hex, interface_id, registered_at)
             VALUES (:dest, :iface, :ts)'
        ));
        $stmt->bindValue(':dest', $destinationHashHex, PDO::PARAM_STR);
        $stmt->bindValue(':iface', $interfaceId, PDO::PARAM_STR);
        $stmt->bindValue(':ts', time(), PDO::PARAM_INT);
        $stmt->execute();
    }

    /**
     * A destination registered as local on one interface that announces again
     * through a different interface has moved (RNS: the newer announce wins,
     * Transport.py:2229-2252). Drop the local row so delivery follows the path
     * table instead of a browser that is no longer here.
     *
     * The announce must be genuinely new: an echo of the browser's own announce
     * comes back through the backbone with the SAME random hash (blobSeen), and
     * rfed's replay of a pre-signed distro announce likewise; neither moves the
     * destination. On 2026-09-22 a browser that had been on retichat.com and
     * re-attached to selectiv stayed registered as local on retichat.com for the
     * whole interface_stale_after_seconds window (300 s there), and a message
     * for it was queued as local_delivery to the dead interface instead of
     * being relayed over the peer link.
     */
    private function evictLocalDestinationIfMoved(
        string $destinationHashHex,
        string $announcingInterfaceId,
        bool $blobSeen,
        int $announceEmitted,
        int $currentAnnounceEmitted
    ): void {
        if ($blobSeen || $announceEmitted < $currentAnnounceEmitted) {
            return;
        }
        $existing = $this->localDestinationRaw($destinationHashHex);
        if ($existing === null) {
            return;
        }
        $existingIface = (string) ($existing['interface_id'] ?? '');
        if ($existingIface === '' || $existingIface === $announcingInterfaceId) {
            return;
        }
        $del = $this->db->prepare('DELETE FROM local_destinations WHERE destination_hash_hex = :dest AND interface_id = :iface');
        $del->bindValue(':dest', $destinationHashHex, PDO::PARAM_STR);
        $del->bindValue(':iface', $existingIface, PDO::PARAM_STR);
        $del->execute();
        // Until 2026-10-05 this line sat behind method_exists($this, 'log').
        // This trait runs as Storage, which has no log() (HttpApi has), so it
        // was never written. It goes where every line Storage writes goes.
        error_log(sprintf(
            '[local_destinations] %s moved: newer announce via %s evicts local registration on %s',
            substr($destinationHashHex, 0, 12), substr($announcingInterfaceId, 0, 8), substr($existingIface, 0, 8)
        ));
    }

    private function localDestinationRaw(string $destinationHashHex): ?array
    {
        $stmt = $this->db->prepare(
            'SELECT interface_id, registered_at FROM local_destinations WHERE destination_hash_hex = :dest LIMIT 1'
        );
        $stmt->bindValue(':dest', $destinationHashHex, PDO::PARAM_STR);
        $row = $stmt->execute(); $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? $row : null;
    }

    private function localDestinationInterface(string $destinationHashHex): ?string
    {
        // A local destination is only deliverable while the interface it was
        // registered on is still reachable. Stale rows outlive the browser
        // that registered them, and local delivery is decided before the path
        // table is consulted, so an unfiltered lookup black-holes traffic for
        // a destination that has since moved to another node.
        $stmt = $this->db->prepare(
            "SELECT ld.interface_id
               FROM local_destinations ld
               INNER JOIN interfaces i ON i.interface_id = ld.interface_id
              WHERE ld.destination_hash_hex = :dest
                AND (i.status = 'online'
                     OR (i.peer_url IS NOT NULL AND i.peer_interface_id IS NOT NULL))
              ORDER BY ld.registered_at DESC
              LIMIT 1"
        );
        $stmt->bindValue(':dest', $destinationHashHex, PDO::PARAM_STR);
        $stmt->execute();
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        if (!is_array($row)) {
            return null;
        }

        $ifaceId = (string) ($row['interface_id'] ?? '');

        return $ifaceId === '' ? null : $ifaceId;
    }

    private function relayTargetsForAcceptedPacket(string $sourceInterfaceId, array $packet): array
    {
        // Standard RNS: relay announces to all other interfaces.
        if ((int) ($packet['packet_type'] ?? -1) === 1) {
            return $this->allOtherInterfaceIds($sourceInterfaceId);
        }

        // Non-announce: follow the path table to the next-hop interface.
        $destHashHex = (string) ($packet['destination_hash_hex'] ?? '');
        $path = $this->usablePathEntry($destHashHex);
        if ($path !== null) {
            $targetInterfaceId = (string) ($path['interface_id'] ?? '');
            if ($targetInterfaceId !== '' && $targetInterfaceId !== $sourceInterfaceId) {
                return [$targetInterfaceId];
            }
        }

        // No path, no target. Link-addressed packets never get here: they
        // are routed by the validated link table entry alone
        // (relayAcceptedInboundPacket -> relayLinkTransportPacket), never by
        // a local_destinations row, which is what upstream does
        // (RNS 1.5.2 Transport.py:2121-2166). Packets for a local
        // destination were already delivered by deliverLocallyIfKnown().
        return [];
    }

    private function upsertPathFromAnnounce(string $interfaceId, array $packet, array $announce): array
    {
        $destinationHashHex = (string) $packet['destination_hash_hex'];
        $normalizedDestinationHashHex = strtolower($destinationHashHex);
        // Python reference increments packet.hops at inbound() start (L1398),
        // then stores the already-incremented value in path table (L1837→1957).
        // transportObservedHops() mirrors this: it returns hops+1, the number
        // of hops taken including this node.
        $hops = $this->transportObservedHops($packet);
        $maxHops = (int) ($this->config['transport']['pathfinder_max_hops'] ?? 128);
        if ($hops > $maxHops) {
            return ['validated', 'announce_hops_exceeded'];
        }

        $current = $this->pathEntry($destinationHashHex);
        $randomHashHex = (string) $announce['random_hash_hex'];
        $announceEmitted = (int) $announce['announce_emitted'];
        $now = time();
        $shouldAdd = false;
        $reason = 'announce_ignored';
        $blobSeen = false;

        if ($current === null) {
            $shouldAdd = true;
            $reason = 'new_destination';
            $randomBlobs = [$randomHashHex];
        } else {
            $currentUsable = $this->usablePathEntry($destinationHashHex) !== null
                && !$this->nextNodeMayHaveDroppedPath($current);
            $currentNextHopHex = strtolower((string) ($current['next_hop_hex'] ?? ''));
            $currentInterfaceId = (string) ($current['interface_id'] ?? '');
            $incomingTransportIdHex = $packet['transport_id_hex'] === null ? null : strtolower((string) $packet['transport_id_hex']);
            $metadata = $this->interfaceMetadata($interfaceId);

            $randomBlobs = self::decodeJson((string) $current['random_blobs_json']);
            $blobSeen = in_array($randomHashHex, $randomBlobs, true);
            $pathExpires = (int) $current['expires_at'];
            $existingHops = (int) $current['hops'];
            $pathTimebase = $this->randomBlobTimebase($randomBlobs);

            // A genuinely newer announce (unseen random blob, emission not
            // older than anything we've recorded) always carries information
            // we must not discard, even if it would otherwise qualify for the
            // transport-path preservation shortcut below. This is the guard
            // against getting stuck on stale routing state: fresh info wins.
            $isNewerAnnounce = !$blobSeen && $announceEmitted >= $pathTimebase;
            $this->evictLocalDestinationIfMoved(
                $destinationHashHex,
                $interfaceId,
                $blobSeen,
                $announceEmitted,
                (int) ($current['announce_emitted'] ?? 0),
            );

            $preserveTransportPath = $currentUsable
                && $currentInterfaceId !== ''
                && hash_equals($currentInterfaceId, $interfaceId)
                && (string) ($metadata['transport'] ?? '') === 'http-exchange'
                && $currentNextHopHex !== ''
                && !hash_equals($currentNextHopHex, $normalizedDestinationHashHex)
                && $incomingTransportIdHex === null
                && $hops <= 1
                && !$isNewerAnnounce;

            if ($preserveTransportPath) {
                return ['validated', 'transport_path_preserved'];
            }

            if (!$currentUsable) {
                $shouldAdd = true;
                $reason = 'unusable_path_replaced';
            } elseif ($hops < $existingHops) {
                // A strictly-shorter path is always better routing information.
                // The blob-seen replay guard must NOT block a hop improvement:
                // the same announce (same random blob) often arrives via both a
                // short direct peer and a longer transit route.  Whichever is
                // recorded first claims the blob; without this branch the longer
                // path can win and the relay gets stuck routing via a worse
                // next-hop (observed: retichat.com kept a 6-hop gateway path to
                // a selectiv-local destination instead of the 2-hop direct peer,
                // dropping direct retichat→selectiv messages at the gateway).
                $shouldAdd = true;
                $reason = 'shorter_path_replaced';
            } elseif ($hops <= $existingHops) {
                // Use >= so a re-announce emitted at the same tick (or with
                // minor clock skew on the announcer) still refreshes the path
                // rather than being silently dropped. The random-blob check
                // above already provides replay protection.
                if ($isNewerAnnounce) {
                    $shouldAdd = true;
                    $reason = 'better_or_equal_hops_newer_announce';
                }
            } else {
                if ($now >= $pathExpires && !$blobSeen) {
                    $shouldAdd = true;
                    $reason = 'expired_path_replaced';
                } elseif (!$blobSeen && $announceEmitted >= (int) $current['announce_emitted']) {
                    $shouldAdd = true;
                    $reason = 'newer_announce_replaced';
                }
            }

            if ($shouldAdd) {
                $randomBlobs = array_values(array_unique(array_merge([$randomHashHex], $randomBlobs)));
            }
        }

        if (!$shouldAdd) {
            return ['validated', $reason];
        }

        $maxRandomBlobs = (int) ($this->config['transport']['max_random_blobs'] ?? 64);
        $randomBlobs = array_slice($randomBlobs, 0, $maxRandomBlobs);
        $nextHopHex = $packet['transport_id_hex'] === null ? $destinationHashHex : (string) $packet['transport_id_hex'];
        $expiresAt = $now + $this->pathExpirySeconds($interfaceId);

        // A copy of an emission already heard (blobSeen) may replace the path
        // ('shorter_path_replaced', 'unusable_path_replaced' above), but it is
        // not news to relay: the first copy was relayed when it was heard.
        // RNS 1.5.2 does not even add such a copy on hop count
        // (Transport.py:2236-2251, 2267-2275), and so does not rebroadcast it.
        // It is answered 'validated', which shouldRelayAcceptedPacket() puts
        // under the announce_refresh_seconds rule, and the path keeps its
        // updated_at: that column is the refresh clock (shouldRefreshAnnounceRelay,
        // touchPathEntryTimestamp), and a copy that is not relayed must not
        // restart it. Before this, such a copy answered 'path_updated' and was
        // queued to every other interface a second time.
        $updatedAt = $blobSeen ? (int) ($current['updated_at'] ?? $now) : $now;

        $sql = 'INSERT INTO path_entries (
                destination_hash_hex,
                next_hop_hex,
                hops,
                expires_at,
                random_blobs_json,
                interface_id,
                packet_hash_hex,
                announce_emitted,
                updated_at
            ) VALUES (
                :destination_hash_hex,
                :next_hop_hex,
                :hops,
                :expires_at,
                :random_blobs_json,
                :interface_id,
                :packet_hash_hex,
                :announce_emitted,
                :updated_at
            )
            ON CONFLICT(destination_hash_hex) DO UPDATE SET
                next_hop_hex = excluded.next_hop_hex,
                hops = excluded.hops,
                expires_at = excluded.expires_at,
                random_blobs_json = excluded.random_blobs_json,
                interface_id = excluded.interface_id,
                packet_hash_hex = excluded.packet_hash_hex,
                announce_emitted = excluded.announce_emitted,
                updated_at = excluded.updated_at';
        $sql = Database::upsertSql($sql, $this->backend);
        $stmt = $this->db->prepare($sql);
        $stmt->bindValue(':destination_hash_hex', $destinationHashHex, PDO::PARAM_STR);
        $stmt->bindValue(':next_hop_hex', $nextHopHex, PDO::PARAM_STR);
        $stmt->bindValue(':hops', $hops, PDO::PARAM_INT);
        $stmt->bindValue(':expires_at', $expiresAt, PDO::PARAM_INT);
        $stmt->bindValue(':random_blobs_json', self::encodeJson($randomBlobs), PDO::PARAM_STR);
        $stmt->bindValue(':interface_id', $interfaceId, PDO::PARAM_STR);
        $stmt->bindValue(':packet_hash_hex', (string) $packet['packet_hash_hex'], PDO::PARAM_STR);
        $stmt->bindValue(':announce_emitted', $announceEmitted, PDO::PARAM_INT);
        $stmt->bindValue(':updated_at', $updatedAt, PDO::PARAM_INT);
        $stmt->execute();

        return [$blobSeen ? 'validated' : 'path_updated', $reason];
    }
}