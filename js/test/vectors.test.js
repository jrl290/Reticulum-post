// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Every vector of vectors/reticulum_vectors.json, checked byte for byte
// against what this library writes and reads (RETICULUM_BEHAVIOUR.md §12).

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { Identity, Link, VirtualClock, msgpack, ratchetIdOf, sealRatchetStore, openRatchetStore } from '../reticulum/index.js';
import { buildAnnounce, readAnnounce } from '../reticulum/announce.js';
import { TokenKey, X25519Pair, hkdf, sha256, truncatedHash } from '../reticulum/crypto.js';
import { keepaliveSeconds, linkIdOf, signallingBytes } from '../reticulum/link.js';
import { destinationHashOf, nameHashOf } from '../reticulum/names.js';
import { Context, LINK_MDU, MTU, decodePacket, packetHash } from '../reticulum/packet.js';
import { packRequest, pathHashOf } from '../reticulum/requests.js';
import { MAX_SEGMENT, OutgoingResource, PART_SIZE, decodeAdvertisement, encodeAdvertisement, partCountOf } from '../reticulum/resource.js';
import { bytes } from '../reticulum/index.js';
import {
  MemoryStore,
  ScriptedRandom,
  VECTORS as V,
  dataOf,
  hex,
  identity,
  ivOf,
  makeEndpoint,
  settle,
  unhex,
} from './helpers.js';

const T0 = 1790005000;

/** The token key of the link of `link_establishment`. */
async function linkKey() {
  return TokenKey.import(unhex(V.link_establishment.derived_key));
}

/** The plaintext of a link packet of the vectors' link. */
async function openLinkPacket(packetHex) {
  return (await linkKey()).open(dataOf(packetHex));
}

/** Bob's lxmf.delivery destination on a fresh endpoint. */
async function bobEndpoint(options = {}, endpointOptions = {}) {
  const bob = makeEndpoint(endpointOptions);
  const dest = await bob.endpoint.addDestination(await identity('bob'), 'lxmf.delivery', options);
  return { ...bob, dest };
}

/**
 * The link of `link_establishment`, up at both ends. Alice sends the stock
 * request (with signalling bytes, through the test-only path), Bob answers,
 * Alice takes the stock proof 0.25 s later and sends the round trip.
 */
async function establishedPair({ bobOptions = { acceptLinks: true }, aliceOptions = {}, decompress = null } = {}) {
  const L = V.link_establishment;
  const clock = new VirtualClock(T0);
  const alice = makeEndpoint({ clock, name: 'alice' });
  const bob = await bobEndpoint(bobOptions, { clock, name: 'bob', decompress });
  await alice.endpoint.remember({ publicKey: (await identity('bob')).publicKey, name: 'lxmf.delivery' });
  const known = alice.endpoint.known(bob.dest.hash);
  const aliceLink = Link.initiate(alice.endpoint, known, aliceOptions);
  alice.random.push(L.initiator_x25519_private_key, L.initiator_ed25519_private_key);
  await alice.endpoint.run(() => aliceLink._sendRequest(signallingBytes(500)));
  const [request] = alice.iface.take();
  assert.equal(request, L.link_request);
  let bobLink = null;
  bob.dest.on('link', (link) => {
    bobLink = link;
  });
  bob.random.push(L.responder_x25519_private_key);
  bob.iface.deliver(request);
  await settle(bob.endpoint);
  const [bobProof] = bob.iface.take();
  clock.set(T0 + 0.25);
  alice.random.push(ivOf(L.rtt_packet));
  alice.iface.deliver(L.link_proof);
  await settle(alice.endpoint);
  const [rtt] = alice.iface.take();
  assert.equal(rtt, L.rtt_packet);
  bob.iface.deliver(rtt);
  await settle(bob.endpoint);
  assert.ok(bobLink, 'the link came up at Bob');
  return { clock, alice, bob, aliceLink, bobLink, bobProof };
}

// ---- §2, §3: building blocks and identities ---------------------------------

test('identity_alice, identity_bob, identity_node (§3.1)', async () => {
  for (const name of ['alice', 'bob', 'node']) {
    const v = V[`identity_${name}`];
    const own = await Identity.fromPrivateKey(unhex(v.private_key));
    assert.equal(hex(own.publicKey), v.public_key);
    assert.equal(hex(own.hash), v.identity_hash);
    assert.equal(hex(own.privateKey), v.private_key);
    const theirs = await Identity.fromPublicKey(unhex(v.public_key));
    assert.equal(hex(theirs.hash), v.identity_hash);
    assert.equal(theirs.canSign, false);
  }
});

test('hkdf (§2.3)', async () => {
  const v = V.hkdf;
  assert.equal(v.info, '');
  assert.equal(hex(await hkdf(unhex(v.input_key), unhex(v.salt), v.length)), v.output);
});

test('token (§2.4)', async () => {
  const v = V.token;
  const key = await TokenKey.import(unhex(v.key));
  const token = await key.seal(unhex(v.plaintext), unhex(v.iv));
  assert.equal(hex(token), v.token);
  assert.equal(hex(await key.open(unhex(v.token))), v.plaintext);
  // 42 bytes of plaintext: 48 of ciphertext, 96 in all.
  assert.equal(unhex(v.token).length, 48 + 16 * (Math.floor(unhex(v.plaintext).length / 16) + 1));
  const tampered = unhex(v.token);
  tampered[20] ^= 1;
  assert.equal(await key.open(tampered), null, 'a token whose tag does not match is refused');
});

test('signature (§3.4)', async () => {
  const v = V.signature;
  const bob = await identity('bob');
  assert.equal(v.signer, 'identity_bob');
  assert.equal(hex(await bob.sign(unhex(v.message))), v.signature);
  const bobPublic = await Identity.fromPublicKey(bob.publicKey);
  assert.equal(await bobPublic.verify(unhex(v.message), unhex(v.signature)), true);
  assert.equal(await (await identity('alice')).verify(unhex(v.message), unhex(v.signature)), false);
  const other = unhex(v.message);
  other[0] ^= 1;
  assert.equal(await bobPublic.verify(other, unhex(v.signature)), false);
});

test('encrypt_to_identity (§3.2, §3.3)', async () => {
  const v = V.encrypt_to_identity;
  const bob = await identity('bob');
  const bobPublic = await Identity.fromPublicKey(bob.publicKey);
  const ciphertext = unhex(v.ciphertext);
  const random = new ScriptedRandom().push(v.ephemeral_private_key, ciphertext.subarray(32, 48));
  assert.equal(hex(await bobPublic.encrypt(unhex(v.plaintext), { random: random.fn })), v.ciphertext);
  assert.equal(ciphertext.length, 32 + 48 + 16 * (Math.floor(unhex(v.plaintext).length / 16) + 1));
  const opened = await bob.decrypt(ciphertext);
  assert.equal(hex(opened.plaintext), v.plaintext);
  assert.equal(opened.ratchet, null);
  assert.equal(await bob.decrypt(ciphertext.subarray(0, 32)), null, '32 bytes or less is refused');
  assert.equal(await (await identity('alice')).decrypt(ciphertext), null, 'another identity cannot open it');
});

test('encrypt_to_ratchet (§3.2, §3.3)', async () => {
  const v = V.encrypt_to_ratchet;
  const bob = await identity('bob');
  const ratchet = await X25519Pair.fromPrivate(unhex(v.ratchet_private_key));
  assert.equal(hex(ratchet.publicKey), v.ratchet_public_key);
  assert.equal(hex(await ratchetIdOf(ratchet.publicKey)), v.ratchet_id);
  const ciphertext = unhex(v.ciphertext);
  const random = new ScriptedRandom().push(v.ephemeral_private_key, ciphertext.subarray(32, 48));
  const bobPublic = await Identity.fromPublicKey(bob.publicKey);
  assert.equal(hex(await bobPublic.encrypt(unhex(v.plaintext), { ratchet: ratchet.publicKey, random: random.fn })), v.ciphertext);
  const older = await X25519Pair.fromPrivate(unhex(V.announces_with_ratchets.announces[0].ratchet_private_key));
  // The ratchet opens it, whichever place it holds in the list.
  for (const ratchets of [[ratchet], [ratchet, older], [older, ratchet]]) {
    const opened = await bob.decrypt(ciphertext, { ratchets });
    assert.equal(hex(opened.plaintext), v.plaintext);
    assert.equal(opened.ratchet, ratchet);
  }
  assert.equal(await bob.decrypt(ciphertext), null, 'the identity key alone cannot open it');
  // A destination that enforces ratchets does not try the identity key.
  const toIdentity = unhex(V.encrypt_to_identity.ciphertext);
  assert.equal(await bob.decrypt(toIdentity, { ratchets: [ratchet], enforceRatchets: true }), null);
  assert.ok(await bob.decrypt(toIdentity, { ratchets: [ratchet] }));
});

// ---- §4: destinations ---------------------------------------------------------

test('destination_hashes (§4.1)', async () => {
  for (const example of V.destination_hashes.examples) {
    const nameHash = await nameHashOf(example.name);
    assert.equal(hex(nameHash), example.name_hash);
    const id = example.identity ? await identity(example.identity.replace('identity_', '')) : null;
    assert.equal(hex(await destinationHashOf(nameHash, id ? id.hash : null)), example.destination_hash);
  }
  const { endpoint } = makeEndpoint();
  assert.equal(hex(await endpoint.pathRequestHash()), '6b9f66014d9853faab220fba47d02761');
});

// ---- §6: announces --------------------------------------------------------------

/** The 5 random bytes of an announce packet (one-address header). */
function announceRandom(packetHex) {
  return unhex(packetHex).subarray(19 + 74, 19 + 79);
}

test('announce_without_ratchet (§6.1, §6.2)', async () => {
  const v = V.announce_without_ratchet;
  const clock = new VirtualClock(v.emitted_at);
  const bob = await bobEndpoint({}, { clock });
  bob.random.push(announceRandom(v.packet));
  const sent = await bob.dest.announce(v.app_data);
  assert.equal(hex(sent), v.packet);
  assert.deepEqual(bob.iface.take(), [v.packet]);
  assert.equal(unhex(v.packet).length - 19, 148);

  // A receiver accepts it and remembers the key; the hops read 1.
  const alice = makeEndpoint();
  const heard = [];
  alice.endpoint.on('announce', (a) => heard.push(a));
  alice.iface.deliver(v.packet);
  await settle(alice.endpoint);
  assert.equal(heard.length, 1);
  assert.equal(hex(heard[0].destinationHash), hex(bob.dest.hash));
  assert.equal(hex(heard[0].publicKey), V.identity_bob.public_key);
  assert.equal(hex(heard[0].nameHash), V.destination_hashes.examples[0].name_hash);
  assert.equal(heard[0].appData, null);
  assert.equal(heard[0].hops, 1);
  assert.equal(heard[0].emittedAt, v.emitted_at);
  assert.equal(heard[0].ratchet, null);
  assert.equal(alice.endpoint.known(bob.dest.hash).hops, 1);

  // A broken signature, or a hash that is not the name's and key's, is refused.
  for (const at of [19 + 84 + 10, 19 + 64 + 2]) {
    const broken = unhex(v.packet);
    broken[at] ^= 1;
    const read = await readAnnounce(decodePacket(broken));
    assert.equal(read.ok, false);
  }
  // Too short.
  assert.equal((await readAnnounce(decodePacket(unhex(v.packet).subarray(0, 19 + 147)))).ok, false);
  // Our own destination's announce, heard back, is ignored.
  const echoed = [];
  bob.endpoint.on('announce', (a) => echoed.push(a));
  bob.iface.deliver(v.packet);
  await settle(bob.endpoint);
  assert.equal(echoed.length, 0);
});

test('announces_with_ratchets (§4.3, §6.1)', async () => {
  const v = V.announces_with_ratchets;
  const clock = new VirtualClock(v.announces[0].emitted_at);
  const store = new MemoryStore();
  const bob = await bobEndpoint({ ratchets: store }, { clock });
  const alice = makeEndpoint();
  const seen = [];
  alice.endpoint.on('announce', (a) => seen.push(a));
  const ratchetPublics = [];
  for (const a of v.announces) {
    clock.set(a.emitted_at);
    if (a.rotated) bob.random.push(a.ratchet_private_key);
    bob.random.push(announceRandom(a.packet));
    const sent = await bob.dest.announce(unhex(v.app_data));
    assert.equal(hex(sent), a.packet, `the announce at ${a.emitted_at}`);
    assert.ok(bob.random.empty, a.rotated ? 'it rotated' : 'it did not rotate');
    assert.equal(unhex(a.packet).length - 19, 180 + unhex(v.app_data).length);
    const ratchet = await X25519Pair.fromPrivate(unhex(a.ratchet_private_key));
    assert.equal(hex(unhex(a.packet).subarray(19 + 84, 19 + 116)), hex(ratchet.publicKey));
    if (a.rotated) ratchetPublics.unshift(hex(ratchet.publicKey));
    // §4.3: it remembers its own newest ratchet as it would anyone else's.
    assert.equal(hex(bob.endpoint.known(bob.dest.hash).ratchet.publicKey), hex(ratchet.publicKey));
    alice.iface.deliver(a.packet);
    await settle(alice.endpoint);
    assert.equal(hex(alice.endpoint.known(bob.dest.hash).ratchet.publicKey), hex(ratchet.publicKey));
  }
  assert.equal(seen.length, 3);
  assert.equal(hex(seen[2].appData), v.app_data);
  // The store holds the private keys newest first, signed by Bob.
  const keys = await openRatchetStore(await identity('bob'), store.value);
  assert.deepEqual(keys.map(hex), [v.announces[2].ratchet_private_key, v.announces[0].ratchet_private_key]);
  assert.equal(store.saves, 2);
  assert.deepEqual(bob.dest.ratchetKeys.map((k) => hex(k.publicKey)), ratchetPublics);
});

test('path_request: the control destination and the header, which the browser\'s stamped request shares (§6.4)', async () => {
  const v = V.path_request; // the 32-byte form, which only older nodes send
  const packet = decodePacket(unhex(v.packet));
  assert.equal(packet.flags, 0x08, 'header type 0, broadcast, plain, data');
  assert.equal(packet.hops, 0);
  assert.equal(packet.context, Context.NONE);
  assert.equal(hex(packet.data), v.requested + v.tag);
  const { endpoint, iface } = makeEndpoint({ random: new ScriptedRandom({ fallback: true }) });
  assert.equal(hex(packet.destination), hex(await endpoint.pathRequestHash()));
  await endpoint.requestPath(unhex(v.requested));
  const [sent] = iface.take();
  assert.equal(hex(unhex(sent).subarray(0, 19)), hex(unhex(v.packet).subarray(0, 19)));
});

test('path_response_relayed (§5.1, §5.5, §6.4)', async () => {
  const v = V.path_response_relayed;
  const relayed = decodePacket(unhex(v.as_the_node_relays_it));
  assert.equal(relayed.headerType, 1);
  assert.equal(relayed.transportType, 1);
  assert.equal(relayed.hops, v.hops_byte);
  assert.equal(hex(relayed.transportId), V.identity_node.identity_hash);
  assert.equal(relayed.context, Context.PATH_RESPONSE);
  assert.equal(hex(await packetHash(unhex(v.as_the_node_relays_it))), v.packet_hash);
  assert.equal(hex(await packetHash(unhex(v.as_bob_sent_it))), v.packet_hash);

  // The layout as Bob sent it (the browser never sends context 0b; this checks the layout).
  const sentByBob = unhex(v.as_bob_sent_it);
  const bob = await identity('bob');
  const ratchet = await X25519Pair.fromPrivate(unhex(V.encrypt_to_ratchet.ratchet_private_key));
  const rebuilt = await buildAnnounce({
    identity: bob,
    nameHash: await nameHashOf('lxmf.delivery'),
    destinationHash: unhex(V.destination_hashes.examples[0].destination_hash),
    ratchet: ratchet.publicKey,
    appData: null,
    random5: sentByBob.subarray(19 + 74, 19 + 79),
    emittedAt: bytes.readUintBE(sentByBob.subarray(19 + 79, 19 + 84)),
    context: Context.PATH_RESPONSE,
  });
  assert.equal(hex(rebuilt), v.as_bob_sent_it);

  // The browser takes the relayed answer as any announce; it has made 2 hops once received.
  const alice = makeEndpoint();
  const heard = [];
  alice.endpoint.on('announce', (a) => heard.push(a));
  alice.iface.deliver(v.as_the_node_relays_it);
  await settle(alice.endpoint);
  assert.equal(heard.length, 1);
  assert.equal(heard[0].hops, 2);
  assert.equal(heard[0].pathResponse, true);
  assert.equal(hex(heard[0].ratchet), V.encrypt_to_ratchet.ratchet_public_key);
});

// ---- §5, §7: packets to a single destination and their proofs -------------------

/** Alice's endpoint, knowing Bob from the last announce of announces_with_ratchets. */
async function aliceKnowingBob() {
  const alice = makeEndpoint();
  alice.iface.deliver(V.announces_with_ratchets.announces[2].packet);
  await settle(alice.endpoint);
  return alice;
}

/** Bob's endpoint with the two ratchets of announces_with_ratchets in its store. */
async function bobWithRatchets() {
  const bob = await identity('bob');
  const keys = [V.announces_with_ratchets.announces[2].ratchet_private_key, V.announces_with_ratchets.announces[0].ratchet_private_key].map(unhex);
  return bobEndpoint({ ratchets: new MemoryStore(await sealRatchetStore(bob, keys)) });
}

test('single_packet (§7.1, §5.5)', async () => {
  const v = V.single_packet;
  const alice = await aliceKnowingBob();
  const packet = unhex(v.packet);
  alice.random.push(v.ephemeral_private_key, packet.subarray(19 + 32, 19 + 48));
  const sent = await alice.endpoint.send(unhex(V.destination_hashes.examples[0].destination_hash), unhex(v.plaintext));
  assert.deepEqual(alice.iface.take(), [v.packet]);
  assert.equal(hex(sent.hash), v.packet_hash);
  assert.equal(hex(sent.truncatedHash), v.truncated_packet_hash);
  const withTransport = decodePacket(unhex(v.with_a_transport_id));
  assert.equal(withTransport.headerType, 1);
  assert.equal(hex(withTransport.transportId), V.identity_node.identity_hash);
  assert.equal(hex(await packetHash(unhex(v.with_a_transport_id))), v.packet_hash);

  // Bob opens it with the ratchet it was encrypted to, both as sent and as relayed.
  const bob = await bobWithRatchets();
  const received = [];
  bob.dest.on('packet', (p) => received.push(p));
  bob.iface.deliver(v.packet);
  bob.iface.deliver(v.with_a_transport_id);
  await settle(bob.endpoint);
  assert.equal(received.length, 2);
  for (const r of received) {
    assert.equal(hex(r.plaintext), v.plaintext);
    assert.equal(hex(r.hash), v.packet_hash);
    assert.equal(hex(r.ratchetId), V.encrypt_to_ratchet.ratchet_id);
  }
  assert.equal(received[0].hops, 1);
  assert.equal(received[1].hops, 1);

  // Up to 399 bytes of plaintext go in one packet of at most 500 bytes;
  // over that fails at once and sends nothing (§5.3, §7.1).
  alice.random.fallback = true;
  await alice.endpoint.send(unhex(V.destination_hashes.examples[0].destination_hash), new Uint8Array(399));
  const [largest] = alice.iface.take();
  assert.equal(unhex(largest).length, 499);
  await assert.rejects(alice.endpoint.send(unhex(V.destination_hashes.examples[0].destination_hash), new Uint8Array(400)), { code: 'too-long' });
  assert.deepEqual(alice.iface.take(), []);
});

test('single_packet_proof (§7.3, §7.4)', async () => {
  const v = V.single_packet_proof;
  const sp = V.single_packet;
  const bob = await bobWithRatchets();
  let received = null;
  bob.dest.on('packet', (p) => {
    received = p;
  });
  bob.iface.deliver(sp.packet);
  await settle(bob.endpoint);
  await received.prove();
  assert.deepEqual(bob.iface.take(), [v.packet]);

  // Alice's record of the packet is proved by it, and only by a valid one.
  const alice = await aliceKnowingBob();
  const packet = unhex(sp.packet);
  alice.random.push(sp.ephemeral_private_key, packet.subarray(19 + 32, 19 + 48));
  const sent = await alice.endpoint.send(unhex(V.destination_hashes.examples[0].destination_hash), unhex(sp.plaintext));
  const forged = unhex(v.packet);
  forged[forged.length - 1] ^= 1;
  alice.iface.deliver(forged);
  await settle(alice.endpoint);
  assert.equal(sent.state, 'sent', 'a proof with a bad signature proves nothing');
  alice.iface.deliver(v.packet);
  await settle(alice.endpoint);
  assert.equal(sent.state, 'proved');
  await sent.proved;

  // The long form, the full hash then the signature, proves it too.
  const alice2 = await aliceKnowingBob();
  alice2.random.push(sp.ephemeral_private_key, packet.subarray(19 + 32, 19 + 48));
  const sent2 = await alice2.endpoint.send(unhex(V.destination_hashes.examples[0].destination_hash), unhex(sp.plaintext));
  const short = unhex(v.packet);
  const long = bytes.concat(short.subarray(0, 19), unhex(sp.packet_hash), short.subarray(19));
  alice2.iface.deliver(long);
  await settle(alice2.endpoint);
  assert.equal(sent2.state, 'proved');
});

// ---- §8: links ------------------------------------------------------------------

test('link_establishment (§8.1, §8.2, §8.3)', async () => {
  const L = V.link_establishment;
  const request = unhex(L.link_request);
  assert.equal(request.length - 19, 67, 'the stock request carries signalling bytes');
  assert.equal(hex(request.subarray(-3)), '2001f4');
  assert.equal(hex(await linkIdOf(request, 67)), L.link_id);

  // Both ends derive the same link key.
  const initiator = await X25519Pair.fromPrivate(unhex(L.initiator_x25519_private_key));
  const responder = await X25519Pair.fromPrivate(unhex(L.responder_x25519_private_key));
  assert.equal(hex(await hkdf(await responder.agree(initiator.publicKey), unhex(L.link_id), 64)), L.derived_key);
  const proofData = dataOf(L.link_proof);
  assert.equal(proofData.length, 99, 'a stock proof carries signalling bytes');
  assert.equal(hex(proofData.subarray(64, 96)), hex(responder.publicKey));
  assert.equal(hex(await hkdf(await initiator.agree(proofData.subarray(64, 96)), unhex(L.link_id), 64)), L.derived_key);

  // The whole exchange, at both ends.
  const { aliceLink, bobLink, bobProof } = await establishedPair();
  assert.equal(aliceLink.idHex, L.link_id);
  assert.equal(bobLink.idHex, L.link_id);
  assert.equal(aliceLink.state, 'active');
  assert.equal(bobLink.state, 'active');
  assert.equal(aliceLink.rtt, L.rtt_seconds);
  assert.equal(bobLink.rtt, L.rtt_seconds);
  assert.equal(aliceLink.keepalive, L.keepalive_seconds);
  assert.equal(keepaliveSeconds(L.rtt_seconds), L.keepalive_seconds);
  assert.equal(MTU, L.mtu);
  assert.equal(LINK_MDU, L.mdu);
  assert.equal(aliceLink.mdu, L.mdu);
  // Bob's own proof has no signalling bytes and signs the 80-byte message of §8.2.
  const bobData = dataOf(bobProof);
  assert.equal(bobData.length, 96);
  const bob = await identity('bob');
  assert.equal(await bob.verify(bytes.concat(unhex(L.link_id), responder.publicKey, bob.signingPublic), bobData.subarray(0, 64)), true);
  assert.equal(hex(bobData.subarray(64)), hex(responder.publicKey));
  await aliceLink.established;
  assert.equal(bobLink.remoteIdentity, null, 'the initiator has not identified');
});

test('link_request_without_signalling (§8.1, §8.2)', async () => {
  const v = V.link_request_without_signalling;
  const clock = new VirtualClock(T0);
  const alice = makeEndpoint({ clock });
  await alice.endpoint.remember({ publicKey: (await identity('bob')).publicKey, name: 'lxmf.delivery' });
  alice.random.push(v.initiator_x25519_private_key, v.initiator_ed25519_private_key);
  const link = alice.endpoint.openLink(unhex(V.destination_hashes.examples[0].destination_hash));
  await settle(alice.endpoint);
  assert.deepEqual(alice.iface.take(), [v.link_request]);
  assert.equal(unhex(v.link_request).length - 19, 64);
  assert.equal(link.idHex, v.link_id);
  assert.equal(hex(await linkIdOf(unhex(v.link_request), 64)), v.link_id);
  const initiator = await X25519Pair.fromPrivate(unhex(v.initiator_x25519_private_key));
  const responder = await X25519Pair.fromPrivate(unhex(v.responder_x25519_private_key));
  assert.equal(hex(await hkdf(await initiator.agree(responder.publicKey), unhex(v.link_id), 64)), v.derived_key);
  // The stock responder's proof, with signalling bytes for MTU 500, brings it up.
  assert.equal(hex(dataOf(v.link_proof).subarray(96)), '2001f4');
  clock.set(T0 + 0.5);
  alice.random.push(new Uint8Array(16));
  alice.iface.deliver(v.link_proof);
  await settle(alice.endpoint);
  assert.equal(link.state, 'active');
  assert.equal(link.rtt, 0.5);
  const [rtt] = alice.iface.take();
  const key = await TokenKey.import(unhex(v.derived_key));
  assert.equal(hex(await key.open(dataOf(rtt))), 'cb3fe0000000000000');
});

test('link_proof_without_signalling (§8.2)', async () => {
  const v = V.link_proof_without_signalling;
  const bob = await bobEndpoint({ acceptLinks: true });
  let up = null;
  bob.dest.on('link', (link) => {
    up = link;
  });
  bob.random.push(v.responder_x25519_private_key);
  bob.iface.deliver(v.link_request);
  await settle(bob.endpoint);
  assert.deepEqual(bob.iface.take(), [v.link_proof]);
  assert.equal(dataOf(v.link_proof).length, 96);
  const responder = await X25519Pair.fromPrivate(unhex(v.responder_x25519_private_key));
  const initiator = await X25519Pair.fromPrivate(unhex(v.initiator_x25519_private_key));
  assert.equal(hex(await hkdf(await responder.agree(initiator.publicKey), unhex(v.link_id), 64)), v.derived_key);
  // The stock initiator accepted it and sent its round trip; the link comes up at Bob.
  bob.iface.deliver(v.rtt_packet);
  await settle(bob.endpoint);
  assert.ok(up);
  assert.equal(up.idHex, v.link_id);
  assert.equal(up.state, 'active');
});

test('link_data (§8.4, §8.5)', async () => {
  const v = V.link_data;
  const { alice, bob, aliceLink, bobLink } = await establishedPair();
  const atBob = [];
  const atAlice = [];
  bobLink.on('data', (p) => atBob.push(p));
  aliceLink.on('data', (p) => atAlice.push(p));

  // Alice to Bob, proved by Bob with its identity.
  alice.random.push(ivOf(v.initiator_to_responder.packet));
  const sentByAlice = await aliceLink.send(unhex(v.initiator_to_responder.plaintext), { expectProof: true });
  assert.deepEqual(alice.iface.take(), [v.initiator_to_responder.packet]);
  assert.equal(hex(sentByAlice.hash), v.initiator_to_responder.packet_hash);
  bob.iface.deliver(v.initiator_to_responder.packet);
  await settle(bob.endpoint);
  assert.equal(atBob.length, 1);
  assert.equal(hex(atBob[0].data), v.initiator_to_responder.plaintext);
  assert.equal(hex(atBob[0].hash), v.initiator_to_responder.packet_hash);
  await atBob[0].prove();
  assert.deepEqual(bob.iface.take(), [v.initiator_to_responder.proof]);
  alice.iface.deliver(v.initiator_to_responder.proof);
  await settle(alice.endpoint);
  assert.equal(sentByAlice.state, 'proved');

  // Bob to Alice, proved by Alice with the Ed25519 key she made for the link.
  bob.random.push(ivOf(v.responder_to_initiator.packet));
  const sentByBob = await bobLink.send(unhex(v.responder_to_initiator.plaintext), { expectProof: true });
  assert.deepEqual(bob.iface.take(), [v.responder_to_initiator.packet]);
  assert.equal(hex(sentByBob.hash), v.responder_to_initiator.packet_hash);
  alice.iface.deliver(v.responder_to_initiator.packet);
  await settle(alice.endpoint);
  assert.equal(atAlice.length, 1);
  assert.equal(hex(atAlice[0].data), v.responder_to_initiator.plaintext);
  await atAlice[0].prove();
  assert.deepEqual(alice.iface.take(), [v.responder_to_initiator.proof]);
  bob.iface.deliver(v.responder_to_initiator.proof);
  await settle(bob.endpoint);
  assert.equal(sentByBob.state, 'proved');

  // A proof signed by the wrong key proves nothing.
  bob.random.push(ivOf(v.responder_to_initiator.packet));
  const again = await bobLink.send(unhex(v.responder_to_initiator.plaintext), { expectProof: true });
  bob.iface.take();
  bob.iface.deliver(v.initiator_to_responder.proof.replace(v.initiator_to_responder.packet_hash, v.responder_to_initiator.packet_hash));
  await settle(bob.endpoint);
  assert.equal(again.state, 'sent');

  // Over the link MDU fails at once and sends nothing (§5.3).
  await assert.rejects(aliceLink.send(new Uint8Array(LINK_MDU + 1)), { code: 'too-long' });
  assert.deepEqual(alice.iface.take(), []);
});

test('keepalive (§8.7)', async () => {
  const v = V.keepalive;
  const { clock, alice, bob, aliceLink } = await establishedPair();
  const k = aliceLink.keepalive;
  const { advance } = await import('./helpers.js');
  await advance(clock, k - 0.01, alice.endpoint, bob.endpoint);
  assert.deepEqual(alice.iface.take(), [], 'no ping before a keepalive interval of quiet');
  await advance(clock, 0.02, alice.endpoint, bob.endpoint);
  assert.deepEqual(alice.iface.take(), [v.initiator_ping]);
  bob.iface.deliver(v.initiator_ping);
  await settle(bob.endpoint);
  assert.deepEqual(bob.iface.take(), [v.responder_answer]);
  // An initiator ignores a ping; a responder that sent something within the interval does not answer.
  alice.iface.deliver(v.initiator_ping);
  await settle(alice.endpoint);
  assert.deepEqual(alice.iface.take(), []);
  bob.iface.deliver(v.initiator_ping);
  await settle(bob.endpoint);
  assert.deepEqual(bob.iface.take(), []);
});

test('identify (§8.6)', async () => {
  const v = V.identify;
  const { alice, bob, aliceLink, bobLink } = await establishedPair();
  const identified = [];
  bobLink.on('identified', (id) => identified.push(id));
  alice.random.push(ivOf(v.packet));
  await aliceLink.identify(await identity('alice'));
  assert.deepEqual(alice.iface.take(), [v.packet]);
  const plaintext = await openLinkPacket(v.packet);
  assert.equal(plaintext.length, 128);
  assert.equal(hex(plaintext.subarray(0, 64)), V.identity_alice.public_key);
  bob.iface.deliver(v.packet);
  await settle(bob.endpoint);
  assert.equal(identified.length, 1);
  assert.equal(hex(bobLink.remoteIdentity.publicKey), V.identity_alice.public_key);
  // Only the first valid identify counts.
  alice.random.push(ivOf(v.packet));
  await aliceLink.identify(await identity('node'));
  bob.iface.deliver(alice.iface.take()[0]);
  await settle(bob.endpoint);
  assert.equal(identified.length, 1);
  assert.equal(hex(bobLink.remoteIdentity.publicKey), V.identity_alice.public_key);
  // A responder never identifies.
  await assert.rejects(bobLink.identify(await identity('bob')), { code: 'invalid' });
});

test('request_response (§9.1, §9.2)', async () => {
  const v = V.request_response;
  const { clock, alice, bob, aliceLink, bobLink } = await establishedPair();
  const handled = [];
  await bob.dest.handle(v.path, (request) => {
    handled.push(request);
    return unhex(v.response_data);
  });
  clock.set(v.requested_at);
  alice.random.push(ivOf(v.request));
  const pending = aliceLink.request(v.path, unhex(v.request_data));
  await settle(alice.endpoint);
  assert.deepEqual(alice.iface.take(), [v.request]);
  assert.equal(pending.idHex, v.request_id);
  const plaintext = await openLinkPacket(v.request);
  assert.equal(hex(plaintext), hex(packRequest(v.requested_at, await pathHashOf(v.path), unhex(v.request_data))));
  bob.random.push(ivOf(v.response));
  bob.iface.deliver(v.request);
  await settle(bob.endpoint);
  await settle(bob.endpoint);
  assert.equal(handled.length, 1);
  assert.equal(hex(handled[0].requestId), v.request_id);
  assert.equal(hex(handled[0].data), v.request_data);
  assert.equal(handled[0].requestedAt, v.requested_at);
  assert.equal(handled[0].link, bobLink);
  assert.deepEqual(bob.iface.take(), [v.response]);
  alice.iface.deliver(v.response);
  await settle(alice.endpoint);
  const response = await pending.response;
  assert.equal(hex(response.data), v.response_data);
  assert.equal(pending.state, 'answered');
});

// ---- §10: Resources --------------------------------------------------------------

/** The random draws of a vector Resource's sender: the prefix, the stream's IV, the random hash. */
async function resourceDraws(streamHex, randomHash) {
  const stream = unhex(streamHex);
  const plain = await (await linkKey()).open(stream);
  return [plain.subarray(0, 4), stream.subarray(0, 16), unhex(randomHash)];
}

test('resource_small (§10.2–§10.6)', async () => {
  const v = V.resource_small;
  const { alice, bob, aliceLink, bobLink } = await establishedPair({ bobOptions: { acceptLinks: true, resources: 'all' } });
  const offered = [];
  bobLink.on('resource', (t) => offered.push(t));
  const packets = v.packets_in_order.map((p) => p.packet);
  alice.random.push(...(await resourceDraws(v.stream, v.random_hash)), ivOf(packets[0]));
  const resource = aliceLink.sendResource(unhex(v.data));
  await settle(alice.endpoint);
  assert.deepEqual(alice.iface.take(), [packets[0]], 'the advertisement');
  assert.equal(hex(resource.stream), v.stream);
  assert.equal(hex(resource.hash), v.resource_hash);
  assert.equal(hex(resource.randomHash), v.random_hash);
  assert.equal(hex(resource.expectedProof), v.expected_proof);
  assert.equal(resource.parts.length, v.parts);
  assert.equal(PART_SIZE, v.sdu);
  assert.equal(hex(await openLinkPacket(packets[0])), v.advertisement_plaintext);
  assert.equal(hex(resource.advertisement()), v.advertisement_plaintext);

  bob.random.push(ivOf(packets[1]));
  bob.iface.deliver(packets[0]);
  await settle(bob.endpoint);
  assert.deepEqual(bob.iface.take(), [packets[1]], 'the request for parts');
  assert.equal(hex(await openLinkPacket(packets[1])), v.part_requests[0]);
  assert.equal(offered.length, 1);

  alice.iface.deliver(packets[1]);
  await settle(alice.endpoint);
  assert.deepEqual(alice.iface.take(), packets.slice(2, 5), 'the three parts');

  for (const part of packets.slice(2, 5)) bob.iface.deliver(part);
  await settle(bob.endpoint);
  assert.deepEqual(bob.iface.take(), [v.proof]);
  assert.equal(packets[5], v.proof);
  assert.equal(hex(await offered[0].done), v.data);

  alice.iface.deliver(v.proof);
  await settle(alice.endpoint);
  assert.equal(resource.state, 'complete');
  await resource.done;
});

test('resource_hashmap_update (§10.4)', async () => {
  const v = V.resource_hashmap_update;
  const { alice, bob, aliceLink, bobLink } = await establishedPair({ bobOptions: { acceptLinks: true, resources: 'all' } });
  alice.random.fallback = true;
  bob.random.fallback = true;
  const offered = [];
  bobLink.on('resource', (t) => offered.push(t));
  alice.random.push(...(await resourceDraws(v.stream, v.random_hash)));
  const resource = aliceLink.sendResource(unhex(v.data));
  await settle(alice.endpoint);
  assert.equal(hex(resource.stream), v.stream);
  assert.equal(hex(resource.hash), v.resource_hash);
  assert.equal(hex(resource.expectedProof), v.expected_proof);
  assert.equal(resource.parts.length, v.parts);
  const [advertisement] = alice.iface.take();
  assert.equal(hex(await openLinkPacket(advertisement)), v.advertisement_plaintext);

  // Time stands still, so no round's rate is measured: the window grows from
  // 4 to its ceiling of 10, and the 75th part needs a hashmap update.
  const requests = [];
  const updates = [];
  let toBob = [advertisement];
  for (let round = 0; round < 40 && toBob.length; round++) {
    for (const p of toBob) bob.iface.deliver(p);
    await settle(bob.endpoint);
    const fromBob = bob.iface.take();
    if (fromBob.length === 0) break;
    for (const p of fromBob) {
      const packet = decodePacket(unhex(p));
      if (packet.context === Context.RESOURCE_PART_REQUEST) requests.push(hex(await openLinkPacket(p)));
    }
    for (const p of fromBob) alice.iface.deliver(p);
    await settle(alice.endpoint);
    toBob = alice.iface.take();
    for (const p of toBob) {
      const packet = decodePacket(unhex(p));
      if (packet.context === Context.RESOURCE_HASHMAP_UPDATE) updates.push(hex(await openLinkPacket(p)));
    }
  }
  assert.deepEqual(requests, v.part_requests);
  assert.deepEqual(updates, v.hashmap_updates);
  assert.equal(resource.state, 'complete');
  assert.equal(hex(await offered[0].done), v.data);
  // The proof Bob sent was the vector's.
  assert.equal(hex(dataOf(v.proof)), hex(bytes.concat(unhex(v.resource_hash), unhex(v.expected_proof))));
});

test('resource_cancels (§10.7)', async () => {
  const v = V.resource_cancels;
  const small = V.resource_small;
  // The sender gives up.
  {
    const { alice, bob, aliceLink, bobLink } = await establishedPair({ bobOptions: { acceptLinks: true, resources: 'all' } });
    const offered = [];
    bobLink.on('resource', (t) => offered.push(t));
    alice.random.push(...(await resourceDraws(small.stream, small.random_hash)), ivOf(small.packets_in_order[0].packet));
    const resource = aliceLink.sendResource(unhex(small.data));
    await settle(alice.endpoint);
    bob.random.fallback = true;
    bob.iface.deliver(alice.iface.take()[0]);
    await settle(bob.endpoint);
    alice.random.push(ivOf(v.sender_cancel));
    await resource.cancel();
    assert.deepEqual(alice.iface.take(), [v.sender_cancel]);
    assert.equal(hex(await openLinkPacket(v.sender_cancel)), v.resource_hash);
    await assert.rejects(resource.done, { code: 'cancelled' });
    bob.iface.deliver(v.sender_cancel);
    await settle(bob.endpoint);
    await assert.rejects(offered[0].done, { code: 'cancelled' });
  }
  // The receiver refuses it.
  {
    const judged = [];
    const { alice, bob, aliceLink } = await establishedPair({
      bobOptions: {
        acceptLinks: true,
        resources: (offer) => {
          judged.push(offer);
          return false;
        },
      },
    });
    alice.random.push(...(await resourceDraws(small.stream, small.random_hash)), ivOf(small.packets_in_order[0].packet));
    const resource = aliceLink.sendResource(unhex(small.data));
    await settle(alice.endpoint);
    bob.random.push(ivOf(v.receiver_reject));
    bob.iface.deliver(alice.iface.take()[0]);
    await settle(bob.endpoint);
    await settle(bob.endpoint);
    assert.equal(judged.length, 1);
    assert.equal(judged[0].size, unhex(small.data).length);
    assert.deepEqual(bob.iface.take(), [v.receiver_reject]);
    alice.iface.deliver(v.receiver_reject);
    await settle(alice.endpoint);
    await assert.rejects(resource.done, { code: 'rejected' });
  }
});

test('resource_compressed (§10.2, §10.10)', async () => {
  const v = V.resource_compressed;
  const ad = decodeAdvertisement(unhex(v.advertisement));
  assert.equal(ad.transferSize, unhex(v.stream).length);
  assert.equal(ad.dataSize, unhex(v.data).length);
  assert.equal(ad.flags, 0x03);
  assert.equal(hex(ad.hash), hex(await sha256(bytes.concat(unhex(v.data), ad.randomHash))));
  assert.equal(hex(encodeAdvertisement(ad)), v.advertisement);
  const stream = await (await linkKey()).open(unhex(v.stream));
  assert.equal(new TextDecoder().decode(stream.subarray(4, 7)), 'BZh', 'the payload after the prefix is a bzip2 stream');
  const key = await linkKey();
  const header = unhex(V.link_data.initiator_to_responder.packet).subarray(0, 18);
  const advertisementPacket = bytes.concat(header, Uint8Array.of(Context.RESOURCE_ADVERTISEMENT), await key.seal(unhex(v.advertisement), new Uint8Array(16)));

  // The web client refuses it, and says so once, naming the link.
  {
    const { bob } = await establishedPair({ bobOptions: { acceptLinks: true, resources: 'all' } });
    bob.random.fallback = true;
    bob.iface.deliver(advertisementPacket);
    await settle(bob.endpoint);
    const [refusal] = bob.iface.take();
    const packet = decodePacket(unhex(refusal));
    assert.equal(packet.context, Context.RESOURCE_REJECT);
    assert.equal(hex(await openLinkPacket(refusal)), hex(ad.hash));
    bob.iface.deliver(advertisementPacket); // advertised again: refused again, not said again
    await settle(bob.endpoint);
    assert.equal(decodePacket(unhex(bob.iface.take()[0])).context, Context.RESOURCE_REJECT);
    const said = bob.endpoint.log.lines.filter((l) => /Resource.*was refused/.test(l.message));
    assert.equal(said.length, 1);
    assert.equal(said[0].level, 'warn');
    assert.match(said[0].message, new RegExp(`a data Resource on link ${V.link_establishment.link_id} was refused: it is compressed`));
  }
  // With a decompressor (whether to add one is not decided), it is taken, checked and proved.
  {
    const decompress = async (payload, limit) => {
      assert.equal(new TextDecoder().decode(payload.subarray(0, 3)), 'BZh');
      assert.equal(limit, 64 * 1024 * 1024);
      return unhex(v.data);
    };
    const { bob, bobLink } = await establishedPair({ bobOptions: { acceptLinks: true, resources: 'all' }, decompress });
    const offered = [];
    bobLink.on('resource', (t) => offered.push(t));
    bob.random.fallback = true;
    bob.iface.deliver(advertisementPacket);
    await settle(bob.endpoint);
    const [request] = bob.iface.take();
    assert.equal(decodePacket(unhex(request)).context, Context.RESOURCE_PART_REQUEST);
    bob.iface.deliver(bytes.concat(header, Uint8Array.of(Context.RESOURCE_PART), unhex(v.stream)));
    await settle(bob.endpoint);
    const [proof] = bob.iface.take();
    assert.equal(decodePacket(unhex(proof)).context, Context.RESOURCE_PROOF);
    assert.equal(hex(await offered[0].done), v.data);
  }
});

test('request_and_response_as_resources (§10.9)', async () => {
  const v = V.request_and_response_as_resources;
  const packed = unhex(v.packed_request);
  const unpacked = msgpack.decode(packed, { wrapFloats: true });
  assert.equal(hex(packRequest(unpacked[0].value, await pathHashOf(v.path), unpacked[2])), v.packed_request);
  assert.equal(hex(await truncatedHash(packed)), v.request_id);
  const requestAd = decodeAdvertisement(unhex(v.request_advertisement));
  const responseAd = decodeAdvertisement(unhex(v.response_advertisement));
  assert.equal(hex(encodeAdvertisement(requestAd)), v.request_advertisement);
  assert.equal(hex(encodeAdvertisement(responseAd)), v.response_advertisement);
  assert.equal(hex(requestAd.requestId), v.request_id);
  assert.equal(hex(responseAd.requestId), v.request_id);
  assert.equal(requestAd.flags, 0x09);
  assert.equal(responseAd.flags, 0x11);
  assert.equal(requestAd.dataSize, packed.length);
  assert.equal(responseAd.dataSize, unhex(v.packed_response).length);
  assert.equal(hex(requestAd.hash), hex(await sha256(bytes.concat(packed, requestAd.randomHash))));
  assert.equal(hex(responseAd.hash), hex(await sha256(bytes.concat(unhex(v.packed_response), responseAd.randomHash))));
  for (const ad of [requestAd, responseAd]) {
    assert.equal(ad.transferSize, 48 + 16 * (Math.floor((ad.dataSize + 4) / 16) + 1));
    assert.equal(ad.partCount, partCountOf(ad.transferSize));
  }
  // Each Resource made again from its prefix, IV and random hash: the stream
  // and the whole advertisement, map hashes included.
  {
    const { alice, aliceLink } = await establishedPair();
    for (const [kind, data, prefix, iv, stream, ad, adHex] of [
      ['request', packed, v.request_random_prefix, v.request_iv, v.request_stream, requestAd, v.request_advertisement],
      ['response', unhex(v.packed_response), v.response_random_prefix, v.response_iv, v.response_stream, responseAd, v.response_advertisement],
    ]) {
      const resource = new OutgoingResource(aliceLink, data, { kind, requestId: unhex(v.request_id) });
      alice.random.push(prefix, iv, ad.randomHash);
      await alice.endpoint.run(() => resource._prepare());
      assert.equal(hex(resource.stream), stream, `the ${kind} stream`);
      assert.equal(hex(resource.advertisement()), adHex, `the ${kind} advertisement`);
    }
  }

  // The whole exchange: the request goes as a Resource, and so does the response.
  const { clock, alice, bob, aliceLink } = await establishedPair();
  alice.random.fallback = true;
  bob.random.fallback = true;
  const responseData = msgpack.decode(unhex(v.packed_response))[1];
  await bob.dest.handle(v.path, (request) => {
    assert.equal(hex(request.requestId), v.request_id);
    assert.equal(hex(request.data), hex(unpacked[2]));
    // The response Resource's prefix, stream IV and random hash are Bob's next draws.
    bob.random.push(v.response_random_prefix, v.response_iv, responseAd.randomHash);
    return responseData;
  });
  clock.set(unpacked[0].value);
  alice.random.push(v.request_random_prefix, v.request_iv, requestAd.randomHash);
  const pending = aliceLink.request(v.path, unpacked[2]);
  await settle(alice.endpoint);
  assert.equal(pending.idHex, v.request_id);
  assert.equal(pending.sentAs, 'resource');
  assert.equal(hex(await openLinkPacket(hex(alice.iface.sent[0].raw))), v.request_advertisement, 'the request advertisement, as sent');
  // Run the two ends against each other until the response is in.
  let responseAdvertisement = null;
  for (let round = 0; round < 20 && pending.state !== 'answered'; round++) {
    for (const p of alice.iface.take()) bob.iface.deliver(p);
    await settle(bob.endpoint);
    await settle(bob.endpoint);
    for (const p of bob.iface.take()) {
      if (!responseAdvertisement && decodePacket(unhex(p)).context === Context.RESOURCE_ADVERTISEMENT) responseAdvertisement = p;
      alice.iface.deliver(p);
    }
    await settle(alice.endpoint);
  }
  const answer = await pending.response;
  assert.equal(hex(answer.data), hex(responseData));
  assert.equal(hex(await openLinkPacket(responseAdvertisement)), v.response_advertisement, 'the response advertisement, as sent');
});

test('resource_split (§10.8)', async () => {
  const v = V.resource_split;
  const first = decodeAdvertisement(unhex(v.segment_1_advertisement));
  const second = decodeAdvertisement(unhex(v.segment_2_advertisement));
  assert.equal(hex(encodeAdvertisement(first)), v.segment_1_advertisement);
  assert.equal(hex(encodeAdvertisement(second)), v.segment_2_advertisement);
  const sizes = [MAX_SEGMENT, v.data_size - MAX_SEGMENT];
  for (const [i, ad] of [first, second].entries()) {
    assert.equal(ad.segment, i + 1);
    assert.equal(ad.segments, 2);
    assert.equal(ad.dataSize, v.data_size, 'd is the whole data');
    assert.equal(ad.flags, 0x05);
    assert.equal(ad.transferSize, 48 + 16 * (Math.floor((sizes[i] + 4) / 16) + 1));
    assert.equal(ad.partCount, partCountOf(ad.transferSize));
    assert.equal(ad.hashmap.length, 74 * 4);
    assert.equal(hex(ad.originalHash), hex(first.hash));
    assert.equal(ad.requestId, null);
  }
  assert.notEqual(hex(second.hash), hex(first.hash));

  // The data, made as the vector says, and each segment made again from it.
  assert.match(v.data_made_as, /'Reticulum-post js reticulum vectors v1\/resource\/split\/0'/);
  const pieces = [];
  for (let i = 0, made = 0; made < v.data_size; i++, made += 32) {
    pieces.push(await sha256(bytes.utf8(`Reticulum-post js reticulum vectors v1/resource/split/${i}`)));
  }
  const data = bytes.concat(...pieces).subarray(0, v.data_size);
  assert.equal(hex(await sha256(data)), v.data_sha256);
  const { alice, aliceLink } = await establishedPair();
  let originalHash = null;
  for (const [i, seg] of v.segments.entries()) {
    const share = data.subarray(seg.data_from, seg.data_to);
    const resource = new OutgoingResource(aliceLink, share, { split: { segment: i + 1, segments: v.segments.length, originalHash, totalSize: v.data_size } });
    alice.random.push(seg.random_prefix, seg.iv, seg.random_hash);
    await alice.endpoint.run(() => resource._prepare());
    assert.equal(resource.stream.length, seg.stream_length);
    assert.equal(hex(await sha256(resource.stream)), seg.stream_sha256);
    assert.equal(resource.parts.length, seg.parts);
    assert.equal(hex(resource.hash), seg.resource_hash);
    assert.equal(hex(resource.expectedProof), seg.expected_proof);
    assert.equal(hex(resource.advertisement()), [v.segment_1_advertisement, v.segment_2_advertisement][i], `segment ${i + 1}'s advertisement`);
    originalHash = originalHash || resource.hash;
  }
});

test('link_close (§8.8)', async () => {
  const v = V.link_close;
  const { alice, bob, aliceLink, bobLink } = await establishedPair();
  const closed = [];
  bobLink.on('closed', (c) => closed.push(c));
  bob.random.fallback = true;
  const waiting = bobLink.request('/never/answered', null);
  await settle(bob.endpoint);
  bob.iface.take();
  alice.random.push(ivOf(v.packet));
  await aliceLink.close();
  assert.deepEqual(alice.iface.take(), [v.packet]);
  assert.equal(hex(await openLinkPacket(v.packet)), V.link_establishment.link_id);
  assert.equal(aliceLink.state, 'closed');
  await assert.rejects(aliceLink.send(new Uint8Array(1)), { code: 'closed' });
  bob.iface.deliver(v.packet);
  await settle(bob.endpoint);
  assert.equal(bobLink.state, 'closed');
  assert.equal(closed.length, 1);
  await assert.rejects(waiting.response, { code: 'closed' });
});
