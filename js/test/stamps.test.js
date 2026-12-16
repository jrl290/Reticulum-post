// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Stamps (RETICULUM_BEHAVIOUR.md §13): the vectors of stamp_vectors.json,
// which stock RNS 1.6.2 made, then the searches, on virtual time where an
// endpoint is involved.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { LinkState, VirtualClock } from '../reticulum/index.js';
import { buildAnnounce, readAnnounce } from '../reticulum/announce.js';
import { concat, readUintBE } from '../reticulum/bytes.js';
import { Ed25519Pair, X25519Pair, systemRandom } from '../reticulum/crypto.js';
import { decodePacket } from '../reticulum/packet.js';
import { IV, compress, padded, readBlock, rounds, sha256Sync } from '../reticulum/sha256.js';
import { COUNTER_WORD, searchSlice } from '../reticulum/stamp_search.js';
import {
  ANNOUNCE_STAMP_COST,
  PATH_REQUEST_STAMP_COST,
  announceStampMaterial,
  fixedPointOf,
  groundLinkKeys,
  isWorth,
  productOf,
  readStampExtension,
  searchAnnounceStamp,
  searchPathRequestStamp,
  stampExtension,
  stampTableEntry,
  takeStampOff,
  targetOf,
} from '../reticulum/stamps.js';
import { generate } from '../tools/make_stamp_search.mjs';
import { ScriptedRandom, dataOf, hex, identity, makeEndpoint, settle, unhex } from './helpers.js';

const here = dirname(fileURLToPath(import.meta.url));
const SV = JSON.parse(readFileSync(join(here, '..', 'vectors', 'stamp_vectors.json'), 'utf8'));
const A = SV.announce_stamp;
const L = SV.link_request_stamp;
const P = SV.path_request_stamp;
const T0 = 1790000000;

const material = () => unhex(A.material);
const stamp = () => unhex(A.stamp);
const caseNamed = (name) => A.announces.find((c) => c.case === name);

/** The random bytes and emission time of a raw announce without a ratchet (§6.1). */
function randomHashOf(raw) {
  const randomHash = decodePacket(unhex(raw)).data.subarray(74, 84);
  return { random5: randomHash.slice(0, 5), emittedAt: readUintBE(randomHash.subarray(5, 10)) };
}

/** An endpoint with Bob's lxmf.delivery destination of the vectors. */
async function bobSide(random = new ScriptedRandom()) {
  const side = makeEndpoint({ clock: new VirtualClock(T0), random, name: 'bob' });
  side.dest = await side.endpoint.addDestination(await identity('bob'), 'lxmf.delivery');
  return side;
}

/** An endpoint that has heard the vector announce `name`, and its events. */
async function hearing(name, random = new ScriptedRandom({ fallback: true })) {
  const side = makeEndpoint({ clock: new VirtualClock(T0), random, name: 'alice' });
  side.events = [];
  side.endpoint.on('announce', (event) => side.events.push(event));
  if (name) {
    side.iface.deliver(caseNamed(name).raw);
    await settle(side.endpoint);
  }
  return side;
}

// ---- §13.1 -----------------------------------------------------------------

test('stamp_targets: the table digest, and T[0] is 2^33 (§13.1)', async () => {
  const entries = Array.from({ length: 256 }, (_, f) => stampTableEntry(f).toString()).join(',');
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(entries)));
  assert.equal(hex(digest), SV.stamp_targets.table_digest);
  assert.equal(stampTableEntry(0), 1n << 33n);
});

test('stamp_targets: fixed points, cost bytes and targets (§13.1)', () => {
  for (const example of SV.stamp_targets.examples) {
    const p = fixedPointOf(example.cost);
    assert.equal(p, example.fixed_point, `cost ${example.cost}`);
    // cost_bytes is p with its high byte first; the extension carries it low byte first (§13.2).
    assert.equal(p.toString(16).padStart(4, '0'), example.cost_bytes, `cost ${example.cost}`);
    assert.equal(hex(stampExtension(stamp(), example.cost).subarray(16, 18)), example.cost_bytes.slice(2) + example.cost_bytes.slice(0, 2));
    assert.equal(targetOf(p), BigInt(`0x${example.target}`), `cost ${example.cost}`);
  }
  assert.equal(fixedPointOf(1000), 25600, 'a cost above 100 counts as 100');
  assert.throws(() => fixedPointOf(-1), RangeError);
  assert.throws(() => fixedPointOf('25'), RangeError);
});

// ---- §13.2 -----------------------------------------------------------------

test('announce_stamp: the material, the product, and what the stamp is worth (§13.2)', async () => {
  const bob = await identity('bob');
  assert.equal(hex(announceStampMaterial(unhex(A.destination_hash), bob.publicKey, unhex(A.name_hash))), A.material);
  assert.equal(hex(productOf(material(), stamp())), A.product);
  assert.equal(isWorth(material(), stamp(), A.made_worth), true);
  assert.equal(isWorth(material(), stamp(), A.required), true);
  assert.equal(isWorth(material(), stamp(), 28), false, 'its product is above the target of 28');
  const other = stamp();
  other[13] ^= 1;
  assert.equal(isWorth(material(), other, A.required), false);
});

test('announce_stamp: each raw announce is read back without its extension, and names its link cost (§13.2)', async () => {
  for (const c of A.announces) {
    const read = await readAnnounce(decodePacket(unhex(c.raw)));
    assert.equal(read.ok, true, c.case);
    assert.equal(read.appData === null ? null : hex(read.appData), c.app_data_after_check, c.case);
    assert.equal(read.linkCost, c.link_cost, c.case);
  }
});

test('announce_stamp: an endpoint remembers the stripped app data and the link cost, and says both (§13.2, §13.3)', async () => {
  const side = await hearing(null);
  for (const c of A.announces) {
    side.iface.deliver(c.raw);
    await settle(side.endpoint);
    const known = side.endpoint.known(A.destination_hash);
    const event = side.events.at(-1);
    for (const [what, got] of [
      ['known', known],
      ['event', event],
    ]) {
      assert.equal(got.appData === null ? null : hex(got.appData), c.app_data_after_check, `${c.case}, ${what}`);
      assert.equal(got.linkCost, c.link_cost, `${c.case}, ${what}`);
    }
  }
  assert.equal(side.events.length, A.announces.length);
  assert.equal(side.endpoint.known(A.destination_hash).export().linkCost, 12.5);
});

test('an extension whose stamp is worth too little stays on the app data, and the link cost is forgotten (§13.2, §13.5)', async () => {
  const bob = await identity('bob');
  const side = await hearing('announce-stamped-link-cost');
  assert.equal(side.endpoint.known(A.destination_hash).linkCost, 12.5);
  const appData = concat(unhex('93c0c090'), stampExtension(new Uint8Array(14), 12.5));
  const raw = await buildAnnounce({ identity: bob, nameHash: unhex(A.name_hash), destinationHash: unhex(A.destination_hash), appData, random5: unhex('0102030405'), emittedAt: T0 + 10 });
  side.iface.deliver(raw);
  await settle(side.endpoint);
  const known = side.endpoint.known(A.destination_hash);
  assert.equal(side.events.length, 2, 'the announce is taken');
  assert.equal(hex(known.appData), hex(appData));
  assert.equal(known.linkCost, null);
});

test('what is not an extension is left alone, even with a good stamp (§13.2)', () => {
  const good = stampExtension(stamp(), 0);
  const variants = {
    'too short': good.slice(1),
    'not c1': Uint8Array.of(0xc0, ...good.subarray(1)),
    'top bit of byte 17': Uint8Array.of(...good.subarray(0, 17), 0x80),
    'p above 25600': Uint8Array.of(...good.subarray(0, 16), 0x01, 0x64),
  };
  for (const [what, appData] of Object.entries(variants)) {
    assert.equal(readStampExtension(appData), null, what);
    const taken = takeStampOff(appData, material());
    assert.equal(hex(taken.appData), hex(appData), what);
    assert.equal(taken.linkCost, null, what);
  }
  assert.deepEqual(takeStampOff(null, material()), { appData: null, linkCost: null });
  const largest = Uint8Array.of(...good.subarray(0, 16), 0x00, 0x64);
  assert.equal(takeStampOff(largest, material()).linkCost, 100);
});

test('announce_stamp: announces built from Bob\'s key with the stamp are the vectors, byte for byte (§6.1, §13.2)', async () => {
  const bob = await identity('bob');
  const given = (c) => (c.app_data_given === '' ? null : unhex(c.app_data_given));
  const builds = {
    'announce-stamped': (c) => ({ appData: given(c), stamp: stamp() }),
    'announce-stamped-no-app-data': (c) => ({ appData: given(c), stamp: stamp() }),
    // The browser asks no link cost; this one is laid out by hand.
    'announce-stamped-link-cost': (c) => ({ appData: concat(given(c), stampExtension(stamp(), c.link_cost)) }),
  };
  for (const c of A.announces) {
    const raw = await buildAnnounce({ identity: bob, nameHash: unhex(A.name_hash), destinationHash: unhex(A.destination_hash), ...randomHashOf(c.raw), ...builds[c.case](c) });
    assert.equal(hex(raw), c.raw, c.case);
    assert.equal(hex(raw).endsWith(c.extension), true, c.case);
    assert.equal((await readAnnounce(decodePacket(raw))).ok, true, c.case);
  }
});

test('a destination given the vector stamp carries it on every announce; without one, announces are as before (§13.2)', async () => {
  const c = caseNamed('announce-stamped');
  const side = await bobSide();
  assert.equal(hex(side.dest.stampMaterial), A.material);
  const { random5, emittedAt } = randomHashOf(c.raw);
  assert.equal(emittedAt, T0);

  side.endpoint.clock.set(T0 - 1);
  side.random.push(random5);
  const before = await side.dest.announce(unhex(c.app_data_given));
  assert.equal(hex(before).endsWith(c.app_data_given), true, 'no extension yet');
  assert.equal(before.length, unhex(c.raw).length - 18);

  side.dest.useStamp(stamp());
  side.endpoint.clock.set(T0);
  side.random.push(random5);
  assert.equal(hex(await side.dest.announce(unhex(c.app_data_given))), c.raw);
  side.random.push(randomHashOf(caseNamed('announce-stamped-no-app-data').raw).random5);
  side.endpoint.clock.set(T0 + 1);
  assert.equal(hex(await side.dest.announce()), caseNamed('announce-stamped-no-app-data').raw);
});

test('each announce of a destination carries a later second than the one before, also when its stamp is made within the same second (§6.2)', async () => {
  const side = await bobSide(new ScriptedRandom({ fallback: true }));
  const other = await side.endpoint.addDestination(await identity('bob'), 'lxmf.propagation');
  const second = async (dest = side.dest) => randomHashOf(hex(await dest.announce())).emittedAt;

  side.endpoint.clock.set(T0 + 0.2);
  assert.equal(await second(), T0, 'the real time');
  side.endpoint.clock.set(T0 + 0.6);
  side.dest.useStamp(stamp());
  assert.equal(await second(), T0 + 1);
  assert.equal(await second(), T0 + 2);
  assert.equal(await second(other), T0, 'each destination for itself');
  side.endpoint.clock.set(T0 + 9.9);
  assert.equal(await second(), T0 + 9, 'the real time again');
  side.endpoint.clock.set(T0 - 3600);
  assert.equal(await second(), T0 + 10, 'the clock was set back');
});

test('a stamp not worth 25 over the destination is refused, and the one in use stays (§13.2)', async () => {
  const side = await bobSide();
  side.dest.useStamp(stamp());
  const changed = stamp();
  changed[0] ^= 1;
  for (const bad of [changed, stamp().subarray(0, 13), null]) {
    assert.throws(() => side.dest.useStamp(bad), { code: 'invalid' });
  }
  assert.equal(hex(side.dest.stamp), A.stamp);
  // Bob's stamp is worth nothing in particular over another destination.
  const other = await side.endpoint.addDestination(await identity('bob'), 'lxmf.propagation');
  assert.throws(() => other.useStamp(stamp()), { code: 'invalid' });
});

test('makeStamp searches from the bytes it draws and finds the stamp of the vectors, which then goes on the announce (§13.2)', async () => {
  // The vector's stamp is these 14 bytes with 00271e09 at the end, where the
  // search keeps its counter: starting 9 below it, the search hits it on its 10th try.
  const side = await bobSide(new ScriptedRandom().push('430c458d7e9a0000000000271e00'));
  const progress = [];
  const made = await side.dest.makeStamp({ onProgress: (p) => progress.push(p) });
  assert.equal(hex(made), A.stamp);
  assert.equal(hex(side.dest.stamp), A.stamp);
  assert.deepEqual(progress.at(-1), { tries: 10, expected: 2 ** ANNOUNCE_STAMP_COST });
  const c = caseNamed('announce-stamped');
  side.random.push(randomHashOf(c.raw).random5);
  assert.equal(hex(await side.dest.announce(unhex(c.app_data_given))), c.raw);
});

test('a search cancelled before it starts, or while it runs, stops with "cancelled" (§13.2)', async () => {
  const side = await bobSide(new ScriptedRandom({ fallback: true }));
  const stopped = new AbortController();
  stopped.abort();
  await assert.rejects(side.dest.makeStamp({ signal: stopped.signal }), { code: 'cancelled' });
  assert.equal(side.dest.stamp, null);

  const running = new AbortController();
  const progress = [];
  const search = searchAnnounceStamp(material(), {
    cost: 60,
    signal: running.signal,
    onProgress: (p) => {
      progress.push(p.tries);
      if (progress.length === 3) running.abort();
    },
  });
  await assert.rejects(search, { code: 'cancelled' });
  assert.equal(progress.length, 3);
  assert.ok(progress[0] > 0 && progress[1] > progress[0] && progress[2] > progress[1], `tries after each slice: ${progress}`);
});

test('small real searches find stamps worth their cost; a cost of 0 takes one try (§13.1, §13.2)', async () => {
  for (const cost of [0, 4, 8, 10.5]) {
    const found = await searchAnnounceStamp(material(), { cost });
    assert.equal(found.stamp.length, 14);
    assert.equal(isWorth(material(), found.stamp, cost), true, `cost ${cost}`);
    if (cost === 0) assert.equal(found.tries, 1);
  }
  await assert.rejects(searchAnnounceStamp(material().subarray(1), { cost: 8 }), TypeError);
});

/** Checks searchSlice against productOf over 3,000 counters, kept at byte `counterAt` of the stamps tried after `m`. */
function checkWrittenOutSearch(m, counterAt) {
  const start = IV.slice();
  const w = new Int32Array(64);
  if (m.length > 64) {
    readBlock(m, 0, w);
    compress(start, w);
  }
  const drawn = systemRandom(14);
  readBlock(padded(concat(m.subarray(m.length - (m.length % 64)), drawn), m.length + 14), 0, w);
  const mid = start.slice();
  rounds(mid, w, 0, COUNTER_WORD);
  const top = 2 ** 28;
  const job = { counter: w[COUNTER_WORD], found: false, hit: 0 };
  const first = job.counter;
  const hits = new Set();
  for (let tried = 0; tried < 3000; ) {
    job.found = false;
    tried += searchSlice(w, mid, start[0], top, job, 3000 - tried);
    if (job.found) hits.add(job.hit);
  }
  const expected = new Set();
  for (let i = 0; i < 3000; i++) {
    const counter = (first + i) | 0;
    const candidate = drawn.slice();
    new DataView(candidate.buffer).setInt32(counterAt, counter);
    const product = productOf(m, candidate);
    if (new DataView(product.buffer).getUint32(0) <= top) expected.add(counter);
  }
  assert.ok(expected.size > 100, `${expected.size} hits`);
  assert.deepEqual([...hits].sort(), [...expected].sort());
}

test('the written-out search hits exactly the counters whose product has a first word at most the top', () => {
  checkWrittenOutSearch(material(), 10); // an announce's
  checkWrittenOutSearch(unhex(P.material), 4); // a path request's
});

test('the synchronous SHA-256 gives WebCrypto\'s digests', async () => {
  for (const length of [0, 1, 55, 56, 63, 64, 65, 90, 104, 119, 120, 128, 200, 1000]) {
    const input = systemRandom(length);
    const want = new Uint8Array(await crypto.subtle.digest('SHA-256', input));
    assert.equal(hex(sha256Sync(input)), hex(want), `${length} bytes`);
  }
});

test('reticulum/stamp_search.js is what tools/make_stamp_search.mjs writes', () => {
  assert.equal(readFileSync(join(here, '..', 'reticulum', 'stamp_search.js'), 'utf8'), generate());
});

// ---- §13.3 -----------------------------------------------------------------

test('link_request_stamp: the ground key is worth 12.5, the unground one is not (§13.3)', async () => {
  const ed25519 = await Ed25519Pair.fromSeed(unhex(L.ed25519_seed));
  assert.equal(hex(ed25519.publicKey), L.ed25519_public);
  const linkMaterial = concat(unhex(L.destination_hash), ed25519.publicKey);
  assert.equal(hex(linkMaterial), L.material);
  const x25519 = await X25519Pair.fromPrivate(unhex(L.x25519_private));
  assert.equal(hex(x25519.publicKey), L.x25519_public);
  assert.equal(hex(productOf(linkMaterial, x25519.publicKey)), L.product);
  assert.equal(isWorth(linkMaterial, x25519.publicKey, L.cost), true);
  assert.equal(hex(productOf(linkMaterial, unhex(L.unground_x25519_public))), L.unground_product);
  assert.equal(isWorth(linkMaterial, unhex(L.unground_x25519_public), L.cost), false);
});

test('link_request_stamp: to a destination that named 12.5, the request carries the ground key in the layout of §8.1 (§13.3)', async () => {
  const side = await hearing('announce-stamped-link-cost');
  side.random.push(L.ed25519_seed, L.x25519_private); // the Ed25519 pair first, then the X25519 candidates
  const link = side.endpoint.openLink(unhex(L.destination_hash));
  await link._opening;
  await settle(side.endpoint);
  const [request] = side.iface.take();
  assert.equal(hex(dataOf(request)), L.request_data);
  assert.equal(link.state, LinkState.PENDING);
  assert.equal(link._requestSentAt, T0);
  const found = side.endpoint.log.lines.find((line) => line.message === 'a link key worth the link cost was found');
  assert.equal(found.details.tries, 1);
});

test('a real search grinds a key worth the link cost before the request goes (§13.3)', async () => {
  const side = await hearing(null);
  const bob = await identity('bob');
  await side.endpoint.remember({ publicKey: bob.publicKey, name: 'lxmf.delivery', linkCost: 8 });
  const link = side.endpoint.openLink(unhex(L.destination_hash));
  await link._opening;
  await settle(side.endpoint);
  const [request] = side.iface.take();
  const data = dataOf(request);
  assert.equal(data.length, 64);
  assert.equal(isWorth(concat(unhex(L.destination_hash), data.subarray(32, 64)), data.subarray(0, 32), 8), true);
  assert.equal(link.state, LinkState.PENDING);
});

test('with a link cost of 0, or none known, the request is sent as before, with no search (§13.3)', async () => {
  for (const name of ['announce-stamped', null]) {
    const side = await hearing(name);
    if (!name) await side.endpoint.remember({ publicKey: (await identity('bob')).publicKey, name: 'lxmf.delivery' });
    assert.equal(side.endpoint.known(L.destination_hash).linkCost, name ? 0 : null);
    side.random.push(L.x25519_private, L.ed25519_seed); // the X25519 pair first, as before
    const link = side.endpoint.openLink(unhex(L.destination_hash));
    await settle(side.endpoint);
    assert.equal(link._opening, null);
    const [request] = side.iface.take();
    assert.equal(hex(dataOf(request)), L.request_data);
  }
});

test('a key search that finds nothing in 15 s fails the link with "timeout", sending nothing (§13.3)', async () => {
  const side = await hearing(null);
  await side.endpoint.remember({ publicKey: (await identity('bob')).publicKey, name: 'lxmf.delivery', linkCost: 100 });
  const link = side.endpoint.openLink(unhex(L.destination_hash));
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(link.state, LinkState.PENDING);
  side.clock.set(T0 + 15);
  await link._opening;
  await assert.rejects(link.established, { code: 'timeout' });
  assert.equal(link.closeReason.code, 'timeout');
  assert.match(link.closeReason.reason, /link cost of 100 was found in 15 s/);
  assert.equal(side.iface.take().length, 0);
});

test('closing a link while its key is searched for stops the search and sends nothing (§13.3)', async () => {
  const side = await hearing(null);
  await side.endpoint.remember({ publicKey: (await identity('bob')).publicKey, name: 'lxmf.delivery', linkCost: 100 });
  const link = side.endpoint.openLink(unhex(L.destination_hash));
  await new Promise((resolve) => setTimeout(resolve, 50));
  await link.close();
  await link._opening; // never settles if the search goes on: no key is worth 100
  await assert.rejects(link.established, { code: 'closed' });
  assert.equal(side.iface.take().length, 0);
});

test('groundLinkKeys on its own: the pairs it gives are worth the cost, and an abort stops it', async () => {
  const destinationHash = unhex(L.destination_hash);
  const keys = await groundLinkKeys({ destinationHash, cost: 6 });
  assert.equal(isWorth(concat(destinationHash, keys.ed25519.publicKey), keys.x25519.publicKey, 6), true);
  assert.ok(keys.tries >= 1);
  const stop = new AbortController();
  const search = groundLinkKeys({ destinationHash, cost: 100, signal: stop.signal });
  setTimeout(() => stop.abort(), 50);
  await assert.rejects(search, { code: 'cancelled' });
});

test('a contact\'s link cost is kept by export() and taken back by remember() (§13.3)', async () => {
  const heard = await hearing('announce-stamped-link-cost');
  const kept = heard.endpoint.known(A.destination_hash).export();
  assert.equal(kept.linkCost, 12.5);
  const later = await hearing(null);
  const known = await later.endpoint.remember(kept);
  assert.equal(known.linkCost, 12.5);
  await assert.rejects(later.endpoint.remember({ ...kept, linkCost: -1 }), RangeError);
});

// ---- §13.4 -----------------------------------------------------------------

test('path_request_stamp: the stamp is worth 15.8 over the destination wanted, then the tag (§13.4)', () => {
  assert.equal(P.material, P.destination_hash + P.tag);
  assert.equal(hex(productOf(unhex(P.material), unhex(P.stamp))), P.product);
  assert.equal(P.cost, PATH_REQUEST_STAMP_COST);
  assert.equal(isWorth(unhex(P.material), unhex(P.stamp), P.cost), true);
});

test('path_request_stamp: an endpoint that draws what the vector drew sends its packet, byte for byte (§6.4, §13.4)', async () => {
  // The vector's stamp is these 14 bytes with c3680000 in bytes 4 to 7, where
  // the search keeps its counter: starting 9 below it, the search hits it on its 10th try.
  const side = makeEndpoint({ random: new ScriptedRandom().push(P.tag, '01ed7a1ac367fff7000000000e39'), transportId: unhex(P.transport_id) });
  assert.equal(hex(await side.endpoint.requestPath(unhex(P.destination_hash))), P.raw);
  assert.deepEqual(side.iface.take(), [P.raw]);
  assert.equal(hex(dataOf(P.raw)), P.data);
});

test('each path request has its own tag and stamp, and the endpoint\'s one transport id (§6.4, §13.4)', async () => {
  const transportId = systemRandom(16);
  const side = makeEndpoint({ random: new ScriptedRandom({ fallback: true }), transportId });
  const wanted = unhex(P.destination_hash);
  const tags = new Set();
  for (let i = 0; i < 3; i++) {
    await side.endpoint.requestPath(wanted);
    const data = dataOf(side.iface.take()[0]);
    assert.equal(data.length, 64);
    assert.equal(hex(data.subarray(0, 16)), P.destination_hash);
    assert.equal(hex(data.subarray(16, 32)), hex(transportId));
    assert.equal(hex(data.subarray(48, 50)), 'c100');
    assert.equal(isWorth(concat(wanted, data.subarray(32, 48)), data.subarray(50), 15.8), true);
    tags.add(hex(data.subarray(32, 48)));
  }
  assert.equal(tags.size, 3);
});

test('other packets go out while path requests wait for their stamps, and the requests leave in the order asked (§13.4)', async () => {
  const side = await bobSide(new ScriptedRandom({ fallback: true }));
  for (const n of [1, 2, 3]) side.endpoint.requestPath(new Uint8Array(16).fill(n));
  const announce = hex(await side.dest.announce()); // asked for last
  assert.deepEqual(side.iface.take(), [announce]);
  await side.endpoint.idle();
  assert.deepEqual(side.iface.take().map((raw) => dataOf(raw)[0]), [1, 2, 3]);
});

test('a path request whose endpoint stops while its stamp is searched for is not sent, nor are those waiting or asked for later (§13.4)', async () => {
  const random = new ScriptedRandom({ fallback: true });
  const side = makeEndpoint({ random });
  side.endpoint.random = (n) => {
    if (n === 14) side.endpoint.stop(); // the search has begun: it draws its stamp's bytes
    return random.draw(n);
  };
  const wanted = unhex(P.destination_hash);
  const asked = [side.endpoint.requestPath(wanted), side.endpoint.requestPath(wanted)];
  for (const request of asked) await assert.rejects(request, { code: 'cancelled' });
  await assert.rejects(side.endpoint.requestPath(wanted), { code: 'cancelled' });
  assert.deepEqual(side.iface.take(), []);
});

test('path request searches made one after another let the event loop run between them (§13.4)', async () => {
  let turns = 0;
  let turn = setImmediate(function again() {
    turns++;
    turn = setImmediate(again);
  });
  for (let i = 0; i < 20; i++) {
    const { tries } = await searchPathRequestStamp(unhex(P.destination_hash), unhex(P.tag), { cost: 0 });
    assert.equal(tries, 1); // found at once, so no slice of its own yields
  }
  clearImmediate(turn);
  assert.ok(turns > 0);
  await assert.rejects(searchPathRequestStamp(unhex(P.destination_hash).subarray(1), unhex(P.tag)), TypeError);
});
