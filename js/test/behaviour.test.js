// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// The rules of RETICULUM_BEHAVIOUR.md that the vectors do not pin: our own
// rules, the waits, keepalive and stale, lost reports, size limits, and the
// receiver's choices about Resources. Two endpoints talk over memory, on
// virtual time.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { Identity, KnownDestination, VirtualClock, msgpack, openRatchetStore, sealRatchetStore } from '../reticulum/index.js';
import { concat, toHex } from '../reticulum/bytes.js';
import * as bytes from '../reticulum/bytes.js';
import { Context, MAX_SINGLE_PLAINTEXT, decodePacket, packetHash } from '../reticulum/packet.js';
import { OutgoingResource, ReceiveWindow, ResourceFlag, encodeAdvertisement } from '../reticulum/resource.js';
import { ActionWatch, ProgressWatch } from '../reticulum/watch.js';
import { MemoryStore, ScriptedRandom, VECTORS as V, advance, join2, makeEndpoint, settle, unhex } from './helpers.js';

const T0 = 1790005000;
const isRuleLine = (line) => line.level === 'error' && line.message.startsWith('Too slow: ');
const ruleLines = (side) => side.endpoint.log.lines.filter(isRuleLine);

async function pair({ latency = 0.125, bobOptions = { acceptLinks: true }, hops = 1, decompress = null } = {}) {
  const clock = new VirtualClock(T0);
  const alice = makeEndpoint({ clock, random: new ScriptedRandom({ fallback: true }), name: 'alice' });
  const bob = makeEndpoint({ clock, random: new ScriptedRandom({ fallback: true }), name: 'bob', decompress });
  join2(alice, bob, latency);
  const bobId = await Identity.create();
  const dest = await bob.endpoint.addDestination(bobId, 'test.app', bobOptions);
  await alice.endpoint.remember({ publicKey: bobId.publicKey, name: 'test.app', hops });
  return { clock, alice, bob, dest, bobId, all: [alice.endpoint, bob.endpoint] };
}

async function linked(options = {}) {
  const p = await pair(options);
  let bobLink = null;
  p.dest.on('link', (link) => {
    bobLink = link;
  });
  const aliceLink = p.alice.endpoint.openLink(p.dest.hash, options.aliceLinkOptions || {});
  await advance(p.clock, 1, ...p.all);
  assert.equal(aliceLink.state, 'active');
  assert.ok(bobLink, 'the link came up at the responder');
  return { ...p, aliceLink, bobLink };
}

/** Stops deliveries from `from` to its peer. */
function cut(from) {
  from.iface.autoDeliver = false;
}

const contexts = (side) => side.iface.sent.map((s) => decodePacket(s.raw).context);

// ---- §5.6 receiving -------------------------------------------------------------

test('a str that starts with U+FEFF keeps it (the browser would drop it as a byte-order mark)', () => {
  assert.equal(msgpack.decode(Uint8Array.of(0xa4, 0xef, 0xbb, 0xbf, 0x61)), '\ufeffa');
  assert.equal(bytes.fromUtf8(Uint8Array.of(0xef, 0xbb, 0xbf, 0x62)), '\ufeffb');
  assert.deepEqual(msgpack.decode(msgpack.encode('\ufeffc')), '\ufeffc');
});

test('msgpack reads and writes 256 levels unless told otherwise (a guard of ours)', () => {
  const nest = (n) => concat(new Uint8Array(n).fill(0x91), Uint8Array.of(0xc0));
  msgpack.decode(nest(256));
  assert.throws(() => msgpack.decode(nest(257)), /nested too deeply/);
  const deep = msgpack.decode(nest(493), { maxDepth: 493 });
  assert.throws(() => msgpack.decode(nest(494), { maxDepth: 493 }), /nested too deeply/);
  assert.throws(() => msgpack.encode(deep), /nested too deeply/);
  assert.deepEqual(msgpack.encode(deep, { maxDepth: 493 }), nest(493));
});

test('the browser takes every packet its node delivers up to 516 bytes, one with a transport id too, and drops none for its size (§5.6)', async () => {
  const p = await pair({ latency: 0 });
  cut(p.alice);
  // A transport node passing a packet on toward the browser: header 2, its 16-byte transport id inserted.
  const withTransportId = (raw) => concat(Uint8Array.of(raw[0] | 0x50, raw[1]), new Uint8Array(16).fill(0xee), raw.subarray(2));
  // The largest packet to one address, 499 bytes, and another as 515 with a transport id.
  const got = [];
  p.dest.on('packet', (r) => got.push(r));
  await p.alice.endpoint.send(p.dest.hash, new Uint8Array(MAX_SINGLE_PLAINTEXT).fill(1));
  await p.alice.endpoint.send(p.dest.hash, new Uint8Array(MAX_SINGLE_PLAINTEXT).fill(2));
  const [plain, other] = p.alice.iface.sent.map((x) => x.raw);
  assert.equal(plain.length, 499);
  p.bob.iface.deliver(plain);
  p.bob.iface.deliver(withTransportId(other));
  // An announce of 500 bytes, Reticulum's MTU, as 516 with a transport id: the largest the node delivers.
  const heard = [];
  p.bob.endpoint.on('announce', (a) => heard.push(a));
  const aliceDest = await p.alice.endpoint.addDestination(await Identity.create(), 'test.big', {});
  await aliceDest.announce(new Uint8Array(0));
  const bare = p.alice.iface.sent.at(-1).raw.length;
  await aliceDest.announce(new Uint8Array(500 - bare).fill(3));
  const announce = p.alice.iface.sent.at(-1).raw;
  assert.equal(announce.length, 500);
  assert.equal(withTransportId(announce).length, 516);
  p.bob.iface.deliver(withTransportId(announce));
  await settle(p.bob.endpoint);
  assert.deepEqual(got.map((r) => [r.plaintext.length, r.plaintext[0]]), [[MAX_SINGLE_PLAINTEXT, 1], [MAX_SINGLE_PLAINTEXT, 2]]);
  assert.equal(heard.length, 1, 'the 516-byte announce is taken');
  assert.equal(heard[0].appData.length, 500 - bare);
});

test('receiving drops a packet with an access code, too short, or of 128 hops or more (§5.6)', async () => {
  const p = await pair({ latency: 0 });
  cut(p.alice);
  const got = [];
  p.dest.on('packet', (r) => got.push(r));
  await p.alice.endpoint.send(p.dest.hash, new Uint8Array([1, 2, 3]));
  const raw = p.alice.iface.sent[0].raw;
  const withCode = raw.slice();
  withCode[0] |= 0x80;
  const tooMany = raw.slice();
  tooMany[1] = 128;
  const most = raw.slice();
  most[1] = 127;
  for (const r of [withCode, raw.subarray(0, 19), tooMany, most]) p.bob.iface.deliver(r);
  await settle(p.bob.endpoint);
  assert.equal(got.length, 1);
  assert.equal(got[0].hops, 128, 'a hop is added on arrival');
});

// ---- §4.3 ratchets ----------------------------------------------------------------

test('a ratchet that cannot be stored is dropped, and the announce carries the newest stored one (Our rule §4.3)', async () => {
  const clock = new VirtualClock(T0);
  const store = new MemoryStore();
  const side = makeEndpoint({ clock, random: new ScriptedRandom({ fallback: true }) });
  const id = await Identity.create();
  const dest = await side.endpoint.addDestination(id, 'lxmf.delivery', { ratchets: store });
  const carried = (raw) => (decodePacket(raw).contextFlag ? toHex(decodePacket(raw).data.subarray(84, 116)) : null);

  store.failSaves = true;
  assert.equal(carried(await dest.announce()), null, 'no ratchet was ever stored: none is announced');
  assert.equal(store.value, null);
  assert.ok(side.endpoint.log.lines.some((l) => l.level === 'error' && /could not be stored/.test(l.message)));

  store.failSaves = false;
  clock.set(T0 + 1);
  const first = carried(await dest.announce());
  assert.ok(first, 'the next announce tries again, and rotates');
  assert.equal(store.saves, 1);

  clock.set(T0 + 1 + 1801);
  store.failSaves = true;
  assert.equal(carried(await dest.announce()), first, 'the rotation is undone; the stored ratchet is announced');
  store.failSaves = false;
  clock.set(T0 + 1 + 1802);
  const second = carried(await dest.announce());
  assert.notEqual(second, first, 'the time of the last rotation was put back, so it rotates now');
  const keys = await openRatchetStore(id, store.value);
  assert.equal(keys.length, 2);
});

test('a ratchet store that cannot be read or does not check out is refused and left as it is (§4.3)', async () => {
  const id = await Identity.create();
  const other = await Identity.create();
  for (const stored of [Uint8Array.of(1, 2, 3), await sealRatchetStore(other, [new Uint8Array(32).fill(7)])]) {
    const store = new MemoryStore(stored);
    const side = makeEndpoint({ random: new ScriptedRandom({ fallback: true }) });
    const dest = await side.endpoint.addDestination(id, 'lxmf.delivery', { ratchets: store });
    const raw = await dest.announce();
    assert.equal(decodePacket(raw).contextFlag, false, 'the destination goes on without ratchets');
    assert.equal(store.saves, 0, 'never overwritten');
    assert.equal(store.value, stored);
  }
});

// ---- §6.3 announces ---------------------------------------------------------------

test('an announce with a different key for a known address is refused (§6.3)', async () => {
  const side = makeEndpoint();
  const hash = unhex(V.destination_hashes.examples[0].destination_hash);
  const impostor = await Identity.create();
  side.endpoint._known.set(toHex(hash), new KnownDestination(hash, impostor, new Uint8Array(10)));
  const heard = [];
  side.endpoint.on('announce', (a) => heard.push(a));
  side.iface.deliver(V.announce_without_ratchet.packet);
  await settle(side.endpoint);
  assert.equal(heard.length, 0);
  assert.ok(side.endpoint.known(hash).identity.sameAs(impostor));
});

test('the application learns which of its announces the node took and which the interface lost, and whether one left the device (§5.7)', async () => {
  const side = makeEndpoint({ random: new ScriptedRandom({ fallback: true }) });
  const dest = await side.endpoint.addDestination(await Identity.create(), 'test.app');
  const lost = [];
  const carried = [];
  for (let i = 0; i < 4; i++) await dest.announce(null, { onLost: (report) => lost.push(report), onCarried: (report) => carried.push(report) });
  const [taken, failed, unsent, abandoned] = side.iface.sent.map((s) => s.hash);
  await settle(side.endpoint);
  assert.deepEqual(carried, [], 'the interface has them all, and has said nothing of their node');
  side.iface.sink.carried([taken]);
  side.iface.sink.lost({ hashes: [taken, failed, unsent], unsent: [unsent] });
  side.iface.sink.lost({ hashes: [abandoned], abandoned: true });
  await settle(side.endpoint);
  side.iface.sink.carried([taken, failed, abandoned]);
  await settle(side.endpoint);
  assert.deepEqual(carried, [{ hash: taken }], 'once, and not for one reported lost');
  assert.deepEqual(lost, [
    { hash: failed, abandoned: false, unsent: false },
    { hash: unsent, abandoned: false, unsent: true },
    { hash: abandoned, abandoned: true, unsent: false },
  ]);
});

test('a callback that throws is logged, and the packets reported with its announce are told all the same; one that asked for nothing hears nothing (§5.7)', async () => {
  const side = makeEndpoint({ random: new ScriptedRandom({ fallback: true }) });
  const dest = await side.endpoint.addDestination(await Identity.create(), 'test.app');
  const carried = [];
  const broken = () => {
    throw new Error('the application failed');
  };
  await dest.announce();
  await dest.announce(null, { onCarried: broken });
  await dest.announce(null, { onCarried: ({ hash }) => carried.push(hash) });
  const hashes = side.iface.sent.map((s) => s.hash);
  side.iface.sink.carried(hashes);
  await settle(side.endpoint);
  assert.deepEqual(carried, [hashes[2]]);
  assert.deepEqual(
    side.endpoint.log.lines.filter((l) => l.level === 'error').map((l) => l.message),
    ['telling that an announce was carried failed'],
  );
});

// ---- §6.4 path requests -----------------------------------------------------------

test('a path request not answered 5 s after it was sent is logged once, on a fast connection (§2.7)', async () => {
  const p = await pair({ latency: 0 });
  p.alice.endpoint.setConnectionRoundTrip(0.4);
  await p.alice.endpoint.requestPath(p.dest.hash);
  await advance(p.clock, 5, ...p.all);
  assert.equal(ruleLines(p.alice).length, 0);
  await advance(p.clock, 1, ...p.all);
  assert.deepEqual(ruleLines(p.alice).map((l) => l.message), ['Too slow: a path request being answered: nothing within 5 s of its start']);
});

// ---- §8 links ---------------------------------------------------------------------

test('the responder refuses a link request of the wrong length or mode (§8.1)', async () => {
  const p = await pair({ latency: 0 });
  cut(p.bob);
  cut(p.alice);
  p.alice.endpoint.openLink(p.dest.hash);
  await settle(...p.all);
  const raw = p.alice.iface.sent[0].raw;
  const long = concat(raw, Uint8Array.of(0x00));
  const otherMode = concat(raw, Uint8Array.of(0x41, 0xf4, 0x00).subarray(0, 3));
  otherMode[otherMode.length - 3] = 0x40; // mode 2
  for (const r of [long, otherMode]) p.bob.iface.deliver(r);
  await settle(p.bob.endpoint);
  assert.deepEqual(p.bob.iface.sent, [], 'no proof was sent');
  p.bob.iface.deliver(raw);
  await settle(p.bob.endpoint);
  assert.deepEqual(contexts(p.bob), [Context.LINK_REQUEST_PROOF]);
});

test('a link proof that fails a check does not bring the link up (§8.2)', async () => {
  const p = await pair({ latency: 0 });
  cut(p.bob);
  const link = p.alice.endpoint.openLink(p.dest.hash);
  await settle(...p.all);
  const proof = p.bob.iface.sent[0].raw;
  const badSignature = proof.slice();
  badSignature[20] ^= 1;
  const wrongLength = proof.subarray(0, proof.length - 1);
  for (const r of [badSignature, wrongLength]) p.alice.iface.deliver(r);
  await settle(p.alice.endpoint);
  assert.equal(link.state, 'pending');
  p.alice.iface.deliver(proof);
  await settle(...p.all);
  assert.equal(link.state, 'active');
});

test("the initiator's wait for the proof: 6 s and 6 per hop, 30 s when the hops are not known (§8.9)", async () => {
  for (const [hops, wait] of [[null, 30], [1, 12], [3, 24]]) {
    const clock = new VirtualClock(T0);
    const side = makeEndpoint({ clock, random: new ScriptedRandom({ fallback: true }) });
    const id = await Identity.create();
    const known = await side.endpoint.remember({ publicKey: id.publicKey, name: 'test.app', hops });
    const link = side.endpoint.openLink(known.hash);
    await settle(side.endpoint);
    await advance(clock, wait - 0.01, side.endpoint);
    assert.equal(link.state, 'pending', `still waiting just before ${wait} s`);
    await advance(clock, 0.02, side.endpoint);
    assert.equal(link.state, 'closed');
    assert.equal(link.closeReason.code, 'timeout');
    await assert.rejects(link.established, { code: 'timeout' });
    assert.equal(side.iface.sent.length, 1, 'a pending link closes without sending anything');
  }
});

test('a link request reported lost fails at once; an abandoned exchange fails nothing (Our rule §8.9)', async () => {
  for (const abandoned of [false, true]) {
    const side = makeEndpoint({ random: new ScriptedRandom({ fallback: true }) });
    const id = await Identity.create();
    const known = await side.endpoint.remember({ publicKey: id.publicKey, name: 'test.app' });
    const link = side.endpoint.openLink(known.hash);
    await settle(side.endpoint);
    side.iface.sink.lost({ hashes: [side.iface.sent[0].hash], abandoned });
    await settle(side.endpoint);
    assert.equal(link.state, abandoned ? 'pending' : 'closed');
    if (!abandoned) assert.equal(link.closeReason.code, 'lost');
  }
});

test('the responder closes a link whose round-trip packet never comes, 6 s per hop and 360 s on, sending the close (§8.8, §8.9)', async () => {
  const p = await pair({ latency: 0 });
  cut(p.bob);
  p.alice.endpoint.openLink(p.dest.hash);
  await settle(...p.all);
  assert.equal(p.bob.endpoint._links.size, 1);
  await advance(p.clock, 365.9, ...p.all);
  assert.equal(p.bob.endpoint._links.size, 1);
  await advance(p.clock, 0.2, ...p.all);
  assert.equal(p.bob.endpoint._links.size, 0);
  assert.equal(contexts(p.bob).at(-1), Context.CLOSE, 'a responder in its handshake has the key, and sends the close');
});

test('in its handshake the responder takes only the round trip and a close; its own close is sent (§8.3, §8.8)', async () => {
  for (const whoCloses of ['initiator', 'responder']) {
    const p = await pair({ latency: 0 });
    // Alice's round-trip packet never reaches Bob, so Bob stays in its handshake.
    p.alice.iface.drop = (raw) => decodePacket(raw).context === Context.ROUND_TRIP;
    const link = p.alice.endpoint.openLink(p.dest.hash);
    await settle(...p.all);
    assert.equal(link.state, 'active');
    const bobLink = [...p.bob.endpoint._links.values()][0];
    assert.equal(bobLink.state, 'handshake');
    const before = p.bob.iface.sent.length;
    await link.send(Uint8Array.of(1, 2, 3));
    await p.alice.endpoint.run(() => link._ping(p.clock.now()));
    await settle(...p.all);
    assert.equal(p.bob.iface.sent.length, before, 'a data packet and a ping are dropped, unanswered');
    assert.equal(bobLink.state, 'handshake');
    if (whoCloses === 'initiator') {
      await link.close();
      await settle(...p.all);
      assert.equal(bobLink.state, 'closed', 'a close is taken in the handshake');
    } else {
      await bobLink.close();
      await settle(...p.all);
      assert.equal(contexts(p.bob).at(-1), Context.CLOSE);
      assert.equal(link.state, 'closed', 'the initiator took the close of a link in its handshake');
    }
  }
});

test("the responder answers a ping on the initiator's keepalive interval (Our rule §8.7)", async () => {
  const p = await linked();
  // The responder's own round trip is the larger of the two measurements; make it much larger.
  p.bobLink.rtt = 4;
  assert.equal(p.bobLink.keepalive, 360);
  assert.equal(p.aliceLink.keepalive, (0.25 * 360) / 1.75);
  await advance(p.clock, 3600, ...p.all);
  assert.equal(p.aliceLink.state, 'active', 'every ping was answered, so the link stayed up');
  const pings = p.alice.iface.sent.filter((s) => decodePacket(s.raw).context === Context.KEEPALIVE);
  const answers = p.bob.iface.sent.filter((s) => decodePacket(s.raw).context === Context.KEEPALIVE);
  assert.ok(pings.length >= 60, `${pings.length} pings`);
  assert.equal(answers.length, pings.length);
});

test('a link with nothing heard goes stale, pings once more, and closes 4 round trips and 5 s later (§8.7)', async () => {
  const p = await linked();
  const k = p.aliceLink.keepalive;
  cut(p.bob); // Bob's answers no longer arrive
  cut(p.alice);
  const events = [];
  p.aliceLink.on('stale', () => events.push(['stale', p.clock.now()]));
  p.aliceLink.on('closed', (c) => events.push(['closed', p.clock.now(), c.code]));
  const upAt = p.aliceLink.cameUpAt;
  await advance(p.clock, 2 * k + 10, ...p.all);
  assert.equal(events[0][0], 'stale');
  assert.ok(Math.abs(events[0][1] - (upAt + 2 * k)) < 1e-6);
  const closedAt = events[0][1] + 4 * p.aliceLink.rtt + 5;
  assert.deepEqual(events[1].slice(0, 1), ['closed']);
  assert.ok(Math.abs(events[1][1] - closedAt) < 1e-6);
  assert.equal(events[1][2], 'timeout');
  const sent = contexts(p.alice);
  assert.equal(sent.at(-1), Context.CLOSE, 'the end sends a link close');
  assert.equal(sent.at(-2), Context.KEEPALIVE, 'one more ping as it went stale');
});

test("a link's close says whether this end closed it: its own close(), the other end's, or a timeout", async () => {
  const p = await linked();
  const seen = [];
  p.bobLink.on('closed', (c) => seen.push(['bob', c.code, c.byThisEnd]));
  p.aliceLink.on('closed', (c) => seen.push(['alice', c.code, c.byThisEnd]));
  assert.deepEqual(p.alice.endpoint.links(), [p.aliceLink]);
  assert.deepEqual(p.bob.endpoint.links(), [p.bobLink]);
  await p.aliceLink.close();
  await advance(p.clock, 1, ...p.all);
  assert.deepEqual(seen, [['alice', 'closed', true], ['bob', 'closed', false]]);
  assert.deepEqual(p.alice.endpoint.links(), []);
  assert.deepEqual(p.aliceLink.closeReason, { code: 'closed', reason: 'closed by this end', byThisEnd: true });
  assert.equal(p.bobLink.closeReason.byThisEnd, false);
});

test('any packet makes a stale link active again; a proof alone does not (§8.7)', async () => {
  const p = await linked();
  cut(p.bob);
  const k = p.bobLink.keepalive;
  await advance(p.clock, 2 * k + 0.5, ...p.all);
  assert.equal(p.aliceLink.state, 'stale');
  // A proof of one of Alice's packets: heard, but still stale.
  p.alice.iface.autoDeliver = false;
  const sent = await p.aliceLink.send(Uint8Array.of(1), { expectProof: true });
  const raw = p.alice.iface.sent.at(-1).raw;
  p.bob.iface.deliver(raw);
  await settle(...p.all);
  let pkt = null;
  p.bobLink.once('data', (x) => {
    pkt = x;
  });
  p.bob.iface.deliver(raw);
  await settle(...p.all);
  await pkt.prove();
  p.alice.iface.deliver(p.bob.iface.sent.at(-1).raw);
  await settle(...p.all);
  assert.equal(sent.state, 'proved');
  assert.equal(p.aliceLink.state, 'stale');
  // Any other packet: active again.
  await p.bobLink.send(Uint8Array.of(2));
  p.alice.iface.deliver(p.bob.iface.sent.at(-1).raw);
  await settle(...p.all);
  assert.equal(p.aliceLink.state, 'active');
});

test('a link not up 5 s after its request is logged once, on a fast connection only (§2.7)', async () => {
  for (const [latency, fast, logged] of [[2.5, true, 0], [3, true, 1], [3, false, 0]]) {
    const p = await pair({ latency });
    if (fast) p.alice.endpoint.setConnectionRoundTrip(0.4);
    const link = p.alice.endpoint.openLink(p.dest.hash);
    await advance(p.clock, 20, ...p.all);
    assert.equal(link.state, 'active');
    assert.equal(ruleLines(p.alice).length, logged, `a round trip of ${2 * latency} s, ${fast ? 'fast' : 'slow'}`);
  }
  // Said at the mark even when the link never comes up.
  const p = await pair({ latency: 0 });
  cut(p.alice);
  p.alice.endpoint.setConnectionRoundTrip(1);
  p.alice.endpoint.openLink(p.dest.hash);
  await advance(p.clock, 5.5, ...p.all);
  assert.equal(ruleLines(p.alice).length, 1);
  assert.match(ruleLines(p.alice)[0].message, /a link coming up/);
});

// ---- §9 requests -------------------------------------------------------------------

test('a request sent as a packet fails when its wait runs out (Our rule §9.3)', async () => {
  const p = await linked();
  const request = p.aliceLink.request('/nobody/home', null);
  await settle(...p.all);
  const wait = 6 * 0.25 + 11.25;
  assert.equal(request.wait, wait);
  await advance(p.clock, wait - 0.01, ...p.all);
  assert.equal(request.state, 'delivered');
  await advance(p.clock, 0.02, ...p.all);
  await assert.rejects(request.response, { code: 'timeout' });
});

test('a request reported lost fails at once, unless asked not to; abandoned fails nothing (Our rule §9.3)', async () => {
  for (const [options, abandoned, fails] of [[{}, false, true], [{ failOnLost: false }, false, false], [{}, true, false]]) {
    const p = await linked();
    cut(p.alice);
    const request = p.aliceLink.request('/nobody/home', null, options);
    let delivered = 0;
    request.on('delivered', () => delivered++);
    await settle(...p.all);
    assert.equal(delivered, 1, 'handed on as a packet');
    p.alice.iface.sink.lost({ hashes: [p.alice.iface.sent.at(-1).hash], abandoned });
    await settle(...p.all);
    if (fails) await assert.rejects(request.response, { code: 'lost', unsent: false });
    else assert.equal(request.state, 'delivered');
  }
  // One that never left says so.
  const p = await linked();
  cut(p.alice);
  const request = p.aliceLink.request('/nobody/home', null);
  await settle(...p.all);
  const hash = p.alice.iface.sent.at(-1).hash;
  p.alice.iface.sink.lost({ hashes: [hash], unsent: [hash] });
  await settle(...p.all);
  await assert.rejects(request.response, { code: 'lost', unsent: true, message: 'the request packet never left' });
});

test('the response watch logs a response not begun 5 s after delivery, once; exactly 5 s is within; slow logs nothing (Our rule §9.3, §2.7)', async () => {
  for (const [delay, watch, logged, fast = true] of [[6, true, 1], [4.75, true, 0], [6, false, 0], [6, true, 0, false]]) {
    const p = await linked();
    if (fast) p.alice.endpoint.setConnectionRoundTrip(p.aliceLink.rtt);
    await p.dest.handle('/slow', () => new Promise((resolve) => p.clock.after(delay, () => resolve('late'))));
    const request = p.aliceLink.request('/slow', null, { watch });
    await advance(p.clock, 20, ...p.all);
    assert.equal((await request.response).data, 'late');
    assert.equal(ruleLines(p.alice).length, logged, `a handler taking ${delay} s, watch ${watch}`);
  }
});

test('a request on a closed link fails and sends nothing; a response over the size taken fails it (§9.2, §9.3)', async () => {
  const p = await linked();
  await p.dest.handle('/big', () => new Uint8Array(300));
  const tooBig = p.aliceLink.request('/big', null, { maxResponseSize: 100 });
  await advance(p.clock, 1, ...p.all);
  await assert.rejects(tooBig.response, { code: 'too-large' });
  await p.aliceLink.close();
  await settle(...p.all);
  const before = p.alice.iface.sent.length;
  const late = p.aliceLink.request('/big', null);
  await settle(...p.all);
  await assert.rejects(late.response, { code: 'closed' });
  assert.equal(p.alice.iface.sent.length, before);
});

test('a handler that does not allow the requester sends nothing (§9.1)', async () => {
  const p = await linked();
  let calls = 0;
  await p.dest.handle(
    '/private',
    () => {
      calls++;
      return 'secret';
    },
    { allow: (identity) => identity !== null },
  );
  const anonymous = p.aliceLink.request('/private', null, { timeout: 5 });
  await advance(p.clock, 6, ...p.all);
  await assert.rejects(anonymous.response, { code: 'timeout' });
  assert.equal(calls, 0);
  await p.aliceLink.identify(await Identity.create());
  const identified = p.aliceLink.request('/private', null);
  await advance(p.clock, 1, ...p.all);
  assert.equal((await identified.response).data, 'secret');
});

test('requests and responses too long for a packet go as Resources, both ways (§9.1, §9.2, §10.9)', async () => {
  const p = await linked();
  const big = new Uint8Array(5000).map((_, i) => i % 251);
  await p.dest.handle('/upload', (request) => concat(request.data, request.data));
  const request = p.aliceLink.request('/upload', big);
  await advance(p.clock, 30, ...p.all);
  assert.equal(request.sentAs, 'resource');
  const answer = await request.response;
  assert.equal(answer.data.length, 10000);
  // And the web client answering a node's request on a link it opened (§9).
  await p.aliceLink.handle('/device/deliver', (r) => ({ got: r.data.length }));
  const toDevice = p.bobLink.request('/device/deliver', big);
  await advance(p.clock, 30, ...p.all);
  const reply = (await toDevice.response).data;
  assert.equal(reply.get('got'), 5000);
});

// ---- §10 Resources ---------------------------------------------------------------

test('the sender advertises again up to 4 times, then cancels (§10.10)', async () => {
  const p = await linked({ bobOptions: { acceptLinks: true, resources: 'none' } });
  const resource = p.aliceLink.sendResource(new Uint8Array(2000));
  await advance(p.clock, 60, ...p.all);
  await assert.rejects(resource.done, { code: 'timeout' });
  const sent = contexts(p.alice).filter((c) => c !== Context.KEEPALIVE);
  assert.equal(sent.filter((c) => c === Context.RESOURCE_ADVERTISEMENT).length, 5);
  assert.equal(sent.at(-1), Context.RESOURCE_CANCEL);
  assert.equal(contexts(p.bob).filter((c) => c === Context.RESOURCE_REJECT).length, 0, "an advertisement the owner doesn't take is ignored");
});

test('the receiver asks again 16 times, then gives up with a refusal; the silence is logged (§10.10)', async () => {
  const p = await linked({ bobOptions: { acceptLinks: true, resources: 'all' } });
  p.bob.endpoint.setConnectionRoundTrip(0.25);
  let transfer = null;
  p.bobLink.on('resource', (t) => {
    transfer = t;
  });
  // The parts Alice sends never reach Bob; everything else does, so the link stays up.
  p.alice.iface.drop = (raw) => decodePacket(raw).context === Context.RESOURCE_PART;
  const resource = p.aliceLink.sendResource(new Uint8Array(3000));
  await advance(p.clock, 1, ...p.all);
  assert.ok(transfer);
  const startedAt = p.clock.now();
  // A responder never pings, so Alice sends a little now and then to keep Bob hearing her.
  for (let t = 0; t < 300; t += 20) {
    await p.aliceLink.send(Uint8Array.of(0));
    await advance(p.clock, 20, ...p.all);
  }
  await assert.rejects(transfer.done, { code: 'timeout' });
  const requests = contexts(p.bob).filter((c) => c === Context.RESOURCE_PART_REQUEST).length;
  assert.equal(requests, 17, 'the first request and 16 more');
  assert.equal(contexts(p.bob).filter((c) => c !== Context.KEEPALIVE).at(-1), Context.RESOURCE_REJECT);
  assert.equal(ruleLines(p.bob).length, 1, 'one silence, logged once');
  await assert.rejects(resource.done, { code: 'rejected' });
  assert.equal(p.aliceLink.state, 'active');
  void startedAt;
});

test('the progress watch: more than 5 s of silence is logged once per silence; exactly 5 s is within (§10.10)', async () => {
  const clock = new VirtualClock(T0);
  const lines = [];
  const endpoint = { clock, fastConnection: true, log: (level, message) => lines.push({ level, message }) };
  const watch = new ProgressWatch(endpoint, 'a test transfer');
  clock.set(T0 + 5);
  watch.progress(); // exactly 5 s: within the rule
  clock.set(T0 + 5);
  clock.fireDue();
  assert.equal(lines.length, 0);
  for (let t = 5; t < 40; t += 0.5) {
    clock.set(T0 + t);
    clock.fireDue();
  }
  assert.equal(lines.length, 1, 'one silence, one line');
  watch.progress();
  for (let t = 40; t < 60; t += 0.5) {
    clock.set(T0 + t);
    clock.fireDue();
  }
  assert.equal(lines.length, 2);
  watch.stop();
  // An action watch: said once at the 5-second mark; exactly 5 s is within.
  const onTime = new ActionWatch(endpoint, 'an action on time');
  clock.set(clock.now() + 5);
  clock.fireDue();
  onTime.succeeded();
  assert.equal(lines.length, 2, 'exactly 5 s is within the rule');
  const never = new ActionWatch(endpoint, 'an action that never ends');
  clock.set(clock.now() + 5.01);
  clock.fireDue();
  assert.equal(lines.length, 3, 'said at the mark, though nothing ever comes');
  never.succeeded();
  endpoint.fastConnection = false;
  new ActionWatch(endpoint, 'an action on a slow connection');
  clock.set(clock.now() + 10);
  clock.fireDue();
  assert.equal(lines.length, 3, 'a slow connection has no 5-second limit');
});

test('a split Resource is put together in order and taken as one (§10.8)', async () => {
  const p = await linked({ bobOptions: { acceptLinks: true, resources: 'all' } });
  const transfers = [];
  p.bobLink.on('resource', (t) => transfers.push(t));
  const a = new Uint8Array(2000).fill(1);
  const b = new Uint8Array(1500).fill(2);
  const first = new OutgoingResource(p.aliceLink, a, { split: { segment: 1, segments: 2, originalHash: null, totalSize: 3500 } });
  await p.alice.endpoint.run(() => first._start());
  await advance(p.clock, 5, ...p.all);
  await first.done;
  assert.equal(transfers.length, 1);
  assert.equal(transfers[0].state, 'between-segments');
  const second = new OutgoingResource(p.aliceLink, b, { split: { segment: 2, segments: 2, originalHash: first.hash, totalSize: 3500 } });
  await p.alice.endpoint.run(() => second._start());
  await advance(p.clock, 5, ...p.all);
  await second.done;
  assert.equal(transfers.length, 1, 'one transfer for both segments');
  const whole = await transfers[0].done;
  assert.deepEqual(whole, concat(a, b));
});

test('what the receiver takes: a request Resource without handlers is ignored; metadata is refused (§10.9, §10.10)', async () => {
  const p = await linked({ bobOptions: { acceptLinks: true, resources: 'all' } });
  const request = p.aliceLink.request('/no/handler', new Uint8Array(1000), { timeout: 2 });
  await advance(p.clock, 1, ...p.all);
  assert.equal(contexts(p.bob).filter((c) => c === Context.RESOURCE_REJECT || c === Context.RESOURCE_PART_REQUEST).length, 0);
  void request;
  // An advertisement with metadata gets a refusal.
  const ad = encodeAdvertisement({
    transferSize: 64,
    dataSize: 10,
    partCount: 1,
    hash: new Uint8Array(32).fill(9),
    randomHash: new Uint8Array(4),
    originalHash: new Uint8Array(32).fill(9),
    segment: 1,
    segments: 1,
    requestId: null,
    flags: ResourceFlag.ENCRYPTED | ResourceFlag.METADATA,
    hashmap: new Uint8Array(4),
  });
  await p.alice.endpoint.run(() => p.aliceLink._sendEncrypted(Context.RESOURCE_ADVERTISEMENT, ad));
  await advance(p.clock, 1, ...p.all);
  assert.ok(contexts(p.bob).includes(Context.RESOURCE_REJECT));
});

test('a compressed response is refused, said once with the request it answers, and the request fails (§10.10)', async () => {
  const p = await linked();
  const request = p.aliceLink.request('/big/answer', null);
  await settle(...p.all);
  const ad = encodeAdvertisement({
    transferSize: 1000,
    dataSize: 5000,
    partCount: 3,
    hash: new Uint8Array(32).fill(5),
    randomHash: new Uint8Array(4).fill(6),
    originalHash: new Uint8Array(32).fill(5),
    segment: 1,
    segments: 1,
    requestId: request.id,
    flags: ResourceFlag.ENCRYPTED | ResourceFlag.COMPRESSED | ResourceFlag.RESPONSE,
    hashmap: new Uint8Array(12),
  });
  await p.bob.endpoint.run(() => p.bobLink._sendEncrypted(Context.RESOURCE_ADVERTISEMENT, ad));
  await advance(p.clock, 1, ...p.all);
  await assert.rejects(request.response, { code: 'refused', message: /compressed/ });
  const said = p.alice.endpoint.log.lines.filter((l) => /was refused/.test(l.message));
  assert.equal(said.length, 1);
  assert.match(said[0].message, new RegExp(`a response Resource, the response to the request ${request.idHex} for /big/answer, on link ${p.aliceLink.idHex} was refused: it is compressed`));
  assert.ok(contexts(p.alice).includes(Context.RESOURCE_REJECT));
});

test('several Resources in flight on one link each take only their own parts (§10.5)', async () => {
  const p = await linked({ bobOptions: { acceptLinks: true, resources: 'all' } });
  const got = [];
  p.bobLink.on('resource', (t) => got.push(t.done));
  const one = new Uint8Array(6000).fill(3);
  const two = new Uint8Array(7000).fill(4);
  const r1 = p.aliceLink.sendResource(one);
  const r2 = p.aliceLink.sendResource(two);
  await advance(p.clock, 30, ...p.all);
  await Promise.all([r1.done, r2.done]);
  const results = await Promise.all(got);
  assert.deepEqual(results.map((r) => r.length).sort(), [6000, 7000]);
  assert.ok(results.every((r) => r.every((x) => x === r[0])));
});

test('closing a link fails its requests and Resources (§8.8)', async () => {
  const p = await linked({ bobOptions: { acceptLinks: true, resources: 'all' } });
  cut(p.bob);
  const request = p.aliceLink.request('/x', null);
  const resource = p.aliceLink.sendResource(new Uint8Array(2000));
  await settle(...p.all);
  await p.aliceLink.close();
  await assert.rejects(request.response, { code: 'closed' });
  await assert.rejects(resource.done, { code: 'closed' });
  void msgpack;
  void packetHash;
});

test('an advertisement that opens but is not valid closes the link (§10.3)', async () => {
  const valid = {
    t: 64, d: 10, n: 1, h: new Uint8Array(32).fill(9), r: new Uint8Array(4), o: new Uint8Array(32).fill(9),
    i: 1, l: 1, q: null, f: ResourceFlag.ENCRYPTED, m: new Uint8Array(4),
  };
  const missingQ = { ...valid };
  delete missingQ.q;
  for (const [what, ad] of [['a key missing', missingQ], ['a transfer of more than 3 × 1,048,575', { ...valid, t: 3 * 1048575 + 1 }], ['not a map', [1, 2]]]) {
    const p = await linked({ bobOptions: { acceptLinks: true, resources: 'all' } });
    await p.alice.endpoint.run(() => p.aliceLink._sendEncrypted(Context.RESOURCE_ADVERTISEMENT, msgpack.encode(ad)));
    await advance(p.clock, 1, ...p.all);
    assert.equal(p.bobLink.state, 'closed', what);
    assert.equal(p.aliceLink.state, 'closed', `${what}: the close was sent`);
  }
});

test('which parts a request names: a window that ends on the last known map hash (§10.4)', async () => {
  const p = await linked({ latency: 0, bobOptions: { acceptLinks: true, resources: 'all' } });
  p.bobLink._resourceWindow = 7; // carried over: 7, 8, 9, then 10 parts a round reach part 74 exactly
  const seen = [];
  p.bob.iface.drop = null;
  const resource = p.aliceLink.sendResource(new Uint8Array(36900).map((_, i) => i % 253));
  await settle(...p.all);
  await resource.done;
  for (const { raw } of p.bob.iface.sent) {
    const packet = decodePacket(raw);
    if (packet.context !== Context.RESOURCE_PART_REQUEST) continue;
    const plaintext = await p.aliceLink._key.open(packet.data);
    const more = plaintext[0] === 0xff;
    seen.push([more ? 'ff' : '00', (plaintext.length - (more ? 37 : 33)) / 4]);
  }
  assert.deepEqual(seen, [['00', 7], ['00', 8], ['00', 9], ['00', 10], ['00', 10], ['00', 10], ['00', 10], ['00', 10], ['ff', 0], ['00', 6]]);
});

test('the receive window: fast and very slow measures, growing and shrinking, a window carried over the ceiling (§10.4)', () => {
  const fast = new ReceiveWindow();
  for (let i = 0; i < 3; i++) fast.measure(7000);
  assert.equal(fast.ceiling, 10);
  fast.measure(6250.5);
  assert.equal(fast.ceiling, 75, 'the fourth fast measure; one round can add two');
  const slow = new ReceiveWindow();
  slow.measureRound(100);
  slow.measureRound(249);
  assert.equal(slow.ceiling, 4);
  const notSlow = new ReceiveWindow();
  notSlow.measure(7000);
  notSlow.measureRound(100);
  notSlow.measureRound(100);
  assert.equal(notSlow.ceiling, 10, 'very slow counts only before any fast round');
  const w = new ReceiveWindow();
  w.grow();
  assert.deepEqual([w.window, w.floor], [5, 2]);
  w.grow();
  assert.deepEqual([w.window, w.floor], [6, 3]);
  w.shrink();
  assert.deepEqual([w.window, w.ceiling], [5, 8], 'the ceiling drops one, and one more while it is more than 3 above the window');
  const carried = new ReceiveWindow(30);
  carried.grow();
  assert.equal(carried.window, 30, 'a window carried over above the ceiling does not grow');
  carried.shrink();
  assert.deepEqual([carried.window, carried.ceiling], [29, 9]);
});
