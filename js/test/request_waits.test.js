// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// What a request's wait hears (API.md, PendingRequest): every packet that
// arrives on its link while it waits is noted, and a request that times out
// says what came meanwhile, so a failure says where its response stopped.
// A response, or a Resource advertisement, for a request no longer waiting
// is dropped and said, with what became of that request; each advertisement
// that arrives while a request waits is said with what became of it, once.
// Two endpoints talk over memory, on virtual time.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { Identity, VirtualClock } from '../reticulum/index.js';
import { toHex } from '../reticulum/bytes.js';
import { ScriptedRandom, advance, join2, makeEndpoint } from './helpers.js';

const T0 = 1790005000;

// A node (bob) that serves /channel/pull on links to its destination, and a
// client (alice) with a link to it. `answer(request, clock)` is the handler:
// a value, undefined for none, or a promise.
async function linked(answer) {
  const clock = new VirtualClock(T0);
  const alice = makeEndpoint({ clock, random: new ScriptedRandom({ fallback: true }), name: 'alice' });
  const bob = makeEndpoint({ clock, random: new ScriptedRandom({ fallback: true }), name: 'bob' });
  join2(alice, bob, 0.125);
  const bobId = await Identity.create();
  const dest = await bob.endpoint.addDestination(bobId, 'test.app', { acceptLinks: true });
  await alice.endpoint.remember({ publicKey: bobId.publicKey, name: 'test.app', hops: 1 });
  let bobLink = null;
  dest.on('link', (l) => (bobLink = l));
  await dest.handle('/channel/pull', (request) => answer(request, clock));
  const link = alice.endpoint.openLink(dest.hash);
  const all = [alice.endpoint, bob.endpoint];
  await advance(clock, 1, ...all);
  assert.equal(link.state, 'active', 'the link is up');
  return { clock, alice, bob, link, bobLink: () => bobLink, all, step: (seconds) => advance(clock, seconds, ...all) };
}

const warnings = (side, pattern) => side.endpoint.log.lines.filter((l) => l.level === 'warn' && pattern.test(l.message)).map((l) => l.message);
const later = (clock, seconds, value) => new Promise((resolve) => clock.after(seconds, () => resolve(value)));

test('a request that times out says what arrived on its link while it waited, beside its failure, and its message stays short', async () => {
  const quiet = await linked(() => undefined);
  const request = quiet.link.request('/channel/pull', new Uint8Array(16), { timeout: 5 });
  await quiet.step(6);
  await assert.rejects(request.response, (e) => e.code === 'timeout' && e.message === 'no response to /channel/pull within 5.00 s'
    && /^it went as a packet of \d+ bytes, which its interface never said its node took; on the link meanwhile: (nothing|\d+ packets?: a keepalive \(\d+ B\)( ×\d+)?); \d+ other packets? reached this endpoint meanwhile$/.test(e.waitSaid));
  assert.equal(warnings(quiet.alice, new RegExp(`^the request for /channel/pull on link ${quiet.link.idHex} got no response within 5\\.00 s: it went as a packet`)).length, 1);

  const chatty = await linked(() => undefined);
  const waiting = chatty.link.request('/channel/pull', new Uint8Array(16), { timeout: 5 });
  await chatty.step(1);
  // The node sends two data packets on the link while the request waits.
  await chatty.bobLink().send(new Uint8Array(40));
  await chatty.bobLink().send(new Uint8Array(40));
  await chatty.step(5);
  await assert.rejects(waiting.response, (e) => e.code === 'timeout' && /on the link meanwhile: \d+ packets: (a keepalive \(\d+ B\)( ×\d+)?, )?a data packet \(\d+ B\) ×2(, a keepalive \(\d+ B\)( ×\d+)?)?; \d+ other packets? reached this endpoint meanwhile$/.test(e.waitSaid));
});

test('a request packet its interface says was taken says so when it times out', async () => {
  const quiet = await linked(() => undefined);
  const request = quiet.link.request('/channel/pull', new Uint8Array(16), { timeout: 5 });
  await quiet.step(0.5);
  // As a PostInterface does once its node took the packet (sink.carried).
  quiet.alice.endpoint.carried([toHex(request.packetHash)]);
  await quiet.step(6);
  await assert.rejects(request.response, (e) => e.code === 'timeout' && /^it went as a packet of \d+ bytes, which its interface said its node took 0\.\d s after it went;/.test(e.waitSaid));
});

test('a late response is dropped and said: which request it answers, and that it timed out how long before', async () => {
  const late = await linked((request, clock) => later(clock, 8, ['a page']));
  const request = late.link.request('/channel/pull', new Uint8Array(16), { timeout: 5 });
  await late.step(10);
  await assert.rejects(request.response, { code: 'timeout' });
  const said = warnings(late.alice, /^a response of \d+ bytes on link/);
  assert.equal(said.length, 1, JSON.stringify(late.alice.endpoint.log.lines.map((l) => l.message)));
  assert.match(said[0], new RegExp(`answers the request ${request.idHex} for /channel/pull, which failed \\(timeout\\) \\d+\\.\\d s before, and was dropped$`));
});

test('a Resource advertisement while a request waits is said with what became of it: taken as its response, or, late, ignored and why, once', async () => {
  // A response too large for one packet comes as a Resource.
  const big = new Uint8Array(3000).fill(7);
  const taken = await linked(() => big);
  const request = taken.link.request('/channel/pull', new Uint8Array(16), { timeout: 30 });
  await taken.step(20);
  const { data } = await request.response;
  assert.equal(data.length, 3000);
  const said = taken.alice.endpoint.log.lines.filter((l) => /^a Resource advertisement on link/.test(l.message)).map((l) => l.message);
  assert.equal(said.length, 1, JSON.stringify(said));
  assert.match(said[0], /: \d+ bytes in 1 segment\(s\), flags encrypted, (compressed, )?response, for the request [0-9a-f]{32}: taken, as the response to the request for \/channel\/pull \(a request waits \(\/channel\/pull\)\)$/);

  const late = await linked((r, clock) => later(clock, 8, big));
  const timedOut = late.link.request('/channel/pull', new Uint8Array(16), { timeout: 5 });
  await late.step(30);
  await assert.rejects(timedOut.response, { code: 'timeout' });
  // Said once, though the node advertises it again while nothing takes it.
  const ignored = warnings(late.alice, /^a Resource advertisement on link/);
  assert.equal(ignored.length, 1, JSON.stringify(late.alice.endpoint.log.lines.map((l) => l.message)));
  assert.match(ignored[0], new RegExp(`for the request ${timedOut.idHex}: it answers the request ${timedOut.idHex} for /channel/pull, which failed \\(timeout\\) \\d+\\.\\d s before: ignored$`));
});
