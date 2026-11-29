// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// The browser's side of the POST protocol (spec/POST.md): the signed
// registration against the vectors in php/tests/vectors/, and the client's
// rules of §14 against a node played in memory.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

import { Endpoint, Identity, VirtualClock } from '../reticulum/index.js';
import { toHex, fromHex, utf8 } from '../reticulum/bytes.js';
import { PostInterface } from '../post/post_interface.js';
import { decryptSessionToken, signRegistration } from '../post/registration.js';
import { ScriptedRandom, quietLog } from './helpers.js';

const here = dirname(fileURLToPath(import.meta.url));
const REG = JSON.parse(readFileSync(join(here, '..', '..', 'php', 'tests', 'vectors', 'registration_vectors.json'), 'utf8'));

test('the signed registration matches the vectors (spec §4.1, §4.2)', async () => {
  const browser = await Identity.fromPrivateKey(fromHex(REG.identities.browser.private_key_hex));
  assert.equal(browser.hashHex, REG.identities.browser.identity_hash_hex);
  const cases = REG.registrations.filter((r) => r.identity === 'browser');
  assert.equal(cases.length, 2);
  for (const r of cases) {
    const b = r.request_body;
    const { body, signed } = await signRegistration(browser, { name: b.name, bitrate: b.bitrate, mtu: b.mtu, mode: b.metadata.mode }, b.registration.challenge);
    assert.equal(toHex(signed), r.signed_bytes_hex, r.id);
    assert.equal(body.registration.signature, r.signature_hex, r.id);
    assert.deepEqual(body, b, r.id);
  }
});

test('the session token decrypts, and a tampered or foreign one does not (spec §4.6)', async () => {
  const browser = await Identity.fromPrivateKey(fromHex(REG.identities.browser.private_key_hex));
  for (const r of REG.registrations.filter((x) => x.identity === 'browser')) {
    assert.equal(await decryptSessionToken(browser, r.encrypted_token.session_token_encrypted_hex), r.encrypted_token.plaintext_utf8);
  }
  for (const t of REG.tokens_negative) {
    // `identity` is who tries to decrypt it: the browser for a tampered token, the gateway for the browser's own.
    const who = await Identity.fromPrivateKey(fromHex(REG.identities[t.identity].private_key_hex));
    assert.equal(await decryptSessionToken(who, t.session_token_encrypted_hex), null, t.id);
  }
  assert.equal(await decryptSessionToken(browser, 'zz'), null);
});

/** A PHP node in memory: it answers the challenge, a signed registration and exchanges. */
class FakeNode {
  constructor(identityForTokens) {
    this.identity = identityForTokens;
    this.calls = [];
    this.uploads = [];
    this.queue = []; // base64 packets for the browser
    this.batch = null;
    this.next = []; // overrides for the next answers: { path, status, json, text, hang }
    this.token = 'ab'.repeat(32);
    this.interfaceId = 'cd'.repeat(16);
    this.registrations = 0;
    this.maxPacketBytes = 516; // what the registration answer says; undefined says nothing
    this.fetch = (url, init) => this._answer(url, init);
  }

  async _answer(url, init) {
    const path = new URL(url).pathname;
    const body = JSON.parse(init.body);
    this.calls.push({ path, body });
    const override = this.next.findIndex((o) => o.path === path);
    if (override >= 0) {
      const o = this.next.splice(override, 1)[0];
      if (o.hang) {
        return new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError'))));
      }
      if (o.networkError) throw new TypeError('fetch failed');
      return new Response(o.text ?? JSON.stringify(o.json ?? {}), { status: o.status ?? 200 });
    }
    if (path.endsWith('/challenge')) {
      return Response.json({ status: 'challenge', version: 1, identity_hash: this.identity.hashHex, challenge: '00'.repeat(48) });
    }
    if (path.endsWith('/register')) {
      this.registrations++;
      const encrypted = await this.identity.encrypt(utf8(this.token));
      return Response.json({
        status: 'registered',
        interface_id: this.interfaceId,
        identity_hash: this.identity.hashHex,
        session_token_encrypted: toHex(encrypted),
        idle_exchange_interval_ms: 1000,
        max_batch_packets: 64,
        max_packet_bytes: this.maxPacketBytes,
      });
    }
    if (path.endsWith('/exchange')) {
      if (body.session_token !== this.token) return Response.json({ error: 'unauthorized', message: 'no' }, { status: 401 });
      if (body.packets.length) this.uploads.push(...body.packets);
      if (this.batch && body.ack_batch_ids.includes(this.batch.id)) this.batch = null;
      if (!this.batch && this.queue.length) this.batch = { id: 'b'.repeat(24), packets: this.queue.splice(0) };
      return Response.json({
        status: 'accepted',
        batch_id: body.batch_id ?? null,
        accepted_packets: body.packets.length,
        acked_batches: 0,
        delivery_batch_id: this.batch ? this.batch.id : null,
        delivery_packets: this.batch ? this.batch.packets : [],
        delivery_more: false,
        idle_exchange_interval_ms: 1000,
      });
    }
    return Response.json({ error: 'not found', message: 'Not found' }, { status: 404 });
  }
}

async function setup() {
  const clock = new VirtualClock(1790005000);
  const identity = await Identity.create();
  const node = new FakeNode(identity);
  const log = quietLog();
  const iface = new PostInterface({ url: 'http://node.test/reticulum', identity, clock, fetch: node.fetch, log, page: null, beacon: null });
  const received = [];
  const lost = [];
  const carried = [];
  iface.connect({ receive: (raw) => received.push(toHex(raw)), lost: (r) => lost.push(r), carried: (h) => carried.push(...h) });
  return { clock, identity, node, iface, received, lost, carried, log };
}

const tick = () => new Promise((r) => setImmediate(r));
async function waitFor(fn, what) {
  for (let i = 0; i < 400; i++) {
    if (fn()) return;
    await tick();
  }
  throw new Error(`timed out waiting for ${what}`);
}

test('registers signed, carries packets up in order, delivers and acknowledges (spec §4, §5, §14)', async () => {
  const s = await setup();
  const ups = [];
  s.iface.on('up', () => ups.push(1));
  s.node.queue.push(btoa('\x01\x02\x03'));
  await s.iface.start();
  await waitFor(() => ups.length === 1, 'up');
  assert.equal(s.node.registrations, 1);
  assert.equal(s.iface.isRegistered, true);
  assert.deepEqual(s.received, ['010203']);
  // The next exchange acknowledges the batch at once.
  await waitFor(() => s.node.calls.filter((c) => c.path.endsWith('/exchange')).length >= 2, 'the acknowledging exchange');
  const exchanges = s.node.calls.filter((c) => c.path.endsWith('/exchange'));
  assert.deepEqual(exchanges[1].body.ack_batch_ids, ['b'.repeat(24)]);
  // Two packets, in the order sent, each upload with its own batch id.
  s.iface.send(Uint8Array.of(9, 9), 'h1');
  s.iface.send(Uint8Array.of(8, 8), 'h2');
  await waitFor(() => s.node.uploads.length === 2, 'the uploads');
  assert.deepEqual(s.node.uploads, [btoa('\x09\x09'), btoa('\x08\x08')]);
  const uploads = s.node.calls.filter((c) => c.path.endsWith('/exchange') && c.body.packets.length).map((c) => c.body.batch_id);
  for (const id of uploads) assert.match(id, /^web-\d+-\d+$/);
  assert.equal(new Set(uploads).size, uploads.length);
  assert.ok(s.node.calls.filter((c) => c.path.endsWith('/exchange') && !c.body.packets.length).every((c) => c.body.batch_id === undefined), 'a batch id goes only with packets');
  assert.deepEqual(s.carried, ['h1', 'h2']);
  // A packet longer than the node takes is refused when it is queued; one of its size is taken.
  s.iface.send(new Uint8Array(516), 'h3');
  assert.throws(() => s.iface.send(new Uint8Array(517), 'big'), { code: 'too-long' });
  await waitFor(() => s.node.uploads.length === 3, 'the 516-byte upload');
  await s.iface.disconnect();
});

test("the interface refuses only packets over the node's max_packet_bytes: 516 until it says (spec §2, §14; R§5.3)", async () => {
  assert.equal(PostInterface.MAX_PACKET_BYTES, 516);
  for (const [says, limit] of [[600, 600], [400, 400], [undefined, 516]]) {
    const s = await setup();
    assert.equal(s.iface.maxPacketBytes, 516, 'before registering');
    s.node.maxPacketBytes = says;
    await s.iface.start();
    await waitFor(() => s.iface.isUp, 'up');
    assert.equal(s.iface.maxPacketBytes, limit, `the node says ${says}`);
    s.iface.send(new Uint8Array(limit), 'at the limit');
    assert.throws(() => s.iface.send(new Uint8Array(limit + 1), 'over'), { code: 'too-long' });
    await s.iface.disconnect();
  }
});

test('a failed exchange reports its packets lost and backs off 2 s, then 4 s; any success resets it (spec §14)', async () => {
  const s = await setup();
  await s.iface.start();
  await waitFor(() => s.iface.isUp, 'up');
  s.node.next.push({ path: '/reticulum/v1/interfaces/exchange', status: 500, json: { error: 'internal error', message: 'x' } });
  s.iface.send(Uint8Array.of(1), 'p1');
  await waitFor(() => s.lost.length === 1, 'lost');
  assert.deepEqual(s.lost[0].hashes, ['p1']);
  assert.equal(s.lost[0].abandoned, false);
  assert.equal(s.iface.isDown, true);
  assert.throws(() => s.iface.send(Uint8Array.of(2), 'p2'), { code: 'no-interface' }, 'a down interface takes nothing');
  assert.equal(s.clock.nextDue() - s.clock.now() >= 2 - 1e-9, true);
  s.node.next.push({ path: '/reticulum/v1/interfaces/exchange', networkError: true });
  s.clock.set(s.clock.now() + 2);
  s.clock.fireDue();
  await waitFor(() => s.log.lines.some((l) => /next attempt in 4 s/.test(l.message)), 'the second backoff');
  s.clock.set(s.clock.now() + 4);
  s.clock.fireDue();
  await waitFor(() => s.iface.isUp, 'up again');
  await s.iface.disconnect();
});

test('a 401 registers again at once and reports the packets lost; 409 session_superseded stops (spec §8, §9, §14)', async () => {
  const s = await setup();
  await s.iface.start();
  await waitFor(() => s.iface.isUp, 'up');
  s.node.token = 'ef'.repeat(32); // the node forgot the session: the next exchange gets 401
  s.iface.send(Uint8Array.of(7), 'p7');
  await waitFor(() => s.node.registrations === 2, 'the second registration');
  await waitFor(() => s.iface.isUp, 'up again');
  assert.deepEqual(s.lost[0].hashes, ['p7']);
  const stops = [];
  s.iface.on('stopped', (r) => stops.push(r));
  s.node.next.push({ path: '/reticulum/v1/interfaces/exchange', status: 409, json: { error: 'session_superseded', message: 'm' } });
  s.clock.set(s.clock.now() + 1);
  s.clock.fireDue();
  await waitFor(() => stops.length === 1, 'stopped');
  assert.equal(stops[0], PostInterface.STOP_SUPERSEDED);
  assert.throws(() => s.iface.send(Uint8Array.of(1), 'p'), { code: 'no-interface' });
});

test('a check abandons a hung exchange; its packets are lost, marked abandoned (spec §14)', async () => {
  const s = await setup();
  await s.iface.start();
  await waitFor(() => s.iface.isUp, 'up');
  s.node.next.push({ path: '/reticulum/v1/interfaces/exchange', hang: true });
  s.iface.send(Uint8Array.of(5), 'p5');
  await tick();
  s.clock.set(s.clock.now() + 5.5);
  s.clock.fireDue();
  assert.ok(s.log.lines.some((l) => /§1 violation: the exchange request to the PHP node has no answer 5 s/.test(l.message)));
  s.iface.check('online');
  await waitFor(() => s.lost.length === 1, 'lost');
  assert.equal(s.lost[0].abandoned, true);
  assert.deepEqual(s.lost[0].hashes, ['p5']);
  await waitFor(() => s.node.calls.filter((c) => c.path.endsWith('/exchange')).length >= 3, 'the exchange after the check');
  await s.iface.disconnect();
});

test('a second 409 stale_challenge stops, and a challenge answered 404 registers the legacy way (spec §4.4, §4.5)', async () => {
  {
    const s = await setup();
    const stops = [];
    s.iface.on('stopped', (r) => stops.push(r));
    for (let i = 0; i < 2; i++) s.node.next.push({ path: '/reticulum/v1/interfaces/register', status: 409, json: { error: 'stale_challenge', message: 'm' } });
    await s.iface.start();
    await waitFor(() => stops.length === 1, 'stopped');
    assert.equal(stops[0], PostInterface.STOP_STALE_CHALLENGE);
    assert.equal(s.node.calls.filter((c) => c.path.endsWith('/challenge')).length, 2, 'one new challenge after the first 409');
  }
  {
    const s = await setup();
    s.node.next.push({ path: '/reticulum/v1/interfaces/challenge', status: 404, json: { error: 'not found', message: 'Not found' } });
    s.node.next.push({ path: '/reticulum/v1/interfaces/register', json: { status: 'registered', interface_id: 'aa'.repeat(16), session_token: s.node.token } });
    await s.iface.start();
    await waitFor(() => s.iface.isUp, 'up');
    const legacy = s.node.calls.find((c) => c.path.endsWith('/register')).body;
    assert.equal(legacy.registration, undefined);
    assert.equal(legacy.metadata.identity_hash, s.identity.hashHex);
    await s.iface.disconnect();
  }
});

test('at disconnect, a failed last exchange and what was still queued are reported lost (spec §14)', async () => {
  const s = await setup();
  await s.iface.start();
  await waitFor(() => s.iface.isUp, 'up');
  s.node.next.push({ path: '/reticulum/v1/interfaces/exchange', status: 500, json: { error: 'internal error', message: 'x' } });
  s.iface.send(Uint8Array.of(1), 'in-the-exchange');
  s.iface.send(Uint8Array.of(2), 'still-queued');
  await s.iface.disconnect();
  assert.deepEqual(s.lost.map((r) => [r.hashes, r.unsent]), [[['in-the-exchange'], []], [['still-queued'], ['still-queued']]]);
  assert.throws(() => s.iface.send(Uint8Array.of(3), 'after'), { code: 'no-interface' });
});

test('the endpoint and the PostInterface together: a packet sent is carried, one received is taken in', async () => {
  const s = await setup();
  const endpoint = new Endpoint({ clock: s.clock, random: new ScriptedRandom({ fallback: true }).fn, log: quietLog() });
  endpoint.attach(s.iface);
  await s.iface.start();
  await waitFor(() => s.iface.isUp, 'up');
  await endpoint.requestPath(new Uint8Array(16).fill(1));
  await waitFor(() => s.node.uploads.length === 1, 'the path request upload');
  assert.equal(endpoint._outbound.size, 0);
  await s.iface.disconnect();
});
