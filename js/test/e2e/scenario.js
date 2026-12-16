// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// The end-to-end scenario: this library, through a PHP node and a stock
// rnsd with PostInterface, against a stock RNS peer (peer.py), both of the
// version run.js finds in its Python environment (1.5.2 and 1.6.2 pass).
// The same module runs under Node (run.js) and in a real browser page
// (page.html). `peer` is the peer's control: `command(obj)` and
// `next(event, { where, seconds })`.
//
// It covers announces both ways and a path request, a link opened from each
// side, requests and responses both ways, a multi-part Resource each way,
// and the proof of a directly sent packet each way.

import { Endpoint, Identity, takeStampOff } from '../../reticulum/index.js';
import { fromHex, toHex, utf8 } from '../../reticulum/bytes.js';
import { sha256, systemRandom } from '../../reticulum/crypto.js';
import { PostInterface } from '../../post/post_interface.js';

const STEP_SECONDS = 30; // a bound that turns a step that never ends into a failure, never a pass
// The same, for the peer's first announce: RNS 1.6.2 sends it once it has
// found the destination's stamp, a search with no upper limit to its time.
// The searches timed for this bound took from 17 seconds to 10 minutes.
const FIRST_ANNOUNCE_SECONDS = 30 * 60;

function within(promise, what, seconds = STEP_SECONDS) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`${what}: nothing within ${seconds} s`)), seconds * 1000);
    }),
  ]).finally(() => clearTimeout(timer));
}

function announceFrom(endpoint, hashHex, where = () => true) {
  return new Promise((resolve) => {
    const off = endpoint.on('announce', (a) => {
      if (toHex(a.destinationHash) === hashHex && where(a)) {
        off();
        resolve(a);
      }
    });
  });
}

const text = (bytes) => new TextDecoder().decode(bytes);

/** Waits (bounded) until the node's /health says `ready(health)`. */
async function nodeReady(url, ready, what, seconds) {
  const deadline = Date.now() + seconds * 1000;
  for (;;) {
    try {
      const health = await (await fetch(`${url}/health`)).json();
      if (ready(health)) return health;
    } catch {
      // not answering yet
    }
    if (Date.now() > deadline) throw new Error(`${what}: not within ${seconds} s`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

export async function runScenario({ url, peer, say = (line) => console.log(line) }) {
  const results = [];
  const pass = (name, detail = '') => {
    results.push({ name, ok: true, detail });
    say(`PASS ${name}${detail ? ` (${detail})` : ''}`);
  };
  const expect = (condition, name, detail = '') => {
    if (!condition) {
      results.push({ name, ok: false, detail });
      say(`FAIL ${name}${detail ? ` (${detail})` : ''}`);
      throw new Error(`${name} failed${detail ? `: ${detail}` : ''}`);
    }
    pass(name, detail);
  };
  const lines = [];
  const log = (level, message) => {
    lines.push({ level, message });
    if (level === 'error' || level === 'warn') say(`  [${level}] ${message}`);
  };

  // The peer announces first, so that the network knows its path before the browser comes.
  const ready = await peer.next('ready', { seconds: 60 });
  const peerHex = ready.destination;
  say(`stock RNS ${ready.rns}`);
  await peer.command({ cmd: 'announce', app_data: toHex(utf8('peer')) });
  await peer.next('announced');
  const announcedAt = Date.now();
  await nodeReady(url, (h) => h.queues.known_destinations >= 1, "the PHP node learning the peer's announce", FIRST_ANNOUNCE_SECONDS);
  say(`  the peer's announce reached the node after ${((Date.now() - announcedAt) / 1000).toFixed(1)} s`);

  // The browser connects: a signed registration, then exchanges.
  const identity = await Identity.create();
  const endpoint = new Endpoint({ log });
  const iface = new PostInterface({ url, identity, log });
  endpoint.attach(iface);
  const up = new Promise((resolve) => iface.once('up', resolve));
  iface.start();
  await within(up, 'the signed registration and the first exchange');
  pass('registered (signed) and exchanging', `interface ${iface.interfaceId.slice(0, 8)}…`);

  const store = { value: null, async load() { return this.value; }, async save(bytes) { this.value = bytes; } };
  const dest = await endpoint.addDestination(identity, 'e2e.browser', { acceptLinks: true, resources: 'all', ratchets: store });
  await dest.handle('/e2e/upper', (request) => utf8(text(request.data).toUpperCase()));

  // A path request: the answer comes as the peer's announce.
  const answered = announceFrom(endpoint, peerHex);
  await endpoint.requestPath(Uint8Array.from(peerHex.match(/../g).map((h) => parseInt(h, 16))));
  const viaPath = await within(answered, 'the answer to the path request');
  expect(text(viaPath.appData) === 'peer', 'a path request, answered with the peer announce', `path response ${viaPath.pathResponse}, ${viaPath.hops} hops, ratchet ${viaPath.ratchet ? 'yes' : 'no'}`);

  // Announces both ways. The browser's carries its stamp, without which RNS
  // 1.6.2 drops it; 1.5.2 hands the stamp on as the end of the app data.
  await dest.makeStamp();
  await dest.announce(utf8('browser'));
  const heard = await peer.next('announce_heard', { where: (e) => e.destination === dest.hashHex });
  const { appData: heardAppData } = takeStampOff(fromHex(heard.app_data), dest.stampMaterial);
  expect(toHex(heardAppData) === toHex(utf8('browser')), 'the peer heard the browser announce (with a ratchet)');
  const again = announceFrom(endpoint, peerHex, (a) => !a.pathResponse);
  await peer.command({ cmd: 'announce', app_data: toHex(utf8('peer again')) });
  const plain = await within(again, "the peer's announce");
  expect(text(plain.appData) === 'peer again', 'the browser heard the peer announce', `${plain.hops} hops`);

  // A link opened by the browser.
  const peerHash = viaPath.destinationHash;
  const link = endpoint.openLink(peerHash, { resources: 'all' });
  await within(link.established, 'the link the browser opened');
  await peer.next('link_established');
  expect(link.state === 'active', 'a link opened by the browser', `round trip ${link.rtt.toFixed(3)} s`);
  // §2.7: the application reports its RFed link's round trip; the peer stands in for the RFed node here.
  endpoint.setConnectionRoundTrip(link.rtt);
  say(`  the connection counts as ${endpoint.fastConnection ? 'fast' : 'slow'} (§2.7)`);

  // A request and its response.
  const echo = link.request('/e2e/echo', utf8('ping from the browser'));
  const echoed = await within(echo.response, 'the response to /e2e/echo');
  await peer.next('request_handled');
  expect(text(echoed.data) === 'ping from the browser', 'a request and its response (the browser asks)');

  // A multi-part Resource from the browser, with a hashmap update (108 parts).
  const upload = systemRandom(50000);
  const sending = link.sendResource(upload);
  const atPeer = await peer.next('resource_received', { seconds: 60 });
  await within(sending.done, 'the proof of the browser Resource', 60);
  expect(atPeer.sha256 === toHex(await sha256(upload)) && atPeer.size === upload.length, 'a multi-part Resource from the browser', `${sending.partsSent} parts`);

  // A multi-part Resource from the peer.
  const offered = new Promise((resolve) => link.once('resource', resolve));
  await peer.command({ cmd: 'send_resource', link: 'in', size: 40000 });
  const announced = await peer.next('resource_sending');
  const transfer = await within(offered, "the peer's Resource advertisement");
  const received = await within(transfer.done, "the peer's Resource", 60);
  await peer.next('resource_sent', { seconds: 60 });
  expect(toHex(await sha256(received)) === announced.sha256, 'a multi-part Resource from the peer', `${received.length} bytes`);

  // A link opened by the peer.
  const inbound = new Promise((resolve) => dest.once('link', resolve));
  await peer.command({ cmd: 'open_link', destination: dest.hashHex });
  const linkIn = await within(inbound, 'the link the peer opened');
  await peer.next('link_up');
  expect(linkIn.state === 'active', 'a link opened by the peer (the browser proves it without signalling bytes)', `round trip ${linkIn.rtt.toFixed(3)} s`);

  // The peer's request, answered by the browser.
  await peer.command({ cmd: 'request', link: 'out', path: '/e2e/upper', data: toHex(utf8('hello from the peer')) });
  const answer = await peer.next('response');
  expect(answer.data === toHex(utf8('HELLO FROM THE PEER')), 'a request and its response (the peer asks)');

  // A packet sent directly to the peer, and its proof.
  const sent = await endpoint.send(peerHash, utf8('direct from the browser'));
  await within(sent.proved, 'the proof of the packet to the peer');
  const atPeerPacket = await peer.next('packet_received');
  expect(atPeerPacket.data === toHex(utf8('direct from the browser')), 'the proof of a packet the browser sent directly (encrypted to the peer ratchet)');

  // A packet sent directly to the browser, proved by it.
  const packet = new Promise((resolve) => dest.once('packet', resolve));
  await peer.command({ cmd: 'send_packet', destination: dest.hashHex, data: toHex(utf8('direct from the peer')) });
  const got = await within(packet, "the peer's packet");
  await got.prove();
  await peer.next('packet_proved');
  expect(text(got.plaintext) === 'direct from the peer' && got.ratchetId !== null, 'the proof of a packet the peer sent directly (opened with the browser ratchet)');

  // Closing, from each side.
  await link.close();
  await peer.next('link_closed', { where: (e) => e.link === 'in' });
  const closed = new Promise((resolve) => linkIn.once('closed', resolve));
  await peer.command({ cmd: 'close_link', link: 'out' });
  await within(closed, 'the close of the link the peer opened');
  pass('both links closed, one from each side');

  await iface.disconnect();
  const violations = lines.filter((l) => l.message.startsWith('Too slow: '));
  say(`${violations.length} "Too slow" line(s) logged`);
  for (const v of violations) say(`  ${v.message}`);
  return { results, violations: violations.map((v) => v.message) };
}
