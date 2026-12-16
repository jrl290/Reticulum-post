// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Test helpers: the vectors, scripted randomness, virtual time, and an
// in-memory interface that joins endpoints.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

import { Endpoint, Identity, VirtualClock, bytes } from '../reticulum/index.js';
import { systemRandom } from '../reticulum/crypto.js';

const here = dirname(fileURLToPath(import.meta.url));

export const VECTORS = JSON.parse(readFileSync(join(here, '..', 'vectors', 'reticulum_vectors.json'), 'utf8')).vectors;

export const hex = bytes.toHex;
export const unhex = bytes.fromHex;

/**
 * A random source that gives the byte strings it was handed, in order, and
 * checks each draw's length. With `fallback`, it draws from the system once
 * the script runs out; without, running out is an error.
 */
export class ScriptedRandom {
  constructor({ fallback = false } = {}) {
    this.queue = [];
    this.fallback = fallback;
    this.draws = [];
    this.fn = (n) => this.draw(n);
  }

  push(...values) {
    for (const v of values) this.queue.push(typeof v === 'string' ? unhex(v) : v);
    return this;
  }

  draw(n) {
    if (this.queue.length === 0) {
      if (this.fallback) return systemRandom(n);
      throw new Error(`a draw of ${n} random bytes was not scripted`);
    }
    const next = this.queue.shift();
    if (next.length !== n) throw new Error(`a draw of ${n} random bytes got a scripted value of ${next.length}`);
    this.draws.push(n);
    return next.slice();
  }

  get empty() {
    return this.queue.length === 0;
  }
}

/** An interface that records what it is given and can hand it to a peer interface. */
export class MemoryInterface {
  constructor(name = 'memory') {
    this.name = name;
    this.sent = [];
    this.sink = null;
    this.peer = null;
    this.refuse = false;
    this.autoDeliver = false;
    /** With a clock, each delivery to the peer takes this many seconds of its time. */
    this.latency = 0;
    this.clock = null;
    /** A packet for which this says true is sent but never delivered. */
    this.drop = null;
  }

  connect(sink) {
    this.sink = sink;
  }

  send(raw, hashHex) {
    if (this.refuse) throw new Error('the interface is down');
    this.sent.push({ raw: raw.slice(), hash: hashHex });
    if (this.autoDeliver && this.peer && !(this.drop && this.drop(raw))) {
      const copy = raw.slice();
      const peer = this.peer;
      if (this.latency > 0 && this.clock) this.clock.after(this.latency, () => peer.sink.receive(copy));
      else queueMicrotask(() => peer.sink.receive(copy));
    }
  }

  /** Hands a packet to the endpoint as if it had arrived. */
  deliver(raw) {
    this.sink.receive(typeof raw === 'string' ? unhex(raw) : raw);
  }

  /** The packets sent since the last call, as hex. */
  take() {
    const out = this.sent.map((s) => hex(s.raw));
    this.sent = [];
    return out;
  }
}

/** An endpoint on virtual time with scripted randomness and a memory interface. `transportId` is what it draws first, when it is made (§6.4). */
export function makeEndpoint({ clock = new VirtualClock(), random = new ScriptedRandom(), log = quietLog(), decompress = null, name, transportId = new Uint8Array(16) } = {}) {
  random.queue.unshift(transportId);
  const endpoint = new Endpoint({ clock, random: random.fn, log, decompress });
  const iface = new MemoryInterface(name);
  endpoint.attach(iface);
  return { endpoint, iface, clock, random };
}

/** A log that keeps its lines for the test to look at. */
export function quietLog() {
  const lines = [];
  const log = (level, message, details) => lines.push({ level, message, details });
  log.lines = lines;
  return log;
}

/** Joins two memory interfaces so each delivers what it sends to the other, `latency` seconds later. */
export function join2(a, b, latency = 0) {
  a.iface.peer = b.iface;
  b.iface.peer = a.iface;
  for (const side of [a, b]) {
    side.iface.autoDeliver = true;
    side.iface.latency = latency;
    side.iface.clock = side.clock;
  }
}

/** Waits until every endpoint is idle and no delivery is in flight. */
export async function settle(...endpoints) {
  // A pass ends only when no endpoint took on anything during the whole pass:
  // a delivery from one endpoint can reach another after that one was looked at.
  for (let i = 0; i < 10000; i++) {
    const before = endpoints.map((e) => e._tail);
    await new Promise((r) => setImmediate(r));
    await Promise.all(endpoints.map((e) => e.idle()));
    await new Promise((r) => setImmediate(r));
    if (endpoints.every((e, j) => e._tail === before[j])) return;
  }
  throw new Error('the endpoints did not settle');
}

/** Moves virtual time forward by `seconds`, firing timers in order and letting the endpoints act on each. */
export async function advance(clock, seconds, ...endpoints) {
  const end = clock.now() + seconds;
  await settle(...endpoints);
  for (;;) {
    const due = clock.nextDue();
    if (due === null || due > end) break;
    clock.set(Math.max(clock.now(), due));
    clock.fireDue();
    await settle(...endpoints);
  }
  clock.set(end);
  await settle(...endpoints);
}

export const identities = {};
export async function identity(name) {
  if (!identities[name]) identities[name] = await Identity.fromPrivateKey(unhex(VECTORS[`identity_${name}`].private_key));
  return identities[name];
}

/** A ratchet store kept in memory. */
export class MemoryStore {
  constructor(bytesValue = null) {
    this.value = bytesValue;
    this.saves = 0;
    this.failSaves = false;
  }
  async load() {
    return this.value;
  }
  async save(value) {
    if (this.failSaves) throw new Error('storage is full');
    this.value = value;
    this.saves++;
  }
}

/** The data of a packet (after a one-address header). */
export function dataOf(packetHex) {
  return unhex(packetHex).subarray(19);
}

/** The IV of the token carried by a link packet with a one-address header. */
export function ivOf(packetHex) {
  return dataOf(packetHex).subarray(0, 16);
}
