// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Where the curves come from (RETICULUM_BEHAVIOUR.md §2.2), in a process
// whose WebCrypto has both, as Node's does: WebCrypto's, and the library in
// vendor/ is not even imported. Then the library itself: the files are the
// ones noble.json pins, and it gives WebCrypto's answers on random keys.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

import { importsOf } from '../tools/vendor_noble.mjs';
import { webCrypto } from './refuse_curves.js';

const here = dirname(fileURLToPath(import.meta.url));
const VENDOR = join(here, '..', 'reticulum', 'vendor');

// Every module this process resolves from here on.
const resolved = [];
registerHooks({
  resolve(specifier, context, nextResolve) {
    const result = nextResolve(specifier, context);
    resolved.push(result.url);
    return result;
  },
});

test('where WebCrypto has both curves, both come from it and the library is never imported', async () => {
  const { curves, Identity } = await import('../reticulum/index.js');
  assert.deepEqual(await curves(), { x25519: 'webcrypto', ed25519: 'webcrypto' });
  const alice = await Identity.create();
  const signature = await alice.sign(new Uint8Array([1, 2, 3]));
  assert.equal(await (await Identity.fromPublicKey(alice.publicKey)).verify(new Uint8Array([1, 2, 3]), signature), true);
  assert.ok(resolved.some((url) => url.endsWith('/reticulum/crypto.js')), 'the hook sees the library\'s own modules');
  assert.deepEqual(resolved.filter((url) => url.includes('/vendor/')), []);
});

function filesUnder(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? filesUnder(path) : [path];
  });
}

test('vendor/ holds exactly the files noble.json pins, byte for byte, and every import in them is one of them', () => {
  const manifest = JSON.parse(readFileSync(join(VENDOR, 'noble.json'), 'utf8'));
  assert.equal(manifest.packages['@noble/curves'].version, '1.9.7');
  assert.equal(manifest.packages['@noble/hashes'].version, '1.8.0');
  const present = filesUnder(VENDOR).map((p) => relative(VENDOR, p).split('\\').join('/')).filter((p) => p !== 'noble.json').sort();
  assert.deepEqual(present, Object.keys(manifest.files).sort());
  for (const [path, sha256] of Object.entries(manifest.files)) {
    assert.equal(createHash('sha256').update(readFileSync(join(VENDOR, path))).digest('hex'), sha256, path);
  }
  for (const path of present.filter((p) => p.endsWith('.js'))) {
    for (const spec of importsOf(readFileSync(join(VENDOR, path), 'utf8'))) {
      assert.ok(spec.startsWith('./') || spec.startsWith('../'), `${path} imports ${spec} by name, which a worker cannot resolve`);
      const target = new URL(spec, `file:///v/${path}`).pathname.slice(3);
      assert.ok(present.includes(target), `${path} imports ${spec}, which is not in vendor/`);
    }
  }
});

test('the library gives what WebCrypto gives: public keys, shared secrets and signatures of random keys', async () => {
  const { x25519, ed25519 } = await import('../reticulum/vendor/noble-curves/ed25519.js');
  const web = webCrypto(globalThis.crypto.subtle);
  const random = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
  for (let i = 0; i < 40; i++) {
    const a = random(32);
    const b = random(32);
    assert.deepEqual(x25519.getPublicKey(a), await web.x25519Public(a));
    const bPublic = await web.x25519Public(b);
    assert.deepEqual(x25519.getSharedSecret(a, bPublic), await web.x25519Agree(a, bPublic));

    const seed = random(32);
    const message = random(i * 7);
    const publicKey = ed25519.getPublicKey(seed);
    assert.deepEqual(publicKey, await web.ed25519Public(seed));
    const signature = ed25519.sign(message, seed);
    assert.deepEqual(signature, await web.ed25519Sign(seed, message));
    assert.equal(await web.ed25519Verify(publicKey, message, signature), true);
    assert.equal(ed25519.verify(signature, message, publicKey, { zip215: false }), true);
    const tampered = signature.slice();
    tampered[i % 64] ^= 0x40;
    assert.equal(await web.ed25519Verify(publicKey, message, tampered), false);
    assert.equal(ed25519.verify(tampered, message, publicKey, { zip215: false }), false);
  }
});
