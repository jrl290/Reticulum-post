// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// A browser whose WebCrypto has neither X25519 nor Ed25519 (§2.2): both come
// from the library in vendor/. Identities are made, loaded, sign and agree
// keys, the library gives WebCrypto's own answers, and then every vector, the
// behaviour tests, the POST tests and the stamp tests run again in this
// process, on the library.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { refuseCurves, webCrypto } from './refuse_curves.js';

const original = refuseCurves('X25519', 'Ed25519');
const web = webCrypto(original);
const { curves, Identity } = await import('../reticulum/index.js');
const { X25519Pair, Ed25519Pair, Ed25519Public } = await import('../reticulum/crypto.js');

test('WebCrypto refusing both curves: both come from the library', async () => {
  await assert.rejects(globalThis.crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign']), { name: 'NotSupportedError' });
  assert.deepEqual(await curves(), { x25519: 'library', ed25519: 'library' });
});

test('an identity is made, stored and loaded again, signs, and agrees keys, on the library', async () => {
  const alice = await Identity.create();
  const loaded = await Identity.fromPrivateKey(alice.privateKey);
  assert.deepEqual(loaded.publicKey, alice.publicKey);
  assert.deepEqual(loaded.hash, alice.hash);

  // Its public halves are WebCrypto's for the same private key.
  assert.deepEqual(alice.encryptionPublic, await web.x25519Public(alice.privateKey.subarray(0, 32)));
  assert.deepEqual(alice.signingPublic, await web.ed25519Public(alice.privateKey.subarray(32, 64)));

  // Signing: the loaded copy signs as the first did, and a stranger checks it.
  const message = new TextEncoder().encode('signed on the library');
  const signature = await loaded.sign(message);
  assert.deepEqual(signature, await alice.sign(message));
  assert.deepEqual(signature, await web.ed25519Sign(alice.privateKey.subarray(32, 64), message));
  const known = await Identity.fromPublicKey(alice.publicKey);
  assert.equal(await known.verify(message, signature), true);
  assert.equal(await known.verify(new TextEncoder().encode('something else'), signature), false);

  // Key agreement: encrypted to the identity, opened by the loaded copy.
  const bob = await Identity.create();
  const sealed = await (await Identity.fromPublicKey(bob.publicKey)).encrypt(message);
  const opened = await (await Identity.fromPrivateKey(bob.privateKey)).decrypt(sealed);
  assert.deepEqual(opened.plaintext, message);
  assert.equal(await alice.decrypt(sealed), null);
});

test('the library\'s pairs give WebCrypto\'s answers on random keys, and refuse what WebCrypto refuses', async () => {
  const random = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
  for (let i = 0; i < 25; i++) {
    const a = await X25519Pair.fromPrivate(random(32));
    const b = await X25519Pair.fromPrivate(random(32));
    assert.deepEqual(a.publicKey, await web.x25519Public(a.privateKey));
    assert.deepEqual(await a.agree(b.publicKey), await web.x25519Agree(a.privateKey, b.publicKey));
    assert.deepEqual(await a.agree(b.publicKey), await b.agree(a.publicKey));

    const signer = await Ed25519Pair.fromSeed(random(32));
    const message = random(i * 11);
    const signature = await signer.sign(message);
    assert.deepEqual(signature, await web.ed25519Sign(signer.seed, message));
    assert.equal(await new Ed25519Public(signer.publicKey).verify(message, signature), true);
    assert.equal(await web.ed25519Verify(signer.publicKey, message, signature), true);
  }
  // A peer key whose secret is all zeros (u = 0, a point of small order):
  // WebCrypto throws, so agree() gives null, as the library's does.
  const pair = await X25519Pair.fromPrivate(random(32));
  await assert.rejects(web.x25519Agree(pair.privateKey, new Uint8Array(32)));
  assert.equal(await pair.agree(new Uint8Array(32)), null);
  assert.equal(await pair.agree(new Uint8Array(31)), null);
  // A signature whose S is not below the group order L is refused by both.
  const signer = await Ed25519Pair.fromSeed(random(32));
  const message = random(20);
  const signature = await signer.sign(message);
  const L = 2n ** 252n + 27742317777372353535851937790883648493n;
  let s = 0n;
  for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(signature[i]);
  const high = signature.slice();
  let t = s + L;
  for (let i = 32; i < 64; i++, t >>= 8n) high[i] = Number(t & 0xffn);
  assert.equal(await web.ed25519Verify(signer.publicKey, message, high), false);
  assert.equal(await new Ed25519Public(signer.publicKey).verify(message, high), false);
  assert.equal(await new Ed25519Public(signer.publicKey).verify(message, signature.subarray(0, 63)), false);
});

// Every vector, the behaviour tests, the POST tests and the stamp tests, again, on the library.
await import('./vectors.test.js');
await import('./behaviour.test.js');
await import('./post.test.js');
await import('./stamps.test.js');
