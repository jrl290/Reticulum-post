// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// A browser whose WebCrypto lacks the curves, when the library cannot be
// loaded (§2.2, LXMF_BEHAVIOUR.md §11.2): `curves()` says so with a
// ReticulumError 'no-curves', and so does every key operation, rather than
// any of them working on a curve it does not have. Once the library can be
// loaded, the next call loads it.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';

import { refuseCurves } from './refuse_curves.js';

refuseCurves('X25519', 'Ed25519');
const { curves, Identity } = await import('../reticulum/index.js');
const { Ed25519Public } = await import('../reticulum/crypto.js');

test('the library cannot be loaded: curves() and every key operation fail with no-curves, saying why', async () => {
  const blocked = registerHooks({
    resolve(specifier, context, nextResolve) {
      if (specifier.includes('/vendor/noble-curves/ed25519.js')) throw new Error('the server answered 404');
      return nextResolve(specifier, context);
    },
  });
  try {
    await assert.rejects(curves(), (e) => e.code === 'no-curves'
      && /^this browser's WebCrypto lacks X25519 and Ed25519, and the library for it could not be loaded from \S+\/reticulum\/vendor\/noble-curves\/ed25519\.js: the server answered 404$/.test(e.message)
      && e.cause?.message === 'the server answered 404');
    await assert.rejects(Identity.create(), { code: 'no-curves' });
    // A signature is not called bad when there is nothing to check it with.
    await assert.rejects(new Ed25519Public(new Uint8Array(32).fill(9)).verify(new Uint8Array(1), new Uint8Array(64)), { code: 'no-curves' });
  } finally {
    blocked.deregister();
  }
  // Loadable now: the next call loads it.
  assert.deepEqual(await curves(), { x25519: 'library', ed25519: 'library' });
  const alice = await Identity.create();
  assert.equal(await alice.verify(new Uint8Array([7]), await alice.sign(new Uint8Array([7]))), true);
});
