// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// A library that loads but does not give RFC 7748's and RFC 8032's answers
// (a damaged or wrong file at its address) is not used (§2.2): `curves()`
// fails with 'no-curves', as when it cannot be loaded at all.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';

import { refuseCurves } from './refuse_curves.js';

refuseCurves('X25519', 'Ed25519');

// In place of the library: curves that give 32 and 64 zero bytes.
registerHooks({
  load(url, context, nextLoad) {
    if (!url.endsWith('/vendor/noble-curves/ed25519.js')) return nextLoad(url, context);
    const source = `
      const zeros = (n) => new Uint8Array(n);
      export const x25519 = { getPublicKey: () => zeros(32), getSharedSecret: () => zeros(32) };
      export const ed25519 = { getPublicKey: () => zeros(32), sign: () => zeros(64), verify: () => true };`;
    return { format: 'module', source, shortCircuit: true };
  },
});

const { curves, Identity } = await import('../reticulum/index.js');

test('a library that gives wrong answers is refused: curves() and key operations fail with no-curves', async () => {
  await assert.rejects(curves(), (e) => e.code === 'no-curves'
    && /^this browser's WebCrypto lacks X25519 and Ed25519, and the library loaded from \S+ does not give RFC 7748's and RFC 8032's answers$/.test(e.message));
  await assert.rejects(Identity.create(), { code: 'no-curves' });
});
