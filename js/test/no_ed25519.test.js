// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// A browser whose WebCrypto has X25519 but not Ed25519 (§2.2): only the
// missing curve comes from the library in vendor/, and every vector still
// passes with the two mixed.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { refuseCurves } from './refuse_curves.js';

refuseCurves('Ed25519');
const { curves } = await import('../reticulum/index.js');

test('WebCrypto refusing Ed25519 only: Ed25519 comes from the library, X25519 from WebCrypto', async () => {
  assert.deepEqual(await curves(), { x25519: 'webcrypto', ed25519: 'library' });
});

await import('./vectors.test.js');
