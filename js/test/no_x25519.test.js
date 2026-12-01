// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// A browser whose WebCrypto has Ed25519 but not X25519 (§2.2): only the
// missing curve comes from the library in vendor/, and every vector still
// passes with the two mixed.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { refuseCurves } from './refuse_curves.js';

refuseCurves('X25519');
const { curves } = await import('../reticulum/index.js');

test('WebCrypto refusing X25519 only: X25519 comes from the library, Ed25519 from WebCrypto', async () => {
  assert.deepEqual(await curves(), { x25519: 'library', ed25519: 'webcrypto' });
});

await import('./vectors.test.js');
