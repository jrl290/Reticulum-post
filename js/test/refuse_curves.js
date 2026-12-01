// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// Makes this process's WebCrypto refuse X25519, Ed25519 or both, the way a
// browser without them does (a NotSupportedError for the algorithm's name),
// so that the library takes the missing curve from vendor/ (§2.2). Call it
// before anything imports ../reticulum/: the library looks at WebCrypto once
// per process. Gives the methods as they were, to check the library against.

export function refuseCurves(...names) {
  const subtle = globalThis.crypto.subtle;
  const refused = new Set(names.map((n) => n.toLowerCase()));
  const nameOf = (algorithm) => String(typeof algorithm === 'string' ? algorithm : algorithm?.name || '').toLowerCase();
  const original = {};
  const guard = (method, algorithmOf) => {
    original[method] = subtle[method].bind(subtle);
    subtle[method] = async (...args) => {
      const name = algorithmOf(args);
      if (refused.has(name)) throw new DOMException(`Unrecognized algorithm name: ${name}`, 'NotSupportedError');
      return original[method](...args);
    };
  };
  guard('importKey', (a) => nameOf(a[2]));
  guard('generateKey', (a) => nameOf(a[0]));
  guard('deriveBits', (a) => nameOf(a[0]));
  guard('deriveKey', (a) => nameOf(a[0]));
  guard('sign', (a) => nameOf(a[0]));
  guard('verify', (a) => nameOf(a[0]));
  guard('exportKey', (a) => nameOf(a[1]?.algorithm));
  return original;
}

// What WebCrypto itself gives, from the methods as they were, for checking
// the library against.
const PKCS8_X25519 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);
const PKCS8_ED25519 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
const cat = (a, b) => {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
};
const base64url = (text) => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

export function webCrypto(original) {
  return {
    async x25519Public(privateKey) {
      const key = await original.importKey('pkcs8', cat(PKCS8_X25519, privateKey), { name: 'X25519' }, true, ['deriveBits']);
      return base64url((await original.exportKey('jwk', key)).x);
    },
    async x25519Agree(privateKey, peerPublic) {
      const key = await original.importKey('pkcs8', cat(PKCS8_X25519, privateKey), { name: 'X25519' }, false, ['deriveBits']);
      const peer = await original.importKey('raw', peerPublic, { name: 'X25519' }, false, []);
      return new Uint8Array(await original.deriveBits({ name: 'X25519', public: peer }, key, 256));
    },
    async ed25519Public(seed) {
      const key = await original.importKey('pkcs8', cat(PKCS8_ED25519, seed), { name: 'Ed25519' }, true, ['sign']);
      return base64url((await original.exportKey('jwk', key)).x);
    },
    async ed25519Sign(seed, message) {
      const key = await original.importKey('pkcs8', cat(PKCS8_ED25519, seed), { name: 'Ed25519' }, false, ['sign']);
      return new Uint8Array(await original.sign({ name: 'Ed25519' }, key, message));
    },
    async ed25519Verify(publicKey, message, signature) {
      const key = await original.importKey('raw', publicKey, { name: 'Ed25519' }, false, ['verify']);
      return original.verify({ name: 'Ed25519' }, key, signature, message);
    },
  };
}
