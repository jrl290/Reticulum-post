# Third-party notices

The browser's Reticulum library (`reticulum/`) is MIT licensed, under this
repository's `LICENSE`. Its cryptography is the browser's own Web
Cryptography API (SHA-256, HMAC, HKDF, AES-CBC, X25519, Ed25519), and its
msgpack codec is written here from the msgpack specification.

It includes one third-party library, used only for a curve the browser's
WebCrypto lacks (`RETICULUM_BEHAVIOUR.md` §2.2):

| Library | Version | Licence | Where | What of it |
|---|---|---|---|---|
| [@noble/curves](https://github.com/paulmillr/noble-curves) | 1.9.7 | MIT | `reticulum/vendor/noble-curves/` | X25519 and Ed25519 (`ed25519.js` and the modules it imports) |
| [@noble/hashes](https://github.com/paulmillr/noble-hashes) | 1.8.0 | MIT | `reticulum/vendor/noble-hashes/` | SHA-512 and the helpers @noble/curves uses (`sha2.js` and the modules it imports) |

Both are by Paul Miller. They are copied from the packages' ES modules
unchanged, except that three imports that name `@noble/hashes` by package
name are made relative paths (a browser's module worker has no import map to
resolve a package name). `reticulum/vendor/noble.json` pins every file by its
SHA-256 and lists each changed import, `tools/vendor_noble.mjs` makes the
folder again from the two npm packages and checks it (`--check`), and
`test/curves.test.js` checks the files against `noble.json`. The library
imports them only where WebCrypto lacks a curve, and never from a CDN: they
are served from wherever the library itself is.

@noble/curves was audited independently at version 1.6.0, in September 2024,
by Cure53 (scope: ed25519, ed448, their add-ons, bls12-381, bn254,
hash-to-curve, and the low-level primitives bls, tower, edwards and
montgomery), as its README records; 1.9.7 has changes since that audit.

The licence of both, as each package carries it in `LICENSE`:

```
The MIT License (MIT)

Copyright (c) 2022 Paul Miller (https://paulmillr.com)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the “Software”), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

The tests (`test/`) run on Node.js's built-in test runner and use only
Node's built-in modules; `tools/vendor_noble.mjs` uses only Node's built-in
modules too.

A library added later (for example a bzip2 decompressor, should James decide
that the browser unpacks compressed Resources) must be under the MIT, ISC,
BSD or Apache-2.0 licence, must not be derived from Reticulum or LXMF code,
and is credited here with its licence text.
