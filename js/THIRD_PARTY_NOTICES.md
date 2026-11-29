# Third-party notices

The browser's Reticulum library (`reticulum/`) includes no third-party
code and loads no third-party module. Its cryptography is the browser's own
Web Cryptography API (SHA-256, HMAC, HKDF, AES-CBC, X25519, Ed25519), and its
msgpack codec is written here from the msgpack specification.

The tests (`test/`) run on Node.js's built-in test runner and use only
Node's built-in modules.

A library added later (for example a bzip2 decompressor, should James decide
that the browser unpacks compressed Resources) must be under the MIT, ISC,
BSD or Apache-2.0 licence, must not be derived from Reticulum or LXMF code,
and is credited here with its licence text.
