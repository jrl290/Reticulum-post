# Provenance of the browser's Reticulum library

The library in `reticulum/` and its tests in `test/` were written with AI
assistance (Claude, an AI model made by Anthropic), working in a Claude Code
session from the written description `RETICULUM_BEHAVIOUR.md` and the vectors
in `vectors/`. They are MIT licensed, under the notice in this repository's
`LICENSE` (Copyright (c) 2026 James LaFarge); each file carries
`SPDX-License-Identifier: MIT`.

This record lists what was read while the code was written, file by file,
with the commit each was read at. It is kept up to date as the work goes on.

## Read

From this repository, Reticulum-post, branch `one-repo` at
`8288e5964f3d37c210fb8fa5579ad0738763991b` (the base of branch `browser-js`):

- `js/RETICULUM_BEHAVIOUR.md`, in full.
- `js/vectors/reticulum_vectors.json`, in full (its structure, and every
  value the tests use).
- `js/vectors/make_reticulum_vectors.py`: run with `--check` (it reported
  that the vectors match and the rules hold); its code was not read.
- `LICENSE` and `.gitignore`.
- The names of the files under `php/`, `tools/` and `python/` (a listing of
  names and line counts; no contents).

From the web client Retichat-js, branch `main` at
`f550fcee9ade30c31cce7a238c322749115e2323`:

- `index.html`, in full (its import map).
- `lib/rns/interfaces/post_interface.js` (our own code): its first 80 lines
  (the header comment and the registration helpers) and a list of its
  class and function names. It imports two modules of `lib/rns/`, which were
  not opened.
- `package.json`, in full. It is not on the list of files this work may
  read; it was opened by mistake while looking for the import map. It holds
  the test script and the names and versions of four npm dependencies, and
  nothing of any Reticulum implementation.
- Listings of the names of the files in the repository's top folder, in
  `lib/` and in `node_modules/` (names only). No test file was opened.

From the workspace:

- `DESIGN_PRINCIPLES.md` (modified 2026-11-23 17:26; SHA-256 begins
  `1a9ff7716c2f787e`), in full.
- The workspace's `AGENTS.md` and the front page of its notes were in the
  session's instructions; neither holds code.

Public standards, from memory of them: RFC 7748 (X25519), RFC 8032
(Ed25519), RFC 5869 (HKDF), RFC 2104 (HMAC), FIPS 180-4 (SHA-256), FIPS 197
and SP 800-38A (AES-CBC), RFC 8410 (the PKCS#8 form WebCrypto imports keys
in), the W3C Web Cryptography API, and the msgpack specification.

Stock RNS 1.5.2 and LXMF 1.1.1 in the workspace's `.venv` were used only as
packages: their version and licence metadata (`pip show`), and the names of
their command-line tools. Their source was not opened.

## Not read

No other Reticulum or LXMF implementation was opened, in any language,
local or online: not `Reticulum-master`, `LXMF-master`, the RNS or LXMF
source in `.venv`, the Rust ports and their relatives, microReticulum,
RTNode, `protocol-markdowns/`, `CHECK_THESE_THINGS_FIRST.md`, any other part
of Retichat-js `lib/rns/` or `lib/shims/`, or its tests.

## Libraries

None. The library uses the browser's WebCrypto API and nothing else. The
tests use Node's built-in modules (`node:test`, `node:assert`, `node:fs`,
`node:path`, `node:url`). See `THIRD_PARTY_NOTICES.md`.
