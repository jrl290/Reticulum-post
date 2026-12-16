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

From this repository after `one-repo` at `58e1fa2` was merged into
`browser-js` (2026-11-29), for the browser's side of the POST protocol and
the end-to-end run:

- `spec/POST.md`, in full; `js/README.md`; the change to §5.6 of the
  description.
- `README.md` (the quick start and requirements); `php/config.php`;
  `php/src/config.template.toml`; the parts of `php/src/index.php` that
  find and load the configuration; `php/tests/stubs/node_process.php`'s
  `startNodeProcess` and a part of `php/tests/empty_poll_shortcut_test.php`
  (how the PHP tests start a node under `php -S`); the names of a few
  functions of `php/src/lib/request_http_api_helper_trait.php` (how the node
  logs).
- `php/tests/vectors/registration_vectors.json` (the browser's signed
  registration and session token vectors, which the tests check).
- `python/README.md`, `python/config`, `python/check_postinterface_152.py`
  (run against a local `php -S` node only), and the first 185 lines of
  `python/RNS/Interfaces/PostInterface.py` with the list of its methods and
  configuration keys. The copy of `PostInterface.py` installed in `.venv`
  was compared with ours byte for byte (they are the same file); it was not
  read otherwise.

After `one-repo` at `db8b4eb` was merged (the answers to the questions in
`QUESTIONS.md`): the changes to `js/RETICULUM_BEHAVIOUR.md` from `58e1fa2` to
`db8b4eb` (read as a diff of that file alone), and the new fields of
`js/vectors/reticulum_vectors.json`. `make_reticulum_vectors.py` changed in
the same merge; its changes were not read, and it was run with `--check`
again (the vectors match, and the rules hold).

After `one-repo` at `0421354` was merged: the changes to
`js/RETICULUM_BEHAVIOUR.md` (§5.7, §10.10) and to `spec/POST.md` (§14), read
as diffs of those two files.

After `one-repo` at `d996aed` was merged (the gateway finding, L8 of
Retichat-js's LXMF questions): the changes to `js/RETICULUM_BEHAVIOUR.md`
(§5.3, §5.6) and `spec/POST.md` (§2, the registration answers of §4.6,
§10.2), read as diffs of those files; the changes to
`python/RNS/Interfaces/PostInterface.py` and
`python/check_postinterface_152.py` (a14d925), and to `php/src/index.php`
and `php/src/config.template.toml` (2e4e6db), read as diffs. To see which
PostInterface stock `rnsd` loads, `rnsd` was started on a config whose
interface folder was empty, then on one holding our file, and its log read;
`.venv`'s RNS folder was not opened.

From Retichat-js `main` at `f550fcee9ade30c31cce7a238c322749115e2323`, again:
`lib/rns/interfaces/post_interface.js` in full (our own code, which
`post/post_interface.js` moves onto this library's types).

For the curve library (branch `js-curve-library`, 2026-11-30): the change to
`js/RETICULUM_BEHAVIOUR.md` §2.2 on `js-behaviour-curves` (5c0063e), read as
a diff, and Retichat-js `LXMF_BEHAVIOUR.md` §11 at `ca92d2a` (lxmf-description).
@noble/curves 1.9.7 and 2.2.0 and @noble/hashes 1.8.0 and 2.2.0 were taken
from this Mac's npm cache (`npm pack <tarball URL> --offline`; nothing was
downloaded), each unpacked into a folder of its own. Of them were read: their
`package.json`, the Security section of each @noble/curves README (the
audits), the import lines of the modules `ed25519.js` needs, and, in 1.9.7,
`abstract/edwards.js`'s `verify` and `abstract/montgomery.js`'s `scalarMult`
(how they check signatures and refuse an all-zero secret). Neither is a
Reticulum or LXMF implementation. The known answers in `crypto.js` are those
of RFC 7748 §6.1 and RFC 8032 §7.1 (TEST 1), written from memory of them; the
tests check them against Node's WebCrypto.

On the web, for which browsers have X25519 and Ed25519 in WebCrypto: search
results summarising the Chrome 133 and 137 release notes, the blink-dev
intents to ship, Igalia's write-up of the secure curves, caniuse, Mozilla bug
1904836 and WebKit bug 289693. None of these is a Reticulum implementation.

For the stamps of §13 (branch `stamps-library`, 2026-12-06), from branch
`stamps-description` at `0ad0ca09c59d795580b7a9295ef12390dc104913`:

- the changes to `js/RETICULUM_BEHAVIOUR.md` since `main`, read as a diff of
  that file alone: §13, and the lines that refer to it elsewhere;
- `js/vectors/stamp_vectors.json`, in full;
- `js/vectors/make_stamp_vectors.py`: run with `--check` (it printed that
  every rule holds); its code was not read.

From Retichat-js `main` at `51929c57fea12e46debf36cc5299eca64a66ecb5`: lines
15 to 35 of `index.html` (its comment on the import map and the page's
Content-Security-Policy), and the lines of `app.js` that name that policy,
found with grep. SHA-256 in `reticulum/sha256.js` is written from FIPS 180-4,
from memory, and the tests check it against WebCrypto's digests.

For path requests with a stamp, and for telling the application that an
announce was lost (branch `rns-1.6-complete`, 2026-12-16), from the same
branch at `58f7991c9434cf5cbf4801b1ce59b089435f5400`:

- `js/RETICULUM_BEHAVIOUR.md`: that commit's change, read as a diff, then §1,
  §2, §4 to §6 and §11 to §13 in full;
- `js/vectors/stamp_vectors.json`, in full, and `path_request` in
  `reticulum_vectors.json`;
- `js/vectors/make_stamp_vectors.py`: run with `--check` (it printed that
  every rule holds); its code was not read;
- this library, its tests and its notes, as far as the change touches them.

From Retichat-js `rns-1.6-complete` at
`8f62070e53078c212d37d3300fa314e76430686e`, for what the web client needs of
a lost announce: the same commit's change to `LXMF_BEHAVIOUR.md`, its §1, §3,
§4 and §10 to §12, the announcing part of `lib/lxmf/client.js`, and the lines
of its scripts that make an `Endpoint`, ask for a path or name the stamp
search, found with grep (two of them in `app.js`).

For telling the application that the node took its announce (the same branch
and day), from the same branch at
`9bde8ad3027d066efa6dd5b2bfe7fb68e1862011`: that commit's change to
`js/RETICULUM_BEHAVIOUR.md`, read as a diff, and `post/post_interface.js` as
far as it queues, sends and reports packets. From Retichat-js at
`66e0654e42c28b1acef693f5ed97100e82fa6455`: that commit's change to
`LXMF_BEHAVIOUR.md`, read as a diff. By then the same session had also read
the parts of Retichat-js `app.js` that connect, announce and disconnect.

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
packages: their version and licence metadata (`pip show`), the names of
their command-line tools, `rnsd --help`, and RNS's public API as its manual
documents it, written from memory in `test/e2e/peer.py`. Neither their
source nor the manual was opened. Stock RNS 1.6.2, in an environment of its
own, was used the same way on 2026-12-16: its `rnsd` and the same `peer.py`,
in the end-to-end run, and the time its `announce()` takes to return.

## Not read

No other Reticulum or LXMF implementation was opened, in any language,
local or online: not `Reticulum-master`, `LXMF-master`, the RNS or LXMF
source in `.venv`, the Rust ports and their relatives, microReticulum,
RTNode, `protocol-markdowns/`, `CHECK_THESE_THINGS_FIRST.md`, any other part
of Retichat-js `lib/rns/` or `lib/shims/`, or its tests.

## Libraries

@noble/curves 1.9.7 and @noble/hashes 1.8.0 (MIT, Paul Miller), in
`reticulum/vendor/`, for a curve the browser's WebCrypto lacks (§2.2); see
`THIRD_PARTY_NOTICES.md`. Otherwise the library uses the browser's WebCrypto
API and nothing else; the stamps' SHA-256 is its own (`reticulum/sha256.js`). The tests use Node's built-in modules (`node:test`,
`node:assert`, `node:fs`, `node:path`, `node:url`, `node:child_process`,
`node:http`, `node:net`, `node:os`, `node:readline`, `node:crypto`,
`node:module`). The end-to-end run uses stock RNS, 1.5.2 or 1.6.2
(`rnsd`, and `test/e2e/peer.py`, written against RNS's public API), PHP and
this repository's `php/` and `PostInterface.py`. See
`THIRD_PARTY_NOTICES.md`.
