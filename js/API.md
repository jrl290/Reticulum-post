# The browser's Reticulum library: API

ES modules that run unchanged in a browser (WebCrypto, no build step) and
under Node for tests. Import from `reticulum/index.js`. Section numbers (§)
are those of `RETICULUM_BEHAVIOUR.md`.

```js
import { Endpoint, Identity } from './reticulum/index.js';

const endpoint = new Endpoint();          // the browser's stack
endpoint.attach(postInterface);           // its one interface: the PHP node

const me = await Identity.create();       // or Identity.fromPrivateKey(stored)
const inbox = await endpoint.addDestination(me, 'lxmf.delivery', {
  ratchets: ratchetStore,                 // { load(), save(bytes) }
  acceptLinks: true,
});
inbox.on('packet', (p) => { /* p.plaintext, p.prove() */ });
inbox.on('link', (link) => { /* a link someone opened to us is up */ });
await inbox.announce(appData);

endpoint.on('announce', (a) => { /* a.destinationHash, a.appData, a.hops */ });
await endpoint.requestPath(someHash);     // the answer comes as an announce

const link = endpoint.openLink(someHash);  // returns at once
await link.established;                    // or link.on('up' | 'closed')
const { data } = await link.request('/some/path', payload).response;
await link.close();
```

## How it behaves

- **One thing at a time, in order.** Every change of state runs in one queue
  per endpoint, in arrival order: packets received, calls from the
  application, and timers. So packets reach the
  interface in the order the application sent them, except that a path
  request, or a link request whose key is searched for, joins the queue once
  its search ends (below, Stamps). Methods that change
  state return promises that settle when their step has run.
- **Nothing waits on the application.** Events are delivered to listeners,
  which are never awaited. Request handlers and Resource judges run outside
  the queue and may call back into the library.
- **Outcomes come from events.** Opening a link returns the Link at once;
  `established`, `up` and `closed` give the outcome; nothing blocks waiting for it.
  Waits in the library are ceilings from the description, not expectations.
- **The 5-second watches log; they decide nothing (§2.7).** A link coming up, a path
  request answered, a packet proved (one whose proof is awaited), a
  request's response beginning, and a transfer moving: each watch logs
  `Too slow: ...` once, at the moment 5 seconds have
  passed without what it waits for; exactly 5 s is within the rule. Only on a
  fast connection: the application reports the round trip of its link to its
  RFed node with `setConnectionRoundTrip()` each time that link comes up (1 s
  or less is fast); until then the connection counts as slow and the watches
  log nothing.
- **Failures** are `ReticulumError`s with a `code`: `closed`, `not-up`,
  `too-long`, `unknown-destination`, `no-interface`, `timeout`, `lost`,
  `refused`, `too-large`, `cancelled`, `rejected`, `corrupt`, `invalid`,
  `failed`, `no-curves`.
- **Bytes** are `Uint8Array` everywhere; hashes in maps and reports are
  lowercase hex.

## Endpoint

`new Endpoint({ clock, random, log, decompress })`, all optional:

| Option | Default | What it is |
|---|---|---|
| `clock` | `systemClock` | `{ now() /* seconds */, after(seconds, fn) /* → { cancel() } */ }` |
| `random` | `systemRandom` | `(n) => Uint8Array` of `n` bytes from `crypto.getRandomValues` |
| `log` | `consoleLog('info')` | `(level, message, details) => void`; levels `debug`, `info`, `warn`, `error` |
| `decompress` | `null` | `null` refuses compressed Resources (today's web client); otherwise `async (bytes, limit) => Uint8Array` |

| Member | Gives | What it does |
|---|---|---|
| `attach(iface)` | | Attaches the one interface (below). |
| `addDestination(identity, name, options)` | `Promise<OwnDestination>` | One of our own single destinations (§4). `name` is `'app.aspect'` or `['app', 'aspect']`. |
| `ownDestination(hash)` | `OwnDestination \| null` | |
| `known(hash)` | `KnownDestination \| null` | What announces (or `remember`) taught us. |
| `remember({ publicKey, name \| nameHash, destinationHash?, appData?, hops?, ratchet?, ratchetReceivedAt?, linkCost? })` | `Promise<KnownDestination>` | Restores a contact the application keeps (§11). Checks the hash; refuses a different key for a known address. |
| `forget(hash)` | | |
| `send(destinationHash, plaintext)` | `Promise<SentPacket>` | A packet to someone else's single destination, encrypted to its newest ratchet younger than 30 days, or its identity (§7.1). At most 399 bytes, which the MTU allows with one address (§5.3). |
| `requestPath(destinationHash)` | `Promise` | A path request (§6.4), sent once its stamp is found (below, Stamps). Gives the bytes sent. |
| `stop()` | | Ends its path requests for good: one still waiting for its stamp, or asked for later, is not sent and fails with `cancelled`. Links, packets and announces are not touched. |
| `openLink(destinationHash, options)` | `Link` | Opens a link (§8.1); throws `unknown-destination` when no key is known. `options`: `resources`, `maxRequestSize`, `proveLinkPackets`, as for own destinations, for this end. To a destination with a link cost above 0, the request's key is searched for first (below, Stamps). |
| `link(id)` | `Link \| null` | |
| `links()` | `Link[]` | Every link held now, opened here or accepted. |
| `idle()` | `Promise` | Settles once nothing is queued and no path request waits for its stamp (tests). |
| `setConnectionRoundTrip(seconds)` | | §2.7: the round trip of the link to the RFed node, each time it comes up; `fastConnection` is then true for 1 s or less. |
| `fastConnection`, `connectionRoundTrip` | | |
| `transportId` | `Uint8Array` | 16 random bytes, the same in all its path requests (§6.4). |

Event `announce`, for each accepted announce (§6.3): `{ destinationHash,
identity, publicKey, nameHash, appData, linkCost, hops, ratchet, emittedAt,
pathResponse, known }`. `appData` comes without a stamp extension whose stamp
was worth 23.5, and `linkCost` is the link cost that extension named, or null
when there was none (§13.2). An announce of one of our own destinations is
ignored.

### The interface

`attach(iface)` calls `iface.connect(sink)`. The interface then:

- takes packets with `iface.send(raw, hashHex)`, in the order given, and
  throws when it cannot take one (the send then fails at once);
- calls `sink.receive(raw)` for each packet received;
- calls `sink.lost({ hashes, abandoned, unsent })` for packets it took that
  will never leave (§5.7), with their full hashes in hex; `abandoned` when the
  exchange was given up and the node may have taken them;
- calls `sink.carried(hashes)` for packets its node has taken (they can no
  longer be lost).

## Identity

| Member | What it is |
|---|---|
| `Identity.create(random?)` | A new identity of our own. |
| `Identity.fromPrivateKey(bytes64)` | Ours, from its stored private key (X25519 private key, then Ed25519 seed). |
| `Identity.fromPublicKey(bytes64)` | Someone else's. |
| `publicKey`, `hash`, `hashHex`, `privateKey`, `canSign` | §3.1 |
| `sign(message)`, `verify(message, signature)` | §3.4 |
| `encrypt(plaintext, { ratchet?, random? })` | §3.2 |
| `decrypt(ciphertext, { ratchets?, enforceRatchets? })` | §3.3; gives `{ plaintext, ratchet }` or null |
| `publicOnly()`, `sameAs(other)` | |

The curves an identity, a link and a ratchet use come from WebCrypto, or
from the library in `reticulum/vendor/` where WebCrypto lacks one (§2.2):

| Member | What it is |
|---|---|
| `curves()` | Works out once where X25519 and Ed25519 come from, and resolves to `{ x25519, ed25519 }`, each `'webcrypto'` or `'library'`. WebCrypto's curve is used when it gives RFC 7748's and RFC 8032's known answers (§6.1 and §7.1, TEST 1); otherwise @noble/curves is imported from `vendor/`, beside the library, and must give them too. Rejects with `no-curves`, saying which curve is missing and why the library could not be used (the import's own error as its `cause`), when it is needed and cannot be loaded; the next call tries again. Every key operation waits for it and fails the same way, so an application calls it first only to learn the outcome before it reads or writes anything. |

## OwnDestination

Options of `addDestination`:

| Option | Default | What it is |
|---|---|---|
| `ratchets` | none | The ratchet store (§4.3): `{ load(): Promise<Uint8Array \| null>, save(bytes): Promise<void> }`. A store that cannot be read or does not check out is refused, left as it is, and the destination goes on without ratchets. The bytes are a msgpack map of `keys` (the msgpack list of private keys, newest first) and `signature` (the identity's signature of those bytes). |
| `enforceRatchets` | false | Decrypts with ratchets only (§3.3). |
| `acceptLinks` | false | Answers link requests (§8.1). |
| `resources` | `'none'` | Ordinary Resources on links it accepts: `'none'`, `'all'`, or `(offer) => boolean \| Promise<boolean>` with `offer = { size, hash, segments, flags, link }` (§10.9). |
| `maxRequestSize` | Infinity | The largest packed request it takes (§9.1). |
| `proveLinkPackets` | false | Proves every ordinary data packet on links it accepts (§8.5). |

| Member | What it does |
|---|---|
| `announce(appData = null, { onLost, onCarried })` | Rotates ratchets when due, signs and sends the announce (§6.2), with the stamp extension after the app data once the destination has a stamp (§13.2). Gives the bytes sent. The interface reports later what became of them (§5.7): `onCarried({ hash })` is called when its node has taken the announce, and `onLost({ hash, abandoned, unsent })` when it will never leave: `unsent` when it never left the device, `abandoned` when the node may have taken it. A PostInterface says nothing more of what its node took once `disconnect()` was called. |
| `useStamp(stamp)` | Gives it the stamp kept for it (below, Stamps). Throws `invalid` for a stamp that is not 14 bytes worth 25 over its material. |
| `makeStamp({ signal, onProgress })` | Searches for its stamp, uses it, and gives it back to keep (below, Stamps). |
| `stamp`, `stampMaterial` | Its stamp (14 bytes) or null; the 90 bytes its stamp is made over. |
| `handle(path, handler, { allow })` | Answers requests for `path` on links it accepts (below). `handler` null removes it. |
| `remove()` | Takes it out of the table. |
| `identity`, `name`, `nameHash`, `hash`, `hashHex`, `ratchetKeys` | |

Events: `packet` (a `ReceivedPacket`: `plaintext`, `hash`, `hops`,
`ratchetId`, `raw`, `prove()`), and `link` (a `Link` someone opened to it,
once up). Our destinations prove nothing by themselves (§7.2).

## KnownDestination

`hash`, `hashHex`, `identity`, `nameHash`, `appData`, `hops` (of the
announce that brought the key, or null), `ratchet` (`{ publicKey,
receivedAt }` or null), `linkCost` (in bits, from its last announce whose
stamp was worth 23.5, or null; §13.2), `lastAnnounceAt`,
`currentRatchet(now)`, and `export()`, which gives what `remember()` takes,
`linkCost` included.

## Stamps

Nodes of Reticulum 1.6.2 drop announces and path requests that carry no
stamp, and their destinations drop link requests whose key is worth less than
the link cost they name (§13). The browser checks no stamp of what it
receives (§13.5).

**A destination's own stamp** is made once and kept with the identity
(§11). Until it has one, a destination announces as before; once it has one,
every announce carries it.

```js
try {
  if (kept) inbox.useStamp(kept);         // 14 bytes from storage
} catch (error) {
  // 'invalid': not worth 25 over this destination; make another
}
if (!inbox.stamp) {
  const search = new AbortController();   // search.abort() stops it
  const stamp = await inbox.makeStamp({
    signal: search.signal,
    onProgress: ({ tries, expected }) => { /* after each slice */ },
  });
  keep(stamp);                            // with the identity
  await inbox.announce(appData);          // the first announce that carries it
}
```

`makeStamp()` runs on the calling thread, in a page or a worker, and starts
no worker of its own. It works in slices of about 30 ms and lets the
event loop run between them, so the endpoint and the page go on meanwhile.
After each slice, `onProgress` gets the tries so far and `expected`, the
average for a stamp worth 25 (2^25, about 33.5 million). Tries are
independent, so one search in ten takes more than 2.3 times the average
(§13.1). Aborting `signal` rejects it with `cancelled`, and the destination
keeps the stamp it had.

Measured on an Apple M1: a search tried about 5.7 million candidates a
second under Node 26, which makes about 6 seconds on average for 25, and 5.5
to 5.8 million in Chromium 156, on a page and in a dedicated worker. In that
worker, a 10 ms timer that ticked on time when idle ticked 99 times in the 6
seconds of a search, about every 60 ms; its longest gap was 84 ms in that
run and 282 ms in an earlier one.

**Path requests.** `requestPath()` searches for each request's stamp, worth
15.8 (§13.4), before it sends the request: about 57,000 tries on average.
The search runs on the calling thread outside the endpoint's queue, in slices
as `makeStamp` does, so packets handed over after it can leave before it.
Requests are stamped and sent one at a time, in the order asked.

Measured on the same M1 under Node 26: 6,000 searches tried about 5.7 million
candidates a second and took 10 ms each on average, 99 in 100 of them under
50 ms. The first search of a process is slower, until the engine has compiled
the loop: 55 ms on average in 40 fresh processes, 110 ms at most. Not
measured: phones.

**Received announces.** An extension whose stamp is worth 23.5 comes off the
app data, after the signature is checked over the app data as received, and
the link cost it names is remembered as the destination's `linkCost`
(§13.2). An announce whose extension has no such stamp keeps its app data as
received, and leaves `linkCost` null. No announce is refused for its stamp.

**Link requests.** When the destination's `linkCost` is above 0, `openLink`
searches for key pairs worth it before the request is sent (§13.3): the
Ed25519 pair first, then X25519 pairs, outside the endpoint's queue, yielding
as `makeStamp` does. At 12.5 that is about 5,800 pairs on average. After 15
seconds of searching the link closes with `timeout`, having sent nothing;
`close()` stops the search. The wait for the proof (§8.9) starts when the
request is sent. With `linkCost` 0 or null, the request is as before. A
contact's `linkCost` goes in `export()` and back through `remember()`, so a
link opened before the destination's next announce carries the key it
needs.

**Lower level**, from `reticulum/index.js`:

| Member | What it is |
|---|---|
| `searchAnnounceStamp(material, { cost = 25, signal, onProgress, sliceSeconds, random })` | The search `makeStamp` runs; gives `{ stamp, tries }`. `material` is the 90 bytes of `announceStampMaterial(destinationHash, publicKey, nameHash)`. |
| `searchPathRequestStamp(destinationHash, tag, { cost = 15.8, ... })` | The search `requestPath` runs, with the options of `searchAnnounceStamp`; gives `{ stamp, tries }`. |
| `groundLinkKeys({ destinationHash, cost, random, clock, signal, limitSeconds = 15 })` | The search `openLink` runs; gives `{ ed25519, x25519, tries }`, or rejects with `timeout` or `cancelled`. |
| `isWorth(material, stamp, cost)`, `productOf(material, stamp)`, `targetOf(p)`, `fixedPointOf(cost)` | §13.1: whether a stamp is worth a cost (in bits), its product, the target of a fixed-point cost, and a cost's fixed point. |
| `stampExtension(stamp, linkCost)`, `readStampExtension(appData)`, `takeStampOff(appData, material)` | §13.2: the 18 bytes of an extension, what may be one at the end of app data, and app data with a good one taken off (`{ appData, linkCost }`). |
| `ANNOUNCE_STAMP_COST` (25), `ANNOUNCE_STAMP_REQUIRED` (23.5), `PATH_REQUEST_STAMP_COST` (15.8), `ANNOUNCE_STAMP_LENGTH` (14, a path request's stamp too), `STAMP_EXTENSION_LENGTH` (18), `LINK_KEY_SEARCH_SECONDS` (15) | |

The searches for announces and path requests share one loop. It keeps the
SHA-256 state after the first 64 bytes of an announce's material, and the
rounds that come before the counter in the last block, so a candidate costs
part of one compression. Its inner loop is written out by
`tools/make_stamp_search.mjs` into `reticulum/stamp_search.js`; run
`node tools/make_stamp_search.mjs` after changing the generator, and
`--check` to compare.

## SentPacket

`hash` (full), `truncatedHash`, `state` (`sent`, `proved`, `lost`,
`forgotten`), `proved` (a promise), `forget()` (stop waiting; how long to
wait is the application's choice, §7.4). Events `proved`, `lost`.

## Link

| Member | What it is |
|---|---|
| `role` | `'initiator'` or `'responder'` |
| `state` | `pending` (initiator), `handshake` (responder), `active`, `stale`, `closed` |
| `id`, `idHex`, `rtt`, `mdu` (431), `hops`, `keepalive`, `staleTime`, `cameUpAt`, `closeReason` | `closeReason` is `{ code, reason, byThisEnd }` once closed: `code` 'closed', 'timeout' or 'invalid'; `byThisEnd` true only when this end's `close()` closed it. The `closed` event carries the same. |
| `remote` | the initiator's `KnownDestination` |
| `destination` | the responder's `OwnDestination` |
| `remoteIdentity` | the destination's identity at an initiator; at a responder, the one the initiator identified as, or null |
| `established` | settles when the link is up, or fails when it closes first |
| `send(data, { expectProof })` | Data on the link, at most 431 bytes (§8.4); gives a `SentLinkPacket` whose `proved` settles on a valid proof when `expectProof` is set (§8.5); `forget()` stops waiting. Fails at once on a closed link. |
| `identify(identity)` | The initiator says who it is (§8.6). |
| `request(path, data, options)` | Gives a `PendingRequest` at once (below). |
| `handle(path, handler, { allow })` | Answers requests the other end sends on this link (for the initiator's end, §9). |
| `sendResource(data)` | Gives an `OutgoingResource` at once; at most 1,048,575 bytes (§10.8). |
| `resources` | What this end takes of ordinary Resources (as for own destinations). |
| `close()` | Closes the link (§8.8). Only an initiator's link still waiting for its proof sends nothing; every other one, a responder's in its handshake included, sends the close. |

Events: `up`, `closed` (`{ code, reason }`), `stale`, `active`, `data` (a
`LinkPacket`: `data`, `hash`, `prove()`), `identified` (an `Identity`),
`resource` (an `IncomingTransfer` the end has taken).

A request handler gets `{ path, data, raw, requestId, requestedAt, link,
remoteIdentity }` (`raw` is the data's own msgpack bytes) and gives the
response's data (any value msgpack takes; `null` sends nil), or `undefined`
to send nothing. `allow(remoteIdentity, link)`, when given, must give true.
A response too long for a packet goes as a Resource (§9.2).

## PendingRequest

Options of `link.request(path, data, options)`:

| Option | Default | What it is |
|---|---|---|
| `timeout` | 6 round trips + 11.25 s | The wait for the response to begin (§9.3). |
| `maxResponseSize` | Infinity | A larger response is refused and the request fails `too-large`. |
| `failOnLost` | true | Our rule: a request packet reported lost fails at once (`lost`). |
| `watch` | true | The 5-second watch on the response beginning. |

`response` settles with `{ data, raw, request }` or fails with
`timeout`, `lost`, `closed`, `not-up`, `too-large`, `refused` or `failed`.
Also `id`, `idHex`, `path`, `state`, `sentAs` (`packet` or `resource`),
`wait`, `upload` (the `OutgoingResource` of a request sent as one). Events
`delivered` (handed on as a packet, or its Resource proved: the wait
starts), `answered`, `failed`. A `lost` failure carries `unsent`: true when
the packet never left the device (the interface's report, §5.7).

While it waits, every packet that arrives on its link is noted: `arrivals`
(the first 16, each its kind and size) and `arrivalCount`, said by
`arrivalsSaid()`. A `timeout` failure carries `waitSaid`: whether the
request packet was taken by the interface's node (`sink.carried`, then
`carriedAt`) and when, what arrived on the link, and how many other packets
reached the endpoint meanwhile; the same is logged as a warning beside it,
and the error's own message stays short. Each Resource advertisement that
arrives while a request waits is logged with what became of it, once per
Resource; a response or advertisement for a request no longer waiting is
logged with that request's path, how it ended and how long before.

## Resources

`OutgoingResource`: `hash`, `hashHex`, `size`, `state`, `partsSent`, `done`
(settles when proved; fails `cancelled`, `rejected`, `timeout`, `closed`),
`cancel()`. Events `progress` (`{ sent, total }` parts), `complete`,
`failed`.

An advertisement that opens but is not a map of all eleven keys, or whose
`t` is more than 3 × 1,048,575, closes the link (§10.3). A Resource the web
client does not take (compressed, with metadata, or not encrypted, §10.10)
is refused, and the refusal is logged once at `warn`, naming the link and,
for a response, the request it answers. The receiver's
window is a `ReceiveWindow` (§10.4); only its size carries over to the next
Resource on the link.

`IncomingTransfer` (one Resource, or the segments of a split one put
together): `kind` (`data`, `request`, `response`), `size`, `segments`,
`received`, `state`, `done` (settles with the data). Events `progress`
(`{ received, size }` bytes), `complete`, `failed`.

## msgpack

`msgpack.encode(value, { maxDepth })`, `msgpack.decode(bytes, { wrapFloats,
maxDepth })`, `msgpack.decodeAt(bytes, offset, options)`. `maxDepth` is the
deepest value read or written, the top value at depth 0: 256 unless given,
a guard of ours, since the description sets no limit. `Uint8Array` is bin and strings are str;
whole numbers take their smallest form; `msgpack.float64(x)` writes float64
even for a whole number; `msgpack.raw(bytes)` places bytes that are already
msgpack; maps keep insertion order; maps read back as `Map`. A str whose
bytes are not valid UTF-8 reads as `''` (§2.5).

## Clocks

`systemClock` and `VirtualClock` (for tests: `now()`, `after()`, `set(t)`,
`nextDue()`, `fireDue()`).

## PostInterface

`post/post_interface.js`: the browser's one interface, the POST protocol
of `spec/POST.md` (§14 holds the client's rules it follows).

```js
import { PostInterface } from './post/post_interface.js';

const iface = new PostInterface({ url: 'https://retichat.com/reticulum', identity: me });
endpoint.attach(iface);       // the stack's packets go through it from now on
iface.on('up', () => { /* online */ });
iface.on('stopped', (sentence) => { /* show it; only a reload reconnects */ });
iface.start();                // challenge, signed registration, exchanges
```

| Option | Default | What it is |
|---|---|---|
| `url` | | the node's URL |
| `identity` | | the `Identity` that registers, with its private key; the same identity whose destinations the page announces (spec §15) |
| `name` | `'Retichat Web'` | |
| `mode` | 1 | a Reticulum interface mode; a transit mode (3, 5, 6) is refused |
| `clock`, `log` | as for `Endpoint` | |
| `fetch` | the global `fetch` | |
| `page` | `window` | whose `pagehide`, `pageshow`, `online` and `visibilitychange` it follows; null under Node |
| `beacon` | `navigator.sendBeacon` | the goodbye's carrier; without it, a `fetch` with `keepalive` |

| Member | What it does |
|---|---|
| `start()` | Registers (signed; the legacy way only when the challenge is `404`), then exchanges: at once while there is work, at most 16 in a row, otherwise every `idle_exchange_interval_ms`. Never rejects. |
| `check(reason)` | Exchanges now; an exchange in flight is aborted and its packets reported lost, marked abandoned. The page events call it. |
| `goodbye()` | The goodbye of spec §7. `pagehide` calls it. |
| `disconnect()` | Sends what is queued, then the goodbye; gives `lastSend`, a promise. |
| `block(reason)` | Stops for good, sending nothing more (a page whose policy blocks the node). |
| `isRegistered`, `isUp`, `isDown`, `stoppedReason`, `interfaceId` | |

Events: `registered`; `up`; `down` (reason), once per run of failures;
`stopped` (a sentence for a person, spec §14 "Stops"), once; `lost` (`{
hashes, abandoned, unsent, reason }`), as also reported to the endpoint.

A packet the interface cannot take (one longer than the node takes, or any
packet while the interface is down or stopped) fails its send at once, as
spec §14 says: `send()` throws, the stack's send fails with `too-long` or
`no-interface`, and nothing of it went out. What the node takes is
`maxPacketBytes`: its registration answer's `max_packet_bytes`, and
`PostInterface.MAX_PACKET_BYTES`, 516, until it says (spec §2). A packet the
browser writes is at most 500 bytes, and the browser takes every packet the
node delivers, up to 516, whatever its size (R§5.6). Packets an exchange was
carrying when it failed are reported lost, and so are packets still queued
when the interface is disconnected or stopped (marked `unsent`).

## Browsers

The library needs WebCrypto, for SHA-256, HMAC, HKDF and AES-CBC, and a
secure context (HTTPS, or `http://127.0.0.1` or `localhost`). It takes X25519
and Ed25519 from WebCrypto where the browser has them; where it lacks either,
it imports @noble/curves 1.9.7 from `reticulum/vendor/` (§2.2, `curves()`),
so `vendor/` is served with the rest of the library, under the same
`script-src 'self'`. Those files are 150 KB, about 50 KB compressed, and a
browser that has both curves never fetches them. The oldest versions that
have both curves in WebCrypto, from the vendors' release notes and caniuse:

| Browser | Oldest version | Since |
|---|---|---|
| Chrome, Edge | 137 (X25519 from 133) | May 2025 |
| Firefox | 130 | September 2024 |
| Safari, iOS Safari | 17.0 | September 2023 |

Checked here: the end-to-end scenario (`test/e2e/run.js --browser`) passes
in Chromium 156, the browser of the Claude desktop app. Not checked here:
Firefox, Safari, mobile browsers. On the library, Node's tests run every
vector, the behaviour tests, the POST tests and the stamp tests with
WebCrypto made to refuse both curves, and the vectors with it refusing each
one alone. X25519 public keys are worked out with
`deriveBits` against the base point rather than read from a JWK export,
which WebKit has been seen to get wrong for X25519 (bugs.webkit.org 289693);
Ed25519 public keys come from a JWK export of the private key.

## Tests

| Command (in `js/`) | What it runs |
|---|---|
| `npm test` | the vectors, the behaviour tests, the POST tests and the stamp tests, under Node |
| `npm run e2e` | the end-to-end run: a local PHP node (`php -S`, SQLite), stock `rnsd` with `PostInterface`, and a stock RNS peer, each in its own folder; `E2E_DIR`, `RETICULUM_VENV`, `PHP_BINARY` set where they are. It uses the RNS of `RETICULUM_VENV` and says which that is; 1.5.2 and 1.6.2 pass |
| `npm run e2e:browser` | the same, with the scenario in a browser page whose address it prints |
