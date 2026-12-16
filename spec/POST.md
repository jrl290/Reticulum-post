# POST: how a web page or an rnsd reaches a Reticulum network through a PHP node

Reticulum-post carries Reticulum packets over plain HTTP POST. A PHP node, an
ordinary PHP application on ordinary web hosting, is a Reticulum transport
node whose interfaces are its clients: browsers, gateways that join it to a
Reticulum network, and other PHP nodes. Every client starts every exchange;
nothing holds a connection open, and the node runs only while it answers a
request.

This file is the protocol as it runs on 2026-11-29: what the PHP node in
`php/` answers, and what its clients do. It covers only what is built. The
design records it was drawn from, and the roadmap of what is not built, are in
[`../archive/`](../archive/README.md). Where this file and the code differ,
that is a bug in one of them.

The Reticulum behaviour of the browser's own library is described apart, in
[`../js/RETICULUM_BEHAVIOUR.md`](../js/RETICULUM_BEHAVIOUR.md). This file
treats a packet as bytes the node carries.

**Byte-exact vectors** for the challenge, the signed registration and the
encrypted session token (§3, §4) are in
[`../php/tests/vectors/registration_vectors.json`](../php/tests/vectors/registration_vectors.json),
made by [`../tools/registration_vectors.py`](../tools/registration_vectors.py)
with RNS 1.5.2 and checked independently by
[`../tools/check_registration_vectors.php`](../tools/check_registration_vectors.php).
The same file also pins parts of the design record
([`archive/REGISTRATION.md`](../archive/REGISTRATION.md)) that are not built
(canonical peer URLs, the gateway's wake-URL confirm, a PHP peer's signing
identity), and its `rule` fields cite that record's sections.

## 1. Words

| Word | Meaning |
|---|---|
| **PHP node** | A Reticulum-post installation (`php/`). It runs only while it handles an HTTP request: no listening port, no timer, no background process. Housekeeping rides on requests (the maintenance pass, at most once every 2 s). |
| **Client** | Anything that registers at a PHP node: a browser, a gateway, or another PHP node. |
| **Browser** | The web client, Retichat-js, with its library from `js/`. Its client type is `rns-js`. |
| **Gateway** | An rnsd whose PostInterface joins a Reticulum network to a PHP node. The live one is the Rust PostInterface of the house gateway; the Python one in `python/` is the reference for a stock Python rnsd. |
| **PHP peer** | Another PHP node, registered as a client. Its client type is `reticulum-php`. |
| **Row** | The PHP node's record of one registration (its `interfaces` table). A **browser row** is one whose client is `rns-js`. |
| **Session** | The `interface_id` and `session_token` a client receives when it registers, and presents on every exchange, poll and goodbye. |
| **Identity** | A Reticulum identity: an X25519 and an Ed25519 key pair. Its public key is 64 bytes, the X25519 key then the Ed25519 key. |
| **H** | An identity's hash: the first 16 bytes of the SHA-256 of its public key, so it proves itself. Written as 32 lower-case hex characters. |
| **Signed row** | A row made by a verified signed registration (§4). It holds H, the public key and the registration count. |
| **Registration count** | How many signed registrations a row has had: 0 when there is no signed row. Each success adds one; it never goes back. |
| **Legacy** | Unsigned. A legacy registration is one without a signature, and a legacy row is a row it made. |
| **Claim** | The identity hash a legacy browser registration names in `metadata.identity_hash`. Nothing proves it. |
| **The switch** | The node's setting `[registration] enforce_signed_registration`. Off (the default), the node takes both signed and legacy browser registrations; on, only signed ones. It concerns browsers only. |
| **Transit mode** | Reticulum interface mode 3 (access point), 5 (boundary) or 6 (gateway), in which an interface carries other nodes' traffic. Modes 1, 2, 4 and 7 are not. A browser may never register in a transit mode. |
| **Wake** | The PHP node's short call to a gateway or PHP peer: "come and get your packets". Browsers are never woken. |
| **The stale sweep** | The maintenance pass's steps that mark a row offline once nothing was heard from it for `interface_stale_after_seconds` (15 s by default; 300 s on retichat.com), and remove its local destinations and paths once it has been offline that long again. |

Names in `code` are literal: fields, error codes, settings. Tags in square
brackets are the node's log lines.

## 2. HTTP

A client is configured with the node's URL, such as
`https://retichat.com/reticulum`. Each endpoint is that URL followed by its
path:

| Method | Path | What it is |
|---|---|---|
| `POST`, `GET` | `/v1/interfaces/challenge` | a one-time code to sign (§3) |
| `POST` | `/v1/interfaces/register` | register, signed or legacy (§4) |
| `POST` | `/v1/interfaces/exchange` | move packets both ways (§5); `/v1/interfaces/tx` is the same endpoint under its old name |
| `POST` | `/v1/interfaces/poll` | collect only, for poll-mode gateways (§5.6) |
| `POST` | `/v1/interfaces/goodbye` | a client leaving (§7) |
| `POST` | `/v1/wake` | a PHP peer waking this node (§6.3) |
| `GET` | `/v1/servers` | the gateway's list of servers (§11) |
| `GET` | `/health` | the node's state, public (§12) |
| `OPTIONS` | any | `204`, for CORS |

Anything else is `404 {"error": "not found", "message": "Not found"}`. (The
operator's page under `/admin` is not part of the protocol.)

- Request and answer bodies are JSON objects. The node reads a request's body
  as JSON whatever its `Content-Type` says, so a browser's beacon, sent as
  `text/plain`, is read too. An empty body is `400 empty request body`; a body
  that is not a JSON object is `400 invalid json`.
- Every answer is `Content-Type: application/json`, with
  `Access-Control-Allow-Origin: *`, `Access-Control-Allow-Methods: GET, POST,
  OPTIONS`, `Access-Control-Allow-Headers: Content-Type, X-Interface-Id,
  X-Session-Token` and `Access-Control-Max-Age: 86400`.
- Every 4xx and 5xx answer is `{"error": "<code>", "message": "<one line for a
  person>"}`, sometimes with more fields (§13). Clients act on the status and
  the code, never on the message.
- **Packets** travel as JSON strings: standard base64, with padding, of the
  raw Reticulum packet, exactly as it would be on any other interface: no
  framing, no access code unless the row has one.
- **Sizes.** A packet may be at most `max_packet_bytes` long (the node's
  `[http] max_packet_bytes`, 516 by default, plus the size of the row's
  interface access code if it has one), and an exchange carries at most
  `max_batch_packets` packets (64 by default). The registration answer gives
  both (§4.6).
  - **Why 516.** Stock RNS packs every packet to at most its MTU, 500 bytes.
    When it sends one toward a destination more than one hop away, it then
    inserts the 16-byte transport id of the next transport node, so the
    largest packet it puts on the wire is 516 bytes. Stock LXMF's largest
    opportunistic messages travel as 515. A smaller limit refuses them.
  - **A longer packet.** An upload holding one is refused whole (`400 packet
    too large`, with its `index`), every other packet in it too. So a client
    drops such a packet on its own before it uploads: both PostInterfaces drop
    it and log it (§10.2), and a browser's interface refuses it at once
    (§14).
  - **What the node delivers.** Every packet it delivers came to it in an
    upload or was made by it, and is no longer than 516 bytes, besides the
    access code of a row that has one. A packet it forwards on its last hop
    has its transport id taken off, as a transport node does.
- **Cadence.** The node tells each client how often to exchange when idle,
  `idle_exchange_interval_ms` (1,000 by default), in every registration and
  exchange answer.

## 3. Challenge

```
POST /v1/interfaces/challenge     {"public_key": "<128 hex>"}
POST /v1/interfaces/challenge     {"identity_hash": "<32 hex>"}
GET  /v1/interfaces/challenge?public_key=<128 hex>
GET  /v1/interfaces/challenge?identity_hash=<32 hex>

200 {"status": "challenge", "version": 1, "identity_hash": "<H, 32 hex>", "challenge": "<96 hex>"}
```

The request has exactly one of `public_key` or `identity_hash`, in lower-case
hex; anything else, an extra key included, is `400 bad_challenge_request`.
Clients POST their public key; GET is for operators. Both answers carry
`Cache-Control: no-store`, since a cached challenge would turn into a `409`.

The node makes the challenge as follows:

| Value | What it is |
|---|---|
| H | from the public key, or as given |
| count | the registration count of the signed row of H, or 0 |
| nonce | 16 random bytes |
| mac | HMAC-SHA256 under the node secret, of the 27 ASCII bytes `reticulum-post/challenge/v1`, then H (16 bytes), then the count as an unsigned 64-bit big-endian number, then the nonce |
| challenge | the nonce, then the mac: 48 bytes |

The count is in the MAC but never sent. A challenge is **stateless**: the node
keeps no table of them, and they do not expire. The **node secret** is 32
random bytes the node makes on first use and keeps in its database; it never
appears in an answer, a log line or `/health`. A database reset makes a new
one, and every outstanding challenge then fails.

**Single use.** A successful signed registration moves H's count from n to
n + 1, so every challenge made at n fails from then on. A captured request
works at most once, and whoever replays it cannot read the token it earns
(§4.6). A challenge never used stays good until the count moves or the secret
changes; using it needs the private key.

The answer says nothing about the row: not its count, not whether it exists.

`/health` counts the POSTs that ask by `identity_hash`
(`hash_only_challenges`, §12): only a page that cannot sign asks that way, so
a rise says an old web client is being served somewhere.

## 4. Register

### 4.1 The signed request

```json
POST /v1/interfaces/register
{"name": "Retichat Web", "bitrate": 1000000, "mtu": 500,
 "metadata": {"client": "rns-js", "implementation": "PostInterface", "mode": 1},
 "registration": {"version": 1, "public_key": "<128 hex>",
                  "challenge": "<96 hex, exactly as received>", "signature": "<128 hex>"}}
```

A body with `registration` is a signed registration; any other is a legacy
one (§4.5). `registration` holds exactly those four keys, with `version` 1.

`metadata` may hold only the signed keys (`client`, `mode`, `transport`,
`peer_url`, `peer_interface_id`, `peer_session_token`), `implementation` (a
string of at most 64 bytes, never acted on) and `identity_hash` (if present it
must equal H; it is never stored). Any other key is `400 unsigned_metadata`:
the node never acts on a value the signature does not cover.

### 4.2 The signed bytes

```
lp(x)  = the length of x as an unsigned 16-bit big-endian number, then x

signed = lp("reticulum-post/register/v1")          26 bytes of ASCII
       + lp(challenge)                             the 48 bytes, exactly as received
       + lp(public_key)                            64 bytes
       + lp(name, as UTF-8)
       + lp(bitrate as an unsigned 64-bit big-endian number)
       + lp(mtu as an unsigned 32-bit big-endian number)
       + lp(metadata.client, as UTF-8)
       + lp(metadata.mode as one byte)
       + lp(metadata.transport, as UTF-8, or empty)
       + lp(metadata.peer_url, as UTF-8, or empty)
       + lp(metadata.peer_interface_id, as UTF-8, or empty)
       + lp(metadata.peer_session_token, as UTF-8, or empty)

signature = the Ed25519 signature of signed, by the identity's signing key (64 bytes)
```

Every client signs this one layout; a browser signs the last four fields empty
(`0000` each). No JSON is signed: the values are read from the decoded body
before any normalising. No address of the PHP node is signed: the protocol
relies on Reticulum's own security for which node a client talks to.

### 4.3 The checks, in order

Cheapest first: the signature needs no database read, the challenge two.
Nothing is written before step 8.

| Step | Check | On failure |
|---|---|---|
| 1 | Shape: the `registration` object (§4.1); `name` a non-empty JSON string of valid Unicode, at most 255 bytes as UTF-8; `bitrate` and `mtu` JSON integers from 1 to 2^31 − 1; `mode` a JSON integer from 1 to 7; `client` a non-empty string of at most 64 bytes; `implementation`, `transport`, `peer_url`, `peer_interface_id` and `peer_session_token` each absent, `null`, or a string of valid Unicode of at most 64, 64, 512, 64 and 128 bytes as UTF-8; `challenge`, `public_key`, `signature` lower-case hex of 96, 128, 128 characters. A string, boolean or float such as `1e6` where an integer belongs, and a number, boolean, array or object where a string belongs, are refused. | `400 bad_registration` |
| 2 | The metadata keys are within §4.1's set | `400 unsigned_metadata` |
| 3 | H is the first 16 bytes of the SHA-256 of `public_key`; `metadata.identity_hash`, if present, equals H | `400 identity_hash_mismatch` |
| 4 | `client` is `rns-js`, `reticulum-php` or `rns-post-interface`. For `rns-js`, then: `mode` is 1, 2, 4 or 7; then `transport` and the three `peer_*` fields are empty (absent, `null` or `""`). A `reticulum-php` or `rns-post-interface` client signs its mode and its own fields under the rules its unsigned registration has (§4.5). | `400 unknown_client`, then `transit_mode_not_allowed`, then `metadata_not_allowed` |
| 5 | The signature verifies with the Ed25519 half of `public_key` (bytes 32 to 63), over the signed bytes rebuilt from the received body | `403 bad_registration_signature` |
| 6 | Read the count of H's signed row (or 0), recompute the MAC over H, that count and the challenge's nonce, and compare in constant time | `409 stale_challenge` |
| 7 | Make a fresh session token and encrypt it to `public_key`'s X25519 half (§4.6); an all-zero shared secret (a low-order key) fails | `400 bad_registration` |
| 8 | The bind (§4.4) | `409 stale_challenge` |

Step 6 fails alike for a challenge made before the count moved, by another PHP
node, for another identity, under a new secret, or altered. The signature is
checked before the challenge, so that a request without H's private key gets
`403` whatever the count, and learns nothing about the row.

### 4.4 The bind

The node finds H's signed row by H alone.

- **Count 0 (no signed row): a new row**, with a fresh `interface_id` (16
  random bytes, as hex), online, holding H, the public key and count 1. If
  another registration of H made the row first, this one is `409
  stale_challenge`, never a second row.
- **Count n > 0: the same row, updated** only if its count is still n and its
  public key is the same: a new session token, the new name, bitrate, mtu and
  metadata, online, count n + 1. The token it replaces is remembered (by its
  SHA-256) for §9. If the row has moved on meanwhile, this is `409
  stale_challenge`.

The row keeps its `interface_id`, so its queue, paths and local destinations
survive a page reload. A browser row's stored metadata is only `client`,
`implementation` and `mode`. A PHP peer's or gateway's is its metadata as
signed, less `identity_hash`, with its `peer_url` (trimmed, without a
trailing `/`), `peer_interface_id` and `peer_session_token` kept as columns
of the row, as its unsigned registration keeps them.

**Legacy rows that claimed the identity are removed, never adopted.** After
every successful bind of H, the node removes every legacy row whose claim is
H, with its traffic: its local destinations, the paths through it, the link
and reverse-path entries made on it, and its queued packets and batches.
Nothing passes to the signed row, since those packets were queued to a row
whose owner was never proven. Logged `[REG-RETIRE] identity=<H> rows=<n>
dropped=<m>`. Whoever held such a row then gets `401` (§8). If the removal
fails, the registration is still answered: the bind has succeeded, and the
next bind of H removes them again.

**A signed peer's unsigned rows.** When the signed row has a `peer_url` (a
PHP peer or gateway), the same removal also takes every unsigned row with that
`peer_url` (as given, with `/v1/wake` added, or with a trailing `/v1/wake`
taken off): the gateway's row from before it signed, and any unsigned row made
at its `peer_url` since. A peer row is a routing target whether it is online
or not, so such a row would otherwise keep queuing packets and waking the
gateway for them.

**One more round after `409 stale_challenge`.** A client that gets `409
stale_challenge` fetches one new challenge and registers once more, and only
once; a second `409` stops it (§14). The causes are events: another tab or
device of the identity binding in between, this client's own registration
abandoned on the way but completed by the node, or a database reset.

### 4.5 Legacy registration

```json
POST /v1/interfaces/register
{"name": "...", "bitrate": 1000000, "mtu": 500, "metadata": {"client": "...", ...}}
```

`name` must be a non-empty string, `bitrate` and `mtu` positive integers (a
string of digits is taken too), `metadata` an object; otherwise `400`, with the
check that failed as its code (such as `name must be a non-empty string`).
A `metadata.wake_url` is ignored and logged `[REG-WAKE-URL-IGNORED]`: a client
is woken at its `peer_url` (§6).

**A browser** (`client` `rns-js`), in order:

1. Mode 3, 5 or 6: `400 transit_mode_not_allowed`.
2. The switch on: `403 signature_required`.
3. The claim is `metadata.identity_hash` when it is 32 lower-case hex; a
   malformed claim is no claim (logged `[REG-BAD-IDENTITY]`).
4. A signed row holds the claim as its H: `403 identity_requires_signature`.
5. A legacy row has the same claim: it is re-bound in place, with a new token
   (the token it replaces then gets `401`). Otherwise a new legacy row is made
   with the claim.

**Any other client** registers as it always has: its `identity_hash`, if any,
is ignored (logged `[REG-CLAIM-IGNORED]`), and an unsigned `reticulum-php`
row with the same `peer_url` (trimmed, without a trailing `/`) is re-bound in
place with a new token, the new fields and its new peer credentials;
otherwise the registration makes a new row. A signed row is never re-bound
this way: an unsigned registration naming its `peer_url` gets what it would
get without it.

### 4.6 The answer, and the encrypted session token

A **signed** registration is answered only like this, with no `session_token`
and no count:

```
200 {"status": "registered", "interface_id": "<32 hex>", "identity_hash": "<H, 32 hex>",
     "session_token_encrypted": "<hex>", "idle_exchange_interval_ms": 1000,
     "max_batch_packets": 64, "max_packet_bytes": 516}
```

The session token is 32 random bytes as 64 lower-case hex characters, sent
only encrypted to the client's identity, the way Reticulum encrypts to an
identity (without a ratchet):

| Step | Value |
|---|---|
| 1 | a fresh X25519 key pair |
| 2 | the shared secret of its private key and the client's X25519 public key (an all-zero result is refused, §4.3 step 7) |
| 3 | 64 bytes of HKDF-SHA256 from the shared secret, with H as salt and empty info |
| 4 | the HMAC key is the first 32 of them, the AES key the last 32 |
| 5 | 16 random bytes of IV; the ciphertext is AES-256-CBC of the token's 64 ASCII characters, padded with PKCS#7 |
| 6 | `session_token_encrypted` is the new public key (32 bytes), then the IV, then the ciphertext, then the HMAC-SHA256 of the IV and ciphertext: 160 bytes, as hex |

The client decrypts it with its identity. The plaintext must be 64 lower-case
hex characters and the answer's `identity_hash` its own H; otherwise, a failed
HMAC included, the client stops and says so (§14), and never looks for a
plaintext token. The encryption keeps the token from anyone who replays a
captured request or holds only a copy of the answer. It does not keep it from
the PHP node, which sees the token on every exchange.

A **legacy** registration is answered with the token in plain text:

```
200 {"status": "registered", "interface_id": "<32 hex>", "session_token": "<64 hex>",
     "idle_exchange_interval_ms": 1000, "max_batch_packets": 64, "max_packet_bytes": 516}
```

with `peer_interface_id` and `peer_session_token` too, as registered, when the
client gave them.

A client keeps its session token in memory only.

## 5. Exchange

### 5.1 The request

```json
POST /v1/interfaces/exchange
{"interface_id": "<32 hex>", "session_token": "<64 hex>",
 "packets": ["<base64>", ...], "batch_id": "<string>",
 "ack_batch_ids": ["<delivery batch id>", ...], "max_packets": 64}
```

| Field | Rule |
|---|---|
| `interface_id`, `session_token` | the session; checked as §8 and §9 say |
| `packets` | a list of packets (§2), possibly empty; at most `max_batch_packets`, each at most `max_packet_bytes` once decoded |
| `batch_id` | required when `packets` is not empty: a non-empty string the client makes, unique per upload |
| `ack_batch_ids` | the delivery batches the client acknowledges (§5.4); optional |
| `max_packets` | the most packets the client wants back; optional, a positive integer, capped at `max_batch_packets` |
| `servers` | only from a gateway: §11 |

A malformed field is `400`, with what is wrong as its code (such as `packets
must be an array`, `batch exceeds max_batch_packets`, `invalid packet
encoding`, `invalid packet base64`, `packet too large` with the packet's
`index`). A refused request delivers nothing and acknowledges nothing: the
client's whole upload is refused, which is why a client refuses an oversized
packet before it queues it (§14).

### 5.2 The answer

```
200 {"status": "accepted", "batch_id": "<as sent, or null>", "duplicate_batch": false,
     "accepted_packets": 2, "accepted_bytes": 310, "processed_inline": true, "processing": {...},
     "acked_batches": 1, "delivery_batch_id": "<24 hex, or null>",
     "delivery_packets": ["<base64>", ...], "delivery_more": false,
     "idle_exchange_interval_ms": 1000}
```

| Field | Meaning |
|---|---|
| `batch_id` | the upload's id, as sent |
| `duplicate_batch` | true when this interface already uploaded a batch with this id (§5.3) |
| `accepted_packets`, `accepted_bytes` | what the upload put in (for a duplicate, what the first upload put in) |
| `processed_inline`, `processing` | whether the node routed the upload within this request, and a summary of what it did; for the node's operators |
| `acked_batches` | how many of `ack_batch_ids` this request acknowledged |
| `delivery_batch_id`, `delivery_packets` | the delivery batch for the client (§5.4), or `null` and `[]` |
| `delivery_more` | whether more packets wait beyond this batch |
| `idle_exchange_interval_ms` | the idle cadence |
| `servers_stored` | only when the request carried `servers` (§11) |

### 5.3 Uploads

The node takes an upload's packets into Reticulum as packets received on that
row's interface: it routes them on, answers them, or delivers them to its
other rows, as a Reticulum transport node does. An upload's `batch_id` is
remembered with the row for `batch_ttl_seconds` (a day by default); the same
id again within that time is a **duplicate**: it is answered with
`duplicate_batch: true` and the first upload's counts, and nothing is taken in
again. (A client never sends an upload twice because the first failed: it
reports those packets lost, §14. The rule catches the upload whose answer was
lost on its way back.)

The node also drops a packet it has already carried (by its Reticulum packet
hash), however it arrives.

### 5.4 Deliveries and acknowledgements

The node queues packets for each row. An exchange collects them in a
**delivery batch**: up to `max_packets` of them (and never more than
`max_batch_packets`), oldest first, under a `delivery_batch_id` of 24
random hex characters.

- Until it is acknowledged, every exchange gets **the same batch again**,
  same id and same packets. A client that lost an answer therefore gets those
  packets once more, and must take a packet it has had before as Reticulum
  does any repeat.
- The client acknowledges a batch by putting its id in `ack_batch_ids` of a
  later exchange; the browser does so in its very next one. The batch's
  packets are then done. An id that is unknown, or already acknowledged, is
  ignored.
- A batch left unacknowledged for `outbound_batch_stale_seconds` (300 s by
  default) is given up: its packets go back to the queue and into a new
  batch.
- `delivery_more: true` says more is queued: the client exchanges again at
  once (its acknowledgement goes with it).
- An undelivered packet older than `outbound_pending_max_age_seconds` (a day
  by default) is dropped.

On the first exchange after a registration, the node also queues announces it
has stored, for a browser or a gateway in poll mode: those of up to 64
destinations, newest first, and none that the client itself sent. Each is for
a destination the node has a usable path to: the path has not expired, the row
it goes through is online or can be woken (§6.1), and the destination was last
heard of less than 105 minutes ago or belongs to one of the node's own
browsers. For any other destination the client sends a path request.

### 5.5 The idle answer

An idle browser exchanges every second, so most exchanges carry nothing either
way. When an exchange sends no packets and no acknowledgements, from the
session that last exchanged in full, and nothing is queued for the row, the
node may answer it from a small mark it keeps for the row, without opening its
database. The answer is exactly the full answer with nothing in it:

```
200 {"status": "accepted", "batch_id": <as sent>, "duplicate_batch": false, "accepted_packets": 0,
     "accepted_bytes": 0, "processed_inline": false, "processing": null, "acked_batches": 0,
     "delivery_batch_id": null, "delivery_packets": [], "delivery_more": false,
     "idle_exchange_interval_ms": 1000}
```

The mark is written only by a full exchange or poll, and removed by anything
queued for the row, a registration, a goodbye, or the replacement of a peer's
row. It is honoured for `empty_poll_shortcut_seconds` (10 s by default, and
never more than a third of `interface_stale_after_seconds`), so a client's
full exchanges, which keep its row online, still come well within the stale
sweep. Rows that are woken (§6.1: PHP peers, and gateways in wake mode) are
never answered this way. A client cannot tell the two answers apart, and need
not.

### 5.6 Poll

`POST /v1/interfaces/poll` is for gateways in poll mode that upload nothing:

```json
{"interface_id": "...", "session_token": "...", "ack_batch_ids": [...], "max_packets": 64}

200 {"status": "ok", "idle_exchange_interval_ms": 1000, "acked_batches": 0,
     "batch_id": "<delivery batch id, or null>", "packets": [...], "more": false}
```

Its `batch_id`, `packets` and `more` are an exchange's `delivery_batch_id`,
`delivery_packets` and `delivery_more`, under the same rules.

## 6. Wakes

A PHP node cannot open a connection to a client that is waiting: it can only
answer requests. So when it has packets for a gateway or a PHP peer, it calls
that client briefly, and the client then exchanges.

### 6.1 Who is woken, and when

A row is woken when it has a `peer_url`, a `peer_interface_id` and a
`peer_session_token` (a PHP peer, or a gateway in wake mode, §10), and
packets queued for it that it has not acknowledged. Browsers have none of
these and are never woken: they exchange on their own cadence.

The node looks for rows to wake at the end of every exchange and poll it
handles (the wake pass). It has no timer: a wake that may go "after 5 s"
goes with the first such request after the 5 s.

**One ping at a time.** A row has at most one wake
outstanding:

- packets queued while it is out need none: they go in the exchange it
  brings, which collects whatever is queued when it arrives;
- that exchange answers it: the row's next exchange clears it, so a packet
  queued after the exchange has collected finds no wake outstanding and gets
  the next one at once;
- unanswered, with packets still waiting, it may go again 5 s after it was
  sent, then after twice the last wait each time, up to 5 minutes;
- packets the last exchange took but has not yet acknowledged ping only once
  the row has been quiet for 5 s, then 10 s, 20 s and so on, as above: the
  client acknowledges them in its next exchange anyway;
- acknowledgements the node owes the client ping nothing (§6.3).

No failure is detected or acted on: a wake that did not arrive looks the same
as one whose exchange is still to come. A repeat wake is logged `[WAKE-AGAIN]`.

### 6.2 The wake request

```
POST <peer_url>/v1/wake HTTP/1.0
Host: <host>
Content-Type: application/json
Connection: close

{"waker_url": "<this node's own URL>"}
```

`/v1/wake` is appended unless the `peer_url` already ends in it or holds a
`/v1/` path. `waker_url` is the node's own configured URL (`host_url`),
trimmed and without a trailing `/`. The node writes the request and closes the
connection without reading the answer, so a wake costs it microseconds; a
connection that has not finished opening within 2 s is dropped and logged
`[WAKE-DROP]`. (Where raw sockets are not available, the node posts it with a
100 ms limit instead.)

### 6.3 Being woken

**A gateway** exchanges at once. The Python PostInterface answers `200
{"status": "ok"}`, and takes a wake only when its `waker_url` starts with its
own configured node URL.

**A PHP node** (`POST /v1/wake`) takes a wake from a PHP peer:

1. A body without `waker_url` is `400 wake requires waker_url`.
2. It finds the peer's row by that URL, and goes on only if the row's
   `peer_url` and the `waker_url` are the same bytes once each has its
   trailing `/` removed, then one trailing `/v1/wake`, then a trailing `/`
   again. No case folding, no other normalising. Otherwise it sends nothing,
   and logs `[WAKE-REFUSED]`: the row lookup alone is no identity check.
3. It calls the peer's exchange, at the stored URL, never the request's:
   `POST <peer_url>/v1/interfaces/exchange` with the row's
   `peer_interface_id` and `peer_session_token` as the session, no packets,
   its `max_packets`, and the delivery batches it owes the peer as
   `ack_batch_ids`.
4. It takes the delivery batch of that answer into Reticulum as packets
   received on the peer's row, and acknowledges it in its next call to the
   peer.
5. It answers the wake `200 {"status": "ok", "waker_url": "...", "exchange":
   {...}}` (nobody reads it).

So each of two peered nodes collects from the other when the other wakes it:
a node's packets for its peer travel in the peer's call to its exchange.

## 7. Goodbye

```json
POST /v1/interfaces/goodbye     {"interface_id": "...", "session_token": "..."}

200 {"status": "offline", "interface_id": "...", "dropped": 3}
```

A client leaving says so. The session is checked as for an exchange (§8, §9);
then the row is offline at once, and its local destinations and paths are gone
(`dropped` counts them), as the stale sweep would do later. A goodbye with a
token a signed re-bind replaced gets `409` and changes nothing, so a closing
old tab never takes the newer session's destinations; one with a replaced
token of a legacy row gets `401` and changes nothing.

The browser sends its goodbye when its page is going away (`pagehide`), as a
beacon (`navigator.sendBeacon`, a `text/plain` body), or, where there is no
beacon, as a `fetch` with `keepalive`. A beacon's answer cannot be read, so the
stale sweep stays the backstop.

## 8. Session lost (401)

On every exchange, poll and goodbye, the node checks the session in one read,
and answers in this order:

1. no row with that `interface_id`: **`401`**;
2. a legacy browser row while the switch is on: **`401`**, whatever the token;
3. the token is the row's (compared in constant time): accepted, except for a
   legacy browser row whose claim is now a signed row's H, which gets
   **`401`**;
4. any other token on a signed row: **`409 session_superseded`** (§9);
5. anything else: **`401`** (another token on a legacy row).

The answer is `401 {"error": "unauthorized", "message": "..."}`. Only these
steps answer `401`; a challenge or registration never does.

A client answers `401` by registering again (§14).

## 9. Superseded (409)

A signed row's token changes only by a signed re-bind, which remembers the
token it replaced. A goodbye keeps the token, a signed row is never removed by
another's registration, and interface ids are never reused. So any token on a
signed row other than its current one was superseded, or forged: newest wins.

```
409 {"error": "session_superseded",
     "message": "This identity connected from another tab or device. Reload to connect here."}
```

A client that gets it stops: no exchange, no registration, no backoff (§14).
A reload, or an explicit reconnect, registers again, and the other session then
gets the message. The node logs `[SESSION-SUPERSEDED] interface=<8 hex>` once,
for the token the last re-bind replaced; older tokens get the `409` with no
log line.

## 10. Who connects, and how

### 10.1 Browsers

A browser registers signed (§4), as `rns-js`, never in a transit mode, with no
`transport` or `peer_*` fields. It exchanges on its own cadence and is never
woken. A page that cannot sign (an older web client) asks the challenge by
`identity_hash`; it registers the legacy way only when the challenge is `404`
(a node older than signed registration).

### 10.2 Gateways

A gateway's PostInterface runs in one of two modes:

| Mode | Registers as | Its fields | How it gets packets |
|---|---|---|---|
| wake | `reticulum-php` | `peer_url`: its wake address, without `/v1/wake`; `peer_interface_id` and `peer_session_token`, credentials it makes | the node wakes it (§6); it exchanges when woken and whenever it has packets to send, and again at once while `delivery_more` is true |
| poll | `rns-post-interface` | `transport`: `http-exchange` (`tcp-backbone-gateway` in mode 6) | it exchanges every `idle_exchange_interval_ms`, at least every second |

The gateway's credentials are what make its row a wake target; nothing calls
an exchange on the gateway. Its `name` is `RNS PostInterface (<interface
name>)`, its mode is its Reticulum interface mode, and its `mtu` 500.

**The Rust PostInterface** (the live gateway) always signs, with its rnsd's
transport identity, in both modes. It takes the one extra round after `409
stale_challenge` (§4.4). After a registration that fails it registers again
after a backoff: 2 s after the first failure in a row, doubling, up to 5
minutes, reset by an exchange that works. A `401` or `403` on an exchange is a
lost session: it registers again at once, or on the backoff if that session
never carried an exchange. It also sends the gateway's servers (§11).
(A failed operation is otherwise reported, not retried; this backoff is an
exception, for the gateway's registration only.)

**The Python PostInterface** (`python/`) registers unsigned, once, when rnsd
starts. In wake mode it listens for wakes on
`wake_listen_host:wake_listen_port` (by default `127.0.0.1:8080`) at
`/v1/wake`; in poll mode it exchanges every `idle_exchange_interval_ms`, or its
own `poll_interval`, at least every second. It sends no servers.

**Both PostInterfaces** drop, on its own and with a warning in the log, a
packet longer than the `max_packet_bytes` of the node's registration answer,
so the rest of the upload still goes (§2).

### 10.3 PHP peers

Two PHP nodes peer by each registering at the other. Each node's configuration
lists its peers (`[interfaces]` entries of type `PostInterface`, each with its
`node_url`, and optionally its `wake_url`).

**Registering at a peer.** A node makes two fresh credentials, an
`interface_id` (16 random bytes as hex) and a `session_token` (32 random bytes
as hex), for the peer to use when it calls this node, and registers at the
peer **unsigned**:

```json
POST <peer's node_url>/v1/interfaces/register
{"name": "<this node's host name>", "bitrate": 1000000, "mtu": 500,
 "metadata": {"client": "reticulum-php", "peer_url": "<this node's own URL>",
              "peer_interface_id": "<its fresh id>", "peer_session_token": "<its fresh token>"}}
```

From the answer it keeps the peer's `interface_id` and `session_token`. It then
holds one row for the peer, with two pairs of credentials:

| Pair | Used by | For |
|---|---|---|
| the row's own `interface_id` and `session_token` (the fresh ones) | the peer | calling this node's exchange |
| the row's `peer_interface_id` and `peer_session_token` (the peer's answer) | this node | calling the peer's exchange (§6.3) |

The peer, for its part, made a row for this node from the registration
(§4.5): it holds this node's fresh pair as that row's `peer_interface_id` and
`peer_session_token`, and answered with that row's own `interface_id` and
`session_token`. So one registration makes the pair of rows: when the peer
later looks after its own peering, it finds a live row for this node and
registers nothing.

**Signed peers.** A PHP node takes a signed registration from a
`reticulum-php` client under the same rules as an unsigned one (§4.3 step 4,
§4.4), and the signed row then replaces the client's unsigned rows (§4.4). The
nodes' own peering registrations are unsigned today; the gateway's are signed.

**When peering is made.** The operator's `php index.php initialize` (or the
admin page's Reconnect) registers at each configured peer. After that the
maintenance pass looks after it, at most once every
`peer_session_check_seconds` (300 s by default): it registers again at a peer
when there is no row for it, or when its row has not been heard from for
`peer_session_heal_after_seconds` (3,600 s by default). A row that is online
and was heard from in the last 15 minutes is left alone. A merely quiet peer is
not re-registered: a peer is offline whenever no traffic has passed for a
while, and churning its credentials would break exchanges in flight.

## 11. The gateway's servers list

The house gateway's rnsd keeps the public Reticulum servers it is connected
to and that have worked. A phone connected to one of those reaches the node
through the gateway in one step, so the apps connect to them first.

**Sending it.** The gateway's bridge adds `servers` to an exchange after each
registration and whenever its list changes, until an exchange that carried it
is answered:

```json
"servers": ["207.174.40.24:4242", "rns.reticulum.at:4242"]
```

a list of at most 8 strings, each a host, a colon and a port. An IPv6 host keeps
its colons, so the port is after the last one. An empty list is a list: the
gateway is connected to no server.

**Keeping it.** The node keeps the list only when all of these hold:

- it parses: a list, of at most 8 strings, each with a port of 1 to 65535 in
  digits without a leading zero, and a host that is an IP address or a DNS
  name of letters, digits and inner hyphens (at most 253 characters);
- the node has a gateway identity configured (`[servers]
  gateway_identity_hash`, 32 lower-case hex, empty by default);
- the exchange's row is a signed row of that identity.

Hosts are kept in lower case, in the gateway's order, without repeats, with the
time in milliseconds. Each refusal is logged `[SERVERS-REFUSED]` with why, a
kept list `[SERVERS] ... kept <n>`. The list is checked before the exchange's
packets, so a list that is refused costs no packet. The answer then carries
`servers_stored`: true if kept, false if not. A gateway does not send the same
list again after either answer, nor to a node whose answer has no
`servers_stored` (one that does not take the field).

**Serving it.**

```
GET /v1/servers

200 {"servers": [{"host": "207.174.40.24", "port": 4242}, {"host": "rns.reticulum.at", "port": 4242}]}
```

is the newest list kept from a signed row of the gateway's identity, whether
that row is online now or not; with no gateway identity configured, or none
kept, `{"servers": []}`. It is public, costs one database read, and the
request carries nothing about the asker. An app that gets no list uses its
built-in servers.

## 12. `/health`

`GET /health` is public. Its fields are an allowlist (pinned by
`php/tests/health_allowlist_test.php`): counts and switches, never an identity
hash, token, key or browser row.

| Field | What it holds |
|---|---|
| `status` | `ok` |
| `transport_basis` | `http-exchange` |
| `environment` | the PHP version and the extensions the node needs (`json`, `sodium`, `random_bytes`) |
| `build` | the commit `deploy.sh` installed and verified |
| `runtime` | `server` (`php` or `swoole`), `storage` (the database backend), `started_at` (when a Swoole process loaded the code, or `null`) |
| `queues` | storage use and counts of the node's tables and queues |
| `php_interface_registry` | how many rows there are, online and offline, and the few PHP peers and gateways seen most recently (browsers are counted, never listed) |
| `registration` | `{"version": 1, "schema_migrated": true, "enforce_signed_registration": false, "browsers_online": {"signed": 0, "legacy": 0}, "hash_only_challenges": 0}` |

In `registration`: `version` 1 says the node takes signed registrations;
`schema_migrated` that its database has everything this version needs;
`enforce_signed_registration` the switch; `browsers_online` the online signed
browser rows and the online legacy browser rows with a claim;
`hash_only_challenges` the challenge POSTs by `identity_hash` since the
database was made (§3).

## 13. Errors

| Status | `error` | When |
|---|---|---|
| 400 | `bad_challenge_request` | a challenge request without exactly one well-formed key or hash |
| 400 | `bad_registration` | a malformed `registration` object, signed field or `implementation`; a key that cannot receive a token |
| 400 | `unsigned_metadata` | a metadata key outside §4.1's set |
| 400 | `identity_hash_mismatch` | `metadata.identity_hash` is not H |
| 400 | `unknown_client` | a signed registration whose client is not `rns-js`, `reticulum-php` or `rns-post-interface` |
| 400 | `transit_mode_not_allowed` | a browser in mode 3, 5 or 6, signed or legacy |
| 400 | `metadata_not_allowed` | a signed browser registration with `transport` or a `peer_*` field |
| 400 | (what failed) | a malformed legacy registration (§4.5), exchange, poll or goodbye (§5.1); `empty request body`, `invalid json` |
| 400 | `wake requires waker_url` | a wake without `waker_url` |
| 403 | `bad_registration_signature` | the signature does not verify |
| 403 | `identity_requires_signature` | a legacy registration claiming an identity that has signed here |
| 403 | `signature_required` | a legacy browser registration while the switch is on |
| 409 | `stale_challenge` | the challenge does not verify for this node, identity and count; or the bind race was lost |
| 401 | `unauthorized` | exchange, poll or goodbye: §8 |
| 409 | `session_superseded` | exchange, poll or goodbye: any token but the current one on a signed row (§9) |
| 404 | `not found` | no such endpoint; a node without signed registration answers the challenge so |
| 500 | `internal error` | the node failed: `"message": "The PHP node failed to answer this request."` |

The node logs every 4xx and 5xx of the challenge and registration as
`[REG-REFUSED] <status> <error> client=<client>`. Logs never hold a session
token, signature, challenge or the node secret, and give interface ids as 8
hex characters; the log file must not be served over HTTP.

## 14. The client's rules

These are the browser's (its library in `js/`), as the web client runs them.
The gateway's are in §10.2.

**Starting.** Challenge (by `public_key`), then a signed registration, then
exchanges. A challenge answered `404` means a node without signed
registration: the browser then registers the legacy way.

**Cadence.** One exchange at a time. The browser exchanges at once when it
has packets to send, delivery batches to acknowledge, or a check is asked for,
and otherwise every `idle_exchange_interval_ms`. After at most 16 exchanges in
a row it waits the idle interval before the next. Each exchange takes at most
`max_batch_packets` packets from its queue, and acknowledges every delivery
batch it has received since the last one. Its `batch_id` is `web-`, the time
in milliseconds, `-`, and a count, and is sent only with packets.

**Packets refused at once.** The interface refuses a packet it is handed when
it cannot take it: one longer than `max_packet_bytes` (the node would refuse
the whole upload with it), and any handed over while the interface is down or
stopped. The send fails at once, saying why, and nothing of the packet goes
out, so the caller knows at once that it never left. (An upload that never
left the device is not a failed upload; it goes when an interface is up
again.)

**Lost packets.** A packet the interface has taken but that will never leave is
reported to the browser's Reticulum stack as lost, by its full packet hash, so
that link requests and requests fail at once rather than at their timeouts
([`RETICULUM_BEHAVIOUR.md`](../js/RETICULUM_BEHAVIOUR.md) §5.7, §8.9, §9.3).
They are: the packets of an exchange that failed, which may have reached the
node; and those still queued when an exchange failed or the interface was
disconnected or stopped, which never went into any request. A report says
which of its packets never went into a request, so that a sender can say
nothing was sent. The batch of an exchange the browser itself gave up on (a
check abandoned it) is reported too, marked **abandoned**: the node may have
taken it, so it proves nothing, and the stack fails nothing on it. A failed
exchange is never made again because it failed.

(The code this replaces reported a refused packet as lost, marked as never
sent, instead of failing the send. Either tells the caller the same thing;
failing the send tells it sooner.)

**The backoff.** A network failure, a 5xx, or a 2xx whose body is not JSON (a
captive portal's page, a PHP error page) is no protocol answer. The next
attempt, a challenge, registration or exchange, then waits: 2 s after the
first failure, twice as long after each further one, up to 5 minutes. Any
success, an exchange or a registration, sets it back to 2 s. A 4xx this file
does not list counts as such a failure on an exchange, and stops the browser
on a challenge or registration. An `online`, `visible` or `pageshow` event of
the page makes the next attempt at once, without resetting the backoff. While
it lasts, the browser shows itself offline. (A failed operation is otherwise
reported, not retried; this backoff is an exception, for the browser's
connection to its node only.)

**Session lost.** On `401` the browser reports that exchange's packets lost
and registers again at once, with no backoff: a `401` is an answer, not a
failure. A second `401` in the same run of exchanges waits the backoff. A
`401` on the very first exchange of a session it has just made by a signed
registration stops it.

**Stops.** These end every automatic attempt, with no backoff, until a reload
or an explicit reconnect:

| Answer | What the browser says |
|---|---|
| `409 session_superseded` | §9's message |
| a second `409 stale_challenge` | "Another registration of this identity got in first. Reload to connect here." |
| `401` on the first exchange of a new signed session | "The PHP node dropped this connection as soon as it was made. Reload to connect." |
| a token that does not decrypt, or another `identity_hash` (§4.6) | that the answer was wrong |
| a page that cannot sign, at a node that can take signed registrations | "This page is out of date. Reload it to connect." |
| any other 4xx of the challenge or registration (§13) | the answer's message |

When it stops, the browser first takes its stopped state, then reports itself
down if it had not, then says why once.

**The answer watch** (the 5-second rule: an answer that comes only after 5
seconds means something before it is slow, blocked or out of order). Every challenge, registration and exchange is timed from its send
to its answer. An answer later than 5 seconds is logged as a violation of that
rule, and still decides. A
request with no answer 5 seconds after it was sent is logged then, once, by a
watch that decides nothing and ends at the answer, an abort or a stop. The
goodbye beacon has no answer to time.

**Goodbye.** On `pagehide`, the beacon of §7.

## 15. The browser-row announce rule

Every announce the node receives on a browser row, path responses included, in
every mode, signed or legacy, is checked before the node takes anything from
it (before it remembers the key, makes a local destination, updates a path,
caches or forwards the announce):

| Value | What it is |
|---|---|
| I | the first 16 bytes of the SHA-256 of the announce's public key |
| owner(R) | for a signed row R, its H; for a legacy browser row while the switch is off, its claim, unless a signed row holds that claim as its H; otherwise none |
| accepted | when owner(R) is not none, I is owner(R), and, for a legacy row, the announce is neither seen nor held |

- **Seen:** its random part is already recorded for that destination, or its
  packet hash is the one the node remembers for the destination's last
  accepted announce: a replay.
- **Held:** another row already holds the destination: a local destination on
  another row, or an unexpired path through another row.

An announce that is not accepted is dropped whole: no key, ratchet or app data
remembered, no local destination, no path, no cache, no forwarding. It is
logged `[ANNOUNCE-FOREIGN]` (owner `none`, another identity, or `gone` when
the row no longer exists) or `[ANNOUNCE-LEGACY-REFUSED]` (`seen` or `held`).

So a browser row carries only its own identity's announces. Nothing a browser
does legitimately breaks: it announces only its own destinations. (A Distro's
announce goes to RFed inside a Reticulum link, and reaches the node through
the gateway.)

## 16. What is not built

The design record [`../archive/REGISTRATION.md`](../archive/REGISTRATION.md)
is the roadmap for what comes next. None of this is built:

- the address check: proof that the web address a gateway or PHP peer gives
  for its wakes belongs to its identity;
- the wake token, and wakes sent after the answer rather than within it;
- a PHP node signing its own peering registration;
- paths and announces checked on rows that are not browser rows (§15 covers
  browser rows);
- one logger for the node's log lines.
