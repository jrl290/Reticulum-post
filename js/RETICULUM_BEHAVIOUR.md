# Reticulum behaviour the browser needs

The browser library of Reticulum-post (this `js/` folder) lets a web page
take part in a Reticulum network through a PHP node. It is MIT, like the
rest of this repository. Nothing in it is translated from the Python
reference implementation of Reticulum (RNS) or from any port of it. Where the
browser must behave as a Reticulum endpoint, the behaviour is described here,
in our own words, and the library is written from this description, from
`spec/` (the POST protocol) and from the vectors in `vectors/`.

The bar: someone who has never seen RNS's source can write the browser's
endpoint from these pages alone, and it works with stock RNS 1.5.2, and with
1.6.2 through the stamps of §13. The LXMF
messaging the web client builds on top is described in Retichat-js
`LXMF_BEHAVIOUR.md`.

## 1. What this covers

**The browser is an endpoint behind a PHP node.** It has one interface, the
PostInterface of `spec/`, which carries whole packets to and from its PHP
node over HTTP. It never carries packets for anyone else: it is never a
transport node.

**What it uses:** identities and their encryption, destinations, announces
(sent and received), path requests, packets to a single destination and their
proofs, ratchets, links in both directions (identify, keepalive, close),
requests and responses in both directions, Resources, and stamps on its
announces, link requests and path requests (§13).

**What it leaves out:** every other interface (WebSocket, TCP, Direct
Sockets) and their framing (HDLC, KISS); interface access codes; group
destinations; link channels and buffers; caching; everything a transport node
does. Where a packet of one of those kinds can still reach the browser, the
text says what happens to it.

**Two kinds of rule.** Most of what follows is what stock RNS does, and what
other nodes check: formats, hashes, keys, constants. Rules we added on top of
Reticulum are marked **Our rule**, with where they were decided. Where the
browser does differently from stock RNS on its own side of an exchange, the
text says so. Neither kind is optional.

**How to read it.** Byte strings are written in hex. "A then B" means the
bytes of A followed by the bytes of B. Numbers on the wire are big-endian.
Lengths are in bytes. Times are seconds since the Unix epoch.

**The vectors.** `vectors/reticulum_vectors.json` holds byte-exact examples,
made by stock RNS 1.5.2 with fixed keys and fixed randomness by
`vectors/make_reticulum_vectors.py`. Each vector names the section it pins.
The script also checks every vector against the rules written here, using
SHA-256, X25519, Ed25519, HKDF, AES and msgpack directly, without RNS; if a
rule here were wrong, the check would fail. Three identities appear in them:
Alice (the sender, or a link's initiator), Bob (the receiver, with an
`lxmf.delivery` destination) and a transport node.

## 2. Building blocks

### 2.1 Hashes

Every hash is SHA-256. Reticulum uses it whole or cut short:

| Name | What it is | Used for |
|---|---|---|
| full hash | all 32 bytes | packet hashes, Resource hashes and proofs |
| truncated hash | the first 16 bytes | identity hashes, destination hashes, link ids, request ids, request path hashes |
| name hash | the first 10 bytes | the name part of a destination (§4.1) |
| ratchet id | the first 10 bytes of the hash of a ratchet's public key | naming the ratchet a packet was encrypted to (§3.2) |
| map hash | the first 4 bytes | naming the parts of a Resource (§10.2) |

### 2.2 Keys and signatures

- **Key agreement** is X25519 (RFC 7748). Keys are 32 bytes. A new private
  key is 32 random bytes; X25519 itself clamps it.
- **Signatures** are Ed25519 (RFC 8032). The private key is a 32-byte seed,
  the public key 32 bytes, a signature 64 bytes. Signing is deterministic, so
  a signature in the vectors can be reproduced exactly.
- **Where they come from.** The browser takes X25519 and Ed25519 from
  WebCrypto where it has them. Where it lacks either, it uses a small,
  audited JavaScript implementation of the missing curve, loaded only when
  needed (Retichat-js `LXMF_BEHAVIOUR.md` §11.2).

### 2.3 Key derivation

Keys are derived with HKDF over SHA-256 (RFC 5869): extract with the salt
given, expand with empty info, and take 64 bytes. With no salt, the salt is 32
zero bytes, but everything the browser derives has one:

| Derived for | Input key | Salt |
|---|---|---|
| encryption to an identity (§3.2) | the X25519 shared secret | the recipient's identity hash, 16 bytes |
| a link (§8.2) | the X25519 shared secret of the link's two keys | the link id, 16 bytes |

*Vector: `hkdf`.*

### 2.4 The token

Everything Reticulum encrypts is carried in a token. Its key is 64 bytes: the
first 32 are the HMAC key and the last 32 the AES key.

| Part | Length | Content |
|---|---|---|
| IV | 16 | random, new for every token |
| ciphertext | a multiple of 16 | AES-256-CBC of the plaintext under the AES key, padded with PKCS#7 |
| tag | 32 | HMAC-SHA256 under the HMAC key, over the IV then the ciphertext |

PKCS#7 always adds 1 to 16 bytes, so the ciphertext of n bytes of plaintext
is 16 × (⌊n / 16⌋ + 1) bytes, and a token is 48 bytes plus that.

To open a token, check the tag first and refuse the token if it does not
match. Then decrypt and remove the padding; refuse a last byte that is 0 or
more than 16. A refused token means the packet that carried it is dropped.

(Stock RNS also has a mode with 32-byte keys and AES-128. Nothing the browser
uses needs it: identity encryption and links both use 64-byte keys.)

*Vector: `token`.*

### 2.5 msgpack

Several structures are msgpack: the round-trip time of a link, requests and
responses, Resource advertisements and hashmap updates. What the browser
writes must read in stock RNS exactly as RNS's own writing does:

- byte strings are msgpack bin, never str;
- text is str (UTF-8);
- integers take their smallest form;
- times and the round-trip time are float64 (first byte `cb`), even when the
  value happens to be whole;
- "nothing" is nil (`c0`);
- a map's keys are written in the order given in this description.

Reading does not depend on key order, and an integer is read the same in any
of its forms.

**Our rule** (reading): a str whose bytes are not valid UTF-8 is read as the
empty string, and the rest of the structure as written. Without this, a
decoder that guesses at broken UTF-8 can swallow the bytes that follow and
misread a whole message. LXMF-rust reads such a str the same way. Pinned by
Retichat-js `msgpack_utf8.test.mjs`.

### 2.6 Randomness

Every random value comes from the browser's cryptographic generator
(`crypto.getRandomValues`). They are:

- the ephemeral X25519 key of each encryption to an identity (§3.2);
- a link's X25519 key and, for the initiator, its Ed25519 key (§8.1);
- each new ratchet (§4.3);
- each token's IV (§2.4);
- the 5 random bytes of an announce (§6.1);
- each path request's tag, and the transport id the endpoint puts in all its
  path requests (§6.4);
- a Resource's 4-byte random prefix and 4-byte random hash (§10.2).

(Stock RNS makes some of these by hashing random bytes and cutting the hash
short. Uniformly random bytes of the same length are equivalent.)

### 2.7 The 5-second rule

**Our rule** (the 5-second rule, with its part on LoRa connections). On a
fast connection, a network action that succeeds only after more than 5
seconds shows a fault somewhere, and is said: it is logged as a violation of
this rule. Over LoRa, airtime alone can pass 5 seconds, so on a slow
connection no 5-second limit applies. Nothing in either case changes what
happens: each action is still decided by its own events (a proof, an
announce, a response, a close, a failure), never by a clock.

**What is watched.** The browser keeps these watches. Each starts when its
action starts and logs once, at the moment 5 seconds have passed without what
it waits for, so that an answer that comes late and one that never comes are
both said; exactly 5 seconds is within the rule. None of them decides
anything.

| Watch | From | Until |
|---|---|---|
| a link coming up | sending the link request | its valid proof (§8.2) |
| a path request answered | sending the path request | an announce for that destination (§6.4) |
| a packet proved | sending a packet whose proof is awaited | its valid proof (§7.4, §8.5) |
| a request's response beginning | the request's delivery | the response beginning (§9.3) |
| a transfer moving | the advertisement, then each sign of progress | the next sign of progress (§10.10) |

Nothing else is watched: an identify and a link close have no answer, and a
keepalive's answer may rightly be held back (§8.7).

**Fast or slow.** The browser tells the two apart as the apps do: by the round
trip of its link to its RFed node, taken when that link comes up. A round trip
of 1 second or less is a fast connection; more than 1 second is a slow one; and
until such a link has come up, the connection counts as slow. The library does
not know which link is the one to the RFed node, so its application tells it,
each time that link comes up, with the round trip the link measured. While the
connection is slow, the watches log nothing.

## 3. Identities

### 3.1 Keys and the identity hash

An identity is two key pairs: X25519 for encryption and Ed25519 for signing.

| Form | Length | Content |
|---|---|---|
| private key, as stored | 64 | the X25519 private key, then the Ed25519 seed |
| public key, as announced | 64 | the X25519 public key, then the Ed25519 public key |
| identity hash | 16 | the truncated hash of the 64-byte public key |

*Vectors: `identity_alice`, `identity_bob`, `identity_node`.*

### 3.2 Encrypting to an identity

To encrypt a plaintext for an identity whose public key is known:

1. Make a new X25519 key pair, used for this one encryption.
2. Choose the target key: the newest ratchet announced for the destination
   being written to (§6.3), if one is remembered and less than 30 days old;
   otherwise the identity's own X25519 public key.
3. Agree a shared secret between the new private key and the target key.
4. Derive a 64-byte key from it, with the recipient's identity hash as salt
   (§2.3).
5. The ciphertext is the new public key (32 bytes), then a token of the
   plaintext under the derived key.

The ciphertext is 32 + 48 bytes longer than the plaintext, plus padding.

A ratchet is named by its ratchet id, the first 10 bytes of the hash of its
public key. The id is not sent; it tells the sender's and the receiver's logs
which key was used.

*Vectors: `encrypt_to_identity`, `encrypt_to_ratchet`.*

### 3.3 Decrypting

A ciphertext of 32 bytes or less is refused. Otherwise its first 32 bytes are
the sender's ephemeral public key and the rest is the token. The receiver
tries its keys in turn: for each, it agrees the shared secret with the
ephemeral key, derives the key with its own identity hash as salt, and tries
to open the token. The first that opens it gives the plaintext. The keys are:

1. the ratchets the destination keeps (§4.3), newest first;
2. then the identity's own X25519 private key.

A destination that enforces ratchets skips the identity key. The web client
does not enforce them, nor does stock LXMF unless told to.

If no key opens the token, the packet is dropped and not proved.

Only one key can open a given token (the tag sees to that), so the order only
changes how long it takes. A browser may try the newest ratchet and the
identity key first, since nearly every packet uses one of those, and the
older ratchets after, so that a page is not held up by 512 key agreements.

### 3.4 Signing and checking

A signature is the Ed25519 signature of the message by the identity's signing
key. It is checked with the second half of the identity's public key.

*Vector: `signature`.*

## 4. Destinations

### 4.1 Names and hashes

A destination is named by an app name and aspects joined by dots, such as
`lxmf.delivery`. Neither the app name nor an aspect may contain a dot.

- The **name hash** is the first 10 bytes of the hash of the name, as UTF-8,
  without any identity in it.
- The **destination hash**, the address on the wire, is the truncated hash of
  the name hash then the identity hash. A destination with no identity
  (plain, below) has the truncated hash of its name hash alone.

*Vector: `destination_hashes`* (`lxmf.delivery` for Bob, and
`rnstransport.path.request`, whose hash is `6b9f66014d9853faab220fba47d02761`).

### 4.2 The kinds the browser uses

The type of a destination is two bits in every packet's header (§5.1):

| Type | Value | What it is | Browser use |
|---|---|---|---|
| single | 0 | one identity's destination; packets to it are encrypted to that identity | its own destinations, and those of others it writes to |
| group | 1 | a destination with a shared key | not used |
| plain | 2 | no identity, no encryption | path requests only |
| link | 3 | a link (§8); its hash is the link id | every link |

Whether a destination is the browser's own (it holds the private key) or
someone else's is not on the wire. The browser keeps a table of its own
destinations by hash, and delivers a received packet to the one whose hash and
type match it. A hash is in the table at most once. Someone else's
destination never enters it, even one with the same hash: writing to one's own
address must not take the place of one's own destination. (Pinned by
Retichat-js `destination_registry.test.mjs`.)

Which destinations the web client has, and what each is for, belongs to LXMF
(Retichat-js `LXMF_BEHAVIOUR.md`) and RFed's spec, not to this description.

### 4.3 Ratchets of the browser's own destination

A ratchet is an extra X25519 key pair belonging to a destination. Each
announce carries the public key of the destination's newest ratchet, and
senders encrypt to it (§3.2). Old ratchets are dropped in time, so a stolen
identity key does not open what was sent to them. The web client enables
ratchets on its `lxmf.delivery` destination only, as LXMF does.

- **Rotation.** When the destination announces and more than 30 minutes
  (1,800 seconds) have passed since its last rotation, it makes a new ratchet,
  which becomes the newest. At exactly 1,800 seconds it does not. The time of
  the last rotation is not kept when the page is closed, so the first
  announce after a load always rotates. Stock RNS does the same.
- **How many.** The newest 512 are kept and older ones are dropped. With one
  rotation per 30 minutes at most, a ratchet is kept for at least 10 days 16
  hours after it is made.
- **Remembering one's own.** When the destination announces a ratchet, it
  also remembers that ratchet as the newest known for its own hash, as it
  would for anyone else's (§6.3).
- **Storage.** The private keys are kept newest first, together with a
  signature by the identity over them. A store that cannot be read, or whose
  signature does not check out with this identity, is refused and left as it
  is, never overwritten, and the destination goes on without ratchets.
  The format of the store is the implementation's choice. (Stock RNS keeps a
  file holding a msgpack map of the signature and the msgpack list of keys.)
- **Our rule:** if the new ratchet cannot be stored, the rotation is undone:
  the new key is dropped and the time of the last rotation is put back, so the
  next announce tries again. The announce still goes, carrying the newest
  ratchet that was stored (or none, if there is none), so the browser never
  announces a key it could lose. (Stock RNS turns ratchets off and the
  announce fails.) Pinned by Retichat-js `ratchets.test.mjs`.

*Vector: `announces_with_ratchets`* (a rotation, an announce exactly 1,800
seconds later with the same ratchet, and a rotation one second after that).

## 5. Packets

### 5.1 Header

| Offset | Length | Content |
|---|---|---|
| 0 | 1 | flags |
| 1 | 1 | hops |
| 2 | 16 | transport id, only when the header type is 1 |
| 2, or 18 | 16 | destination hash (for a link, the link id) |
| 18, or 34 | 1 | context |
| 19, or 35 | the rest, at least 1 | data |

The flags byte:

| Bits | Meaning |
|---|---|
| 7 | interface access code follows the hops byte. The browser's interface has none (§5.6). |
| 6 | header type: 0 = one address; 1 = a transport id, then the destination |
| 5 | context flag: on an announce, set when it carries a ratchet (§6.1) |
| 4 | transport type: 0 = broadcast, 1 = transport |
| 3–2 | destination type (§4.2) |
| 1–0 | packet type: 0 data, 1 announce, 2 link request, 3 proof |

A packet with header type 1 names, in its transport id, the transport node
that should carry it next. The transport id is that node's identity hash.

**Hops** counts the hops a packet has made. A sender writes 0. Every receiver
adds 1 when the packet arrives, so a packet from a direct neighbour reads 1
once received.

The proof that answers a link request (context `ff`, §8.2) always says
destination type 3 in its flags.

### 5.2 Packet types and contexts

The context byte says what a packet is for. The packet types are in the flags.

| Context | Value | Packet type | What it is |
|---|---|---|---|
| none | `00` | any | ordinary data, announces, and proofs of packets |
| Resource part | `01` | data | a slice of a Resource's stream (§10.5) |
| Resource advertisement | `02` | data | §10.3 |
| Resource part request | `03` | data | §10.4 |
| Resource hashmap update | `04` | data | §10.4 |
| Resource proof | `05` | proof | §10.6 |
| Resource cancel | `06` | data | the sender gives up (§10.7) |
| Resource reject | `07` | data | the receiver refuses or gives up (§10.7) |
| cache request | `08` | data | not used; ignored |
| request | `09` | data | §9.1 |
| response | `0a` | data | §9.2 |
| path response | `0b` | announce | an announce that answers a path request (§6.4) |
| command, command status | `0c`, `0d` | data | not used; ignored |
| channel | `0e` | data | not used; ignored |
| keepalive | `fa` | data | §8.7 |
| link identify | `fb` | data | §8.6 |
| link close | `fc` | data | §8.8 |
| (link proof) | `fd` | n/a | reserved; nothing in stock RNS 1.5.2 sends it (proofs on a link use `00`, §8.5) |
| link round trip | `fe` | data | §8.3 |
| link request proof | `ff` | proof | §8.2 |

### 5.3 Sizes

| What | Bytes | How |
|---|---|---|
| the largest packet (MTU) | 500 | Reticulum's MTU |
| header, one address | 19 | 2 + 16 + 1 |
| header, with a transport id | 35 | 2 + 16 + 16 + 1 |
| the most data a packet carries | 464 | 500 − 35 − 1: room for the larger header and one byte of access code |
| RNS's figure for the plaintext of one packet encrypted to an identity, with room for a transport id and an access code | 383 | ⌊(464 − 48 − 32) / 16⌋ × 16 − 1 |
| the most plaintext such a packet carries with its one address (§7.1) | 399 | ⌊(500 − 19 − 48 − 32) / 16⌋ × 16 − 1 |
| the most plaintext in one link packet (the link MDU) | 431 | ⌊(500 − 1 − 19 − 48) / 16⌋ × 16 − 1 |
| a Resource part | 464 | §10.2 |
| the largest packet the node delivers | 516 | the MTU, plus a 16-byte transport id (`spec/POST.md` §2) |

Every link the browser takes part in has an MTU of 500 (§8.1), so these
numbers hold on all of them.

**Our rule** (the link MDU). The browser never sends a link packet whose
plaintext is longer than 431 bytes. A send over the limit fails at once and
nothing goes to the interface; anything larger is sent as a Resource
(requests and responses: §9; LXMF messages: Retichat-js `LXMF_BEHAVIOUR.md`).
The interface refuses any packet longer than the node takes: its
`max_packet_bytes`, 516 unless its registration answer says otherwise
(`spec/POST.md` §2, §14). A packet the browser writes has one address and
is at most 500 bytes. Pinned by Retichat-js `link_mdu.test.mjs`.

### 5.4 What is encrypted

| Packet | Data |
|---|---|
| announce | not encrypted |
| link request | not encrypted |
| data to a single destination | encrypted to its identity (§3.2) |
| data to a plain destination | not encrypted |
| any proof | not encrypted |
| data on a link, contexts keepalive (`fa`) and cache request (`08`) | not encrypted |
| data on a link, context Resource part (`01`) | a slice of a stream that was encrypted as a whole (§10.2); not encrypted again |
| all other data on a link | a token under the link's key (§8.2) |

### 5.5 The packet hash

A packet's hash is the full hash of:

- the flags byte with its top four bits cleared (only the destination type and
  packet type are left);
- then the packet from offset 2 on, leaving out the transport id when the
  header type is 1.

So the hash does not change when a transport node adds or removes a transport
id, changes the hop count, or rewrites the header or transport type. The
truncated packet hash is its first 16 bytes.

*Vectors: `single_packet`* (the same packet with and without a transport id
has the same hash), *`path_response_relayed`*.

### 5.6 Receiving

The interface hands the stack whole packets. The stack:

1. drops a packet with bit 7 of the flags set, since it carries an interface
   access code the browser does not have;
2. drops a packet too short to hold its header and at least one byte of data;
3. drops a packet whose hop count is 128 or more, the most Reticulum allows;
4. adds 1 to the hop count;
5. hands the packet on according to its type:

| Packet | Goes to |
|---|---|
| announce | §6.3. An announce of one of the browser's own destinations is ignored. |
| data, destination type link | the link with that id, if there is one (§8.4) |
| data, other destination types | the browser's own destination with that hash and type, if there is one (§7.2) |
| link request | the browser's own destination with that hash and type, if it accepts links (§8.1) |
| proof, context `ff` | the browser's pending link with that id (§8.2) |
| proof, context `05` | the link with that id, for its outgoing Resource (§10.6) |
| any other proof | the link with that id, if there is one (§8.5); otherwise the browser's record of the packet it proves (§7.4) |

**Sizes.** The browser takes every packet its node delivers, up to 516
bytes, the node's `max_packet_bytes` (`spec/POST.md` §2), and drops none for
its size. A packet the node forwards on its last hop comes without a
transport id, at most 500 bytes. One that keeps a transport id can be up to
516.

A packet for something the browser does not have is dropped, silently. The
transport id of a packet that has one is not checked: the destination alone
decides where it goes. (A stock endpoint drops a packet, other than an
announce, whose transport id is another node's identity hash. The browser has
no transport identity of its own, so it does not make that check.)

Stock RNS also drops a packet whose hash it has seen recently. The browser
keeps no such list. Its PHP node drops a packet it has already carried, before
delivering it (`spec/POST.md` §5.3); but it delivers an unacknowledged
delivery batch again (§5.4), so after an exchange whose answer was lost on its
way back, the same packets reach the browser a second time. LXMF drops a
message it has already had.

### 5.7 Sending

The browser writes every packet with header type 0 (one address), transport
type 0 (broadcast) and 0 hops. It never writes a transport id: its PHP node is
the next hop for everything, and the node adds the transport id toward the
rest of the network itself (`spec/`). (A stock endpoint adds a transport id
when its path to a destination is longer than one hop. The browser keeps no
path table, and its node does not need one.)

The interface carries packets to the node in the order the stack gives them
(`spec/`).

The interface can refuse a packet when it is handed over (`spec/POST.md`
§14): the send then fails at once and nothing goes out, as a send on a closed
link does (§8.4). It can also report later that packets it had accepted will
never leave, because the exchange that was to carry them failed. It names each such packet
by its full hash (`spec/` calls this "lost"). What the stack does with the
report is in §8.9 (link requests) and §9.3 (requests).

It reports, too, the packets its node has taken, also by their full hashes:
the node's answer to the exchange that carried them is in. An application can
ask to hear either about an announce it sends.

## 6. Announces

### 6.1 Layout and signature

An announce is packet type 1 to a single destination, context `00` (or `0b`
when it answers a path request), sent with header type 0 and 0 hops. Its data:

| Field | Length | Content |
|---|---|---|
| public key | 64 | the destination's identity (§3.1) |
| name hash | 10 | §4.1 |
| random hash | 10 | 5 random bytes, then the emission time: whole seconds, 5 bytes big-endian |
| ratchet | 32 | the public key of the newest ratchet; present only when the context flag is set |
| signature | 64 | Ed25519, by the identity |
| app data | the rest | may be empty |

The signature covers the destination hash, then the public key, the name
hash, the random hash, the ratchet (when present) and the app data.

The emission time is how transport nodes tell a newer announce of a
destination from an older one: a later second is newer, the same second is
not. So it must be the real time of each announce, but for the rule of §6.2,
and the 5 random bytes must differ between announces.

Without a ratchet or app data an announce's data is 148 bytes; with a ratchet,
180. A transport node relays an announce with a 35-byte header, so for the
whole to stay within 500 bytes the app data should be at most 285 bytes with a
ratchet (317 without). A stamp extension (§13.2) takes 18 of those bytes.

*Vectors: `announce_without_ratchet`, `announces_with_ratchets`.*

### 6.2 Making an announce

Only the browser's own single destinations announce. To make one:

1. if the destination has ratchets, rotate them when due (§4.3);
2. make the random hash: 5 random bytes, then the time now in whole seconds.
   **Our rule:** an announce always carries a later second than the
   destination's last one, so a second announce within one second carries the
   next. An application may announce at once, and again when the stamp is made
   (§13.2), which can be within the same second. The gateway would then pass
   on only the first, and the nodes of RNS 1.6.2 behind it, which drop an
   announce without a stamp, would hear neither;
3. once the destination's stamp is made, append its stamp extension to the
   app data (§13.2);
4. sign, and lay out the data as in §6.1; set the context flag if a ratchet
   is carried.

What the web client announces, when, and with what app data, is LXMF's
business (Retichat-js `LXMF_BEHAVIOUR.md`). The browser does not answer path
requests itself; its node does (`spec/`), so the browser never sends context
`0b`.

### 6.3 Checking a received announce, and what is remembered

An announce is accepted only when all of these hold:

1. its destination type is single (0). An announce that says any other type
   is dropped, as stock RNS drops one;
2. its data is at least 148 bytes, or 180 when the context flag is set;
3. the signature checks out over the signed fields (§6.1) with the announced
   public key;
4. the destination hash is the truncated hash of the announced name hash then
   the truncated hash of the announced public key;
5. if a public key is already known for that destination hash, the announced
   one is the same. A different key for a known address is refused: it is a
   collision or an attempt to take over the address. (The code this replaces
   does not make this check; stock RNS does.)

Its header type, transport id and emission time are not checked by an
endpoint.

App data that ends in a stamp extension has the extension checked, and taken
off when its stamp is good, before anything is remembered (§13.2). The
signature is checked over the app data as received.

When it is accepted, the browser remembers, for that destination hash:

- the public key, and the app data (an announce with nothing after the
  signature has none);
- the ratchet, if one is carried, as the destination's newest ratchet, with
  the time it was received. It replaces any ratchet known before, even if the
  announce is older. Stock RNS does not compare them either.
- the hop count as received (after adding 1), which sets how long a link
  attempt to it may take (§8.9).

The announce is then handed to the application with its destination hash,
public key, name hash, app data and hops. The application tells kinds of
destination apart by the name hash.

How long remembered keys and ratchets are kept is in §11.

### 6.4 Path requests and answers

To have the network send a destination's announce (to learn its key, or so
the nodes on the way learn a fresh path), the browser sends a path request:

- a data packet, header type 0, to the plain destination
  `rnstransport.path.request` (hash `6b9f66014d9853faab220fba47d02761`),
  context `00`;
- its data, 64 bytes:

| Bytes | Content |
|---|---|
| 0–15 | the hash of the destination wanted |
| 16–31 | the sender's transport id |
| 32–47 | a random tag, new for each request |
| 48–49 | `c1 00` |
| 50–63 | a stamp over the destination wanted and the tag (§13.4) |

Nodes use the tag to recognise copies of one request. They use the transport
id to see that the asker is itself the next hop of the path they know, and
then give no answer. An endpoint is nobody's next hop, so the browser's
transport id stands for nothing: 16 random bytes, drawn once when the
endpoint is made and the same in all its path requests.

Two shorter forms came before: the 64 bytes without the last 16, and 32
bytes, the destination hash then the tag. Nodes of 1.5 and older take all
three. A node of 1.6.2 drops both short forms, which carry no stamp, and
counts data of any other length as a fault of the neighbour that sent it. The
browser sends only the 64-byte form.

A node that knows the destination answers with its announce, context `0b`. It
arrives as any announce does, usually relayed by a transport node with header
type 1 and that node's transport id, and is checked and remembered as in
§6.3. There is no other answer, and no answer at all when no node knows the
destination.

The browser keeps no path table: an announce is all it knows about a path.
When the web client asks for a path is the application's choice (LXMF, RFed).

*Vectors: `path_request_stamp`; `path_request` (the packet in its 32-byte
form, which only older nodes send); `path_response_relayed`.*

## 7. Packets to a single destination, and their proofs

### 7.1 Sending

A packet to someone else's single destination:

- packet type 0 (data), destination type 0, header type 0, context `00`,
  0 hops;
- addressed to the destination hash;
- its data is the plaintext encrypted to the destination's identity, to the
  newest ratchet remembered for it if there is one (§3.2).

The packet must fit the MTU, so with its one address the plaintext can be at
most 399 bytes (§5.3). The 383 of §5.3 is not the limit: stock RNS checks
only the MTU when it makes a packet, and stock LXMF puts up to 391 bytes of
plaintext in one (Retichat-js `LXMF_BEHAVIOUR.md` §5.3, vector
`message_opportunistic_largest`), so the browser sends and takes packets of
that size. The sender keeps the packet's full hash, to match a proof (§7.4).

*Vector: `single_packet`.*

### 7.2 Receiving

The browser's destination decrypts the data (§3.3). If it cannot, the packet
is dropped and not proved. Otherwise the plaintext goes to the destination's
owner, with the packet: its hash, its hops, and the ratchet id that opened it
(none when the identity key did).

The browser's destinations prove nothing by themselves. LXMF proves a message
it accepts (Retichat-js `LXMF_BEHAVIOUR.md`), as stock LXMF does.

### 7.3 Proving a packet

A proof says that the destination a packet was written to received it. It is:

- packet type 3 (proof), destination type 0, header type 0, context `00`
  (flags `03`);
- addressed to the truncated hash of the packet proved;
- its data is the Ed25519 signature, by the proving destination's identity,
  whose message is the 32-byte full hash of the packet proved: 64 bytes.

This short form is what stock RNS sends. A long form also exists, the full
hash of the packet (32 bytes) then the same signature: 96 bytes. Stock RNS
accepts both for packets to a destination. The browser sends the short form.

*Vector: `single_packet_proof`.*

### 7.4 Checking a proof

A proof addressed to the truncated hash of a packet the browser sent to a
single destination proves that packet when:

- it is 64 bytes and is a valid signature, by the recipient's identity, of
  the packet's full hash; or
- it is 96 bytes, its first 32 bytes are the packet's full hash, and the rest
  is a valid signature of it, as above.

Anything else is ignored. How long to wait for a proof is the application's
choice (LXMF).

(The code this replaces takes any proof addressed to the truncated hash as
proving the packet, without checking the signature. A forged proof would then
show the user a message as delivered when it was not; stock RNS checks it,
and so must the browser.)

## 8. Links

A link is an encrypted, two-way channel between an initiator and a single
destination. Its id, the link id, is used as the destination hash of every
packet on it (destination type 3).

### 8.1 The link request

To open a link to a single destination whose public key is known, the
initiator makes a new X25519 key pair and a new Ed25519 key pair, both used
for this link only. It sends:

- packet type 2 (link request), destination type 0, header type 0, context
  `00`, to the destination hash;
- its data: the new X25519 public key (32 bytes), then the new Ed25519 public
  key (32 bytes).

Stock RNS 1.5.2 adds three **signalling bytes** after the two keys: the MTU
the initiator wants and the link mode. Read as one 24-bit number, big-endian,
the top 3 bits (bits 7–5 of the first byte) are the mode and the low 21 bits
(the rest of the first byte, then the other two) are the MTU. Mode 1 is
AES-256-CBC, the only mode in use, so a request for MTU 500 ends in `2001f4`.
A request without the three bytes means MTU 500 and mode 1.

The browser sends its requests without signalling bytes, 64 bytes of data.
Its links always have an MTU of 500. When the destination asks a link cost,
the browser grinds the X25519 key to it before sending (§13.3).

**The link id** is the truncated hash of the request packet's hashable part
(§5.5) with the signalling bytes, when present, removed from its end. It is
the same at both ends, and stays the same whatever transport nodes do to the
header or to the signalling bytes on the way.

**As the responder.** When a link request reaches one of the browser's own
destinations that accepts links:

1. Its data must be exactly 64 or 67 bytes; anything else is refused. (The
   code this replaces takes anything of 64 bytes or more.)
2. With signalling bytes, their mode must be 1; any other mode is refused.
   The MTU asked for is not used: the browser's links have an MTU of 500.
3. The responder makes a new X25519 key pair for the link, works out the link
   id, and derives the link key (§8.2).
4. It answers with the link proof (§8.2) and waits for the round-trip packet
   (§8.3). Until then the link is in its handshake.

The stamp in the initiator's X25519 key is not checked (§13.5).

*Vectors: `link_establishment`* (a stock initiator with signalling bytes),
*`link_request_without_signalling`* (the browser's form, answered by stock
RNS).

### 8.2 The link proof and the link key

The responder's answer:

- packet type 3 (proof), destination type 3 (flags `0f`), header type 0,
  context `ff`, addressed to the link id;
- its data: a signature (64 bytes), then the responder's new X25519 public
  key for the link (32 bytes), then, optionally, signalling bytes (3).

The signature is by the destination's identity. Its message is the link id,
then the responder's X25519 public key for the link, then the destination
identity's Ed25519 public key, then the signalling bytes when they are sent
(80 bytes, or 83 with the signalling bytes).

A stock RNS responder always sends the signalling bytes, with the MTU it
settled on (500 for a request without them), so its proofs have 99 bytes of
data. The browser, as a responder, sends none (96 bytes of data), and stock
initiators then take the link's MTU to be 500.

**The initiator** checks a proof for its pending link with that id:

1. Its data must be 96 or 99 bytes.
2. With signalling bytes, their mode must be the link's mode (1).
3. The signature must check out with the destination's identity, over the
   fields above (with the signalling bytes when they were sent).

A proof that fails any check never brings the link up.

**Our rule** (chosen for this description). A proof that fails a
check is ignored, and the link stays pending: a valid proof that arrives later,
before the attempt's wait ends (§8.9), still brings the link up. (Stock RNS,
and the code this replaces, take no further proof for an attempt after one
with a bad signature, so a single forged packet spoils the attempt, which then
waits out its time. The other end sees no difference either way.)

**The link key.** Both ends agree a shared secret from their own X25519
private key for the link and the other end's public key for the link, and
derive the 64-byte link key from it with the link id as salt (§2.3). Every
encrypted packet on the link is a token under this key.

**Who signs what on a link.** The initiator signs with the Ed25519 key it
made for the link (its public half went in the request). The responder signs
with its destination's identity. Each end checks the other's signatures with
those keys.

*Vectors: `link_establishment`, `link_request_without_signalling`,
`link_proof_without_signalling`* (the browser's form of the proof, made by the
rules above and accepted by a stock RNS initiator).

### 8.3 The round-trip packet, and the link coming up

When the initiator accepts the proof:

1. it measures the round trip: the time from sending the request to receiving
   the proof;
2. the link is up (active) at the initiator;
3. it sends the round-trip packet: data on the link, context `fe`, whose
   plaintext is nothing but the measured round trip in seconds as a msgpack
   float64 (9 bytes: `cb` and the 8 bytes of the number).

When the responder receives the round-trip packet and can open it, it takes
as the link's round trip the larger of the value received and its own
measurement (from sending the proof to receiving this packet). The link is
then up at the responder too, and its owner is told of the new link.

**Before the round-trip packet.** Between sending its proof and receiving the
round-trip packet, the responder's link is in its handshake. It takes only the
round-trip packet and a close (§8.8) and drops every other packet on the link,
keepalives included. Its owner has not been told of the link yet, so nothing
could take a packet anyway: stock RNS, too, hands such a packet to nobody,
and handles no request, response or Resource on a link that is not up. If the
round-trip packet is lost, the initiator's pings then go unanswered, and the
initiator closes the link when it goes stale (§8.7), which ends the handshake
too.

*Vector: `link_establishment`.*

### 8.4 Packets on a link

Every packet on a link is addressed to the link id with destination type 3,
header type 0, 0 hops, and has its plaintext encrypted under the link key,
except as §5.4 says. Ordinary data (context `00`) goes to the link's owner.

A link that is closed sends nothing: a send on it fails at once.

*Vector: `link_data`.*

### 8.5 Proofs of packets on a link

A packet on a link is proved with:

- packet type 3 (proof), destination type 3 (flags `0f`), context `00`,
  addressed to the link id;
- its data: the full hash of the packet proved (32 bytes), then the prover's
  signature (64 bytes) whose message is that 32-byte hash, signed as §8.2
  says (the initiator with its link key, the responder with its identity).

The sender of the proved packet checks that the hash is one it sent on that
link and that the signature checks out with the other end's key. A valid proof
also counts as hearing from the other end (§8.7).

On a link, stock RNS proves ordinary data packets only when the destination
was set to prove everything, or when its application asks. Requests,
responses and the link's own packets are never proved this way.

*Vector: `link_data`* (a packet each way, each with its proof).

### 8.6 Identify

The initiator can tell the responder who it is, over the encrypted link, so
no one else learns it:

- data on the link, context `fb`;
- its plaintext: the initiator's identity public key (64 bytes), then that
  identity's signature of the link id then that public key (64 bytes).

The responder checks the signature and, if it holds, takes the identity as
the link's remote identity. It does so only for the first valid identify; a
later one is ignored. A responder never identifies.

*Vector: `identify`.*

### 8.7 Keepalive, stale and close

A link that carries nothing must still show that both ends are there, or the
transport nodes on its path forget it.

**The keepalive interval** is set from the link's round trip: 360 / 1.75
times the round trip, in seconds with no rounding, but at least 5 seconds and
at most 360. (A round trip of
1.75 seconds or more gives 360.) Before the link is up, it is 360. The **stale
time** is twice the keepalive interval.

**Last heard** is the latest of: the last packet received on the link, the
last valid proof of one of its own packets (§8.5), and the time the link came
up.

**The initiator pings.** When either nothing has been heard for a keepalive
interval or nothing has been sent for one, and its last ping is at least a
keepalive interval old, the initiator sends a keepalive: context `fa`, the one
byte `ff`, not encrypted. A responder never pings. An initiator ignores a
`ff` it receives.

**The responder answers.** When a responder receives `ff`, it answers with
`fe` (context `fa`, not encrypted), but only if it has sent nothing for a
keepalive interval: anything it sent more recently already told the initiator
that the link is alive.

**Our rule** (the responder's gate). The keepalive interval the responder
waits out before answering is the initiator's, worked out from the round trip
the initiator reported in its round-trip packet, not the responder's own.
Stock RNS uses its own, and since its round trip is the larger of the two
measurements its interval can be the longer one: gated by it, every ping went
unanswered until the initiator's stale time closed the link. Decided
2026-10-01. Pinned by Retichat-js `link_keepalive.test.mjs`.

This gate is the only place the responder uses the initiator's interval. Its
own keepalive interval, from its own round trip (the larger of the two
measurements, §8.3), sets everything else, its stale time included: twice its
own interval, as in stock RNS.

**Stale.** When nothing has been heard for the stale time, the link becomes
stale. An initiator sends one more ping as it does. Any packet received on a
stale link makes it active again; a proof alone does not.

**Closing a stale link.** If the link is still stale 4 times its round trip
(as settled when it came up), plus 5 seconds, after it became stale, the end sends a link close (§8.8) and the link
is closed, timed out. (Stock RNS closes about 5 seconds after.)

*Vector: `keepalive`.*

### 8.8 Closing

Either end can close a link:

- data on the link, context `fc`, whose plaintext is the link id;
- the receiver checks that the plaintext is its link id, and then closes the
  link too.

A link that is closed, by either end or by a timeout, fails every request
waiting on it (§9.3) and cancels every Resource it carries (§10.7). Its keys
are forgotten.

Only an initiator's link still waiting for its proof closes without sending
anything: it has no key yet. Every other link sends the close when it closes,
a responder's link in its handshake (§8.3) included, since it has the link key
and the initiator may already take the link to be up. (Stock RNS does the
same.)

*Vector: `link_close`.*

### 8.9 Timings, and our rules for link attempts

**The initiator's wait for the proof** is 6 seconds plus 6 seconds per hop to
the destination, counting at least one hop. The hops are those of the
announce that brought the destination's key (§6.3). If no valid proof has
arrived by then, the attempt has failed, timed out, and the link is closed.

**Our rule:** when the hop count is not known, the browser counts 4, the
longest chain it sits behind: browser, PHP node, PHP peer, the gateway's
bridge, the backbone. So the wait is 30 seconds. (Stock RNS works it out from
its path table.)

**Our rule** (a lost link request fails at once). When the interface reports
the link request lost (§5.7), it will never reach the destination: the
attempt has failed and the link is closed at once, rather than at the end of
its wait. An exchange that was only abandoned is no proof that the request
never left (the node may have taken it, and the proof may still come), so it
fails nothing. Pinned by Retichat-js `link_request_lost.test.mjs`.

**The responder's wait for the round-trip packet** is 6 seconds per hop of
the request (at least one) plus 360 seconds. If it has not come by then, the
link is forgotten. (The code this replaces never gives up on it.)

These waits are ceilings, so that every attempt reaches an end. They are not
what a link is expected to take: on a fast connection that is within 5
seconds (§2.7), and a ceiling is never raised to make a slow attempt succeed.

## 9. Requests and responses

Either end of a link can send the other a request, and the other answers it
with a response. The web client sends requests on links it opened (to RFed
nodes and to LXMF propagation nodes), and also answers requests that a node
sends to it on those same links (RFed delivering to the device).

### 9.1 The request

A request names a path, such as `/example/echo`, and carries any msgpack
value as its data (nil when there is none).

**The packed request** is a msgpack array of three:

1. the time of the request, a float64;
2. the path hash: the truncated hash of the path, as UTF-8 (16 bytes, bin);
3. the data.

If the packed request (the plaintext, before encryption) is 431 bytes or
less, it goes as one packet: data on the
link, context `09`, encrypted under the link key. Its **request id** is the
truncated hash of that packet (§5.5).

If it is longer, it goes as a Resource marked as a request (§10.9), and its
request id is the truncated hash of the packed request itself.

The receiver of a request looks up a handler by the path hash. If it has
none, or the handler does not allow the requester, nothing is sent back, and
the requester's wait runs out. A destination can limit the size of requests
it takes; a request packet over the limit is ignored, and a request Resource
over it is refused at its advertisement (§10.9). A request's size is the length
of the packed request: the plaintext of a request packet, or the `d` of a
request Resource, which is the same length.

*Vector: `request_response`.*

### 9.2 The response

**The packed response** is a msgpack array of two: the request id (16 bytes,
bin), then the response's data.

If it is 431 bytes or less it goes as one packet: data on the link, context
`0a`, encrypted. Otherwise it goes as a Resource marked as a response, which
carries the request id (§10.9).

A response is matched to the waiting request by its request id. A response
for no waiting request is ignored. A requester can limit the size of the
response it takes; one over the limit is refused, and the request fails. A
response's size is the length of the packed response: the plaintext of a
response packet, or the `d` of a response Resource. (For a response sent as a
packet, stock RNS measures the msgpack length of the response's data alone,
less 2 bytes, a few bytes less than the packed response. The web client sets no
limit on responses.)

*Vectors: `request_response`, `request_and_response_as_resources`.*

### 9.3 Waits, and our rules for requests

**The request's wait.** A request waits for its response to begin. By
default the wait is 6 round trips of the link plus 11.25 seconds; the caller
can give its own. It starts when the request is delivered:

- for a request sent as a packet, when it is sent;
- for a request sent as a Resource, when the other end has proved the
  Resource (§10.6). An upload that takes longer than the wait is not counted
  against it.

The response **begins** when a response packet arrives or a response
Resource is accepted. From then on the wait no longer applies, and the
response's own transfer decides: it completes, and the request is answered,
or it fails, and the request fails at once.

**Our rule** (a request sent as a packet times out). A request sent as a
packet fails when its wait runs out without a response beginning. (In stock
RNS such a request is never failed by its wait.) Pinned by Retichat-js
`link_request_resource.test.mjs`.

**Our rule** (a lost request fails at once). A request sent as a packet that
every interface it went to reports lost (§5.7) fails at once, saying it was
lost. The caller can ask for a request not to be failed this way; it then
waits for its response or its wait. An abandoned exchange fails nothing, as
in §8.9. Pinned by Retichat-js `link_request_lost.test.mjs`.

**Our rule** (a split response). Between two segments of a response sent as a
split Resource (§10.8), the request waits again for the next segment, up to
its whole wait, counted from the end of the previous segment. If the wait runs
out, the request fails and the segments already received are dropped.

**Other ways a request fails, at once:** the link closes; the link is closed
when the request is sent (nothing is sent); the response is refused for its
size; the response transfer fails; a request sent as a Resource is not
delivered.

**Our rule** (the response watch, one of §2.7's watches). On a fast
connection, once the other end holds a request (from its delivery, above),
its response must begin within 5 seconds. A response that has not begun 5
seconds after the delivery is logged as a violation of the 5-second rule, once
per request; exactly 5 seconds is within the rule. The watch decides nothing: the
request still waits, and its wait and its response decide how it ends. A
caller that watches a request itself can turn the link's watch off for it, so
there is one watch per request. Pinned by Retichat-js
`request_response_rule.test.mjs`.

## 10. Resources

A Resource carries data too large for one packet over a link: the whole is
encrypted once, cut into parts, and advertised; the receiver asks for the
parts it lacks, window by window, and proves the whole when it has it.

### 10.1 Sizes

| What | Value |
|---|---|
| a part | 464 bytes (the link's MTU minus 35 minus 1); the last part may be shorter |
| a map hash | 4 bytes |
| map hashes in one advertisement or hashmap update | at most 74: ⌊(431 − 134) / 4⌋, where 134 bytes of an advertisement are not hashmap |
| the largest segment | 1,048,575 bytes (1 MiB − 1) of data |
| the largest transfer an advertisement may name | `t`, the transfer size, at most 3 × 1,048,575 bytes (§10.3) |

### 10.2 Preparing the data

The sender of a Resource:

1. takes the data;
2. may compress it with bzip2; stock RNS does so whenever bzip2 makes it
   smaller, unless its application says not to;
3. puts 4 random bytes in front of the (compressed or plain) data;
4. encrypts the result as one token under the link key: this is the
   **stream**;
5. cuts the stream into parts of 464 bytes.

It also makes:

- a **random hash** of 4 random bytes (not the same bytes as the prefix);
- the **Resource hash**: the full hash of the data (before compression, and
  without the prefix) then the random hash;
- the **map hash** of each part: the first 4 bytes of the hash of the part
  then the random hash;
- the **expected proof**: the full hash of the data then the Resource hash.

If two parts close together get the same map hash, the receiver could not
tell them apart. Stock RNS makes a new random hash and starts the map hashes
over when one of the last 224 map hashes repeats.

*Vectors: `resource_small`, `resource_compressed`.*

### 10.3 The advertisement

The sender advertises the Resource with data on the link, context `02`,
encrypted. Its plaintext is a msgpack map with these keys, in this order:

| Key | Value |
|---|---|
| `t` | the length of the stream (the transfer size) |
| `d` | the length of the data, uncompressed; for a split Resource, of the whole data |
| `n` | the number of parts |
| `h` | the Resource hash (32 bytes) |
| `r` | the random hash (4 bytes) |
| `o` | the Resource hash of the first segment; for an unsplit Resource, the same as `h` |
| `i` | this segment's number, from 1 |
| `l` | the number of segments |
| `q` | the request id this Resource carries, or nil (§10.9) |
| `f` | flags, below |
| `m` | bin: the 4-byte map hashes of the first 74 parts in part order (block 0, §10.4), or of all parts if fewer |

The flags:

| Bit | Value | Meaning |
|---|---|---|
| 0 | `01` | encrypted: always set |
| 1 | `02` | compressed |
| 2 | `04` | split into segments |
| 3 | `08` | carries a request |
| 4 | `10` | carries a response |
| 5 | `20` | the data starts with metadata |

The receiver works out the number of parts itself, as `t` divided by 464,
rounded up.

**An advertisement that is not valid.** One whose token does not open is
dropped, like any link packet whose token does not open. One that opens but is
not a msgpack map holding all eleven keys, or whose `t` is more than
3 × 1,048,575, closes the link (§8.8), as stock RNS does: the other end is
broken, and nothing more on that link can be trusted. (`d` has no limit of
its own here; the sizes a link takes are in §10.9.)

*Vectors: `resource_small`, `resource_hashmap_update`, `resource_split`.*

### 10.4 Asking for parts, and hashmap updates

The receiver keeps a **window**: how many parts it asks for at a time. It
asks with data on the link, context `03`, encrypted. The plaintext:

| Field | Length | Content |
|---|---|---|
| more hashmap wanted | 1 | `00`, or `ff` when the receiver has reached the end of the map hashes it knows |
| last known map hash | 4 | only with `ff`: the map hash of the last part it knows of |
| Resource hash | 32 | |
| map hashes wanted | 4 each | the parts asked for |

**Which parts a request names.** The receiver looks at as many parts in a
row as the window, starting at the first part it lacks (the first after the
parts it holds without a gap). It names each of them it lacks and knows the
map hash of. At the first one whose map hash it does not know yet, it stops,
and the request says `ff`, with the map hash of the last part it does know.
So a window that ends exactly on the last map hash it knows makes a request
without `ff`, and the request after it names no part and says only `ff`.

**When it asks.** When every part a request named has come, it asks again,
with the window grown as below, until all parts are in. After a request that
says `ff`, it asks for nothing more until the hashmap update has come, even
when every part named has come; the update's arrival makes the next request
at once, naming, within the window, any part still missing. When parts do
not come in time (§10.10) it asks again, and a request it makes then says
`ff` again if the map hashes are still not known.

The sender answers a request by sending each part named, as it is, in a
packet of its own (§10.5). When the request says `ff`, the sender also sends
the next map hashes: it finds the last known map hash among its parts, and
that part must end a block of 74 (its position from 1 is a multiple of 74),
otherwise it cancels the Resource. It sends a **hashmap update**: data on the
link, context `04`, encrypted, whose plaintext is the Resource hash (32
bytes) then a msgpack array of two: the block number (the first block of 74
is 0, so the first update is block 1) and the map hashes of that block. The
receiver files them by block number, then asks for parts again.

**The window.** The receiver keeps the window between a floor and a ceiling.
The window starts at 4, or at the window the previous Resource received on
the same link ended with. Only the window carries over: for every Resource the
floor starts at 2, the ceiling at 10, and the counts of fast and very slow
rounds below at 0. A window carried over above the ceiling does not grow; it
shrinks only when parts do not come in time, until fast rounds lift the
ceiling again.

- Each time every part asked for has come, the window grows by one if it is
  below the ceiling, and the floor rises by one if the window is then more
  than 3 above it.
- When parts do not come in time (§10.10) and the window is above the floor,
  the window shrinks by one; then, if the ceiling is above the floor, the
  ceiling shrinks by one, and by one more if it is still more than 3 above
  the window. Either way the receiver then asks again for what is still
  missing.
- The receiver measures each round's rate twice:
  1. when the first part answering a request arrives: the whole request
     packet as sent and that part's whole packet as received, headers
     included, over the time from sending the request to receiving the part;
  2. when every part the request named has come: the data of the parts that
     came in that round, over the time from sending the request to receiving
     the last of them.

  A measure is taken only when some time has passed; with none, there is no
  measure. Each measure above 6,250 bytes a second (50 kbit/s) adds one to
  the count of fast rounds, so one round can add two; when the count reaches
  4, the ceiling becomes 75. A second measure below 250 bytes a second, while
  the count of fast rounds is 0, adds one to the count of very slow rounds;
  when that reaches 2, the ceiling becomes 4.

The window only ever changes the receiver's requests; nothing about it is
sent.

*Vector: `resource_hashmap_update`* (80 parts: eleven requests as the window
grows, one of them with `ff`, and one hashmap update).

### 10.5 Parts

Each part goes as data on the link, context `01`. Its data is the part, the
slice of the stream, not encrypted again. The receiver finds which part it is
by its map hash, looking only within its current window from the first part
it lacks; a part it does not expect is ignored. Several Resources can be in
flight on one link, and each takes only its own parts. (Stock RNS sends one
Resource at a time on a link and holds the next until the first is done; it
receives several side by side.)

*Vector: `resource_small`* (every packet of one transfer, in order).

### 10.6 Assembly and the proof

When the receiver has every part, it joins them into the stream, opens the
token, drops the 4-byte prefix, decompresses if the Resource is compressed,
and checks that the full hash of the data then the random hash is the
Resource hash. If it is not, the Resource is corrupt: it ends as failed at the
receiver and is not proved, so the sender gives up when its wait for the proof
runs out. (When decompression fails, stock RNS also refuses the Resource,
§10.7, and closes the link.)

If it is, the receiver proves the Resource:

- packet type 3 (proof), destination type 3, context `05`, addressed to the
  link id, not encrypted;
- its data: the Resource hash (32 bytes), then the full hash of the data then
  the Resource hash, which is the expected proof of §10.2 (32 bytes).

The sender checks that the second half is its expected proof; the Resource is
then complete at both ends. A proof that does not match is ignored.

*Vector: `resource_small`.*

### 10.7 Cancel and refuse

- The sender gives up with data on the link, context `06`, encrypted, whose
  plaintext is the Resource hash (32 bytes).
- The receiver refuses an advertisement, or gives up, with context `07`, the
  same plaintext.

Either one ends the Resource at the other end. When a link closes, every
Resource on it ends as failed.

*Vector: `resource_cancels`.*

### 10.8 Split Resources

Data longer than 1,048,575 bytes goes as a split Resource: segments of
1,048,575 bytes of data each (the last shorter), each sent as a Resource of
its own, one after another. Every segment has the split flag, its number in
`i`, the number of segments in `l`, the whole data's length in `d`, and the
first segment's Resource hash in `o`. Each segment has its own prefix, random
hash, Resource hash and proof, worked out over its own share of the data. The
sender advertises the next segment once the previous one is proved.

The receiver puts the segments' data together in order. The whole has arrived
when the segment numbered `l` is complete.

Between two segments the receiver keeps the segments it has and waits for the
next segment's advertisement, with no limit of its own: they wait until the
next segment comes or the link closes, as in stock RNS. For a response, the
request's own wait applies (§9.3); for every split Resource, the watch of
§10.10 logs a silence longer than 5 seconds.

The browser receives split Resources. It sends at most 1,048,575 bytes as one
Resource and never sends a split one.

*Vector: `resource_split`* (1.5 MiB in two segments: how the data is made,
its SHA-256, both advertisements, and for each segment its random prefix, IV,
random hash, Resource hash, expected proof, and the length and SHA-256 of its
stream, so that the stream can be made again under the link key).

### 10.9 Requests and responses as Resources

A request too long for a packet (§9.1) goes as a Resource whose data is the
packed request, with the request id in `q` and the request flag (`08`) set. A
response too long for a packet (§9.2) goes as a Resource whose data is the
packed response, with the request id in `q` and the response flag (`10`) set.

The receiver of an advertisement decides in this order:

1. With `q` and the request flag set, it is a request. When the link's end
   has request handlers, it is taken if the data length `d` is within the
   size of request it takes, and refused if not, whatever the link says about
   other Resources. With no request handlers it is ignored. When it
   completes, the request is handled as in §9.1, its id being the truncated
   hash of the packed request. (An advertisement with both flags set counts
   as a request.)
2. With `q` and the response flag set, it is a response. It is taken only for
   a waiting request with that id, and only if `d` is within the size of
   response that request takes; if it is not, it is refused and the request
   fails (§9.3). A response for no waiting request is ignored.
3. Otherwise it is an ordinary Resource, and the link's owner has said which
   it takes: none (the advertisement is ignored), all, or each one as the
   owner judges it from its advertisement (taken or refused).

*Vector: `request_and_response_as_resources`* (both advertisements, with each
Resource's random prefix, IV and whole stream).

### 10.10 Timings, retries, and what the web client takes

These are Reticulum's own retransmissions. A retry of our own is not
allowed; a retransmission the protocol itself specifies is.

| Who | Waiting for | How long | Then |
|---|---|---|---|
| sender | a request for parts, after advertising | 6 round trips + 1 s (for a request sent as a Resource, the request's own wait + 1 s) | advertise again, up to 4 times; then cancel |
| sender | more requests, once transferring | 6 round trips × 16 + 10 s + 68 s | cancel |
| sender | the proof, after the last part | 3 round trips + 10 s | wait again, up to 3 times; then cancel |
| receiver | the parts it asked for | **Our rule:** the larger of 4 s and 6 round trips, plus 0.5 s for each retry already used | shrink the window and ask again, up to 16 times; then give up |

(The 68 seconds are the sum of 0.5 s × 1, 2, … 16. Stock RNS asks the
network's cache for a missing proof; the browser has no cache to ask and waits
again instead. Stock RNS works the receiver's wait out from its expected rate;
the browser's simpler wait is ours.) Each part or hashmap update received
gives the receiver its 16 retries back; each request received gives the
sender its count back.

**Our rule** (a transfer must keep moving, one of §2.7's watches). A
Resource's whole duration is not held to 5 seconds, but on a fast connection,
from its advertisement on, it must show progress at least every 5 seconds: a
part received, a request answered, a hashmap update, the proof. A silence
longer than 5 seconds is logged as a violation of the 5-second rule, once per
silence;
exactly 5 seconds is within the rule. A re-advertisement is not progress. The
watch never fails a transfer: the Resource's own events (complete, failed,
cancelled, link closed) decide. Every Resource is watched, sent or received,
data, request or response, and so is the wait between two segments of a split
Resource. Pinned by Retichat-js `bulk_transfer_rule.test.mjs`.

**What the web client takes today:**

- encrypted Resources, split or not, carrying data, requests or responses;
- it **refuses** a compressed Resource (flag `02`): browsers have no built-in
  bzip2. Stock RNS compresses a Resource whenever bzip2 makes it smaller,
  unless the sender says not to. Stock LXMF 1.1.1 says not to for a recipient
  whose announce lists no compression support, and the web client's lists
  none (Retichat-js `LXMF_BEHAVIOUR.md`), so LXMF messages reach it
  uncompressed. A response from a request handler is compressed unless the
  handler was registered without compression, and the RFed node's handlers
  are not; so a large response that bzip2 can shrink would reach the browser
  compressed, and fail. (Encrypted data, such as propagated messages, does not
  shrink.) The format above is complete should the browser take them:
  decompress with bzip2, and give up on a stream that does not end, or that
  grows past 64 MiB;
- it refuses a Resource with metadata (flag `20`).

The advertisement it refuses gets a refusal (context `07`).

## 11. What is stored, and for how long

| What | Where | For how long |
|---|---|---|
| the identity's private key | the application's storage | until the user removes it |
| the stamps of its own destinations (§13.2) | the application's storage, with the identity | as long as the identity |
| its own ratchets (private) | the application's storage, signed (§4.3) | the newest 512 |
| public keys and app data from announces | memory | the page's life; the application keeps its contacts' keys (LXMF) |
| the link cost a destination's announce names (§13.2) | memory, and the application's storage with the contact's key | until its next announce, which replaces it; one without a good stamp leaves none |
| ratchets announced by others | memory, and the application's storage for the destinations it keeps | used only while less than 30 days old, counted from when received |
| links, requests waiting, Resources in flight | memory | until they end; nothing of a link survives the page |
| paths | not kept | n/a |

A remembered ratchet older than 30 days is not used to encrypt (§3.2); the
destination's identity key is used instead, until a newer announce brings a
new ratchet.

## 12. The vectors

`vectors/reticulum_vectors.json`, made by `vectors/make_reticulum_vectors.py`
from stock RNS 1.5.2. All byte strings are hex. Every vector has a `pins`
field naming the section above it pins.

| Vector | Pins |
|---|---|
| `identity_alice`, `identity_bob`, `identity_node` | §3.1 |
| `hkdf` | §2.3 |
| `token` | §2.4 |
| `signature` | §3.4 |
| `encrypt_to_identity`, `encrypt_to_ratchet` | §3.2, §3.3 |
| `destination_hashes` | §4.1 |
| `announce_without_ratchet` | §6.1, §6.2 |
| `announces_with_ratchets` | §4.3, §6.1 |
| `path_request` | §6.4 |
| `path_response_relayed` | §5.1, §5.5, §6.4 |
| `single_packet`, `single_packet_proof` | §5.5, §7 |
| `link_establishment` | §8.1, §8.2, §8.3 |
| `link_request_without_signalling` | §8.1, §8.2 |
| `link_proof_without_signalling` | §8.2 |
| `link_data` | §8.4, §8.5 |
| `keepalive` | §8.7 |
| `identify` | §8.6 |
| `request_response` | §9.1, §9.2 |
| `resource_small` | §10.2–§10.6 |
| `resource_hashmap_update` | §10.4 |
| `resource_cancels` | §10.7 |
| `resource_compressed` | §10.2, §10.10 |
| `request_and_response_as_resources` | §10.9 |
| `resource_split` | §10.8 |
| `link_close` | §8.8 |

Private keys are in the vectors so that every value can be worked out again;
they are test keys made for this file and nothing else.

To make the file again, or to check that stock RNS still makes the same bytes
and that the rules above still hold:

```
.venv/bin/python -I js/vectors/make_reticulum_vectors.py
.venv/bin/python -I js/vectors/make_reticulum_vectors.py --check
```

The stamps of §13 have their own file, `vectors/stamp_vectors.json`, made by
`vectors/make_stamp_vectors.py` with stock RNS 1.6.2: `stamp_targets` (§13.1),
`announce_stamp` (§13.2, §6.1), `link_request_stamp` (§13.3, §8.1) and
`path_request_stamp` (§13.4, §6.4). Bob is the same identity as in
`reticulum_vectors.json`. Its `--check` uses no RNS,
so the workspace venv runs it; making the file again needs a Python with
`rns==1.6.2`:

```
<python with rns==1.6.2> -I js/vectors/make_stamp_vectors.py
.venv/bin/python -I js/vectors/make_stamp_vectors.py --check
```

## 13. Stamps (Reticulum 1.6)

From version 1.6, stock RNS asks proof of work, a **stamp**, of announces,
path requests and link requests. A node of 1.6.2 drops an announce or a path
request without a good stamp, and a link request to one of its destinations
whose key carries too little (§13.3). Nodes of 1.5 and older take everything
as before, and hand an announce's stamp on to the application as the end of
its app data.

With what follows, nodes of 1.6.2 take the browser's announces and its path
requests, and it can open links to their destinations.

### 13.1 Costs, targets and worth

A stamp is a string of bytes that hashes low after some material. Its
**product** is SHA-256 of the material then the stamp, read as a 256-bit
big-endian number. A stamp is **worth** a cost when its product is at most
the cost's **target**.

A cost is a number of bits, counted in 256ths. Its fixed-point form p is the
cost times 256, rounded half up (floor(cost × 256 + 0.5)), from 0 to 25600:
a cost above 100 counts as 100. The high byte of p is the cost's whole part,
the low byte its 256ths. The costs in this section, in fixed point: 25 is
6400, 23.5 is 6016, 15.8 is 4045, 12.5 is 3200.

The target of p: divide 65536 − p by 256, giving the quotient i and the
remainder f. The target is T[f] × 2^i divided by 2^33, rounded down. T is a
table of 256 whole numbers: T[f] is the largest m with m^256 ≤ 2^(8448 + f),
which is 2^(33 + f/256) rounded down. Work the table out in whole numbers
(BigInt, by bisection or Newton's method); floating point gets entries wrong.
T[0] is 2^33. SHA-256 of the 256 entries, written in decimal and joined by
commas without spaces, is
`55ba3ce1df224895b0dfdc102eb4359fc2f5a7efefee68df0cc90c8a8ac24f48`.

So a whole cost c has the target 2^(256 − c), and a stamp worth c takes 2^c
tries on average. A cost of 0 has the target 2^256: anything is worth it.
Tries are independent, so searches vary widely: one in ten takes more than
2.3 times the average, one in a hundred more than 4.6 times.

*Vector: `stamp_targets`. Its `cost_bytes` give p high byte first; the
announce extension carries p low byte first (§13.2).*

### 13.2 Announce stamps

**The material** is the destination hash (16 bytes), then the destination's
public key (64), then its name hash (10): 90 bytes. Nothing else of an
announce goes in, so one stamp serves every announce of the destination,
whatever its app data, ratchet or emission time.

**The stamp** is 14 bytes, found by search: try candidates until one is worth
the cost. A candidate can be any 14 bytes (random ones, or a counter after
random ones); only its product matters. The browser makes its stamps worth
25, as stock RNS makes its own. A node of 1.6.2 requires 23.5 unless its
operator sets otherwise.

**The extension** carries the stamp at the end of the announce's app data,
in 18 bytes:

| Bytes | Content |
|---|---|
| 0 | `c1`, a byte msgpack never uses |
| 1 | flags, `00` |
| 2–15 | the stamp |
| 16 | the low byte of p (§13.1) for the link cost the destination asks (§13.3) |
| 17 | the high byte of that p; its top bit is 0 |

It follows any app data, or is the whole app data when there is none, and is
signed with it: the signature (§6.1) covers the app data with the extension.

**Our rule:** the browser asks no link cost: bytes 16 and 17 are `00 00`. It
checks no link request stamp (§13.5), so asking for one would cost its peers
work for nothing.

**Making it.** 2^25 tries take tens of seconds in a phone's browser on one
thread, and one search in ten takes more than 2.3 times the average. So the
library makes a destination's stamp only when the application asks, in
slices that yield (or in a worker), and the application can cancel it.

**Our rule:** until a destination's stamp is made, its announces go out
without the extension, as before; the browser's own nodes take them, and
nodes of 1.6.2 drop them. Once it is made, every announce of the destination
carries it. A destination's stamp is made once and kept with the identity
(§11). It is made again only for a destination that has none, or whose kept
stamp is not worth 25 over its material.

**Reading a received announce.** When the app data of a received announce is
at least 18 bytes, and its last 18 bytes start with `c1`, have the top bit of
byte 17 clear and name a link cost of at most 100 (p at most 25600), they may
be an extension.
The browser checks the stamp in it (bytes 2–15) over the announce's material:

- worth 23.5: the extension is taken off the app data (app data left empty is
  none), and the link cost it names is remembered with the destination
  (§13.3);
- otherwise: the app data is kept as received, and no link cost is
  remembered.

The signature (§6.3) is checked first, over the app data as received,
extension included. Stock RNS 1.6.2 does the same when it does not drop
announces; the browser does not drop them (§13.5).

*Vector: `announce_stamp`* (Bob's `lxmf.delivery`: with app data, without,
and asking a link cost of 12.5; stock RNS 1.6.2 accepts all three with stamps
enforced, hands on their app data without the extension, and remembers the
link cost each names).

### 13.3 Link request stamps

A destination of 1.6.2 checks the X25519 key of a link request (§8.1). The
material is the destination hash (16 bytes), then the request's Ed25519
public key (32); the stamp is the request's X25519 public key (32). If its
product is not worth the destination's link cost (12.5 unless it announced
another), the request is dropped with no answer, and the attempt runs out
(§8.9).

To stamp a request, the initiator makes the link's Ed25519 key pair first,
then makes X25519 key pairs until one's public key is worth the cost, and
makes the request as in §8.1 with that key. Its layout and its link id are as
before. At 12.5 that is about 5,800 key pairs on average. The search yields
as the announce stamp's does, and stops when the attempt is given up. Stock
RNS gives up after 15 seconds of searching and fails the link, and so does
the browser; its wait for the proof (§8.9) starts when the request is sent.

The cost is the link cost the destination's last announce named, if that
announce's stamp was worth 23.5 (§13.2). Stock RNS 1.6 also stamps a request
to a destination whose cost it does not know, at 12.5.

**Our rule:** the browser stamps a link request only when it remembers a link
cost above 0 for the destination, and otherwise sends the request as before.
Every destination of 1.6.2 announces with a stamp and names its cost, so the
browser knows the cost of each destination that checks; a destination heard
only without a stamp does not check. The exception is a destination heard
before its node moved to 1.6.2: it drops the browser's unstamped requests
until its next announce reaches the browser.

*Vector: `link_request_stamp`* (a key ground to 12.5, and an unground key
that falls short).

### 13.4 Path request stamps

**The material** is the hash of the destination wanted (16 bytes), then the
request's tag (16): 32 bytes. The transport id is not in it, so a node that
passes a request on puts its own transport id in and leaves the stamp as it
is.

**The stamp** is 14 bytes, found by search as an announce's is (§13.2), and
worth 15.8, which is what a node of 1.6.2 requires. It goes at the end of the
request, after `c1 00` (§6.4). The tag is new for each request, so each
request needs a search of its own: 2^15.8, about 57,000, tries on average.

A node of 1.6.2 that gets a path request without a good stamp does not answer
it and does not pass it on. It tells the asker nothing.

**Our rule:** every path request the browser sends carries its stamp. The
search runs in slices that yield, as the announce stamp's does, and other
packets go out meanwhile. A request whose endpoint stops during the search is
not sent.

**Our rule, for the PHP node:** it sends path requests of its own too, for a
packet it has to relay and knows no path for. They have the same 64 bytes,
with the hash of its transport identity as the transport id. A PHP worker must
not be held up, so all the searches of one HTTP request together get 0.3 s.
When that has run out, the request goes out without its last 16 bytes: older
nodes take it, nodes of 1.6.2 drop it, and a later packet for the same
destination asks again.

*Vector: `path_request_stamp`* (the whole packet; stock RNS 1.6.2 takes its
stamp).

### 13.5 What the browser checks

**Our rule:** no stamp. The browser takes announces without a stamp or with
one worth too little, and link requests whatever their key. Older versions of
its own apps and nodes make no stamps, and what they send would be lost.
Every other check of §6.3 and §8.1 stays.
