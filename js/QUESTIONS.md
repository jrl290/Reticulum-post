# Questions for the description

Where `RETICULUM_BEHAVIOUR.md`, `spec/POST.md` or the vectors left the
library to guess. All fifteen are answered on `one-repo`: Q1 to Q14 at
`db8b4eb`, Q15 at `cb18a86` (both merged into `browser-js`). Each entry says
where, and what the library does now. Nothing is open.

## Answered

**Q1. `resource_split` could not be checked in full.** Answered in
`8892153`: the vector now says how its data is made, gives its SHA-256, and
for each segment its prefix, IV, random hash, Resource hash, expected proof,
and its stream's length and SHA-256. *The test makes the 1.5 MiB again and
rebuilds both advertisements byte for byte, map hashes included.*

**Q2. `request_and_response_as_resources` had no streams.** Answered in
`8892153`: each Resource's prefix, IV and stream. *Both advertisements are
rebuilt byte for byte, alone and as the two ends send them in the exchange.*

**Q3. A link proof with a bad signature (§8.2).** Answered in `c43c2a5`
(Our rule): it is ignored, and a valid proof that arrives later, within the
attempt's wait, still brings the link up. *As the library already did.*

**Q4. Packets during the responder's handshake (§8.3).** Answered in
`c43c2a5`: only the round-trip packet and a close are taken; every other
packet, keepalives included, is dropped. *Changed: a close is now taken in
the handshake.*

**Q5. The responder's stale time (§8.7).** Answered in `c43c2a5`: twice its
own keepalive interval; the initiator's is used only for the answer to a
ping. *As the library already did.*

**Q6. Closing in the handshake (§8.8).** Answered in `c43c2a5`: only an
initiator's link still waiting for its proof closes without sending; every
other link sends the close, a responder's in its handshake included.
*Changed: a responder's link in its handshake sends the close, when the
application closes it and when its wait for the round trip runs out.*

**Q7. The window carried from the previous Resource (§10.4).** Answered in
`9a8a08c`: only the window carries; floor, ceiling and the counts start
afresh; a window above the ceiling only shrinks. *As the library already
did; the window now lives in its own class, `ReceiveWindow`.*

**Q8. Measuring a round's rate (§10.4).** Answered in `9a8a08c`: the first
measure is the whole request and first part packets; the second is the data
of the round's parts; no time passed, no measure; each fast measure adds one
(a round can add two). *Changed: the second measure counts the parts' data,
not their packets, and each fast measure counts on its own.*

**Q9. When to ask with `ff` (§10.4).** Answered in `9a8a08c`: a request
looks at as many parts in a row as the window from the first missing one,
and says `ff` only at a part whose map hash is not known; after `ff` nothing
more is asked until the update, whose arrival makes the next request at once.
*Changed: a window that ends on the last known map hash makes a request
without `ff`, and the next one says only `ff`; the update now always makes a
request at once. The vector's eleven requests still come out the same.*

**Q10. An advertisement that is not valid (§10.1, §10.3).** Answered in
`9a8a08c`: one whose token does not open is dropped; one that opens but is
not a map of all eleven keys, or whose `t` is over 3 × 1,048,575, closes the
link. *Changed: such an advertisement closes the link (it was refused, or
ignored). A key of the wrong kind counts as not valid too.*

**Q11. The wait between segments of an ordinary split Resource (§10.8).**
Answered in `9a8a08c`: no limit of its own; until the next segment or the
link's close, with the §10.10 watch. *As the library already did.*

**Q12. Announces to other destination types (§6.3).** Answered in `d44ae14`
and `1f002b6`: dropped, as stock RNS drops them (now the first check). *As
the library already did.*

**Q13. Size limits (§9.1, §9.2).** Answered in `d44ae14`: the length of the
packed request or response (a packet's plaintext, or a Resource's `d`).
*As the library already did.*

**Q14. DESIGN_PRINCIPLES §1 on other sends.** Answered in `db8b4eb`, a new
§2.7: five watches (a link coming up, a path request answered, a packet
proved, a request's response beginning, a transfer moving), each logging
once at the moment 5 seconds pass without what it waits for, only on a fast
connection, which the application reports from its RFed link's round trip.
*Changed: the watches now log at the 5-second mark rather than at a late
success; nothing is logged until `setConnectionRoundTrip()` reports a round
trip of 1 second or less; a link packet whose proof is awaited is watched
too.*

Also in this merge, not asked: §5.6 now says why the browser does not check
a received packet's transport id. *Nothing to change.*

**Q15. "Refused when it is queued, and reported lost" (spec/POST.md §14).**
Answered in `cb18a86`: a packet the interface cannot take (longer than the
node takes, or handed over while the interface is down or stopped) fails its
send at once, and nothing of it goes out; the description's §5.7 says the
same. *As the library already did.* The same text lists the packets still
queued when the interface is disconnected among those reported lost, marked
as never sent. *Changed: the PostInterface now reports them, and the batch
of a last exchange that failed after disconnect(), instead of only logging
them.*

## Settled without a question

**Compressed Resources.** James no longer needs to decide: stock LXMF 1.1.1
does not compress messages for the browser, and §10.10 (`0421354`) now says
which compressed Resources can still reach it (a large, compressible response
from a request handler that was not registered without compression, such as
the RFed node's). *The browser keeps refusing them (`07`), and now says each
refusal once, naming the link and, for a response, the request it answers
(James's rule that a dropped packet never goes unnoticed). The place for
decompression stays: an `Endpoint` made with a `decompress(bytes, limit)`
function would take them, unpack them (at most 64 MiB) and check the result
against the Resource hash; a test plays that path with a stand-in.*
