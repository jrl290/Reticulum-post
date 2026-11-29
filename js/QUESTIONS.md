# Questions for the description

Places where `RETICULUM_BEHAVIOUR.md` (at 8288e59) or its vectors left me
to guess. For each one the library does something for now, said below, and
it is easy to change once the description answers. Numbers are the
description's sections.

## Vectors

**Q1. `resource_split` cannot be checked in full.** Its data is
`fixed('resource/split', 1572864)`, made by a function in the script, which
I may not read; only the advertisements are kept. My test checks every
field of both advertisements except `h` (it needs the data) and `m` (it
needs the stream). Could the vector say in words how its data is made, and
give each segment's 4-byte prefix and stream IV (or the streams' hashes)?

**Q2. `request_and_response_as_resources` has no streams.** Without each
Resource's prefix and stream IV, the `m` field of its two advertisements
cannot be made again. My test checks the rest byte for byte. Could the
vector add them, as `resource_small` does?

## Links (§8)

**Q3. A link proof with a bad signature (§8.2).** The text says such a proof
never brings the link up, and that stock RNS takes no further proof for that
attempt. Should the browser do the same, or keep waiting, so that a valid
proof arriving after a forged one still brings the link up? *For now: it
keeps waiting, and a later valid proof brings the link up.*

**Q4. Packets during the responder's handshake (§8.1, §8.3).** Before the
round-trip packet arrives, what does the responder do with other packets on
the link? *For now: it drops them.*

**Q5. The responder's stale time (§8.7).** Our rule makes the responder's
answer to a ping wait out the initiator's keepalive interval. Is its stale
time twice its own interval (from the larger round trip) or twice the
initiator's? *For now: twice its own.*

**Q6. Closing in the handshake (§8.8).** "A link that is still pending is
closed without sending anything." Is a responder's link in its handshake
pending in that sense? *For now: yes, nothing is sent.*

## Resources (§10)

**Q7. The window carried from the previous Resource (§10.4).** Do the
floor and the ceiling carry too, or only the window? If a carried window is
above the ceiling of 10, does it stay there until a timeout shrinks it?
*For now: only the window carries; floor 2, ceiling 10; a window above the
ceiling only shrinks.*

**Q8. Measuring a round's rate (§10.4).**
(a) Which bytes count: whole packets as sent, or the parts' data?
(b) The first measure, "the request and the first part that answers it":
the request's bytes plus the first part's?
(c) "Each measure above 6,250 bytes a second counts as a fast round": is a
round fast when either measure is above, counted once; or does each measure
count on its own toward the 4?
(d) A round in which no time passes has no rate. The vector's eleven
requests (window stopping at 10) suggest that no round counted as fast. Is
"no measure when no time passed" right?
*For now: whole packets; the request plus the first part; one fast round per
round when either measure is above; no measure when no time passed.*

**Q9. When to ask with `ff` (§10.4).** If the window ends exactly at the
last map hash the receiver knows, does that request carry `ff`, or the next
one? And after asking with `ff`, does the receiver wait for the hashmap
update before it asks again? *For now: `ff` goes in the request that reaches
the last known hash; the next request goes once every part asked for and the
update are in. This gives the vector's eleven requests.*

**Q10. An advertisement that is not valid (§10.1, §10.3).** Is "claiming
more than 3 × 1,048,575" about `t` (the transfer size) or `d`? What does the
browser do with such an advertisement: refuse it (`07`), ignore it, or close
the link as stock RNS does with one it cannot read? And with one it cannot
read at all? *For now: it checks `t` and refuses with `07`; one it cannot
read is ignored and logged.*

**Q11. The wait between segments of an ordinary split Resource (§10.8).**
Only a response has a rule for this (§9.3). How long does the receiver wait
for the next segment of an ordinary one? *For now: until the link closes; the
§1 watch logs the silence.*

## Other

**Q12. Announces to other destination types (§6.3).** An announce must be to
a single destination (§6.1). Is one that says another type dropped? *For
now: dropped.*

**Q13. Size limits (§9.1, §9.2).** Are the size of a request a destination
takes and the size of a response a request takes measured on the packed
request and packed response? *For now: yes, for packets; for Resources, on
`d`, as the text says.*

**Q14. DESIGN_PRINCIPLES §1 on other sends.** §1 asks for a late-success
assertion on every network send: path requests, link requests, message
sends, identify, keepalive. The description names two watches, the response
(§9.3) and the transfer (§10.10). Should the library also watch a link
coming up, a path request being answered and a packet being proved, logging
once when later than 5 seconds? And §1 "LoRa connections" holds a slow route
(a round trip to RFed over 1 second) to no 5-second limit: should the
library take that into account, or leave it to the application? *For now:
the three extra watches are there, log only, and know nothing of LoRa.*

## The POST side (spec/POST.md)

**Q15. "Refused when it is queued, and reported lost" (§14).** For a packet
longer than the node takes, and for packets sent while the interface is
down or stopped, this library's interface throws from its `send()`: the
stack's send fails at once and the caller knows nothing of it left. The old
client reported such packets lost afterwards, with `unsent`. Is a failure at
once what §14 means? *For now: it throws; packets of an exchange that failed
are reported lost as §14 says.*

## Open with James

**Compressed Resources.** Whether the browser should unpack bzip2. Until he
decides, a compressed Resource is refused (`07`), as today's web client
does. The receiver has one place for it: an `Endpoint` made with a
`decompress(bytes, limit)` function takes compressed Resources, unpacks them
with it (at most 64 MiB) and checks the result against the Resource hash. A
test plays that path with a stand-in function.
