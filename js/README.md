# js/: the browser library

The browser's library for Reticulum-post will land here: the PostInterface
that speaks the POST protocol to a PHP node, and the Reticulum endpoint the
web client builds on. It is written from two descriptions:

- [`../spec/POST.md`](../spec/POST.md), the protocol between the browser and
  its PHP node;
- [`RETICULUM_BEHAVIOUR.md`](RETICULUM_BEHAVIOUR.md), the Reticulum behaviour
  the browser needs, with byte-exact vectors in [`vectors/`](vectors/).

Whoever writes it works from these descriptions and their vectors alone, and
does not open the source of the Python reference implementation of Reticulum
(RNS), the web client's earlier library, or any port. The library is MIT, like
the rest of this repository, and is checked against stock RNS 1.5.2 and 1.6.2,
and LXMF 1.1.1, through a PHP node. Where a browser's WebCrypto lacks X25519 or
Ed25519, it uses @noble/curves (MIT), kept in `reticulum/vendor/`; see
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

**The vectors** were made by stock RNS 1.5.2, with fixed keys and randomness,
by `vectors/make_reticulum_vectors.py`, which also checks every vector against
the rules the description states. To make them again, or check that nothing
has drifted, with the workspace's Python environment:

```
.venv/bin/python -I js/vectors/make_reticulum_vectors.py
.venv/bin/python -I js/vectors/make_reticulum_vectors.py --check
```

The stamps of Reticulum 1.6 (§13 of the description) have their own vectors,
`vectors/stamp_vectors.json`, made by stock RNS 1.6.2 with
`vectors/make_stamp_vectors.py`. Its `--check` needs no RNS:

```
.venv/bin/python -I js/vectors/make_stamp_vectors.py --check
```

Until the library lands, the web client (Retichat-js) uses its own
`lib/rns/`, which was translated from RNS and carries the Reticulum License.
