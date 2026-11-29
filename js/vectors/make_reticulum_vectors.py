"""Writes reticulum_vectors.json: byte-exact vectors for RETICULUM_BEHAVIOUR.md.

Every byte in the file is made by stock RNS 1.5.2, used as a library from
the workspace venv. Only three things are replaced, and only while a vector
is being made:

- RNS's randomness: os.urandom returns bytes derived from the vector's
  label, and the X25519 and Ed25519 key generators return fixed keys;
- RNS's clock: time.time returns a fixed second;
- RNS's transmit step: Transport.outbound records the packet instead of
  sending it, so both ends of a link can run in this one process.

After making the vectors the script checks them against the rules written
in RETICULUM_BEHAVIOUR.md, using only hashlib, the cryptography package and
msgpack, never RNS. If the description said something RNS does not do, the
check would fail.

Run with the workspace venv, from anywhere:

    .venv/bin/python -I js/vectors/make_reticulum_vectors.py          # write the JSON
    .venv/bin/python -I js/vectors/make_reticulum_vectors.py --check  # exit 1 if it drifted

This script is ours (MIT, see the repository's LICENSE). RNS keeps its own
licence; nothing of RNS is copied here, it is imported.
"""

import argparse
import bz2
import contextlib
import hashlib
import json
import math
import os
import struct
import sys
import tempfile
import threading
import time
import types

try:
    import RNS
    import RNS.vendor.umsgpack as umsgpack
    from RNS.Cryptography import X25519PrivateKey, Ed25519PrivateKey, Token
except ImportError:  # pragma: no cover - environment guard
    sys.stderr.write("RNS is not importable: run with the workspace .venv (RNS 1.5.2)\n")
    sys.exit(2)

import msgpack
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_PATH = os.path.join(HERE, "reticulum_vectors.json")

ROOT = b"Reticulum-post js reticulum vectors v1"
T0 = 1790000000.0  # 2026-09-21; every clock value below is T0 plus a binary fraction
APP_DATA = bytes.fromhex("93c0c090")  # msgpack [nil, nil, []]: the web client's lxmf.delivery app data


# --------------------------------------------------------------------------
# Fixed randomness, clock and transmit
# --------------------------------------------------------------------------

def fixed(label, n=32):
    """n bytes derived from a label: SHA-256 of ROOT/label/counter, chained."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(ROOT + b"/" + label.encode() + b"/" + str(i).encode()).digest()
        i += 1
    return out[:n]


def x25519_key(label):
    """A fixed X25519 private key, clamped as every key RNS generates is."""
    k = bytearray(fixed(label))
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return bytes(k)


class Inputs:
    def __init__(self):
        self.label = None
        self.count = 0
        self.x25519 = []
        self.ed25519 = []
        self.now = T0
        self.sent = []
        self.stray = []

    def urandom(self, n):
        if threading.current_thread() is not threading.main_thread():
            # A draw from a background thread would make the file depend on timing.
            self.stray.append((self.label, n))
        if self.label is None:
            raise AssertionError(f"RNS drew {n} random bytes outside a vector step")
        b = fixed(f"{self.label}/urandom/{self.count}", n)
        self.count += 1
        return b

    @contextlib.contextmanager
    def step(self, label, x25519_keys=(), ed25519_keys=(), now=None):
        assert self.label is None, "steps do not nest"
        self.label, self.count = label, 0
        self.x25519, self.ed25519 = list(x25519_keys), list(ed25519_keys)
        if now is not None:
            self.now = now
        try:
            yield
        finally:
            self.label = None
        assert not self.x25519, f"{label}: {len(self.x25519)} fixed X25519 keys were not used"
        assert not self.ed25519, f"{label}: {len(self.ed25519)} fixed Ed25519 keys were not used"

    def take(self, queue, kind):
        if not queue:
            raise AssertionError(f"{self.label}: RNS generated an {kind} key the step did not fix")
        return queue.pop(0)


I = Inputs()


def patch_rns(work):
    """Lets RNS run without a Reticulum instance, interfaces or network."""
    RNS.loglevel = RNS.LOG_ERROR
    os.urandom = I.urandom
    time.time = lambda: I.now
    X25519PrivateKey.generate = classmethod(lambda cls: cls.from_private_bytes(I.take(I.x25519, "X25519")))
    Ed25519PrivateKey.generate = classmethod(lambda cls: cls.from_private_bytes(I.take(I.ed25519, "Ed25519")))

    for sub in ("storage", "cache", "resources"):
        os.makedirs(os.path.join(work, sub))
    RNS.Reticulum.storagepath = os.path.join(work, "storage")
    RNS.Reticulum.cachepath = os.path.join(work, "cache")
    RNS.Reticulum.resourcepath = os.path.join(work, "resources")
    RNS.Transport.owner = types.SimpleNamespace(is_connected_to_shared_instance=False)
    # The defaults a Reticulum instance sets when it starts (RNS/Reticulum.py):
    # an endpoint, implicit proofs, link MTU discovery on.
    RNS.Reticulum._Reticulum__transport_enabled = False
    RNS.Reticulum._Reticulum__use_implicit_proof = True
    RNS.Reticulum._Reticulum__link_mtu_discovery = RNS.Reticulum.LINK_MTU_DISCOVERY
    stub = types.SimpleNamespace(
        get_first_hop_timeout=lambda h: RNS.Reticulum.DEFAULT_PER_HOP_TIMEOUT,
        is_blackholed=lambda h: False,
        get_packet_rssi=lambda h: None,
        get_packet_snr=lambda h: None,
        get_packet_q=lambda h: None,
        shared_instance_interface=None,
    )
    RNS.Reticulum.get_instance = staticmethod(lambda: stub)
    RNS.Transport.cache = staticmethod(lambda *a, **k: None)
    RNS.Transport.outbound = staticmethod(transmit)


def transmit(packet):
    """Stands in for Transport.outbound: records the packet, makes the receipt
    stock RNS would make for it, and reports it sent."""
    if not packet.packed:
        packet.pack()
    packet.sent = True
    packet.sent_at = time.time()
    ctx = packet.context
    if (packet.create_receipt and packet.packet_type == RNS.Packet.DATA
            and packet.destination.type != RNS.Destination.PLAIN
            and not (RNS.Packet.KEEPALIVE <= ctx <= RNS.Packet.LRPROOF)
            and not (RNS.Packet.RESOURCE <= ctx <= RNS.Packet.RESOURCE_RCL)):
        packet.receipt = RNS.PacketReceipt(packet)
    else:
        packet.receipt = None
    I.sent.append(bytes(packet.raw))
    return True


def last_sent():
    return I.sent[-1]


def received(raw, link=None):
    """A packet as RNS's receive path holds it after parsing."""
    p = RNS.Packet(None, raw)
    assert p.unpack(), "RNS could not parse its own packet"
    p.receiving_interface = None
    if link is not None:
        p.link = link
    return p


class SyncThreads:
    """Runs the short jobs RNS starts in threads (request and response
    handling) at once, so their randomness is drawn in order."""
    class Thread:
        def __init__(self, target=None, args=(), kwargs=None, daemon=None):
            self.target, self.args, self.kwargs = target, args, kwargs or {}

        def start(self):
            self.target(*self.args, **self.kwargs)

    def __init__(self, module_name):
        self.module = sys.modules[module_name]

    def __enter__(self):
        self.saved = self.module.threading
        self.module.threading = types.SimpleNamespace(Thread=SyncThreads.Thread, Lock=threading.Lock)

    def __exit__(self, *exc):
        self.module.threading = self.saved


def wait_for(condition, what):
    deadline = 50
    while not condition():
        deadline -= 1
        if deadline <= 0:
            raise AssertionError(f"timed out waiting for {what}")
        threading.Event().wait(0.1)


def h(b):
    return b.hex() if b is not None else None


# --------------------------------------------------------------------------
# Making the vectors with RNS
# --------------------------------------------------------------------------

def identity(name):
    ident = RNS.Identity.from_bytes(x25519_key(f"{name}/x25519") + fixed(f"{name}/ed25519"))
    assert ident is not None
    return ident


def public_only(ident):
    p = RNS.Identity(create_keys=False)
    p.load_public_key(ident.get_public_key())
    return p


def build(work):
    patch_rns(work)
    v = {}

    alice, bob, node = identity("alice"), identity("bob"), identity("node")
    for name, ident in (("alice", alice), ("bob", bob), ("node", node)):
        v[f"identity_{name}"] = {
            "pins": "3.1 keys and the identity hash",
            "private_key": h(ident.get_private_key()),
            "public_key": h(ident.get_public_key()),
            "identity_hash": h(ident.hash),
        }

    # 2.4 key derivation
    ikm, salt = fixed("hkdf/input", 32), fixed("hkdf/salt", 16)
    v["hkdf"] = {
        "pins": "2.4 key derivation",
        "input_key": h(ikm), "salt": h(salt), "info": "", "length": 64,
        "output": h(RNS.Cryptography.hkdf(length=64, derive_from=ikm, salt=salt, context=None)),
    }

    # 2.5 the token
    key = fixed("token/key", 64)
    plaintext = b"token vector: forty-two bytes of plaintext"
    with I.step("token"):
        token = Token(key).encrypt(plaintext)
    assert Token(key).decrypt(token) == plaintext
    v["token"] = {
        "pins": "2.5 the token",
        "key": h(key), "plaintext": h(plaintext), "iv": h(token[:16]), "token": h(token),
    }

    # 3.4 signatures
    message = b"signature vector: a message Bob signs"
    v["signature"] = {
        "pins": "3.4 signing and checking",
        "signer": "identity_bob", "message": h(message), "signature": h(bob.sign(message)),
    }

    # 3.2 encrypting to an identity key
    bob_public = public_only(bob)
    plaintext = b"identity vector: to Bob's identity key, no ratchet"
    eph = x25519_key("encrypt-identity/ephemeral")
    with I.step("encrypt-identity", x25519_keys=[eph]):
        ciphertext = bob_public.encrypt(plaintext)
    assert bob.decrypt(ciphertext) == plaintext
    v["encrypt_to_identity"] = {
        "pins": "3.2 encrypting to an identity; 3.3 decrypting",
        "recipient": "identity_bob", "ephemeral_private_key": h(eph),
        "plaintext": h(plaintext), "ciphertext": h(ciphertext),
    }

    # 4.1 destination hashes
    bob_in = RNS.Destination(bob, RNS.Destination.IN, RNS.Destination.SINGLE, "lxmf", "delivery")
    v["destination_hashes"] = {
        "pins": "4.1 names and hashes",
        "examples": [
            {"name": "lxmf.delivery", "identity": "identity_bob",
             "name_hash": h(bob_in.name_hash), "destination_hash": h(bob_in.hash)},
            {"name": "rnstransport.path.request", "identity": None,
             "name_hash": h(RNS.Identity.full_hash(b"rnstransport.path.request")[:10]),
             "destination_hash": h(RNS.Destination.hash(None, "rnstransport", "path", "request"))},
        ],
    }

    # 6 announces: without a ratchet, then with ratchets enabled
    with I.step("announce-plain", now=T0):
        pkt = bob_in.announce(send=False)
        pkt.pack()
    a_plain = pkt.raw
    assert RNS.Identity.validate_announce(received(a_plain))

    ratchet_dir = os.path.join(work, "own-ratchets")
    os.makedirs(ratchet_dir)
    with I.step("enable-ratchets", now=T0):
        bob_in.enable_ratchets(os.path.join(ratchet_dir, "bob.ratchets"))
    r1, r2 = x25519_key("bob/ratchet/1"), x25519_key("bob/ratchet/2")
    with I.step("announce-ratchet-1", now=T0 + 600, x25519_keys=[r1]):
        pkt = bob_in.announce(app_data=APP_DATA, send=False)
        pkt.pack()
    a_r1 = pkt.raw
    with I.step("announce-ratchet-same", now=T0 + 600 + 1800):
        pkt = bob_in.announce(app_data=APP_DATA, send=False)
        pkt.pack()
    a_same = pkt.raw
    with I.step("announce-ratchet-2", now=T0 + 600 + 1801, x25519_keys=[r2]):
        pkt = bob_in.announce(app_data=APP_DATA, send=False)
        pkt.pack()
    a_r2 = pkt.raw
    for raw in (a_r1, a_same, a_r2):
        assert RNS.Identity.validate_announce(received(raw))
    assert bob_in.ratchets[:2] == [r2, r1]
    v["announce_without_ratchet"] = {
        "pins": "6.1 layout and signature; 6.2 making an announce",
        "destination": "identity_bob lxmf.delivery", "emitted_at": int(T0), "app_data": None,
        "packet": h(a_plain),
    }
    v["announces_with_ratchets"] = {
        "pins": "4.3 own ratchets; 6.1 layout and signature",
        "destination": "identity_bob lxmf.delivery", "app_data": h(APP_DATA),
        "announces": [
            {"emitted_at": int(T0 + 600), "ratchet_private_key": h(r1), "rotated": True, "packet": h(a_r1)},
            {"emitted_at": int(T0 + 2400), "ratchet_private_key": h(r1), "rotated": False, "packet": h(a_same)},
            {"emitted_at": int(T0 + 2401), "ratchet_private_key": h(r2), "rotated": True, "packet": h(a_r2)},
        ],
    }

    # 3.2 encrypting to a ratchet
    r2_pub = RNS.Identity._ratchet_public_bytes(r2)
    plaintext = b"ratchet vector: to Bob's newest ratchet"
    eph = x25519_key("encrypt-ratchet/ephemeral")
    with I.step("encrypt-ratchet", x25519_keys=[eph]):
        ciphertext = bob_public.encrypt(plaintext, ratchet=r2_pub)
    assert bob.decrypt(ciphertext, ratchets=[r2, r1]) == plaintext
    v["encrypt_to_ratchet"] = {
        "pins": "3.2 encrypting to a ratchet; 3.3 decrypting",
        "recipient": "identity_bob", "ratchet_private_key": h(r2), "ratchet_public_key": h(r2_pub),
        "ratchet_id": h(RNS.Identity._get_ratchet_id(r2_pub)),
        "ephemeral_private_key": h(eph), "plaintext": h(plaintext), "ciphertext": h(ciphertext),
    }

    # 6.4 path request, and a path response carried by a transport node
    with I.step("path-request", now=T0 + 3600):
        RNS.Transport.request_path(bob_in.hash)
    path_request = last_sent()
    tag = path_request[2 + 16 + 1 + 16:]
    with I.step("path-response", now=T0 + 3700):
        pr = bob_in.announce(path_response=True, tag=tag, send=False)
        pr.pack()
    assert received(pr.raw).context == RNS.Packet.PATH_RESPONSE
    stand_in = types.SimpleNamespace(hash=bob_in.hash, type=RNS.Destination.SINGLE)
    relayed = RNS.Packet(stand_in, pr.data, RNS.Packet.ANNOUNCE, context=RNS.Packet.PATH_RESPONSE,
                         header_type=RNS.Packet.HEADER_2, transport_type=RNS.Transport.TRANSPORT,
                         transport_id=node.hash, context_flag=pr.context_flag)
    relayed.hops = 1
    relayed.pack()
    relayed_p = received(relayed.raw)
    assert RNS.Identity.validate_announce(relayed_p)
    assert relayed_p.get_hash() == received(pr.raw).get_hash()
    v["path_request"] = {
        "pins": "6.4 path requests and answers",
        "requested": h(bob_in.hash), "tag": h(tag), "packet": h(path_request),
    }
    v["path_response_relayed"] = {
        "pins": "5.1 header with a transport id; 6.4 path requests and answers",
        "transport_node": "identity_node", "hops_byte": 1,
        "as_bob_sent_it": h(pr.raw), "as_the_node_relays_it": h(relayed.raw),
        "packet_hash": h(relayed_p.get_hash()),
    }

    # 7 a packet to a SINGLE destination, and its proof
    bob_out = RNS.Destination(bob_public, RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery")
    plaintext = b"single vector: Alice to Bob, opportunistic"
    eph = x25519_key("single/ephemeral")
    with I.step("single", x25519_keys=[eph], now=T0 + 4000):
        out = RNS.Packet(bob_out, plaintext)
        out.send()
    single = last_sent()
    p = received(single)
    p.destination = bob_in
    delivered = []
    bob_in.set_packet_callback(lambda data, packet: delivered.append(data))
    assert bob_in.receive(p) and delivered == [plaintext]
    assert p.ratchet_id == RNS.Identity._get_ratchet_id(r2_pub)
    with I.step("single-proof"):
        p.prove()
    single_proof = last_sent()
    assert out.receipt.validate_proof_packet(received(single_proof))
    relayed_single = bytes([0x40 | 0x10 | (single[0] & 0x0F)]) + single[1:2] + node.hash + single[2:]
    assert received(relayed_single).get_hash() == p.get_hash()
    v["single_packet"] = {
        "pins": "7.1 sending to a SINGLE destination; 5.5 the packet hash",
        "sender": "identity_alice", "recipient": "identity_bob lxmf.delivery",
        "encrypted_to": "the ratchet of the last announce in announces_with_ratchets",
        "ephemeral_private_key": h(eph), "plaintext": h(plaintext), "packet": h(single),
        "packet_hash": h(p.get_hash()), "truncated_packet_hash": h(p.get_hash()[:16]),
        "with_a_transport_id": h(relayed_single),
    }
    v["single_packet_proof"] = {
        "pins": "7.3 proving a packet; 7.4 checking a proof",
        "prover": "identity_bob", "proves": "single_packet", "packet": h(single_proof),
    }

    # 8 links
    a_link_x, a_link_ed = x25519_key("link/initiator/x25519"), fixed("link/initiator/ed25519")
    b_link_x = x25519_key("link/responder/x25519")
    with I.step("link-request", x25519_keys=[a_link_x], ed25519_keys=[a_link_ed], now=T0 + 5000):
        link_a = RNS.Link(bob_out)
    link_request = last_sent()
    p = received(link_request)
    p.destination = bob_in
    with I.step("link-proof", x25519_keys=[b_link_x], now=T0 + 5000.125):
        link_b = RNS.Link.validate_request(bob_in, p.data, p)
    assert link_b is not None
    link_proof = last_sent()
    with I.step("link-rtt", now=T0 + 5000.25):
        link_a.validate_proof(received(link_proof))
    assert link_a.status == RNS.Link.ACTIVE and link_a.rtt == 0.25
    link_rtt = last_sent()
    with I.step("link-rtt-receive", now=T0 + 5000.375):
        link_b.receive(received(link_rtt))
    assert link_b.status == RNS.Link.ACTIVE and link_b.rtt == 0.25
    assert link_a.derived_key == link_b.derived_key and link_a.link_id == link_b.link_id
    v["link_establishment"] = {
        "pins": "8.1 link request; 8.2 link proof and key agreement; 8.3 the round trip packet",
        "initiator": "identity_alice (it does not identify here)", "destination": "identity_bob lxmf.delivery",
        "initiator_x25519_private_key": h(a_link_x), "initiator_ed25519_private_key": h(a_link_ed),
        "responder_x25519_private_key": h(b_link_x),
        "link_request": h(link_request), "link_id": h(link_a.link_id),
        "link_proof": h(link_proof), "derived_key": h(link_a.derived_key),
        "rtt_seconds": link_a.rtt, "rtt_packet": h(link_rtt),
        "keepalive_seconds": link_a.keepalive, "mtu": link_a.mtu, "mdu": link_a.mdu,
    }

    # 8.1, 8.2 a link request without signalling bytes, as the browser sends
    # it, answered by stock RNS
    c_x, c_ed = x25519_key("link64/initiator/x25519"), fixed("link64/initiator/ed25519")
    c_x_pub = X25519PrivateKey.from_private_bytes(c_x).public_key().public_bytes()
    c_ed_pub = Ed25519PrivateKey.from_private_bytes(c_ed).public_key().public_bytes()
    c_resp_x = x25519_key("link64/responder/x25519")
    with I.step("link64-request", now=T0 + 5000.5):
        req64 = RNS.Packet(bob_out, c_x_pub + c_ed_pub, packet_type=RNS.Packet.LINKREQUEST)
        req64.pack()
    p = received(req64.raw)
    p.destination = bob_in
    with I.step("link64-proof", x25519_keys=[c_resp_x]):
        link_c = RNS.Link.validate_request(bob_in, p.data, p)
    assert link_c is not None and link_c.mtu == 500
    v["link_request_without_signalling"] = {
        "pins": "8.1 the browser's link request; 8.2 a stock responder's proof",
        "destination": "identity_bob lxmf.delivery",
        "initiator_x25519_private_key": h(c_x), "initiator_ed25519_private_key": h(c_ed),
        "responder_x25519_private_key": h(c_resp_x),
        "link_request": h(req64.raw), "link_id": h(link_c.link_id),
        "link_proof": h(last_sent()), "derived_key": h(link_c.derived_key),
    }

    # 8.2 a link proof without signalling bytes, as the browser sends it when
    # it is the responder, accepted by a stock RNS initiator
    d_x, d_ed = x25519_key("link96/initiator/x25519"), fixed("link96/initiator/ed25519")
    d_resp_x = x25519_key("link96/responder/x25519")
    with I.step("link96-request", x25519_keys=[d_x], ed25519_keys=[d_ed], now=T0 + 5000.625):
        link_d = RNS.Link(bob_out)
    req96 = last_sent()
    d_resp_pub = X25519PrivateKey.from_private_bytes(d_resp_x).public_key().public_bytes()
    signed = link_d.link_id + d_resp_pub + bob.get_public_key()[32:]
    stand_in = types.SimpleNamespace(link_id=link_d.link_id, hash=link_d.link_id, type=RNS.Destination.LINK, mtu=500)
    with I.step("link96-proof"):
        proof96 = RNS.Packet(stand_in, bob.sign(signed) + d_resp_pub, packet_type=RNS.Packet.PROOF,
                             context=RNS.Packet.LRPROOF)
        proof96.pack()
    with I.step("link96-rtt", now=T0 + 5000.75):
        link_d.validate_proof(received(proof96.raw))
    assert link_d.status == RNS.Link.ACTIVE and link_d.mtu == 500, "stock RNS refused a proof without signalling"
    v["link_proof_without_signalling"] = {
        "pins": "8.2 the browser's link proof, accepted by stock RNS",
        "made_by": "this script, by the rules of 8.2 (RNS only packs the packet); stock RNS's initiator accepted it",
        "destination": "identity_bob lxmf.delivery",
        "initiator_x25519_private_key": h(d_x), "initiator_ed25519_private_key": h(d_ed),
        "responder_x25519_private_key": h(d_resp_x),
        "link_request": h(req96), "link_id": h(link_d.link_id), "link_proof": h(proof96.raw),
        "derived_key": h(link_d.derived_key), "rtt_packet": h(last_sent()),
    }

    # 8.4, 8.5 link data both ways, and their proofs
    def link_data(sender, receiver, plaintext, label):
        with I.step(label, now=I.now + 0.125):
            out = RNS.Packet(sender, plaintext)
            out.send()
        raw = last_sent()
        got = []
        receiver.set_packet_callback(lambda data, packet: got.append(data))
        with SyncThreads("RNS.Link"):
            p = received(raw, link=receiver)
            receiver.receive(p)
        assert got == [plaintext]
        with I.step(label + "-proof"):
            receiver.prove_packet(p)
        proof = last_sent()
        assert out.receipt.validate_proof_packet(received(proof, link=sender))
        return {"plaintext": h(plaintext), "packet": h(raw), "packet_hash": h(p.get_hash()), "proof": h(proof)}

    v["link_data"] = {
        "pins": "8.4 link packets; 8.5 proofs of link packets",
        "link": "link_establishment",
        "initiator_to_responder": link_data(link_a, link_b, b"link vector: Alice to Bob", "link-data-ab"),
        "responder_to_initiator": link_data(link_b, link_a, b"link vector: Bob to Alice", "link-data-ba"),
    }

    # 8.7 keepalive
    with I.step("keepalive", now=I.now + 0.125):
        link_a.send_keepalive()
    ping = last_sent()
    with I.step("keepalive-answer"):
        pong = RNS.Packet(link_b, bytes([0xFE]), context=RNS.Packet.KEEPALIVE)
        pong.pack()
    v["keepalive"] = {
        "pins": "8.7 keepalive, stale and close", "link": "link_establishment",
        "initiator_ping": h(ping), "responder_answer": h(pong.raw),
    }

    # 8.6 identify
    with I.step("identify", now=I.now + 0.125):
        link_a.identify(alice)
    identify = last_sent()
    link_b.receive(received(identify))
    assert link_b.get_remote_identity().hash == alice.hash
    v["identify"] = {
        "pins": "8.6 identify", "link": "link_establishment", "identifies_as": "identity_alice",
        "packet": h(identify),
    }

    # 9 a request and its response, as packets
    bob_in.register_request_handler(
        "/example/echo",
        response_generator=lambda path, data, request_id, remote_identity, requested_at: b"echo: " + data,
        allow=RNS.Destination.ALLOW_ALL)
    with I.step("request", now=T0 + 5001):
        receipt = link_a.request("/example/echo", data=b"ping")
    request = last_sent()
    with SyncThreads("RNS.Link"), I.step("response", now=T0 + 5001.125):
        link_b.receive(received(request))
    response = last_sent()
    with SyncThreads("RNS.Link"):
        link_a.receive(received(response))
    assert receipt.response == b"echo: ping"
    v["request_response"] = {
        "pins": "9.1 request layout and id; 9.2 responses",
        "link": "link_establishment", "path": "/example/echo", "requested_at": T0 + 5001,
        "request_data": h(b"ping"), "request": h(request), "request_id": h(receipt.request_id),
        "response_data": h(b"echo: ping"), "response": h(response),
    }

    # 10 a small Resource, carried end to end
    link_b.set_resource_strategy(RNS.Link.ACCEPT_ALL)
    concluded = []
    link_b.set_resource_concluded_callback(lambda r: concluded.append(r))
    v["resource_small"] = carry_resource(link_a, link_b, fixed("resource/small", 1000), "resource-small",
                                         "10.2-10.6 a Resource of three parts, uncompressed")
    wait_for(lambda: len(concluded) == 1, "the small Resource to conclude")

    # 10.4 a Resource needing a hashmap update (80 parts)
    v["resource_hashmap_update"] = carry_resource(link_a, link_b, fixed("resource/large", 36900), "resource-large",
                                                  "10.4 requesting parts and hashmap updates", keep_packets=False)
    wait_for(lambda: len(concluded) == 2, "the large Resource to conclude")

    # 10.7 cancel and reject, for the small Resource's hash
    small_hash = bytes.fromhex(v["resource_small"]["resource_hash"])
    with I.step("cancels"):
        icl = RNS.Packet(link_a, small_hash, context=RNS.Packet.RESOURCE_ICL)
        icl.pack()
        rcl = RNS.Packet(link_b, small_hash, context=RNS.Packet.RESOURCE_RCL)
        rcl.pack()
    v["resource_cancels"] = {
        "pins": "10.7 cancel and reject", "link": "link_establishment",
        "resource_hash": h(small_hash), "sender_cancel": h(icl.raw), "receiver_reject": h(rcl.raw),
    }

    # 10.2 a compressed Resource (stock RNS compresses whenever bzip2 makes it smaller)
    text = (b"compressible vector text, repeated so that bzip2 makes it smaller. " * 40)
    with I.step("resource-compressed"):
        res = RNS.Resource(text, link_a, advertise=False, auto_compress=True)
        adv = RNS.ResourceAdvertisement(res).pack()
    assert res.compressed
    v["resource_compressed"] = {
        "pins": "10.2 preparing the data; 10.10 what the web client accepts",
        "link": "link_establishment", "data": h(text), "advertisement": h(adv),
        "stream": h(b"".join(part.data for part in res.parts)),
    }

    # 10.9 requests and responses as Resources
    big = fixed("request/big", 600)
    packed_request = umsgpack.packb([T0 + 5002, RNS.Identity.truncated_hash(b"/example/upload"), big])
    request_id = RNS.Identity.truncated_hash(packed_request)
    with I.step("request-resource"):
        req_res = RNS.Resource(packed_request, link_a, request_id=request_id, is_response=False,
                               advertise=False, auto_compress=False)
        req_adv = RNS.ResourceAdvertisement(req_res).pack()
    packed_response = umsgpack.packb([request_id, fixed("response/big", 700)])
    with I.step("response-resource"):
        resp_res = RNS.Resource(packed_response, link_b, request_id=request_id, is_response=True,
                                advertise=False, auto_compress=False)
        resp_adv = RNS.ResourceAdvertisement(resp_res).pack()
    req_stream = b"".join(part.data for part in req_res.parts)
    resp_stream = b"".join(part.data for part in resp_res.parts)
    req_plain, resp_plain = link_a.decrypt(req_stream), link_b.decrypt(resp_stream)
    assert req_plain[4:] == packed_request and resp_plain[4:] == packed_response
    v["request_and_response_as_resources"] = {
        "pins": "10.9 requests and responses as Resources",
        "link": "link_establishment", "path": "/example/upload",
        "packed_request": h(packed_request), "request_id": h(request_id), "request_advertisement": h(req_adv),
        "request_random_prefix": h(req_plain[:4]), "request_iv": h(req_stream[:16]), "request_stream": h(req_stream),
        "packed_response": h(packed_response), "response_advertisement": h(resp_adv),
        "response_random_prefix": h(resp_plain[:4]), "response_iv": h(resp_stream[:16]), "response_stream": h(resp_stream),
    }

    # 10.8 a split Resource: the advertisements of its two segments
    whole = fixed("resource/split", 1536 * 1024)
    with I.step("split-1"):
        seg1 = RNS.Resource(whole, link_a, advertise=False, auto_compress=False)
        adv1 = RNS.ResourceAdvertisement(seg1).pack()
    with I.step("split-2"):
        seg2 = RNS.Resource(seg1.input_file, link_a, segment_index=2, original_hash=seg1.original_hash,
                            advertise=False, auto_compress=False)
        adv2 = RNS.ResourceAdvertisement(seg2).pack()
    segments = []
    for seg, start, end in ((seg1, 0, RNS.Resource.MAX_EFFICIENT_SIZE), (seg2, RNS.Resource.MAX_EFFICIENT_SIZE, len(whole))):
        stream = b"".join(part.data for part in seg.parts)
        plain = link_a.decrypt(stream)
        assert plain[4:] == whole[start:end]
        segments.append({
            "data_from": start, "data_to": end, "random_prefix": h(plain[:4]), "iv": h(stream[:16]),
            "stream_length": len(stream), "stream_sha256": h(hashlib.sha256(stream).digest()),
            "random_hash": h(seg.random_hash), "resource_hash": h(seg.hash),
            "expected_proof": h(seg.expected_proof), "parts": len(seg.parts),
        })
    v["resource_split"] = {
        "pins": "10.8 split Resources",
        "link": "link_establishment", "data_size": len(whole),
        "data_made_as": ("the SHA-256 of each of the ASCII strings 'Reticulum-post js reticulum vectors v1/resource/split/0', "
                         "'.../resource/split/1', '.../resource/split/2' and so on, the 32-byte hashes one after another, "
                         "cut to 1,572,864 bytes"),
        "data_sha256": h(hashlib.sha256(whole).digest()),
        "segment_1_advertisement": h(adv1), "segment_2_advertisement": h(adv2),
        "segments": segments,
        "rebuilding": ("each segment's stream is the token, under the link key, of its random prefix then its share of "
                       "the data (data_from to data_to), with its IV; the streams themselves are not kept, only their "
                       "length and SHA-256"),
    }

    # 8.8 closing
    with I.step("close", now=T0 + 5010):
        link_a.teardown()
    close = last_sent()
    link_b.receive(received(close))
    assert link_b.status == RNS.Link.CLOSED
    v["link_close"] = {"pins": "8.8 closing", "link": "link_establishment", "packet": h(close)}

    assert not I.stray, f"RNS drew randomness in background threads: {I.stray}"
    return v


def carry_resource(sender, receiver, data, label, pins, keep_packets=True):
    """Carries a Resource from sender to receiver with RNS at both ends, the
    packets going one at a time in the order they are made."""
    start = len(I.sent)
    with I.step(label):
        res = RNS.Resource(data, sender, advertise=False, auto_compress=False)
        adv_plain = RNS.ResourceAdvertisement(res).pack()
        adv = RNS.Packet(sender, adv_plain, context=RNS.Packet.RESOURCE_ADV)
        adv.send()
    res.status, res.adv_sent, res.rtt = RNS.Resource.ADVERTISED, time.time(), None
    res.last_activity = res.started_transferring = res.adv_sent
    res.retries_left = res.max_adv_retries
    sender.register_outgoing_resource(res)

    log = [("advertisement", last_sent())]
    queue = [(last_sent(), receiver)]
    requests, updates = [], []
    count = 0
    while queue:
        raw, to = queue.pop(0)
        before = len(I.sent)
        with I.step(f"{label}/{count}"):
            to.receive(received(raw, link=to))
        count += 1
        for out in I.sent[before:]:
            p = received(out)
            if p.context == RNS.Packet.RESOURCE_PRF:
                continue  # sent by RNS's assembly thread; picked up below
            kind = {RNS.Packet.RESOURCE_REQ: "request", RNS.Packet.RESOURCE_HMU: "hashmap_update",
                    RNS.Packet.RESOURCE: "part"}[p.context]
            log.append((kind, out))
            if kind == "request":
                requests.append(h(sender.decrypt(p.data)))
            if kind == "hashmap_update":
                updates.append(h(receiver.decrypt(p.data)))
            queue.append((out, receiver if to is sender else sender))

    def proofs():
        return [raw for raw in I.sent[start:] if received(raw).context == RNS.Packet.RESOURCE_PRF]
    wait_for(lambda: proofs(), "the Resource proof")
    proof = proofs()[0]
    received_proof = received(proof, link=sender)
    with SyncThreads("RNS.Link"):
        sender.receive(received_proof)
    assert res.status == RNS.Resource.COMPLETE
    out = {
        "pins": pins, "link": "link_establishment", "data": h(data), "step": label,
        "advertisement_plaintext": h(adv_plain), "resource_hash": h(res.hash), "random_hash": h(res.random_hash),
        "expected_proof": h(res.expected_proof), "parts": len(res.parts), "sdu": res.sdu,
        "stream": h(b"".join(part.data for part in res.parts)),
        "part_requests": requests, "hashmap_updates": updates, "proof": h(proof),
    }
    if keep_packets:
        out["packets_in_order"] = [{"kind": k, "packet": h(raw)} for k, raw in log] + [{"kind": "proof", "packet": h(proof)}]
    return out


# --------------------------------------------------------------------------
# Checking the vectors against RETICULUM_BEHAVIOUR.md, without RNS
# --------------------------------------------------------------------------

def sha256(b):
    return hashlib.sha256(b).digest()


def trunc(b):
    return sha256(b)[:16]


def x_pub(prv):
    return x25519.X25519PrivateKey.from_private_bytes(prv).public_key().public_bytes_raw()


def x_shared(prv, pub):
    return x25519.X25519PrivateKey.from_private_bytes(prv).exchange(x25519.X25519PublicKey.from_public_bytes(pub))


def ed_pub(seed):
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()


def ed_ok(pub, sig, msg):
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except Exception:
        return False


def hkdf64(ikm, salt):
    return HKDF(algorithm=hashes.SHA256(), length=64, salt=salt, info=b"").derive(ikm)


def token_open(key, token):
    """2.5: HMAC-SHA256 with the first 32 bytes over IV and ciphertext, then
    AES-256-CBC with the last 32, then PKCS#7."""
    mac = hmac.HMAC(key[:32], hashes.SHA256())
    mac.update(token[:-32])
    mac.verify(token[-32:])
    dec = Cipher(algorithms.AES(key[32:]), modes.CBC(token[:16])).decryptor()
    padded = dec.update(token[16:-32]) + dec.finalize()
    n = padded[-1]
    assert 1 <= n <= 16 and padded.endswith(bytes([n]) * n)
    return padded[:-n]


def unpack(b):
    return msgpack.unpackb(b, raw=False)


def header(raw):
    """5.1: the flags byte, hops, optional transport id, destination, context."""
    flags = raw[0]
    out = {"ifac": flags >> 7, "header_type": (flags >> 6) & 1, "context_flag": (flags >> 5) & 1,
           "transport_type": (flags >> 4) & 1, "destination_type": (flags >> 2) & 3,
           "packet_type": flags & 3, "hops": raw[1]}
    if out["header_type"] == 1:
        out["transport_id"], out["destination"], out["context"], out["data"] = raw[2:18], raw[18:34], raw[34], raw[35:]
    else:
        out["transport_id"], out["destination"], out["context"], out["data"] = None, raw[2:18], raw[18], raw[19:]
    return out


def packet_hash(raw):
    """5.5: SHA-256 of the low four flag bits and everything after the hops
    byte, leaving out a transport id."""
    hd = header(raw)
    rest = raw[18:] if hd["header_type"] == 1 else raw[2:]
    return sha256(bytes([raw[0] & 0x0F]) + rest)


def check(v):
    ids = {}
    for name in ("alice", "bob", "node"):
        e = v[f"identity_{name}"]
        prv = bytes.fromhex(e["private_key"])
        pub = x_pub(prv[:32]) + ed_pub(prv[32:])
        assert pub.hex() == e["public_key"], "3.1 public key"
        assert trunc(pub).hex() == e["identity_hash"], "3.1 identity hash"
        ids[name] = (prv, pub, trunc(pub))
    bob_prv, bob_pub, bob_hash = ids["bob"]

    e = v["hkdf"]
    assert hkdf64(bytes.fromhex(e["input_key"]), bytes.fromhex(e["salt"])).hex() == e["output"], "2.4 HKDF"

    e = v["token"]
    tok = bytes.fromhex(e["token"])
    assert len(tok) == 16 + 48 + 32 and tok[:16].hex() == e["iv"]
    assert token_open(bytes.fromhex(e["key"]), tok).hex() == e["plaintext"], "2.5 token"

    e = v["signature"]
    assert ed_ok(bob_pub[32:], bytes.fromhex(e["signature"]), bytes.fromhex(e["message"])), "3.4 signature"

    for name, target in (("encrypt_to_identity", bob_pub[:32]), ("encrypt_to_ratchet", None)):
        e = v[name]
        ct = bytes.fromhex(e["ciphertext"])
        eph = bytes.fromhex(e["ephemeral_private_key"])
        assert ct[:32] == x_pub(eph), "3.2 the ciphertext starts with the ephemeral public key"
        if target is None:
            rpub = x_pub(bytes.fromhex(e["ratchet_private_key"]))
            assert rpub.hex() == e["ratchet_public_key"]
            assert sha256(rpub)[:10].hex() == e["ratchet_id"], "3.2 ratchet id"
            target = rpub
            receiver_side = x_shared(bytes.fromhex(e["ratchet_private_key"]), ct[:32])
        else:
            receiver_side = x_shared(bob_prv[:32], ct[:32])
        key = hkdf64(x_shared(eph, target), bob_hash)
        assert key == hkdf64(receiver_side, bob_hash)
        assert token_open(key, ct[32:]).hex() == e["plaintext"], "3.2 identity encryption"

    for ex in v["destination_hashes"]["examples"]:
        nh = sha256(ex["name"].encode())[:10]
        assert nh.hex() == ex["name_hash"], "4.1 name hash"
        material = nh + (bob_hash if ex["identity"] else b"")
        assert trunc(material).hex() == ex["destination_hash"], "4.1 destination hash"
    bob_dest = bytes.fromhex(v["destination_hashes"]["examples"][0]["destination_hash"])

    def announce(raw, expect_ratchet):
        hd = header(raw)
        assert hd["packet_type"] == 1 and hd["destination_type"] == 0 and hd["destination"] == bob_dest
        d = hd["data"]
        pub, name_hash, random_hash = d[:64], d[64:74], d[74:84]
        if hd["context_flag"]:
            ratchet, sig, app = d[84:116], d[116:180], d[180:]
        else:
            ratchet, sig, app = b"", d[84:148], d[148:]
        assert bool(ratchet) == expect_ratchet
        assert ed_ok(pub[32:], sig, hd["destination"] + pub + name_hash + random_hash + ratchet + app), "6.1 signature"
        assert trunc(name_hash + trunc(pub)) == hd["destination"], "6.3 destination check"
        return hd, int.from_bytes(random_hash[5:10], "big"), ratchet, app

    hd, emitted, ratchet, app = announce(bytes.fromhex(v["announce_without_ratchet"]["packet"]), False)
    assert emitted == v["announce_without_ratchet"]["emitted_at"] and app == b"" and hd["context"] == 0
    assert hd["hops"] == 0 and hd["header_type"] == 0 and hd["transport_type"] == 0
    prev_random = None
    for a in v["announces_with_ratchets"]["announces"]:
        hd, emitted, ratchet, app = announce(bytes.fromhex(a["packet"]), True)
        assert emitted == a["emitted_at"], "6.1 emission time in the random hash"
        assert ratchet == x_pub(bytes.fromhex(a["ratchet_private_key"])), "4.3 the newest ratchet"
        assert app.hex() == v["announces_with_ratchets"]["app_data"]
        random_hash = header(bytes.fromhex(a["packet"]))["data"][74:84]
        assert random_hash != prev_random
        prev_random = random_hash

    e = v["path_request"]
    hd = header(bytes.fromhex(e["packet"]))
    assert hd["packet_type"] == 0 and hd["destination_type"] == 2 and hd["context"] == 0
    assert hd["destination"].hex() == v["destination_hashes"]["examples"][1]["destination_hash"]
    assert hd["data"] == bob_dest + bytes.fromhex(e["tag"]) and len(hd["data"]) == 32, "6.4 path request"

    e = v["path_response_relayed"]
    sent, relayed = bytes.fromhex(e["as_bob_sent_it"]), bytes.fromhex(e["as_the_node_relays_it"])
    hs, hr = header(sent), header(relayed)
    assert hs["context"] == 0x0B and hr["context"] == 0x0B and hr["header_type"] == 1 and hr["transport_type"] == 1
    assert hr["transport_id"] == ids["node"][2] and hr["hops"] == 1 and hr["context_flag"] == hs["context_flag"]
    assert hr["data"] == hs["data"] and packet_hash(relayed) == packet_hash(sent)
    assert packet_hash(relayed).hex() == e["packet_hash"], "5.5 the hash leaves out the transport id"

    e = v["single_packet"]
    raw = bytes.fromhex(e["packet"])
    hd = header(raw)
    assert raw[0] == 0x00 and hd["destination"] == bob_dest and hd["context"] == 0
    assert packet_hash(raw).hex() == e["packet_hash"], "5.5 packet hash"
    assert packet_hash(bytes.fromhex(e["with_a_transport_id"])).hex() == e["packet_hash"]
    ratchet_prv = bytes.fromhex(v["announces_with_ratchets"]["announces"][-1]["ratchet_private_key"])
    ct = hd["data"]
    key = hkdf64(x_shared(ratchet_prv, ct[:32]), bob_hash)
    assert token_open(key, ct[32:]).hex() == e["plaintext"], "7.1 encrypted to the announced ratchet"
    proof = header(bytes.fromhex(v["single_packet_proof"]["packet"]))
    assert bytes.fromhex(v["single_packet_proof"]["packet"])[0] == 0x03 and proof["context"] == 0
    assert proof["destination"].hex() == e["truncated_packet_hash"], "7.3 proof destination"
    assert len(proof["data"]) == 64 and ed_ok(bob_pub[32:], proof["data"], bytes.fromhex(e["packet_hash"])), "7.3 implicit proof"

    e = v["link_establishment"]
    req = bytes.fromhex(e["link_request"])
    hd = header(req)
    assert req[0] == 0x02 and hd["destination"] == bob_dest and hd["context"] == 0
    a_x, a_ed = bytes.fromhex(e["initiator_x25519_private_key"]), bytes.fromhex(e["initiator_ed25519_private_key"])
    assert hd["data"][:32] == x_pub(a_x) and hd["data"][32:64] == ed_pub(a_ed), "8.1 request keys"
    signalling = hd["data"][64:]
    assert signalling == bytes([0x20, 0x01, 0xF4]), "8.1 signalling: MTU 500, mode 1"
    assert (int.from_bytes(signalling, "big") & 0x1FFFFF) == 500 and signalling[0] >> 5 == 1
    link_id = trunc(bytes([req[0] & 0x0F]) + req[2:-3])
    assert link_id.hex() == e["link_id"], "8.1 link id leaves out the signalling bytes"
    lp = bytes.fromhex(e["link_proof"])
    hd = header(lp)
    assert lp[0] == 0x0F and hd["destination"] == link_id and hd["context"] == 0xFF and len(hd["data"]) == 99
    sig, b_x_pub, sig_bytes = hd["data"][:64], hd["data"][64:96], hd["data"][96:]
    assert b_x_pub == x_pub(bytes.fromhex(e["responder_x25519_private_key"])) and sig_bytes == signalling
    assert ed_ok(bob_pub[32:], sig, link_id + b_x_pub + bob_pub[32:] + sig_bytes), "8.2 link proof signature"
    key = hkdf64(x_shared(a_x, b_x_pub), link_id)
    assert key.hex() == e["derived_key"], "8.2 link key"
    assert hkdf64(x_shared(bytes.fromhex(e["responder_x25519_private_key"]), x_pub(a_x)), link_id) == key
    rt = bytes.fromhex(e["rtt_packet"])
    hd = header(rt)
    assert rt[0] == 0x0C and hd["destination"] == link_id and hd["context"] == 0xFE
    rtt_plain = token_open(key, hd["data"])
    assert rtt_plain[0] == 0xCB and unpack(rtt_plain) == e["rtt_seconds"], "8.3 RTT as a msgpack float64"
    assert e["keepalive_seconds"] == max(min(e["rtt_seconds"] * (360 / 1.75), 360), 5), "8.7 keepalive from RTT"
    assert e["mdu"] == 431 and e["mtu"] == 500, "5.3 link MDU"
    a_ed_pub = ed_pub(a_ed)

    e = v["link_request_without_signalling"]
    req64 = bytes.fromhex(e["link_request"])
    hd = header(req64)
    c_x = bytes.fromhex(e["initiator_x25519_private_key"])
    assert req64[0] == 0x02 and len(hd["data"]) == 64
    assert hd["data"] == x_pub(c_x) + ed_pub(bytes.fromhex(e["initiator_ed25519_private_key"])), "8.1 the 64-byte request"
    id64 = trunc(bytes([req64[0] & 0x0F]) + req64[2:])
    assert id64.hex() == e["link_id"], "8.1 link id of a request without signalling"
    hd = header(bytes.fromhex(e["link_proof"]))
    assert hd["destination"] == id64 and hd["context"] == 0xFF and hd["data"][96:] == bytes([0x20, 0x01, 0xF4])
    resp_pub = hd["data"][64:96]
    assert ed_ok(bob_pub[32:], hd["data"][:64], id64 + resp_pub + bob_pub[32:] + hd["data"][96:]), "8.2 a stock proof"
    assert hkdf64(x_shared(c_x, resp_pub), id64).hex() == e["derived_key"], "8.2 link key"

    e = v["link_proof_without_signalling"]
    req = bytes.fromhex(e["link_request"])
    id96 = trunc(bytes([req[0] & 0x0F]) + req[2:-3])
    lp = bytes.fromhex(e["link_proof"])
    hd = header(lp)
    assert lp[0] == 0x0F and hd["destination"] == id96 and hd["context"] == 0xFF and len(hd["data"]) == 96
    resp_pub = hd["data"][64:96]
    assert resp_pub == x_pub(bytes.fromhex(e["responder_x25519_private_key"]))
    assert ed_ok(bob_pub[32:], hd["data"][:64], id96 + resp_pub + bob_pub[32:]), "8.2 signed without signalling"
    k96 = hkdf64(x_shared(bytes.fromhex(e["initiator_x25519_private_key"]), resp_pub), id96)
    assert k96.hex() == e["derived_key"]
    assert unpack(token_open(k96, header(bytes.fromhex(e["rtt_packet"]))["data"])) == 0.125

    for direction, signer in (("initiator_to_responder", bob_pub[32:]), ("responder_to_initiator", a_ed_pub)):
        d = v["link_data"][direction]
        raw = bytes.fromhex(d["packet"])
        hd = header(raw)
        assert raw[0] == 0x0C and hd["destination"] == link_id and hd["context"] == 0
        assert token_open(key, hd["data"]).hex() == d["plaintext"], "8.4 link encryption"
        assert packet_hash(raw).hex() == d["packet_hash"]
        pr = bytes.fromhex(d["proof"])
        hp = header(pr)
        assert pr[0] == 0x0F and hp["destination"] == link_id and hp["context"] == 0 and len(hp["data"]) == 96
        assert hp["data"][:32].hex() == d["packet_hash"], "8.5 explicit proof carries the full hash"
        assert ed_ok(signer, hp["data"][32:], hp["data"][:32]), "8.5 who signs a link proof"

    e = v["keepalive"]
    for raw, byte in ((e["initiator_ping"], 0xFF), (e["responder_answer"], 0xFE)):
        raw = bytes.fromhex(raw)
        hd = header(raw)
        assert raw[0] == 0x0C and hd["context"] == 0xFA and hd["data"] == bytes([byte]), "8.7 keepalive bytes"

    hd = header(bytes.fromhex(v["identify"]["packet"]))
    assert hd["context"] == 0xFB
    plain = token_open(key, hd["data"])
    alice_pub = ids["alice"][1]
    assert plain[:64] == alice_pub and ed_ok(alice_pub[32:], plain[64:], link_id + alice_pub), "8.6 identify"

    e = v["request_response"]
    raw = bytes.fromhex(e["request"])
    hd = header(raw)
    assert hd["context"] == 0x09 and raw[0] == 0x0C
    body = token_open(key, hd["data"])
    assert body[:2] == bytes([0x93, 0xCB]), "9.1 a three-element array led by a float64"
    t, path_hash, data = unpack(body)
    assert t == e["requested_at"] and path_hash == trunc(e["path"].encode()) and data.hex() == e["request_data"]
    assert packet_hash(raw)[:16].hex() == e["request_id"], "9.1 request id of a packet request"
    hd = header(bytes.fromhex(e["response"]))
    assert hd["context"] == 0x0A
    rid, rdata = unpack(token_open(key, hd["data"]))
    assert rid.hex() == e["request_id"] and rdata.hex() == e["response_data"], "9.2 response layout"

    for name in ("resource_small", "resource_hashmap_update"):
        check_resource(v[name], key, link_id)

    e = v["resource_cancels"]
    for raw, ctx in ((e["sender_cancel"], 0x06), (e["receiver_reject"], 0x07)):
        hd = header(bytes.fromhex(raw))
        assert hd["context"] == ctx and token_open(key, hd["data"]).hex() == e["resource_hash"], "10.7 cancels"

    e = v["resource_compressed"]
    adv = unpack(bytes.fromhex(e["advertisement"]))
    assert adv["f"] == 0x03, "10.3 flags: encrypted and compressed"
    plain = token_open(key, bytes.fromhex(e["stream"]))
    data = bz2.decompress(plain[4:])
    assert data.hex() == e["data"] and adv["d"] == len(data) and adv["t"] == len(bytes.fromhex(e["stream"]))
    assert sha256(data + adv["r"]) == adv["h"], "10.2 the hash is over the uncompressed data"

    e = v["request_and_response_as_resources"]
    req_adv, resp_adv = unpack(bytes.fromhex(e["request_advertisement"])), unpack(bytes.fromhex(e["response_advertisement"]))
    packed_request = bytes.fromhex(e["packed_request"])
    assert len(packed_request) > 431 and trunc(packed_request).hex() == e["request_id"], "9.1 request id of a Resource request"
    assert req_adv["q"].hex() == e["request_id"] and req_adv["f"] == 0x09, "10.9 request flag"
    assert resp_adv["q"].hex() == e["request_id"] and resp_adv["f"] == 0x11, "10.9 response flag"
    assert unpack(bytes.fromhex(e["packed_response"]))[0].hex() == e["request_id"]
    for side, adv in (("request", req_adv), ("response", resp_adv)):
        packed, stream = bytes.fromhex(e[f"packed_{side}"]), bytes.fromhex(e[f"{side}_stream"])
        prefix, iv = bytes.fromhex(e[f"{side}_random_prefix"]), bytes.fromhex(e[f"{side}_iv"])
        assert token_seal(key, prefix + packed, iv) == stream, "10.2 the stream, rebuilt from its prefix and IV"
        check_stream(adv, packed, stream)

    e = v["resource_split"]
    a1, a2 = unpack(bytes.fromhex(e["segment_1_advertisement"])), unpack(bytes.fromhex(e["segment_2_advertisement"]))
    assert a1["l"] == a2["l"] == 2 and a1["i"] == 1 and a2["i"] == 2, "10.8 segment numbers"
    assert a1["f"] == a2["f"] == 0x05 and a1["o"] == a1["h"] == a2["o"] != a2["h"], "10.8 split flag and first hash"
    assert a1["d"] == a2["d"] == e["data_size"], "10.8 d is the whole size"
    assert a1["n"] == math.ceil(a1["t"] / 464) and len(a1["m"]) == 74 * 4, "10.3 parts and the first hashmap segment"
    first_len = 1024 * 1024 - 1
    assert a1["t"] == 16 + (4 + first_len) // 16 * 16 + 16 + 32, "10.8 the first segment holds 1 MiB - 1 bytes"
    # The data, made again from the words of data_made_as, not from fixed().
    whole, i = b"", 0
    while len(whole) < e["data_size"]:
        whole += sha256(f"Reticulum-post js reticulum vectors v1/resource/split/{i}".encode("ascii"))
        i += 1
    whole = whole[:e["data_size"]]
    assert sha256(whole).hex() == e["data_sha256"]
    for seg, adv in zip(e["segments"], (a1, a2)):
        data = whole[seg["data_from"]:seg["data_to"]]
        stream = token_seal(key, bytes.fromhex(seg["random_prefix"]) + data, bytes.fromhex(seg["iv"]))
        assert len(stream) == seg["stream_length"] and sha256(stream).hex() == seg["stream_sha256"], "10.8 a segment's stream"
        assert adv["r"].hex() == seg["random_hash"] and adv["h"].hex() == seg["resource_hash"]
        assert sha256(data + adv["h"]).hex() == seg["expected_proof"] and adv["n"] == seg["parts"]
        check_stream(adv, data, stream)

    hd = header(bytes.fromhex(v["link_close"]["packet"]))
    assert hd["context"] == 0xFC and token_open(key, hd["data"]) == link_id, "8.8 close carries the link id"


def token_seal(key, plaintext, iv):
    """2.4 the other way round: PKCS#7, AES-256-CBC under the last 32 bytes of
    the key with the IV given, then HMAC-SHA256 under the first 32."""
    n = 16 - len(plaintext) % 16
    enc = Cipher(algorithms.AES(key[32:]), modes.CBC(iv)).encryptor()
    body = iv + enc.update(plaintext + bytes([n]) * n) + enc.finalize()
    mac = hmac.HMAC(key[:32], hashes.SHA256())
    mac.update(body)
    return body + mac.finalize()


def check_stream(adv, data, stream):
    """10.2, 10.3: an advertisement's sizes, hash and map hashes against its data and stream."""
    assert adv["t"] == len(stream) and adv["n"] == math.ceil(len(stream) / 464)
    assert sha256(data + adv["r"]) == adv["h"], "10.2 resource hash"
    parts = [stream[i:i + 464] for i in range(0, len(stream), 464)]
    maps = b"".join(sha256(p + adv["r"])[:4] for p in parts[:74])
    assert adv["m"] == maps, "10.3 the advertisement's map hashes"


def check_resource(e, key, link_id):
    adv_plain = bytes.fromhex(e["advertisement_plaintext"])
    adv = unpack(adv_plain)
    assert list(adv.keys()) == ["t", "d", "n", "h", "r", "o", "i", "l", "q", "f", "m"], "10.3 key order"
    assert len(adv_plain) <= 431
    data, stream = bytes.fromhex(e["data"]), bytes.fromhex(e["stream"])
    assert adv["f"] == 0x01 and adv["q"] is None and adv["i"] == adv["l"] == 1
    assert adv["t"] == len(stream) and adv["d"] == len(data) and adv["n"] == math.ceil(len(stream) / 464) == e["parts"]
    plain = token_open(key, stream)
    assert plain[4:] == data, "10.2 four random bytes, then the data"
    assert sha256(data + adv["r"]) == adv["h"] == adv["o"], "10.2 resource hash"
    parts = [stream[i:i + 464] for i in range(0, len(stream), 464)]
    maps = b"".join(sha256(p + adv["r"])[:4] for p in parts)
    assert adv["m"] == maps[:74 * 4], "10.3 map hashes"
    proof = sha256(data + adv["h"])
    assert proof.hex() == e["expected_proof"]
    hp = header(bytes.fromhex(e["proof"]))
    assert hp["packet_type"] == 3 and hp["context"] == 0x05 and hp["destination"] == link_id
    assert hp["data"] == adv["h"] + proof, "10.6 the Resource proof"
    asked = []
    exhausted = 0
    for r in e["part_requests"]:
        r = bytes.fromhex(r)
        if r[0] == 0xFF:
            exhausted += 1
            last, rh, wanted = r[1:5], r[5:37], r[37:]
            k = 74 * exhausted
            assert last == maps[(k - 1) * 4:k * 4], "10.4 an exhausted request names the last hash it knows"
        else:
            assert r[0] == 0x00
            rh, wanted = r[1:33], r[33:]
        assert rh == adv["h"], "10.4 the request names the Resource"
        asked += [wanted[j:j + 4] for j in range(0, len(wanted), 4)]
    assert sorted(asked) == sorted(maps[j:j + 4] for j in range(0, len(maps), 4)), "10.4 every part asked for once"
    for u in e["hashmap_updates"]:
        u = bytes.fromhex(u)
        assert u[:32] == adv["h"]
        segment, hashmap = unpack(u[32:])
        assert hashmap == maps[segment * 74 * 4:(segment + 1) * 74 * 4], "10.4 hashmap update"
    if e.get("packets_in_order"):
        for entry in e["packets_in_order"]:
            hd = header(bytes.fromhex(entry["packet"]))
            assert hd["destination"] == link_id
            if entry["kind"] == "part":
                assert hd["context"] == 0x01 and hd["data"] in parts, "10.5 parts carry stream bytes as they are"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="exit 1 if the JSON on disk differs")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as work:
        vectors = build(work)
    check(vectors)
    doc = {
        "about": ("Byte-exact vectors for RETICULUM_BEHAVIOUR.md, made by stock RNS "
                  f"{RNS.__version__} with fixed keys and randomness by make_reticulum_vectors.py. "
                  "All byte strings are hex. 'pins' names the section of the description each vector pins."),
        "rns_version": RNS.__version__,
        "vectors": vectors,
    }
    text = json.dumps(doc, indent=1) + "\n"
    if args.check:
        with open(OUT_PATH) as f:
            if f.read() != text:
                print("reticulum_vectors.json differs from what RNS makes now", file=sys.stderr)
                sys.exit(1)
        print("reticulum_vectors.json matches, and the description's rules hold")
    else:
        with open(OUT_PATH, "w") as f:
            f.write(text)
        print(f"wrote {OUT_PATH} ({len(text)} bytes); the description's rules hold")


if __name__ == "__main__":
    main()
