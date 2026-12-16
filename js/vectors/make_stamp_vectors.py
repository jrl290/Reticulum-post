"""Writes stamp_vectors.json: byte-exact vectors for RETICULUM_BEHAVIOUR.md §13.

Every announce byte is made by stock RNS 1.6.2, used as a library. Only these
are replaced while a vector is made: os.urandom (bytes derived from the
vector's label), time.time (a fixed second) and RNS's storage paths (a
temporary folder). The announce's stamp and the link request's key are found
by searching a fixed sequence of candidates, so the file comes out the same
every time; stock RNS then builds the announce with that stamp and accepts
it with stamps enforced, and its own functions confirm the costs, the
targets, the stamped key and the stamped path request.

--check checks the file against the rules of §13 using hashlib and the
cryptography package only, never RNS, so any Python with cryptography runs
it (the workspace .venv does).

    <a Python with rns==1.6.2> -I js/vectors/make_stamp_vectors.py           # write the JSON
    .venv/bin/python -I js/vectors/make_stamp_vectors.py --check             # exit 1 if a rule fails

This script is ours (MIT, see the repository's LICENSE). RNS keeps its own
licence; nothing of RNS is copied here, it is imported.
"""

import argparse
import hashlib
import json
import math
import os
import sys
import tempfile
import time
import types

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives import serialization

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_PATH = os.path.join(HERE, "stamp_vectors.json")

# The same root and labels as make_reticulum_vectors.py, so Bob is the same identity.
ROOT = b"Reticulum-post js reticulum vectors v1"
T0 = 1790000000.0
APP_DATA = bytes.fromhex("93c0c090")  # msgpack [nil, nil, []]: the web client's lxmf.delivery app data

ANNOUNCE_VALUE = 25.0   # what the browser makes its announce stamp worth (§13.2)
ANNOUNCE_REQUIRED = 23.5  # what stock RNS 1.6.2 requires of a received announce by default
LINK_COST = 12.5        # the link request cost the vector grinds a key for (§13.3)
PATH_REQUEST_COST = 15.8  # what stock RNS 1.6.2 requires of a path request (§13.4)
COSTS = [25.0, 23.5, 15.8, 12.5, 0.0, 100.0]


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


def sha256(b):
    return hashlib.sha256(b).digest()


def trunc(b):
    return sha256(b)[:16]


def x_pub(prv):
    return x25519.X25519PrivateKey.from_private_bytes(prv).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def ed_pub(seed):
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


# --------------------------------------------------------------------------
# §13.1 as written: the table, fixed-point costs and targets
# --------------------------------------------------------------------------

def iroot(n, k):
    """The largest m with m**k <= n."""
    lo, hi = 1, 1 << (n.bit_length() // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


TABLE = [iroot(1 << (33 * 256 + f), 256) for f in range(256)]


def table_digest():
    return hashlib.sha256(",".join(str(v) for v in TABLE).encode("ascii")).hexdigest()


def cost_fp(cost):
    return max(0, min(math.floor(cost * 256 + 0.5), 100 * 256))


def target(cost):
    i, f = divmod(65536 - cost_fp(cost), 256)
    return (TABLE[f] << i) >> 33


def worth(product, cost):
    return int.from_bytes(product, "big") <= target(cost)


# --------------------------------------------------------------------------
# Making the vectors with stock RNS 1.6.2
# --------------------------------------------------------------------------

def search_stamp(material, cost, label="announce-stamp"):
    """The first stamp of a fixed sequence worth `cost` over `material`."""
    prefix = fixed(f"{label}/prefix", 6)
    base = hashlib.sha256(material + prefix)
    limit = target(cost)
    i = 0
    while True:
        h = base.copy()
        h.update(i.to_bytes(8, "big"))
        if int.from_bytes(h.digest(), "big") <= limit:
            return prefix + i.to_bytes(8, "big")
        i += 1


def search_key(material, cost):
    """The first X25519 key of a fixed sequence whose public key is worth `cost` over `material`."""
    i = 0
    while True:
        prv = x25519_key(f"link-stamp/x25519/{i}")
        if worth(sha256(material + x_pub(prv)), cost):
            return prv, i
        i += 1


def build():
    try:
        import RNS
        from RNS import Stamps
        from RNS._version import __version__ as rns_version
    except ImportError:
        sys.stderr.write("RNS is not importable: run with a Python that has rns==1.6.2\n")
        sys.exit(2)
    if rns_version != "1.6.2":
        sys.stderr.write(f"RNS {rns_version} is importable; these vectors are made with RNS 1.6.2\n")
        sys.exit(2)

    work = tempfile.mkdtemp(prefix="stamp-vectors-")
    RNS.loglevel = RNS.LOG_ERROR
    state = {"label": None, "count": 0, "now": T0}

    def urandom(n):
        if state["label"] is None:
            raise AssertionError(f"RNS drew {n} random bytes outside a vector step")
        b = fixed(f"{state['label']}/urandom/{state['count']}", n)
        state["count"] += 1
        return b

    os.urandom = urandom
    time.time = lambda: state["now"]
    for sub in ("storage", "cache", "resources"):
        os.makedirs(os.path.join(work, sub))
    RNS.Reticulum.storagepath = os.path.join(work, "storage")
    RNS.Reticulum.cachepath = os.path.join(work, "cache")
    RNS.Reticulum.resourcepath = os.path.join(work, "resources")
    RNS.Transport.owner = types.SimpleNamespace(is_connected_to_shared_instance=False)
    RNS.Reticulum._Reticulum__transport_enabled = False
    stub = types.SimpleNamespace(
        get_first_hop_timeout=lambda h: RNS.Reticulum.DEFAULT_PER_HOP_TIMEOUT,
        is_blackholed=lambda h: False,
        get_packet_rssi=lambda h: None, get_packet_snr=lambda h: None, get_packet_q=lambda h: None,
        shared_instance_interface=None,
        _used_destination_data=lambda h: None,
    )
    RNS.Reticulum.get_instance = staticmethod(lambda: stub)
    RNS.Transport.cache = staticmethod(lambda *a, **k: None)
    RNS.Transport.STAMPS_ENABLED = True
    RNS.Transport.STAMPS_ENFORCED = True
    RNS.Transport.STAMP_DESTINATIONS = True

    v = {}

    # §13.1 the table and targets, confirmed against stock RNS's own functions
    assert tuple(TABLE) == tuple(Stamps.TAB), "the integer-root table differs from stock RNS's"
    v["stamp_targets"] = {
        "pins": "13.1 costs, the table and targets",
        "table_digest": table_digest(),
        "examples": [],
    }
    for c in COSTS:
        fp = Stamps.cost_to_fp(c)
        assert fp == cost_fp(c)
        assert Stamps.target_from_cost(c) == target(c)
        v["stamp_targets"]["examples"].append({
            "cost": c, "fixed_point": fp, "cost_bytes": Stamps.cost_to_bytes(c).hex(),
            "target": format(target(c), "064x"),
        })

    # §13.2 an announce with a stamp, made by stock RNS and accepted by it with stamps enforced
    bob = RNS.Identity.from_bytes(x25519_key("bob/x25519") + fixed("bob/ed25519"))
    bob_in = RNS.Destination(bob, RNS.Destination.IN, RNS.Destination.SINGLE, "lxmf", "delivery")
    material = bob_in.hash + bob.get_public_key() + bob_in.name_hash
    assert material == bob_in.stamp_material()
    stamp = search_stamp(material, ANNOUNCE_VALUE)
    value = Stamps.stamp_value(material, stamp)
    assert value >= ANNOUNCE_VALUE and Stamps.stamp_valid(stamp, ANNOUNCE_VALUE, material)
    bob_in.stamp, bob_in.stamp_value = stamp, value

    # The third case asks a link cost whose two bytes differ, so reading them in
    # the wrong order fails: 12.5 is 0x0c80, and 0x800c has the reserved bit set.
    cases = (
        ("announce-stamped", APP_DATA, T0, 0),
        ("announce-stamped-no-app-data", None, T0 + 1, 0),
        ("announce-stamped-link-cost", APP_DATA, T0 + 2, LINK_COST),
    )
    announces = []
    for label, app_data, now, link_cost in cases:
        bob_in.set_link_cost(link_cost)
        state.update(label=label, count=0, now=now)
        packet = bob_in.announce(app_data=app_data, send=False)
        state["label"] = None
        packet.pack()
        raw = packet.raw
        received = RNS.Packet(None, raw)
        assert received.unpack()
        RNS.Identity.known_destinations.pop(bob_in.hash, None)
        assert RNS.Identity.validate_announce(received) is True, f"{label}: stock RNS 1.6.2 refused it"
        assert RNS.Identity.recall_app_data(bob_in.hash) == app_data
        assert RNS.Identity.recall_link_cost(bob_in.hash) == float(link_cost)
        fp = Stamps.cost_to_fp(link_cost)
        announces.append({
            "case": label,
            "raw": raw.hex(),
            "app_data_given": app_data.hex() if app_data else "",
            "app_data_after_check": app_data.hex() if app_data else None,
            "link_cost": float(link_cost),
            "extension": (bytes([0xC1, 0x00]) + stamp + bytes([fp & 0xFF, fp >> 8])).hex(),
        })

    v["announce_stamp"] = {
        "pins": "13.2 announce stamps; 6.1 layout",
        "identity": "identity_bob (reticulum_vectors.json)",
        "private_key": bob.get_private_key().hex(),
        "destination": "lxmf.delivery",
        "destination_hash": bob_in.hash.hex(),
        "name_hash": bob_in.name_hash.hex(),
        "material": material.hex(),
        "stamp": stamp.hex(),
        "product": sha256(material + stamp).hex(),
        "made_worth": ANNOUNCE_VALUE,
        "required": ANNOUNCE_REQUIRED,
        "announces": announces,
    }

    # §13.3 a link request key ground to a cost
    sig_seed = fixed("link-stamp/ed25519")
    sig_pub = ed_pub(sig_seed)
    lr_material = bob_in.hash + sig_pub
    prv, tries = search_key(lr_material, LINK_COST)
    pub = x_pub(prv)
    assert Stamps.stamp_valid(pub, LINK_COST, lr_material)
    assert Stamps.stamp_value(lr_material, pub) >= LINK_COST
    unground = x_pub(x25519_key("link-stamp/x25519/unground"))
    assert not Stamps.stamp_valid(unground, LINK_COST, lr_material)
    v["link_request_stamp"] = {
        "pins": "13.3 link request stamps; 8.1 the link request",
        "destination_hash": bob_in.hash.hex(),
        "cost": LINK_COST,
        "ed25519_seed": sig_seed.hex(),
        "ed25519_public": sig_pub.hex(),
        "material": lr_material.hex(),
        "x25519_private": prv.hex(),
        "x25519_public": pub.hex(),
        "product": sha256(lr_material + pub).hex(),
        "request_data": (pub + sig_pub).hex(),
        "candidates_tried": tries + 1,
        "unground_x25519_public": unground.hex(),
        "unground_product": sha256(lr_material + unground).hex(),
    }

    # §13.4 a path request with a stamp, as stock RNS reads it and checks it
    tag = fixed("path-stamp/tag", 16)
    transport_id = fixed("path-stamp/transport-id", 16)
    pr_material = bob_in.hash + tag
    assert pr_material == RNS.Transport.pr_stamp_material(bob_in.hash, tag)
    assert RNS.Transport.PR_COST == PATH_REQUEST_COST
    stamp = search_stamp(pr_material, PATH_REQUEST_COST, "path-stamp")
    assert RNS.Transport.validate_pr_stamp(stamp, bob_in.hash, tag), "stock RNS 1.6.2 refused the path request"
    data = bob_in.hash + transport_id + tag + bytes([0xC1, 0x00]) + stamp
    assert RNS.Transport.parse_path_request(data) == (bob_in.hash, transport_id, tag, data[48:])
    control = RNS.Destination(None, RNS.Destination.OUT, RNS.Destination.PLAIN, "rnstransport", "path", "request")
    packet = RNS.Packet(control, data, packet_type=RNS.Packet.DATA, transport_type=RNS.Transport.BROADCAST,
                        header_type=RNS.Packet.HEADER_1, create_receipt=False)
    packet.pack()
    v["path_request_stamp"] = {
        "pins": "13.4 path request stamps; 6.4 the path request",
        "destination_hash": bob_in.hash.hex(),
        "tag": tag.hex(),
        "transport_id": transport_id.hex(),
        "cost": PATH_REQUEST_COST,
        "material": pr_material.hex(),
        "stamp": stamp.hex(),
        "product": sha256(pr_material + stamp).hex(),
        "data": data.hex(),
        "raw": packet.raw.hex(),
    }
    return v


# --------------------------------------------------------------------------
# Checking the file against §13, without RNS
# --------------------------------------------------------------------------

def check(v):
    t = v["stamp_targets"]
    assert t["table_digest"] == table_digest(), "table digest"
    for e in t["examples"]:
        fp = cost_fp(e["cost"])
        assert fp == e["fixed_point"], f"fixed point of {e['cost']}"
        assert bytes([fp >> 8, fp & 0xFF]).hex() == e["cost_bytes"], f"cost bytes of {e['cost']}"
        assert format(target(e["cost"]), "064x") == e["target"], f"target of {e['cost']}"

    a = v["announce_stamp"]
    prv = bytes.fromhex(a["private_key"])
    pub = x_pub(prv[:32]) + ed_pub(prv[32:])
    material = bytes.fromhex(a["material"])
    dest, name_hash, stamp = bytes.fromhex(a["destination_hash"]), bytes.fromhex(a["name_hash"]), bytes.fromhex(a["stamp"])
    assert dest == trunc(name_hash + trunc(pub)), "destination hash"
    assert material == dest + pub + name_hash, "material is destination hash, public key, name hash"
    assert len(stamp) == 14
    product = sha256(material + stamp)
    assert product.hex() == a["product"]
    assert worth(product, a["made_worth"]) and worth(product, a["required"]), "stamp worth"
    assert any(case["link_cost"] > 0 for case in a["announces"]), "a case asks a link cost"
    for case in a["announces"]:
        ext = bytes.fromhex(case["extension"])
        assert len(ext) == 18 and ext[0] == 0xC1 and ext[1] == 0x00 and ext[2:16] == stamp
        assert ext[17] & 0x80 == 0, "the top bit of byte 17 is clear"
        assert (ext[17] << 8) | ext[16] == cost_fp(case["link_cost"]), "byte 16 is the low byte of p, byte 17 the high"
        raw = bytes.fromhex(case["raw"])
        assert raw[0] & 0x03 == 1 and (raw[0] >> 2) & 0x03 == 0, "an announce, to a single destination"
        assert raw[0] & 0x40 == 0, "header type 0"
        assert raw[2:18] == dest and raw[18] == 0x00
        data = raw[19:]
        assert data[:64] == pub and data[64:74] == name_hash
        random_hash, signature, app_data = data[74:84], data[84:148], data[148:]
        assert app_data[-18:] == ext, "the extension ends the app data"
        assert app_data[:-18].hex() == case["app_data_given"], "what comes before it is the app data given"
        ed25519.Ed25519PublicKey.from_public_bytes(pub[32:]).verify(
            signature, dest + pub + name_hash + random_hash + app_data)

    lr = v["link_request_stamp"]
    sig_pub = ed_pub(bytes.fromhex(lr["ed25519_seed"]))
    assert sig_pub.hex() == lr["ed25519_public"]
    lr_material = bytes.fromhex(lr["destination_hash"]) + sig_pub
    assert lr_material.hex() == lr["material"]
    xp = x_pub(bytes.fromhex(lr["x25519_private"]))
    assert xp.hex() == lr["x25519_public"]
    assert sha256(lr_material + xp).hex() == lr["product"]
    assert worth(sha256(lr_material + xp), lr["cost"]), "ground key worth the cost"
    assert (xp + sig_pub).hex() == lr["request_data"]
    ug = bytes.fromhex(lr["unground_x25519_public"])
    assert sha256(lr_material + ug).hex() == lr["unground_product"]
    assert not worth(sha256(lr_material + ug), lr["cost"]), "an unground key is not"

    pr = v["path_request_stamp"]
    wanted, tag, transport_id, stamp = (bytes.fromhex(pr[k]) for k in ("destination_hash", "tag", "transport_id", "stamp"))
    assert (len(wanted), len(tag), len(transport_id), len(stamp)) == (16, 16, 16, 14)
    assert (wanted + tag).hex() == pr["material"], "material is destination hash, tag"
    assert sha256(wanted + tag + stamp).hex() == pr["product"]
    assert worth(sha256(wanted + tag + stamp), pr["cost"]), "path request worth the cost"
    data = bytes.fromhex(pr["data"])
    assert len(data) == 64 and data == wanted + transport_id + tag + bytes([0xC1, 0x00]) + stamp
    raw = bytes.fromhex(pr["raw"])
    assert raw[:2] == bytes([0x08, 0x00]) and raw[18] == 0x00, "data, to a plain destination, 0 hops, context 00"
    name_hash = sha256(b"rnstransport.path.request")[:10]
    assert raw[2:18] == trunc(name_hash), "to rnstransport.path.request"
    assert raw[19:] == data


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="check the JSON on disk against §13; exit 1 if a rule fails")
    args = ap.parse_args()
    if args.check:
        with open(OUT_PATH) as f:
            v = json.load(f)
        try:
            check(v)
        except AssertionError as e:
            print(f"stamp vectors: a rule fails: {e}")
            sys.exit(1)
        print("stamp vectors: every rule holds")
        return
    v = build()
    check(v)
    with open(OUT_PATH, "w") as f:
        f.write(json.dumps(v, indent=1) + "\n")
    print(f"wrote {OUT_PATH}")


if __name__ == "__main__":
    main()
