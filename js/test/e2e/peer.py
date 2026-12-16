# SPDX-License-Identifier: MIT
# Copyright (c) 2026 James LaFarge
#
# The stock RNS peer of the end-to-end run (js/test/e2e/run.js). It uses
# only RNS's public API, as an application would: one destination, e2e.peer,
# with ratchets, proving every packet, answering /e2e/echo, taking every
# Resource. It takes commands as JSON lines on stdin and says what happens as
# JSON lines on stdout.
#
#   python -I peer.py <config dir> <rnsd's TCP port>

import hashlib
import json
import os
import sys
import threading
import time

import RNS

out_lock = threading.Lock()


def say(event, **fields):
    with out_lock:
        sys.stdout.write(json.dumps({"event": event, **fields}) + "\n")
        sys.stdout.flush()


def main():
    config_dir, tcp_port = sys.argv[1], int(sys.argv[2])
    os.makedirs(config_dir, exist_ok=True)
    with open(os.path.join(config_dir, "config"), "w") as f:
        f.write(
            "[reticulum]\n"
            "  enable_transport = False\n"
            "  share_instance = No\n"
            "[logging]\n"
            "  loglevel = 3\n"
            "[interfaces]\n"
            "  [[To rnsd]]\n"
            "    type = TCPClientInterface\n"
            "    enabled = yes\n"
            "    target_host = 127.0.0.1\n"
            f"    target_port = {tcp_port}\n"
        )
    RNS.Reticulum(configdir=config_dir, loglevel=RNS.LOG_WARNING)

    # Readiness of the one interface; the bound only turns a peer that never
    # connects into a failed run instead of a hang.
    deadline = time.time() + 20
    while not any(getattr(i, "online", False) for i in RNS.Transport.interfaces):
        if time.time() > deadline:
            say("error", message="the TCP interface to rnsd never came online")
            return 1
        time.sleep(0.05)

    identity = RNS.Identity()
    dest = RNS.Destination(identity, RNS.Destination.IN, RNS.Destination.SINGLE, "e2e", "peer")
    dest.enable_ratchets(os.path.join(config_dir, "peer_ratchets"))
    dest.set_proof_strategy(RNS.Destination.PROVE_ALL)

    links = {}  # name -> RNS.Link

    def on_resource_done(resource):
        if resource.status == RNS.Resource.COMPLETE:
            data = resource.data.read() if hasattr(resource.data, "read") else bytes(resource.data)
            say("resource_received", size=len(data), sha256=hashlib.sha256(data).hexdigest())
        else:
            say("resource_failed", status=resource.status)

    def watch_link(name, link):
        links[name] = link
        link.set_resource_strategy(RNS.Link.ACCEPT_ALL)
        link.set_resource_concluded_callback(on_resource_done)
        link.set_packet_callback(lambda message, packet: say("link_data", link=name, data=message.hex()))
        link.set_link_closed_callback(lambda l: say("link_closed", link=name, reason=l.teardown_reason))

    def on_incoming_link(link):
        watch_link("in", link)
        say("link_established", link="in", link_id=link.link_id.hex())

    dest.set_link_established_callback(on_incoming_link)

    def echo(path, data, request_id, link_id, remote_identity, requested_at):
        say("request_handled", path=path, data=data.hex() if isinstance(data, bytes) else repr(data))
        return data

    dest.register_request_handler("/e2e/echo", response_generator=echo, allow=RNS.Destination.ALLOW_ALL)

    def on_packet(data, packet):
        say("packet_received", data=data.hex())

    dest.set_packet_callback(on_packet)

    class Announces:
        aspect_filter = "e2e.browser"
        receive_path_responses = True

        def received_announce(self, destination_hash, announced_identity, app_data):
            say("announce_heard", destination=destination_hash.hex(), app_data=app_data.hex() if app_data else None)

    RNS.Transport.register_announce_handler(Announces())

    say("ready", rns=RNS.__version__, destination=dest.hash.hex(), identity=identity.hash.hex())

    def browser_destination(hex_hash):
        h = bytes.fromhex(hex_hash)
        ident = RNS.Identity.recall(h)
        if ident is None:
            raise RuntimeError("the browser's identity is not known")
        return RNS.Destination(ident, RNS.Destination.OUT, RNS.Destination.SINGLE, "e2e", "browser")

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            cmd = json.loads(line)
            what = cmd["cmd"]
            if what == "announce":
                dest.announce(app_data=bytes.fromhex(cmd.get("app_data", "")) or None)
                say("announced")
            elif what == "open_link":
                target = browser_destination(cmd["destination"])

                def up(link):
                    watch_link("out", link)
                    say("link_up", link="out", link_id=link.link_id.hex())

                RNS.Link(target, established_callback=up, closed_callback=lambda l: say("link_closed", link="out", reason=l.teardown_reason))
                say("link_opening")
            elif what == "request":
                link = links[cmd["link"]]
                link.request(
                    cmd["path"],
                    data=bytes.fromhex(cmd["data"]),
                    response_callback=lambda r: say("response", data=r.response.hex() if isinstance(r.response, bytes) else repr(r.response)),
                    failed_callback=lambda r: say("request_failed", status=r.status),
                )
            elif what == "send_resource":
                data = os.urandom(int(cmd["size"]))
                say("resource_sending", size=len(data), sha256=hashlib.sha256(data).hexdigest())
                RNS.Resource(data, links[cmd["link"]], auto_compress=False, callback=lambda r: say("resource_sent", status=r.status))
            elif what == "send_packet":
                target = browser_destination(cmd["destination"])
                receipt = RNS.Packet(target, bytes.fromhex(cmd["data"])).send()
                receipt.set_delivery_callback(lambda r: say("packet_proved", rtt=r.get_rtt()))
                say("packet_sent")
            elif what == "close_link":
                links[cmd["link"]].teardown()
            elif what == "quit":
                break
            else:
                say("error", message=f"unknown command {what}")
        except Exception as e:
            say("error", message=f"{type(e).__name__}: {e}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
