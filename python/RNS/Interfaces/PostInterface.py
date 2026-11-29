"""
PostInterface — HTTP POST-based interface for Reticulum.

Connects a Reticulum transport node to a remote Reticulum-php node
via HTTP exchange (the same protocol as rns_transport.php).

Supports two modes:
  - Poll mode (no wake_url): polls the PHP node on a timer, and exchanges
    at once when it has a packet to send
  - Wake mode (wake_url set): bidirectional peer connection. The bridge
    runs a lightweight HTTP server to receive /v1/wake calls from the
    PHP node, triggering immediate exchange. Outbound packets also
    trigger immediate exchange. No polling fallback.

Place this file in ~/.reticulum/interfaces/ and add to config:

  [[PostInterface]]
    type = PostInterface
    enabled = yes
    node_url = https://selectivesubconscious.com/reticulum
    name = PHP Node Bridge
    mode = full                                      # RNS interface mode; also sent to the PHP router
    wake_url = https://my-bridge.example.com/wake   # URL the PHP node calls to wake us
    wake_listen_host = 0.0.0.0                       # bind address for wake server
    wake_listen_port = 8080                          # port for wake server
"""

import threading
import time
import base64
import json
import os
import secrets
import urllib.request
import urllib.error
from http.server import HTTPServer, BaseHTTPRequestHandler

from RNS.Interfaces.Interface import Interface
import RNS


class PostInterface(Interface):
    DEFAULT_IFAC_SIZE = 16
    HW_MTU = 500
    BITRATE_GUESS = 100_000_000

    owner = None
    node_url = None
    wake_url = None
    wake_listen_host = "127.0.0.1"
    wake_listen_port = 8080
    online = False
    _interface_id = None
    _session_token = None
    _peer_interface_id = None   # pre-generated for PHP node to call us
    _peer_session_token = None  # pre-generated for PHP node to call us
    _max_batch = 64
    # The node's largest packet, from its registration answer. 516 until it
    # says: a packet of Reticulum's MTU with the 16-byte transport id a
    # transport node inserts on the way (spec/POST.md §2).
    MAX_PACKET_BYTES = 516
    _max_packet_bytes = MAX_PACKET_BYTES
    _idle_ms = 1000
    _poll_thread = None
    _wake_server = None
    _wake_server_thread = None
    _pending_wake = False
    _running = False
    _batch_seq = 0

    def __init__(self, owner, configuration):
        # Interface.__init__() establishes every attribute the RNS Transport
        # reads off an interface (ingress_control, gravity, bootstrap_only,
        # recursive_prs, announces_from_internal/to_internal, parent_interface,
        # spawned_interfaces, tunnel_id, the announce/path-request frequency
        # deques, the traffic counters). It must run before anything else.
        super().__init__()

        # Per-instance queue state. These were class attributes, which meant
        # every PostInterface in a process shared one outgoing queue and one
        # wake lock.
        self._outgoing_queue = []
        self._queue_lock     = threading.Lock()
        self._ack_ids        = []
        self._wake_lock      = threading.Lock()
        self._pending_wake   = False
        self._batch_seq      = 0

        ifconf = Interface.get_config_obj(configuration)
        name = ifconf["name"]
        self.name = name
        self.owner = owner

        node_url = ifconf["node_url"] if "node_url" in ifconf else None
        if not node_url:
            raise ValueError(f"No node_url specified for {self}")
        self.node_url = node_url.rstrip('/')

        # wake_url: when present, enables bidirectional wake-driven mode.
        # The bridge runs an HTTP server to receive /v1/wake from the PHP node.
        wake_url = ifconf.get("wake_url")
        if wake_url:
            self.wake_url = str(wake_url).rstrip('/')
        else:
            self.wake_url = None

        self.wake_listen_host = str(ifconf.get("wake_listen_host", "127.0.0.1"))
        self.wake_listen_port = int(ifconf.get("wake_listen_port", 8080))

        # Read optional config with proper defaults
        self.HW_MTU = 500
        self.bitrate = 100_000_000
        # Interface mode — uses the standard RNS mode enum.
        #   MODE_FULL (1)     — endpoint: announces represent THIS node
        #   MODE_GATEWAY (6)  — relay:   announces represent remote peers
        # Sent to PHP router in metadata to control local_destination registration.
        mode_map = {
            "full":             RNS.Interfaces.Interface.Interface.MODE_FULL,
            "point_to_point":   RNS.Interfaces.Interface.Interface.MODE_POINT_TO_POINT,
            "access_point":     RNS.Interfaces.Interface.Interface.MODE_ACCESS_POINT,
            "roaming":          RNS.Interfaces.Interface.Interface.MODE_ROAMING,
            "boundary":         RNS.Interfaces.Interface.Interface.MODE_BOUNDARY,
            "gateway":          RNS.Interfaces.Interface.Interface.MODE_GATEWAY,
        }
        mode_str = str(ifconf.get("mode", "full")).lower()
        self._rns_mode = mode_map.get(mode_str, RNS.Interfaces.Interface.Interface.MODE_FULL)
        if "bitrate" in ifconf:
            try:
                self.bitrate = int(ifconf["bitrate"])
            except (ValueError, TypeError):
                pass
        if "mtu" in ifconf:
            try:
                self.HW_MTU = int(ifconf["mtu"])
            except (ValueError, TypeError):
                pass

        # Override poll interval from config (seconds, float).
        # When set, this takes precedence over the server-provided
        # idle_exchange_interval_ms for the local poll rate.
        self._poll_interval = None
        if "poll_interval" in ifconf:
            try:
                self._poll_interval = float(ifconf["poll_interval"])
            except (ValueError, TypeError):
                pass

        # Reticulum injects "selected_interface_mode" and "configured_bitrate"
        # into the configuration of every interface it builds from a config
        # file, and applies the full attribute set again once __init__ returns.
        # Their presence is how we tell a configured interface from one that
        # application code constructed directly.
        self._from_config = "selected_interface_mode" in ifconf

        self.IN = True
        self.online = False
        self._running = True
        self._poll_thread = None

        # Register with the PHP node
        try:
            self._register()
        except Exception as e:
            RNS.log(f"PostInterface[{self.name}]: Registration failed: {e}", RNS.LOG_ERROR)
            raise e

        # Establish the interface attributes Reticulum applies to a configured
        # interface, then register through Transport. Both happen before the
        # exchange thread starts, because that thread hands packets straight to
        # Transport.inbound(), which reads several of those attributes without
        # a hasattr() guard.
        self._apply_interface_defaults(ifconf)
        self._register_with_transport()

        # Mark as online and start the exchange poll thread
        self.online = True
        self._poll_thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._poll_thread.start()

        # Start wake HTTP server if in wake mode
        if self.wake_url:
            self._start_wake_server()

        poll_info = f"poll_interval={self._poll_interval}s" if self._poll_interval is not None else f"idle_ms={self._idle_ms}"
        mode_info = "wake" if self.wake_url else "poll"
        RNS.log(f"PostInterface[{self.name}]: Online ({mode_info} mode, {poll_info})", RNS.LOG_NOTICE)

    # ---- Transport registration ----

    def _default_gravity(self):
        """The gravity Reticulum._add_interface() would apply.

        Reticulum.Reticulum._default_gravity() exists from RNS 1.4 onwards;
        on older releases the concept does not exist and gravity is 0.
        """
        try:
            instance = RNS.Reticulum.get_instance()
            if instance is not None and hasattr(instance, "_default_gravity"):
                return instance._default_gravity()
        except Exception:
            pass
        return getattr(Interface, "DEFAULT_GRAVITY", 0)

    def _apply_interface_defaults(self, ifconf):
        """Apply what Reticulum._add_interface() sets on a configured interface.

        A PostInterface constructed directly by application code never passes
        through Reticulum's interface loader, so nothing else establishes these.
        Transport reads some of them with no hasattr() guard — ifac_size on
        every inbound frame, announce_rate_target on every inbound announce —
        so the interface is not a valid Transport interface without them.

        For an interface built from a config file this runs first and
        Reticulum overwrites it with the configured values immediately after
        __init__ returns; the defaults used here are the same ones it would
        apply for an unspecified option.
        """
        # A mode given as "mode = gateway" in [interfaces] is parsed by
        # Reticulum itself and handed back as selected_interface_mode; it takes
        # precedence over the PostInterface-specific mode key, which is what
        # the PHP router is told about in the register metadata.
        selected_mode = ifconf.get("selected_interface_mode") if self._from_config else None
        if selected_mode is not None:
            try:
                self.mode = int(selected_mode)
            except (ValueError, TypeError):
                self.mode = self._rns_mode
        else:
            self.mode = self._rns_mode

        self.OUT            = True
        self.gravity        = self._default_gravity()
        self.bootstrap_only = False
        self.optimise_mtu()

        self.ifac_size      = self.DEFAULT_IFAC_SIZE
        self.ifac_netname   = None
        self.ifac_netkey    = None
        self.ifac_identity  = None
        self.ifac_key       = None
        self.ifac_signature = None

        self.recursive_prs           = False
        self.announces_from_internal = True
        self.announces_to_internal   = None
        self.announce_cap            = RNS.Reticulum.ANNOUNCE_CAP / 100.0
        self.announce_rate_target    = None
        self.announce_rate_grace     = None
        self.announce_rate_penalty   = None
        self.announce_allowed_at     = 0
        self.announce_queue          = []

    def _register_with_transport(self):
        """Register through the canonical Transport entry point.

        Transport.add_interface() takes Transport.interfaces_lock and ignores
        an interface that is already registered, so calling it here is safe
        even though Reticulum calls it again for a config-file interface.
        Releases before RNS 1.5 have no add_interface() and their interface
        loader appends unconditionally, so there we only register ourselves
        when no loader is going to do it for us.
        """
        try:
            if hasattr(RNS.Transport, "add_interface"):
                RNS.Transport.add_interface(self)
            elif not self._from_config and self not in RNS.Transport.interfaces:
                RNS.Transport.interfaces.append(self)

            if not self._from_config:
                self.final_init()

        except Exception as e:
            RNS.log(f"PostInterface[{self.name}]: Transport registration failed: {e}", RNS.LOG_ERROR)
            return

        if self in RNS.Transport.interfaces:
            RNS.log(f"PostInterface[{self.name}]: Registered in Transport.interfaces (OUT={self.OUT}, IN={self.IN}, mode={self.mode})", RNS.LOG_NOTICE)
        elif not self._from_config:
            RNS.log(f"PostInterface[{self.name}]: Not in Transport.interfaces after registration", RNS.LOG_ERROR)

    def _register(self):
        """Register this interface with the PHP node.

        In poll mode: registers as a regular client (rns-post-interface).
        In wake mode: registers as a PHP peer (reticulum-php) with
        pre-generated credentials so the remote node can call us back
        via /v1/wake and /v1/interfaces/exchange.
        """
        metadata = {
            'mode': self._rns_mode,
        }

        if self.wake_url:
            # Bidirectional peer mode: pre-generate credentials for the PHP
            # node to call us back, and send them in the register handshake.
            self._peer_interface_id = secrets.token_hex(16)
            self._peer_session_token = secrets.token_hex(32)

            # peer_url must be the base URL — the PHP node appends /v1/wake.
            peer_url = self.wake_url.rstrip('/')
            if peer_url.endswith('/v1/wake'):
                peer_url = peer_url[:-len('/v1/wake')]

            metadata.update({
                'client': 'reticulum-php',
                'implementation': 'PostInterface',
                'peer_url': peer_url,
                'peer_interface_id': self._peer_interface_id,
                'peer_session_token': self._peer_session_token,
            })
            RNS.log(f"PostInterface[{self.name}]: Registering as PHP peer (wake mode)", RNS.LOG_NOTICE)
        else:
            # Poll mode: regular client.
            metadata.update({
                'client': 'rns-post-interface',
                'implementation': 'PostInterface',
                'transport': 'tcp-backbone-gateway' if self._rns_mode == RNS.Interfaces.Interface.Interface.MODE_GATEWAY else 'http-exchange',
            })

        body = {
            'name': f'RNS PostInterface ({self.name})',
            'bitrate': self.bitrate,
            'mtu': self.HW_MTU,
            'metadata': metadata,
        }
        resp = self._http_post(f"{self.node_url}/v1/interfaces/register", body)
        self._interface_id = resp.get('interface_id')
        self._session_token = resp.get('session_token')
        self._max_batch = int(resp.get('max_batch_packets', 64))
        self._max_packet_bytes = int(resp.get('max_packet_bytes', self.MAX_PACKET_BYTES))
        self._idle_ms = int(resp.get('idle_exchange_interval_ms', 1000))
        if not self._interface_id or not self._session_token:
            raise RuntimeError("Registration did not return credentials")

        if self.wake_url:
            RNS.log(
                f"PostInterface[{self.name}]: Peer handshake complete — "
                f"we call them via {self._interface_id[:8]}..., "
                f"they call us via {self._peer_interface_id[:8]}...",
                RNS.LOG_NOTICE
            )

    def _http_post(self, url, body):
        """Make an HTTP POST request."""
        data = json.dumps(body).encode('utf-8')
        req = urllib.request.Request(url, data=data, headers={
            'Content-Type': 'application/json',
        })
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode('utf-8'))
        except urllib.error.HTTPError as e:
            error_body = e.read().decode('utf-8', errors='replace')
            raise RuntimeError(f"HTTP {e.code}: {error_body[:200]}")
        except Exception as e:
            raise RuntimeError(f"HTTP POST failed: {e}")

    def process_incoming(self, data):
        """Called when we receive a packet from the PHP node (via exchange).
        The data is a raw Reticulum packet that the PHP node wants to send
        to the backbone.
        """
        self.rxb += len(data)
        # Log inbound packet for diagnostics
        if len(data) >= 18:
            dest = data[2:18].hex() if len(data) >= 18 else '?'
            pkt_type = data[0] & 0x03 if data else -1
            types = {0:'DATA',1:'ANNOUNCE',2:'LINK',3:'PROOF'}
            tname = types.get(pkt_type, str(pkt_type))
            RNS.log(f"PostInterface IN: {tname} dest={dest[:12]}... len={len(data)}", RNS.LOG_NOTICE)

        # Fix: the PHP relay passes link transport packets (LRPROOF, LRRTT,
        # link data) through unchanged via proofRelayPacketBase64(), preserving
        # the hop count set by the originator, which is always 0 for browser
        # responses. RNS Transport expects the hop count to match the
        # forward-path remaining_hops in the link table for all link-context
        # packets (LRPROOF, LRRTT, link data relay).
        #
        # Look up the link table to find the expected remaining_hops; if
        # that fails, look up the path table hop count. Fall back to 2
        # (the minimum for PHP-relayed destinations: NAS→PHP + PHP→node).
        #
        # Transport.inbound() increments packet.hops by 1 before the
        # link table check, so we must set hops to (expected - 1) so that
        # after increment it matches link_entry[IDX_LT_REM_HOPS].
        if len(data) >= 2:
            flags = data[0]
            pkt_type = flags & 0x03
            hops = data[1]
            if hops == 0:
                dest_hash = data[2:18]
                expected = 2  # default: NAS→PHP + PHP→node = 2 hops
                try:
                    owner = self.owner
                    if dest_hash in owner.link_table:
                        expected = owner.link_table[dest_hash][3]  # IDX_LT_REM_HOPS
                    elif dest_hash in owner.path_table:
                        expected = owner.path_table[dest_hash][2]  # IDX_PT_HOPS
                except Exception:
                    pass
                data = bytearray(data)
                data[1] = expected - 1
                data = bytes(data)
                dest = data[2:18].hex() if len(data) >= 18 else '?'
                types = {0:'DATA',1:'ANNOUNCE',2:'LINK',3:'PROOF'}
                tname = types.get(pkt_type, str(pkt_type))
                RNS.log(f"PostInterface: {tname} hop fix 0->{expected-1} (expect={expected}) dest={dest[:12]}... len={len(data)}", RNS.LOG_NOTICE)



        # Forward to RNS transport for processing and forwarding to backbone
        self.owner.inbound(data, self)

        # Diagnostic: log all interfaces and their OUT/IN flags when an
        # announce arrives. This helps verify whether spawned TCP client
        # interfaces (e.g. Meshchat) are receiving announces.
        if len(data) >= 2 and (data[0] & 0x03) == 0x01:  # ANNOUNCE
            dest_hash = data[2:18].hex()[:12] if len(data) >= 18 else '?'
            for iface in RNS.Transport.interfaces:
                out = getattr(iface, 'OUT', '?')
                inn = getattr(iface, 'IN', '?')
                mode = getattr(iface, 'mode', '?')
                parent = getattr(iface, 'parent_interface', None)
                pname = (' (spawned from '+str(parent)[:40]+')') if parent is not None else ''
                has_q = 'Q' if hasattr(iface, 'announce_queue') and len(getattr(iface, 'announce_queue', [])) > 0 else '-'
                RNS.log(f"PostInterface diag: announce {dest_hash} -> iface={str(iface)[:55]} OUT={out} IN={inn} mode={mode}{pname} {has_q}", RNS.LOG_DEBUG)

    def process_outgoing(self, data):
        """Called by RNS when it wants to send a packet through this interface.
        We queue it for the next exchange with the PHP node, and signal the
        poll loop to exchange at once, in either mode.
        """
        if self.online:
            # A packet longer than the node takes would make it refuse the
            # whole upload, and every other packet in it with this one. It is
            # dropped here on its own, and said, as the Rust PostInterface
            # does; the rest goes.
            if len(data) > self._max_packet_bytes:
                RNS.log(f"PostInterface[{self.name}]: Dropped an outgoing packet of {len(data)} bytes, "
                        f"more than the node's max_packet_bytes of {self._max_packet_bytes}", RNS.LOG_WARNING)
                return
            with self._queue_lock:
                self._outgoing_queue.append(data)
            self.txb += len(data)
            # Trigger an immediate exchange in either mode, as the Rust
            # PostInterface does (its process_outgoing signals the exchange
            # worker). Until 2026-10-13 only wake mode did, and in poll mode
            # a packet waited for the next poll, up to the 3 s floor. On a
            # link a poll-mode client opened to rfed's lxmf.propagation, rfed
            # waited one poll for the client to fetch its LRPROOF and a
            # second for the client's RTT packet to leave, and logged
            # "link.establish succeeded after 6.17s" (DESIGN_PRINCIPLES §1,
            # distro-pipeline stage 4). What the node holds for a poll-mode
            # client still waits for its next poll.
            with self._wake_lock:
                self._pending_wake = True
            if len(data) >= 18:
                dest = data[2:18].hex() if len(data) >= 18 else '?'
                pkt_type = data[0] & 0x03 if data else -1
                types = {0:'DATA',1:'ANNOUNCE',2:'LINK',3:'PROOF'}
                tname = types.get(pkt_type, str(pkt_type))
                RNS.log(f"PostInterface OUT: {tname} dest={dest[:12]}... len={len(data)}", RNS.LOG_NOTICE)

    # ---- Wake HTTP server ----

    def _start_wake_server(self):
        """Start a lightweight HTTP server to receive /v1/wake from the PHP node."""
        iface = self  # capture for the handler

        class WakeHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass  # suppress access logs

            def do_POST(self):
                if self.path != '/v1/wake':
                    self.send_error(404)
                    return

                try:
                    length = int(self.headers.get('Content-Length', 0))
                    body = json.loads(self.rfile.read(length))
                    waker_url = body.get('waker_url', '')

                    # Security: only accept wakes from our configured PHP node.
                    if not waker_url or not waker_url.startswith(iface.node_url):
                        self.send_error(403)
                        return

                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps({'status': 'ok'}).encode())

                    # Trigger an immediate exchange from the poll loop.
                    with iface._wake_lock:
                        iface._pending_wake = True
                    RNS.log(f"PostInterface[{iface.name}]: Wake received from {waker_url} — queued immediate exchange", RNS.LOG_NOTICE)

                except Exception as e:
                    self.send_error(400)

            def do_GET(self):
                if self.path == '/health':
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps({'status': 'ok', 'mode': 'wake'}).encode())
                else:
                    self.send_error(404)

        try:
            self._wake_server = HTTPServer((self.wake_listen_host, self.wake_listen_port), WakeHandler)
            self._wake_server_thread = threading.Thread(
                target=self._wake_server.serve_forever, daemon=True
            )
            self._wake_server_thread.start()
            RNS.log(
                f"PostInterface[{self.name}]: Wake server listening on "
                f"{self.wake_listen_host}:{self.wake_listen_port}",
                RNS.LOG_NOTICE
            )
        except Exception as e:
            RNS.log(f"PostInterface[{self.name}]: Wake server failed to start: {e}", RNS.LOG_ERROR)

    # ---- Exchange loop ----

    def _poll_loop(self):
        """Background thread that periodically exchanges packets with the PHP node.

        In poll mode (no wake_url): polls at the configured interval, and
        exchanges at once when a packet is queued via process_outgoing().
        In wake mode (wake_url set): purely event-driven.  Exchange is
        triggered by an incoming wake from the PHP node or by an outbound
        packet queued via process_outgoing().  No timer-based fallback.
        """
        last_exchange = 0
        _min_interval = 1.0   # the node's idle_exchange_interval_ms (1 s) is used as it is

        while self._running:
            now = time.time()

            # Check for pending wake — trigger immediate exchange.
            with self._wake_lock:
                triggered = self._pending_wake
                self._pending_wake = False

            if not triggered:
                if self.wake_url is not None:
                    # Wake mode: no polling.  Exchange only when triggered
                    # by an incoming wake or an outbound packet.
                    time.sleep(0.5)
                    continue

                # Poll mode: determine interval for timed exchange.
                if self._poll_interval is not None:
                    interval = max(self._poll_interval, _min_interval)
                else:
                    interval = max(self._idle_ms / 1000.0, _min_interval)

                if now - last_exchange < interval:
                    time.sleep(0.5)
                    continue

            try:
                RNS.log(f"PostInterface[{self.name}]: Starting exchange (triggered={triggered})...", RNS.LOG_DEBUG)
                self._do_exchange()
                last_exchange = now
                RNS.log(f"PostInterface[{self.name}]: Exchange complete", RNS.LOG_DEBUG)
            except Exception as e:
                RNS.log(f"PostInterface[{self.name}]: Exchange error: {e}", RNS.LOG_WARNING)
                time.sleep(1)

    def _do_exchange(self):
        """Perform a single exchange with the PHP node."""
        with self._queue_lock:
            packets = self._outgoing_queue[:self._max_batch]
            self._outgoing_queue = self._outgoing_queue[self._max_batch:]
            ack_ids = list(self._ack_ids)
            self._ack_ids = []

        body = {
            'interface_id': self._interface_id,
            'session_token': self._session_token,
            'ack_batch_ids': ack_ids,
            'max_packets': self._max_batch,
            'packets': [base64.b64encode(p).decode('ascii') for p in packets],
        }
        if packets:
            self._batch_seq += 1
            body['batch_id'] = f'rns-post-{int(time.time()*1000)}-{self._batch_seq}'

        resp = self._http_post(f"{self.node_url}/v1/interfaces/exchange", body)

        # Process delivery packets → send them as incoming.
        delivery = resp.get('delivery_packets', [])
        delivery_batch = resp.get('delivery_batch_id')

        for pkt_b64 in delivery:
            if not isinstance(pkt_b64, str) or not pkt_b64:
                continue
            try:
                raw = base64.b64decode(pkt_b64)
                self.process_incoming(raw)
            except Exception as e:
                RNS.log(f"PostInterface[{self.name}]: Failed to decode delivery packet: {e}", RNS.LOG_WARNING)

        if isinstance(delivery_batch, str) and delivery_batch:
            self._ack_ids.append(delivery_batch)

        return resp

    def detach(self):
        """Stop the exchange loop and the wake server.

        Transport.detach_interfaces() calls this on every interface that is
        not already detached when RNS shuts down.
        """
        self.detached = True
        self.online   = False
        self._running = False

        if self._wake_server is not None:
            try:
                self._wake_server.shutdown()
                self._wake_server.server_close()
            except Exception as e:
                RNS.log(f"PostInterface[{self.name}]: Error while stopping wake server: {e}", RNS.LOG_WARNING)
            self._wake_server = None

        RNS.log(f"PostInterface[{self.name}]: Detached", RNS.LOG_NOTICE)

    # The exchange with the PHP node is already batched and rate limited at
    # the far end, so there is nothing for ingress control to protect here.
    # Returning False unconditionally is what the other link-local RNS
    # interfaces do (LocalInterface, SerialInterface, KISSInterface).
    def should_ingress_limit(self):
        return False

    def __str__(self):
        return f"PostInterface[{self.name}]"


# Register the interface class
interface_class = PostInterface
