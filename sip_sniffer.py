#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""SIP Sniffer - live viewer for SIP INFO and RFC 2833/4733 telephone-event traffic.

Packets come from tcpdump (live), a pcap/pcapng file, or stdin.
Only the Python standard library is needed.
"""
import argparse
import collections
import ipaddress
import json
import os
import queue
import re
import struct
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
DIGITS = "0123456789*#ABCD"
EVENT_NAMES = {16: "Flash", 32: "ANS (fax/modem)", 33: "/ANS", 34: "ANSam", 35: "/ANSam", 36: "CNG (fax)"}
END_TIMEOUT = 1.0     # seconds without packets before an event counts as unfinished
KEEP_EVENTS = 5000


def event_name(code):
    return DIGITS[code] if code < 16 else EVENT_NAMES.get(code, "event %d" % code)


# ---------------------------------------------------------------- capture files

def read_exact(f, n):
    data = b""
    while len(data) < n:
        chunk = f.read(n - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


def read_packets(f):
    """Yield (timestamp, linktype, frame) from a pcap or pcapng stream."""
    try:
        magic = read_exact(f, 4)
    except EOFError:
        return
    try:
        if magic == b"\x0a\x0d\x0d\x0a":
            yield from _read_pcapng(f)
            return
        for end in "<>":
            num = struct.unpack(end + "I", magic)[0]
            if num in (0xA1B2C3D4, 0xA1B23C4D):
                scale = 1e6 if num == 0xA1B2C3D4 else 1e9
                link = struct.unpack(end + "I", read_exact(f, 20)[16:])[0] & 0xFFFF
                while True:
                    sec, frac, caplen, _ = struct.unpack(end + "IIII", read_exact(f, 16))
                    yield sec + frac / scale, link, read_exact(f, caplen)
        raise ValueError("input is not a pcap or pcapng capture")
    except EOFError:
        return


def _read_pcapng(f):
    end, ifaces, first = "<", [], True
    while True:
        raw = b"\x0a\x0d\x0d\x0a" if first else read_exact(f, 4)
        first = False
        rawlen = read_exact(f, 4)
        if raw == b"\x0a\x0d\x0d\x0a":
            bom = read_exact(f, 4)
            end = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            read_exact(f, struct.unpack(end + "I", rawlen)[0] - 12)
            ifaces = []
            continue
        btype, blen = struct.unpack(end + "I", raw)[0], struct.unpack(end + "I", rawlen)[0]
        if blen < 12:
            raise ValueError("corrupt pcapng block")
        body = read_exact(f, blen - 8)[:-4]
        if btype == 1:
            res, pos = 1e6, 8
            while pos + 4 <= len(body):
                code, olen = struct.unpack_from(end + "HH", body, pos)
                if code == 0:
                    break
                if code == 9 and olen:
                    v = body[pos + 4]
                    res = 2.0 ** (v & 0x7F) if v & 0x80 else 10.0 ** v
                pos += 4 + (olen + 3) // 4 * 4
            ifaces.append((struct.unpack_from(end + "H", body)[0], res))
        elif btype == 6:
            idx, hi, lo, caplen, _ = struct.unpack_from(end + "IIIII", body)
            if idx < len(ifaces):
                link, res = ifaces[idx]
                yield ((hi << 32) | lo) / res, link, body[20:20 + caplen]


# ------------------------------------------------------------------- link layer

def ip_payload(link, d):
    """Strip the link-layer header; return the IP packet or None."""
    if link in (149, 258):                      # Apple PKTAP ("-i any" on macOS)
        hlen, _, inner = struct.unpack_from("<III", d)
        return ip_payload(inner, d[hlen:]) if inner not in (149, 258) else None
    if link == 1:
        off, etype = 14, struct.unpack_from("!H", d, 12)[0]
    elif link == 113:
        off, etype = 16, struct.unpack_from("!H", d, 14)[0]
    elif link == 276:
        off, etype = 20, struct.unpack_from("!H", d, 0)[0]
    elif link in (0, 108):
        return d[4:]
    elif link in (12, 14, 101, 228, 229):
        return d
    else:
        return None
    while etype in (0x8100, 0x88A8, 0x9100):
        etype = struct.unpack_from("!H", d, off + 2)[0]
        off += 4
    return d[off:] if etype in (0x0800, 0x86DD) else None


# -------------------------------------------------------------------------- SIP

START = re.compile(rb"(?:SIP/2\.0 \d{3}[^\r\n]*|[A-Z]{3,20} \S{1,1000} SIP/2\.0)\r?\n")
COMPACT = {"i": "call-id", "f": "from", "t": "to", "c": "content-type", "l": "content-length",
           "v": "via", "m": "contact", "s": "subject"}


def parse_headers(text):
    headers = {}
    for line in re.sub(r"\r?\n[ \t]+", " ", text).splitlines():
        name, sep, value = line.partition(":")
        if sep:
            name = name.strip().lower()
            headers.setdefault(COMPACT.get(name, name), value.strip())
    return headers


def split_message(data):
    m = re.search(rb"\r?\n\r?\n", data)
    return (data[:m.start()], data[m.end():]) if m else (data, b"")


def body_parts(ctype, body):
    """Yield (content type, bytes) for a body, unpacking multipart."""
    m = re.match(r'multipart/.*boundary="?([^";]+)', ctype, re.I)
    if not m:
        yield ctype.split(";")[0].strip().lower(), body
        return
    for part in body.split(b"--" + m.group(1).encode())[1:]:
        if part.startswith(b"--"):
            break
        head, content = split_message(part.lstrip(b"\r\n"))
        ct = parse_headers(head.decode("utf-8", "replace")).get("content-type", "")
        yield ct.split(";")[0].strip().lower(), content


def info_dtmf(ctype, body):
    """Return (digit, duration_ms) from a SIP INFO body, or (None, None)."""
    text = body.decode("utf-8", "replace").strip()
    digit = dur = None
    if ctype == "application/dtmf-relay" or re.match(r"signal\s*=", text, re.I):
        m = re.search(r"^\s*signal\s*=\s*(\S+)", text, re.I | re.M)
        digit = m.group(1) if m else None
        m = re.search(r"^\s*duration\s*=\s*(\d+)", text, re.I | re.M)
        dur = int(m.group(1)) if m else None
    elif ctype == "application/dtmf":
        digit = text[:32] or None
    if digit and re.fullmatch(r"1[0-6]", digit) and ctype != "application/dtmf":
        digit = event_name(int(digit))          # some devices send event codes: 10 = *, 11 = #
    elif digit and len(digit) == 1:
        digit = digit.upper()
    return digit, dur


def short_addr(value):
    m = re.search(r"<([^>]+)>", value)
    uri = m.group(1) if m else value.split(";")[0]
    return re.sub(r"^sips?:", "", uri.split(";")[0])


# --------------------------------------------------------------------- analyzer

class Analyzer:
    def __init__(self, publish, sip_ports):
        self.publish = publish
        self.sip_ports = sip_ports
        self.lock = threading.RLock()
        self.next_id = 1
        self.packets = 0
        self.media = collections.OrderedDict()      # (ip, port) -> SDP info
        self.active = {}                            # RTP event key -> event
        self.infos = collections.OrderedDict()      # INFO transaction -> event
        self.calls = collections.OrderedDict()      # call-id -> (from, to)
        self.frags = collections.OrderedDict()
        self.flows = collections.OrderedDict()
        self.last_ts = None
        self.last_mono = 0
        self.last_sweep = 0

    @staticmethod
    def _bound(d, limit):
        while len(d) > limit:
            d.popitem(last=False)

    def new_event(self, **kw):
        ev = dict(id=self.next_id, **kw)
        self.next_id += 1
        return ev

    # ---- time

    def sweep(self, now=None, flush=False):
        """Close telephone events whose end packet never came."""
        with self.lock:
            if now is None:
                if self.last_ts is None:
                    return
                now = self.last_ts + time.monotonic() - self.last_mono
            for key, st in list(self.active.items()):
                idle = now - st["seen"]
                if st["ev"]["state"] == "active" and (flush or idle > END_TIMEOUT):
                    st["ev"]["state"] = "no end"
                    self.publish(st["ev"])
                if flush or idle > 5:
                    del self.active[key]

    # ---- packets

    def packet(self, ts, link, frame):
        with self.lock:
            self.packets += 1
            self.last_ts, self.last_mono = ts, time.monotonic()
            if abs(ts - self.last_sweep) > 0.5:
                self.last_sweep = ts
                self.sweep(ts)
            try:
                ip = ip_payload(link, frame)
                if ip:
                    self._ip(ts, ip)
            except (struct.error, IndexError, ValueError):
                pass                                # truncated or malformed packet

    def _ip(self, ts, d):
        version = d[0] >> 4
        if version == 4:
            hlen, total = (d[0] & 15) * 4, struct.unpack_from("!H", d, 2)[0]
            ident, frag = struct.unpack_from("!HH", d, 4)
            proto, src, dst = d[9], d[12:16], d[16:20]
            data = d[hlen:total or None]            # total is 0 with segmentation offload
            offset, more = (frag & 0x1FFF) * 8, bool(frag & 0x2000)
        elif version == 6:
            plen, proto = struct.unpack_from("!HB", d, 4)
            src, dst = d[8:24], d[24:40]
            data = d[40:40 + plen] if plen else d[40:]
            offset = more = ident = 0
            while proto in (0, 43, 44, 60):
                nxt = data[0]
                if proto == 44:
                    frag, ident = struct.unpack_from("!HI", data, 2)
                    offset, more = frag & 0xFFF8, bool(frag & 1)
                    proto, data = nxt, data[8:]
                    break
                proto, data = nxt, data[(data[1] + 1) * 8:]
        else:
            return
        if offset or more:
            data = self._defrag((src, dst, ident, proto), offset, more, data)
            if data is None:
                return
        if proto == 17:
            sport, dport, ulen = struct.unpack_from("!HHH", data)
            self._udp(ts, src, sport, dst, dport, data[8:ulen] if ulen >= 8 else data[8:])
        elif proto == 6:
            self._tcp(ts, src, dst, data)

    def _defrag(self, key, offset, more, data):
        parts, total = self.frags.pop(key, ({}, None))
        parts[offset] = data
        if not more:
            total = offset + len(data)
        if total is not None:
            out = b""
            while len(out) < total and len(out) in parts and parts[len(out)]:
                out += parts[len(out)]
            if len(out) >= total:
                return out
        if len(parts) <= 64:
            self.frags[key] = (parts, total)
            self._bound(self.frags, 256)
        return None

    def _udp(self, ts, src, sport, dst, dport, p):
        if len(p) < 12:
            return
        if p[0] >> 6 == 2:
            self._rtp(ts, src, sport, dst, dport, p)
        elif START.match(p):
            self._sip(ts, "UDP", src, sport, dst, dport, p)

    def _tcp(self, ts, src, dst, seg):
        sport, dport, seq = struct.unpack_from("!HHI", seg)
        flags, data = seg[13], seg[(seg[12] >> 4) * 4:]
        key = (src, sport, dst, dport)
        flow = self.flows.get(key)
        if flags & 2:                               # SYN
            seq = (seq + 1) & 0xFFFFFFFF
            flow = None
        if flow is None:
            if not (sport in self.sip_ports or dport in self.sip_ports or START.match(data)):
                return
            flow = self.flows[key] = {"next": seq, "buf": b"", "later": {}}
            self._bound(self.flows, 1000)
        if data:
            flow["later"][seq] = data
        while flow["later"]:
            # signed distance from the expected sequence number, safe across wraparound
            dist = {s: ((s - flow["next"] + 0x80000000) & 0xFFFFFFFF) - 0x80000000 for s in flow["later"]}
            s = min(dist, key=dist.get)
            if dist[s] > 0:
                if len(flow["later"]) < 32:
                    break
                flow["buf"], flow["next"] = b"", s  # segment lost by the capture: resync
                continue
            chunk = flow["later"].pop(s)[-dist[s] if dist[s] else 0:]
            flow["buf"] += chunk
            flow["next"] = (flow["next"] + len(chunk)) & 0xFFFFFFFF
        self._tcp_messages(ts, key, flow)
        if flags & 5:                               # FIN or RST
            self.flows.pop(key, None)

    def _tcp_messages(self, ts, key, flow):
        while flow["buf"]:
            m = START.search(flow["buf"])
            if not m:
                flow["buf"] = flow["buf"][-4096:]
                return
            buf = flow["buf"] = flow["buf"][m.start():]
            end = re.search(rb"\r?\n\r?\n", buf)
            if not end:
                if len(buf) > 262144:
                    flow["buf"] = b""
                return
            cl = parse_headers(buf[:end.start()].decode("utf-8", "replace")).get("content-length", "0")
            size = end.end() + (int(cl) if cl.isdigit() else 0)
            if len(buf) < size:
                if size > 262144:
                    flow["buf"] = b""
                return
            flow["buf"] = buf[size:]
            src, sport, dst, dport = key
            self._sip(ts, "TCP", src, sport, dst, dport, buf[:size])

    # ---- SIP

    def _sip(self, ts, transport, src, sport, dst, dport, data):
        head, body = split_message(data)
        lines = head.decode("utf-8", "replace").split("\n", 1)
        start, headers = lines[0].strip(), parse_headers(lines[1] if len(lines) > 1 else "")
        call_id, cseq = headers.get("call-id", ""), headers.get("cseq", "")
        frm, to = short_addr(headers.get("from", "")), short_addr(headers.get("to", ""))
        parts = list(body_parts(headers.get("content-type", ""), body)) if body else []
        if call_id not in self.calls:
            self.calls[call_id] = (frm, to)
            self._bound(self.calls, 5000)
        for ctype, content in parts:
            if ctype == "application/sdp" or content.startswith(b"v=0"):
                self._sdp(content.decode("utf-8", "replace"), call_id)

        a, b = endpoint(src, sport), endpoint(dst, dport)
        is_response = start.startswith("SIP/2.0")
        branch = re.search(r"branch=([^;,\s]+)", headers.get("via", ""))
        txn = (call_id, cseq, branch.group(1) if branch else "")
        if is_response and cseq.upper().endswith("INFO"):
            ev = self.infos.get((b, a) + txn)
            if ev:
                ev["response"] = start[8:]
                self.publish(ev)
                return
        if not is_response and start.startswith("INFO "):
            ev = self.infos.get((a, b) + txn)
            if ev:
                ev["packets"] += 1                  # retransmission
                self.publish(ev)
                return
            digit = dur = None
            for ctype, content in parts:
                digit, dur = info_dtmf(ctype, content)
                if digit:
                    break
            ev = self.new_event(kind="info", ts=ts, src=a, dst=b, digit=digit, duration=dur, state="done",
                                packets=1, call_id=call_id, sip_from=frm, sip_to=to, transport=transport,
                                summary=headers.get("content-type", "no body"), response=None,
                                raw=data[:16384].decode("utf-8", "replace"))
            self.infos[(a, b) + txn] = ev
            self._bound(self.infos, 2000)
            self.publish(ev)
            return
        self.publish(self.new_event(
            kind="sip", ts=ts, src=a, dst=b, digit=None, duration=None, state="done", packets=1,
            call_id=call_id, sip_from=frm, sip_to=to, transport=transport, response=None,
            summary=start + (" (%s)" % cseq if is_response else ""),
            raw=data[:16384].decode("utf-8", "replace")))

    def _sdp(self, sdp, call_id):
        session_ip, medias, cur = None, [], None
        for line in sdp.splitlines():
            line = line.strip()
            if line.startswith("c="):
                ip = line.split()[-1].split("/")[0]
                if cur:
                    cur["ip"] = ip
                else:
                    session_ip = ip
            elif line.startswith("m="):
                f = line[2:].split()
                cur = None
                if len(f) >= 4:
                    cur = {"port": int(f[1].split("/")[0]), "secure": "SAVP" in f[2], "ip": session_ip, "pts": {}}
                    medias.append(cur)
            elif cur:
                m = re.match(r"a=rtpmap:(\d+)\s+([^/\s]+)/(\d+)", line)
                if m:
                    cur["pts"][int(m.group(1))] = (m.group(2).lower(), int(m.group(3)))
        for m in medias:
            if m["port"] and m["ip"]:
                try:
                    key = (ipaddress.ip_address(m["ip"]).packed, m["port"])
                except ValueError:
                    continue                        # hostname in c= line
                self.media.pop(key, None)
                self.media[key] = {"pts": m["pts"], "secure": m["secure"], "call_id": call_id}
        self._bound(self.media, 5000)

    # ---- RTP telephone-event

    def _rtp(self, ts, src, sport, dst, dport, p):
        pt = p[1] & 0x7F
        if pt < 96:                                 # telephone-event always has a dynamic type
            return
        far, near = self.media.get((dst, dport)), self.media.get((src, sport))
        codec = (far and far["pts"].get(pt)) or (near and near["pts"].get(pt))
        if codec and codec[0] != "telephone-event":
            return
        off = 12 + (p[0] & 15) * 4
        if p[0] & 0x10:
            off += 4 + struct.unpack_from("!H", p, off + 2)[0] * 4
        payload = p[off:]
        if p[0] & 0x20 and payload:
            payload = payload[:-payload[-1]]
        secure = bool(codec and ((far and far["secure"]) or (near and near["secure"])))
        if len(payload) < 4 or (not codec and len(payload) != 4):
            return
        code, flags, dur = struct.unpack_from("!BBH", payload)
        if not codec and (code > 16 or flags & 0x40):
            return                                  # no SDP seen: accept only what clearly looks like DTMF
        seq, rtp_ts, ssrc = struct.unpack_from("!HII", p, 2)
        key = (src, sport, dst, dport, ssrc, rtp_ts)
        st = self.active.get(key)
        rate = codec[1] if codec else 8000
        if st is None:
            call_id = (far or near or {}).get("call_id", "")
            frm, to = self.calls.get(call_id, ("", ""))
            ev = self.new_event(kind="rtp", ts=ts, src=endpoint(src, sport), dst=endpoint(dst, dport),
                                digit=None if secure else event_name(code), duration=0, state="active", packets=0,
                                call_id=call_id, sip_from=frm, sip_to=to, transport="UDP", response=None,
                                summary="", raw="")
            st = self.active[key] = {"ev": ev, "log": []}
        ev = st["ev"]
        st["seen"] = ts
        ev["packets"] += 1
        if secure:
            ev["state"] = "encrypted"
            ev["duration"] = None
            ev["summary"] = "PT %d, SRTP: digit is encrypted" % pt
        else:
            end = bool(flags & 0x80)
            ev["duration"] = max(ev["duration"], round(dur * 1000 / (rate or 8000)))
            if end:
                ev["state"] = "done"
            ev["summary"] = "PT %d, volume -%d dBm0, %s" % (
                pt, flags & 0x3F, "from SDP" if codec else "guessed (no SDP seen)")
            if len(st["log"]) < 200:
                st["log"].append("%.3f  seq=%d  ts=%d  M=%d  event=%d  E=%d  volume=%d  duration=%d" % (
                    ts - ev["ts"], seq, rtp_ts, p[1] >> 7, code, end, flags & 0x3F, dur))
        ev["raw"] = "SSRC 0x%08x\n%s" % (ssrc, "\n".join(st["log"]))
        self.publish(ev)


def endpoint(ip, port):
    addr = ipaddress.ip_address(ip)
    return ("[%s]:%d" if addr.version == 6 else "%s:%d") % (addr, port)


# --------------------------------------------------------------- hub and output

class Hub:
    """Keeps recent events and passes updates to browsers and the terminal."""

    def __init__(self, show_all):
        self.lock = threading.Lock()
        self.events = collections.OrderedDict()
        self.clients = set()
        self.printed = collections.deque(maxlen=KEEP_EVENTS)
        self.show_all = show_all
        self.source = ""
        self.mode = ""
        self.running = True

    def publish(self, ev):
        msg = json.dumps({"type": "event", "event": ev})
        with self.lock:
            self.events[ev["id"]] = dict(ev)
            while len(self.events) > KEEP_EVENTS:
                self.events.popitem(last=False)
            self._send(msg)
            if ev["state"] == "active" or ev["id"] in self.printed:
                return
            if ev["kind"] == "sip" and not self.show_all:
                return
            self.printed.append(ev["id"])
        ms = int(ev["ts"] * 1000) % 1000
        line = "%s.%03d  %-8s  %-6s %6s  %s -> %s  %s" % (
            time.strftime("%H:%M:%S", time.localtime(ev["ts"])), ms,
            {"rtp": "RFC2833", "info": "SIP INFO", "sip": "SIP"}[ev["kind"]], ev["digit"] or "-",
            "%dms" % ev["duration"] if ev["duration"] is not None else "", ev["src"], ev["dst"], ev["summary"])
        # network data is untrusted: keep control characters away from the terminal
        print("".join(c if c.isprintable() else "?" for c in line), flush=True)

    def _send(self, msg):
        for q in list(self.clients):
            try:
                q.put_nowait(msg)
            except queue.Full:
                self.clients.discard(q)
                q.dead = True

    def subscribe(self):
        q = queue.Queue(maxsize=5000)
        q.dead = False
        with self.lock:
            self.clients.add(q)
            return q, json.dumps({"type": "snapshot", "events": list(self.events.values())})

    def unsubscribe(self, q):
        with self.lock:
            self.clients.discard(q)


def make_handler(hub, analyzer, session):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            host = self.headers.get("Host", "").rsplit(":", 1)[0]
            if host not in ("127.0.0.1", "localhost"):      # blocks DNS rebinding
                return self.send_error(403)
            files = {"/": ("index.html", "text/html; charset=utf-8"), "/logo.svg": ("assets/logo.svg", "image/svg+xml")}
            if self.path in files:
                name, ctype = files[self.path]
                with open(os.path.join(HERE, name), "rb") as f:
                    page = f.read()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(page)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(page)
            elif self.path == "/events":
                self.stream()
            else:
                self.send_error(404)

        def stream(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            q, snapshot = hub.subscribe()
            try:
                self.send(snapshot)
                next_status = 0
                while not q.dead:
                    if time.monotonic() >= next_status:
                        next_status = time.monotonic() + 1
                        self.send(json.dumps({"type": "status", "session": session, "source": hub.source, "mode": hub.mode,
                                              "running": hub.running, "packets": analyzer.packets}))
                    try:
                        self.send(q.get(timeout=1))
                    except queue.Empty:
                        pass
            except OSError:
                pass
            finally:
                hub.unsubscribe(q)

        def send(self, msg):
            self.wfile.write(b"data: " + msg.encode() + b"\n\n")
            self.wfile.flush()

    return Handler


# ------------------------------------------------------------------------- main

def default_interface():
    try:
        if sys.platform == "darwin":
            out = subprocess.run(["route", "-n", "get", "default"], stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL).stdout.decode()
            m = re.search(r"interface: (\S+)", out)
        else:
            out = subprocess.run(["ip", "route", "show", "default"], stdout=subprocess.PIPE).stdout.decode()
            m = re.search(r"dev (\S+)", out)
        return m.group(1) if m else None
    except OSError:
        return None


def promisc_mode(ifaces, wanted):
    """Describe the mode, checking what macOS reports: a driver may refuse promiscuous mode."""
    if not wanted:
        return "promiscuous mode off"
    if sys.platform != "darwin":
        return "promiscuous mode requested"         # Linux does not list capture tools in the interface flags
    refused = []
    for iface in ifaces:
        out = subprocess.run(["ifconfig", iface], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.decode()
        if not re.search(r"flags=\w+<[^>]*\bPROMISC\b", out):
            refused.append(iface)
    return "promiscuous mode not active on " + ", ".join(refused) if refused else "promiscuous mode on"


def capture_filter(iface, ports):
    tcp = " or ".join("tcp port %d" % p for p in ports)
    base = "udp or (ip[6:2] & 0x1fff != 0) or ip6 proto 44 or " + tcp
    # "vlan" is rejected on interfaces without an Ethernet header
    if not re.match(r"any|lo|utun|tun|ppp|ipsec|gif|wg", iface):
        base += " or (vlan and (udp or %s))" % tcp
    return base


def main():
    ap = argparse.ArgumentParser(description="Show SIP INFO and RFC 2833/4733 DTMF events seen on the network.")
    ap.add_argument("-i", "--interface", action="append", help="interface to listen on (repeatable; default: the "
                    "one with the default route)")
    ap.add_argument("-p", "--no-promiscuous", action="store_true",
                    help="do not use promiscuous mode (it is on by default)")
    ap.add_argument("-L", "--list", action="store_true", help="list interfaces and exit")
    ap.add_argument("-r", "--read", metavar="FILE", help="read a pcap/pcapng file instead ('-' for stdin)")
    ap.add_argument("--sip-port", type=int, action="append", metavar="PORT",
                    help="TCP port carrying SIP (repeatable; default 5060). SIP over UDP is found on any port")
    ap.add_argument("--port", type=int, default=8533, help="web page port (default 8533)")
    ap.add_argument("--no-web", action="store_true", help="terminal output only")
    ap.add_argument("--no-open", action="store_true", help="do not open the browser")
    ap.add_argument("--all-sip", action="store_true", help="also print other SIP messages in the terminal")
    args = ap.parse_args()

    if args.list:
        return subprocess.call(["tcpdump", "-D"])

    ports = args.sip_port or [5060]
    hub = Hub(args.all_sip)
    analyzer = Analyzer(hub.publish, set(ports))
    streams = []
    if args.read:
        streams.append(sys.stdin.buffer if args.read == "-" else open(args.read, "rb"))
        hub.source = "stdin" if args.read == "-" else os.path.basename(args.read)

    server = None
    if not args.no_web:
        try:
            server = ThreadingHTTPServer(("127.0.0.1", args.port),
                                         make_handler(hub, analyzer, "%d-%d" % (os.getpid(), time.time())))
        except OSError as e:
            sys.exit("Cannot use port %d (%s). Try --port with another number." % (args.port, e.strerror))
        server.daemon_threads = True

    if not args.read:
        ifaces = args.interface or [default_interface()]
        if ifaces == [None]:
            sys.exit("No default interface found. Pick one with -i (see -L).")
        sudo = []
        if os.geteuid() != 0:
            print("Capturing packets needs administrator rights; only tcpdump runs with them.")
            if subprocess.call(["sudo", "-v"]) != 0:
                sys.exit("Could not get administrator rights.")
            sudo = ["sudo"]
        for iface in ifaces:
            cmd = sudo + ["tcpdump", "-i", iface, "-n", "-U", "-s", "0", "-B", "4096", "-w", "-"]
            cmd += (["-p"] if args.no_promiscuous else []) + [capture_filter(iface, ports)]
            streams.append(subprocess.Popen(cmd, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL).stdout)
        hub.source = ", ".join(ifaces)

    def pump(stream):
        try:
            for ts, link, frame in read_packets(stream):
                analyzer.packet(ts, link, frame)
        except (ValueError, struct.error) as e:
            print("Capture error: %s" % e, file=sys.stderr)

    threads = [threading.Thread(target=pump, args=(s,), daemon=True) for s in streams]
    for t in threads:
        t.start()
    if server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = "http://127.0.0.1:%d/" % args.port
        print("Listening on %s. Web page: %s  (Ctrl-C to stop)" % (hub.source, url))
        if not args.no_open:
            webbrowser.open(url)
    try:
        next_check = time.monotonic() + 1           # give tcpdump time to open the interface
        while any(t.is_alive() for t in threads):
            time.sleep(0.25)
            if not args.read and time.monotonic() >= next_check:
                next_check = time.monotonic() + 5
                mode = promisc_mode(ifaces, not args.no_promiscuous)
                if mode != hub.mode:
                    hub.mode = mode
                    print("Capture: " + mode, flush=True)
            if not args.read or args.read == "-":
                analyzer.sweep()
        analyzer.sweep(flush=True)
        hub.running = False
        hub.mode = ""
        print("Capture ended after %d packets." % analyzer.packets, flush=True)
        while server:
            time.sleep(1)
    except KeyboardInterrupt:
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
