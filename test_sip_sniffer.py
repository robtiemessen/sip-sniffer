"""Tests with synthetic packets. `python3 test_sip_sniffer.py --sample FILE` writes the demo capture."""
import io
import socket
import struct
import sys
import unittest

import sip_sniffer as sniffer

A, B = "192.0.2.10", "192.0.2.20"
T0 = 1767225600.0


def ip4(src, dst, proto, data, ident=1, frag=0):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(data), ident, frag, 64, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst)) + data


def udp(sport, dport, data):
    return struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data


def tcp(sport, dport, seq, data, flags=0x18):
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 0x50, flags, 1000, 0, 0) + data


def eth(ip, vlan=False):
    return b"\0" * 12 + (b"\x81\x00\x00\x05" if vlan else b"") + b"\x08\x00" + ip


def rtp(event, dur, end=False, seq=1, ts=1000, pt=101, marker=False):
    return struct.pack("!BBHII", 0x80, pt | marker << 7, seq, ts, 0xCAFE) + struct.pack(
        "!BBH", event, (0x80 if end else 0) | 10, dur)


def sip(start, body="", ctype="", cseq="1 INFO", call="call1", branch="z9hG4bK1"):
    head = [start, "Via: SIP/2.0/UDP %s;branch=%s" % (A, branch), 'From: "Alice" <sip:1001@pbx.example>;tag=1',
            "To: <sip:1002@pbx.example>", "Call-ID: " + call, "CSeq: " + cseq]
    if ctype:
        head.append("Content-Type: " + ctype)
    return ("\r\n".join(head + ["Content-Length: %d" % len(body)]) + "\r\n\r\n" + body).encode()


def sdp(ip, port, pt=101, proto="RTP/AVP"):
    return ("v=0\r\no=- 1 1 IN IP4 {0}\r\ns=-\r\nc=IN IP4 {0}\r\nt=0 0\r\nm=audio {1} {3} 0 {2}\r\n"
            "a=rtpmap:0 PCMU/8000\r\na=rtpmap:{2} telephone-event/8000\r\n").format(ip, port, pt, proto)


def digit_packets(t, event, ts, seq=1, pt=101, ms=100):
    n = ms // 20
    out = [(t + i * .02, rtp(event, 160 * (i + 1), seq=seq + i, ts=ts, pt=pt, marker=i == 0)) for i in range(n)]
    return out + [(t + n * .02 + i * .001, rtp(event, 160 * n, True, seq + n + i, ts, pt)) for i in range(3)]


def sample():
    pk = []
    def add(t, a, b, sp, dp, data):
        src, dst = (A, B) if a == "A" else (B, A)
        pk.append((T0 + t, eth(ip4(src, dst, 17, udp(sp, dp, data)))))
    add(0, "A", "B", 5060, 5060, sip("INVITE sip:1002@pbx.example SIP/2.0", sdp(A, 4000), "application/sdp", "1 INVITE"))
    add(.2, "B", "A", 5060, 5060, sip("SIP/2.0 200 OK", sdp(B, 5000), "application/sdp", "1 INVITE"))
    for i, ev in enumerate((1, 2, 3, 11)):
        for t, p in digit_packets(1 + i * .3, ev, 8000 + i * 2400, 1 + i * 20):
            add(t, "A", "B", 4000, 5000, p)
    for i, d in enumerate("42*"):
        cs = "%d INFO" % (10 + i)
        add(3 + i * .4, "A", "B", 5060, 5060, sip("INFO sip:1002@pbx.example SIP/2.0", "Signal=%s\r\nDuration=160\r\n" % d,
                                                "application/dtmf-relay", cs, branch="z9hG4bKi%d" % i))
        add(3.02 + i * .4, "B", "A", 5060, 5060, sip("SIP/2.0 200 OK", cseq=cs, branch="z9hG4bKi%d" % i))
    add(5, "A", "B", 5060, 5060, sip("BYE sip:1002@pbx.example SIP/2.0", cseq="20 BYE"))
    return pk


def pcap(packets):
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(
        struct.pack("<IIII", int(t), int(round(t % 1 * 1e6)), len(f), len(f)) + f for t, f in packets)


class Tests(unittest.TestCase):
    def setUp(self):
        self.events = {}
        self.an = sniffer.Analyzer(lambda e: self.events.__setitem__(e["id"], dict(e)), {5060})

    def udp(self, data, t=T0, sport=4000, dport=5000, src=A, dst=B):
        self.an.packet(t, 1, eth(ip4(src, dst, 17, udp(sport, dport, data))))

    def of(self, kind):
        return [e for e in self.events.values() if e["kind"] == kind]

    def test_sample_through_pcap(self):
        for p in sniffer.read_packets(io.BytesIO(pcap(sample()))):
            self.an.packet(*p)
        self.assertEqual("".join(e["digit"] for e in self.of("rtp")), "123#")
        for e in self.of("rtp"):
            self.assertEqual((e["duration"], e["packets"], e["state"], e["call_id"]), (100, 8, "done", "call1"))
        self.assertEqual("".join(e["digit"] for e in self.of("info")), "42*")
        self.assertTrue(all(e["response"] == "200 OK" and e["duration"] == 160 for e in self.of("info")))
        self.assertEqual(len(self.of("sip")), 3)

    def test_pcapng(self):
        frame = sample()[0][1]
        def block(t, b):
            b += b"\0" * (-len(b) % 4)
            return struct.pack("<II", t, len(b) + 12) + b + struct.pack("<I", len(b) + 12)
        us = int(T0 * 1e6)
        data = (block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", 1, 0, 0)) +
                block(6, struct.pack("<IIIII", 0, us >> 32, us & 0xFFFFFFFF, len(frame), len(frame)) + frame))
        self.assertEqual(list(sniffer.read_packets(io.BytesIO(data))), [(T0, 1, frame)])

    def test_guess_without_sdp(self):
        self.udp(rtp(5, 160))
        self.assertEqual(self.of("rtp")[0]["digit"], "5")
        self.assertIn("guessed", self.of("rtp")[0]["summary"])

    def test_not_telephone_event(self):
        self.udp(rtp(200, 160))                     # impossible code without SDP
        self.udp(rtp(5, 160) + b"x" * 40)           # audio-sized payload
        self.udp(rtp(5, 160, pt=0))                 # PCMU
        self.assertEqual(self.of("rtp"), [])

    def test_sdp_other_codec_and_custom_pt(self):
        body = sdp(B, 5000, 96).replace("telephone-event", "opus") + "a=rtpmap:110 telephone-event/16000\r\n"
        self.udp(sip("INVITE sip:x SIP/2.0", body, "application/sdp", "1 INVITE"), sport=5060, dport=5060)
        self.udp(rtp(5, 160, pt=96))
        self.udp(rtp(7, 1600, True, pt=110))
        self.assertEqual([(e["digit"], e["duration"]) for e in self.of("rtp")], [("7", 100)])

    def test_missing_end(self):
        self.udp(rtp(9, 160))
        self.an.sweep(T0 + 2)
        self.assertEqual(self.of("rtp")[0]["state"], "no end")

    def test_srtp_digit_not_invented(self):
        self.udp(sip("INVITE sip:x SIP/2.0", sdp(B, 5000, proto="RTP/SAVP"), "application/sdp", "1 INVITE"),
                 sport=5060, dport=5060)
        self.udp(rtp(3, 160) + b"\1" * 10)
        self.assertEqual((self.of("rtp")[0]["digit"], self.of("rtp")[0]["state"]), (None, "encrypted"))

    def test_info_variants(self):
        cases = [("application/dtmf", "7", "7"), ("application/dtmf-relay", "Signal= 11\r\nDuration= 250", "#"),
                 ("application/media_control+xml", "<media_control/>", None),
                 ("multipart/mixed;boundary=zz", "--zz\r\nContent-Type: application/dtmf-relay\r\n\r\nSignal=a\r\n--zz--", "A")]
        for i, (ct, body, _) in enumerate(cases):
            self.udp(sip("INFO sip:x SIP/2.0", body, ct, "%d INFO" % i), sport=5060, dport=5099)
        self.assertEqual([e["digit"] for e in self.of("info")], [c[2] for c in cases])

    def test_info_retransmission(self):
        for _ in range(3):
            self.udp(sip("INFO sip:x SIP/2.0", "1", "application/dtmf"))
        self.assertEqual([e["packets"] for e in self.of("info")], [3])

    def test_fragments_and_vlan(self):
        d = udp(5060, 5060, sip("INFO sip:x SIP/2.0", "Signal=8\r\n" + "x" * 900, "application/dtmf-relay"))
        self.an.packet(T0, 1, eth(ip4(A, B, 17, d[800:], 7, 100), True))
        self.an.packet(T0, 1, eth(ip4(A, B, 17, d[:800], 7, 0x2000), True))
        self.assertEqual([e["digit"] for e in self.of("info")], ["8"])

    def test_ipv6(self):
        d = udp(4000, 5000, rtp(4, 160))
        ip = struct.pack("!IHBB", 6 << 28, len(d), 17, 64) + b"\0" * 15 + b"\1" + b"\0" * 15 + b"\2" + d
        self.an.packet(T0, 101, ip)
        self.assertEqual((self.of("rtp")[0]["digit"], self.of("rtp")[0]["src"]), ("4", "[::1]:4000"))

    def test_tcp_reordered_wrapping_stream(self):
        data = b"".join(sip("INFO sip:x SIP/2.0", d, "application/dtmf", "%s INFO" % d) for d in "12")
        seq = 0xFFFFFFF0
        parts = [(i, data[i:i + 100]) for i in range(0, len(data), 100)]
        parts[1], parts[2] = parts[2], parts[1]
        self.an.packet(T0, 1, eth(ip4(A, B, 6, tcp(40000, 5060, seq - 1, b"", 2))))
        for off, chunk in parts + parts[:1]:
            self.an.packet(T0, 1, eth(ip4(A, B, 6, tcp(40000, 5060, (seq + off) & 0xFFFFFFFF, chunk))))
        self.assertEqual([e["digit"] for e in self.of("info")], ["1", "2"])

    def test_garbage_does_not_crash(self):
        import random
        rnd = random.Random(1)
        base = [f for _, f in sample()]
        for _ in range(20000):
            f = bytearray(rnd.choice(base))
            for _ in range(rnd.randint(1, 8)):
                f[rnd.randrange(len(f))] = rnd.randrange(256)
            self.an.packet(T0, 1, bytes(f[:rnd.randint(0, len(f))]))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--sample"]:
        with open(sys.argv[2], "wb") as out:
            out.write(pcap(sample()))
    else:
        unittest.main()
