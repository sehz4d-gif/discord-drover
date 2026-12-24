"""Relay tests: a socketpair stands in for the utun device, no root needed."""
import os, random, socket, struct, subprocess, sys, time, unittest

BINARY = os.path.abspath(sys.argv.pop(1))
APP = ("127.0.0.1", 55555)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def packet(payload, dst, src=APP, proto=17, off=0, ulen=None):
    udp = struct.pack("!4H", src[1], dst[1], 8 + len(payload) if ulen is None else ulen, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, off, 64, proto, 0,
                     socket.inet_aton(src[0]), socket.inet_aton(dst[0]))
    return struct.pack("!I", socket.AF_INET) + ip + udp


class Relay(unittest.TestCase):
    def setUp(self):
        self.tun, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.tun.settimeout(3)
        self.proc = subprocess.Popen([BINARY, "--fd", str(theirs.fileno())],
                                     pass_fds=[theirs.fileno()], stderr=subprocess.PIPE)
        theirs.close()
        self.server = self.listen()

    def tearDown(self):
        alive = self.proc.poll() is None
        self.proc.kill()
        err = self.proc.communicate()[1].decode()
        self.tun.close()
        self.server.close()
        self.assertTrue(alive, "relay died: " + err)
        self.assertEqual(err, "")

    def listen(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        s.settimeout(3)
        return s

    def test_two_packets_then_delay_then_traffic_in_order(self):
        dst = self.server.getsockname()
        sent = [b"first" * 10, b"second", b"third"]
        for p in sent:
            self.tun.send(packet(p, dst))
        self.assertEqual(self.server.recv(2048), b"\x00")
        t = time.monotonic()
        self.assertEqual(self.server.recv(2048), b"\x01")
        self.assertEqual(self.server.recv(2048), sent[0])
        self.assertGreater(time.monotonic() - t, 0.04)
        self.assertEqual([self.server.recv(2048) for _ in range(2)], sent[1:])
        self.tun.send(packet(b"later", dst))              # no second preamble
        self.assertEqual(self.server.recv(2048), b"later")

    def test_reply_is_a_valid_packet_from_the_server(self):
        dst = self.server.getsockname()
        self.tun.send(packet(b"hi", dst))
        for _ in range(3):
            _, relay = self.server.recvfrom(2048)
        self.assertIn(relay[1], range(41000, 42000))
        for body in (b"", b"odd", b"x" * 1400):
            self.server.sendto(body, relay)
            r = self.tun.recv(4096)
            self.assertEqual(r[:4], struct.pack("!I", socket.AF_INET))
            ip, udp = r[4:24], r[24:]
            self.assertEqual(checksum(ip), 0)
            self.assertEqual(checksum(ip[12:20] + struct.pack("!2H", 17, len(udp)) + udp), 0)
            self.assertEqual(struct.unpack("!2H", udp[:4]), (dst[1], APP[1]))
            self.assertEqual(udp[8:], body)

    def test_strangers_cannot_inject(self):
        self.tun.send(packet(b"hi", self.server.getsockname()))
        for _ in range(3):
            _, relay = self.server.recvfrom(2048)
        stranger = self.listen()
        stranger.sendto(b"evil", relay)
        stranger.close()
        self.tun.settimeout(0.3)
        with self.assertRaises(TimeoutError):
            self.tun.recv(2048)

    def test_malformed_packets_are_ignored(self):
        dst = self.server.getsockname()
        good = packet(b"x" * 40, dst)
        bad = [good[:n] for n in range(1, 40)]
        bad += [packet(b"x", dst, proto=6), packet(b"x", dst, off=0x2000), packet(b"x", dst, off=5)]
        bad += [packet(b"x", dst, ulen=n) for n in (0, 7, 10, 65535)]
        bad += [good[:4] + bytes([v]) + good[5:] for v in (0x65, 0x40, 0x44, 0x4F, 0x00)]
        for b in bad:
            self.tun.send(b)
        self.server.settimeout(0.3)
        with self.assertRaises(TimeoutError):
            self.server.recv(2048)

    def test_fuzz_and_many_flows(self):
        rnd = random.Random(1)
        dst = self.server.getsockname()
        for i in range(3000):
            b = bytearray(packet(rnd.randbytes(rnd.randrange(60)), dst, src=(APP[0], 1024 + i % 900)))
            for _ in range(rnd.randrange(3)):
                # header fields only, never the destination address: stay on loopback
                b[rnd.choice([*range(0, 20), *range(24, 32)])] = rnd.randrange(256)
            try:
                self.tun.send(b[:rnd.randrange(1, len(b) + 1)] if i % 5 == 0 else b)
            except OSError:                               # socketpair buffer full
                time.sleep(0.01)
        time.sleep(0.3)
        self.server.close()
        self.server = self.listen()
        self.tun.send(packet(b"still alive", self.server.getsockname()))
        self.assertEqual([self.server.recv(2048) for _ in range(3)], [b"\x00", b"\x01", b"still alive"])


unittest.main(verbosity=2)
