import socket
import struct
import unittest

from packet_parser import parse
from rules import RuleSet


def ipv4(proto, body, dst="8.8.8.8"):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0, 64, proto, 0,
                       socket.inet_aton("192.168.1.5"), socket.inet_aton(dst))
    return head + body


TCP = struct.pack("!HHIIBBHHH", 50000, 80, 0, 0, 0x50, 0x02, 1024, 0, 0)
UDP = struct.pack("!HHHH", 50000, 53, 8, 0)
ICMP = struct.pack("!BBHI", 8, 0, 0, 0)


class Tests(unittest.TestCase):
    rules = RuleSet.load("rules.json")

    def test_parse(self):
        tcp = parse(ipv4(6, TCP))
        self.assertEqual((tcp.protocol, tcp.dst_port, tcp.flags), ("tcp", 80, "SYN"))
        self.assertEqual(parse(ipv4(17, UDP)).dst_port, 53)
        self.assertEqual(parse(ipv4(1, ICMP)).icmp_type, 8)

    def test_ipv6(self):
        head = struct.pack("!IHBB", 6 << 28, len(UDP), 17, 64) + bytes(15) + b"\1" + bytes(15) + b"\2"
        self.assertEqual(parse(head + UDP).dst_port, 53)

    def test_broken(self):
        for data in (b"", b"\x45\0", ipv4(6, b"\0\1")):
            with self.assertRaises(ValueError):
                parse(data)

    def test_decisions(self):
        def act(data, direction="out"):
            return self.rules.decide(parse(data), direction)[0]
        self.assertEqual(act(ipv4(1, ICMP)), "deny")
        self.assertEqual(act(ipv4(1, ICMP, "1.1.1.1")), "allow")
        self.assertEqual(act(ipv4(6, TCP)), "deny")
        self.assertEqual(act(ipv4(6, TCP, "34.223.124.45")), "allow")  # приоритет
        self.assertEqual(act(ipv4(17, UDP)), "allow")

    def test_typo_rejected(self):
        with self.assertRaises(ValueError):
            RuleSet({"rules": [{"action": "deny", "dst_prot": 80}]})


if __name__ == "__main__":
    unittest.main()
