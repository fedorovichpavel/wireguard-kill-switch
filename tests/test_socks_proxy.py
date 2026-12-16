import importlib.util
from pathlib import Path
import socket
import struct
import threading
import unittest
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[1] / "resources/socks-proxy.py"
SPEC = importlib.util.spec_from_file_location("socks_proxy", SOURCE)
proxy = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proxy)


def socket_exchange(request):
    client, server = socket.socketpair()
    with client, server:
        worker = threading.Thread(target=proxy.handle_client, args=(server,), daemon=True)
        worker.start()
        client.settimeout(2)
        client.sendall(request)
        client.shutdown(socket.SHUT_WR)
        with client.makefile("rb") as stream:
            response = stream.read()
        worker.join(timeout=2)
        return response


class ProxyTests(unittest.TestCase):
    def test_selects_only_ipv4_physical_interfaces(self):
        self.assertEqual(proxy.parse_ipv4_interfaces("""
IPv4 network interface information
  utun6 : flags
    en1 : flags
IPv6 network interface information
    en0 : flags
"""), ["en1"])

    def test_refuses_socks_authentication_method_it_does_not_support(self):
        self.assertEqual(socket_exchange(b"\x05\x01\x02"), b"\x05\xff")

    def test_refuses_udp_associate(self):
        request = b"\x05\x01\x00\x05\x03\x00"
        self.assertEqual(socket_exchange(request)[:4], b"\x05\x00\x05\x07")

    def test_refuses_reserved_field_without_attempting_a_connection(self):
        with patch.object(proxy, "connect_outbound") as connect:
            request = b"\x05\x01\x00\x05\x01\x01"
            self.assertEqual(socket_exchange(request)[:4], b"\x05\x00\x05\x01")
            connect.assert_not_called()

    def test_refuses_connect_when_no_physical_uplink(self):
        with patch.object(proxy, "physical_interface", return_value=None):
            request = bytes.fromhex("05 01 00  05 01 00 01  01 01 01 01  01 bb")
            self.assertEqual(socket_exchange(request)[:4], b"\x05\x00\x05\x04")

    def test_relays_after_successful_connect(self):
        outbound, responder = socket.socketpair()
        with outbound, responder, patch.object(proxy, "connect_outbound", return_value=outbound) as connect:
            responder.settimeout(2)
            responder.sendall(b"response")
            responder.shutdown(socket.SHUT_WR)
            request = bytes.fromhex("05 01 00  05 01 00 01  c0 00 02 01  01 bb")
            response = socket_exchange(request + b"request")
            self.assertEqual(response[:4], b"\x05\x00\x05\x00")
            self.assertEqual(response[12:], b"response")
            self.assertEqual(responder.recv(7), b"request")
            connect.assert_called_once_with("192.0.2.1", 443)

    def test_rejects_loopback_including_ipv4_mapped_ipv6(self):
        for value in ("127.0.0.2", "::1", "::ffff:127.0.0.1", "fe80::1%en0"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                proxy.outbound_address(value)

    def test_dns_rejects_other_questions_and_filters_unrelated_answers(self):
        question = proxy.encode_dns_name("test.example") + struct.pack("!HH", 1, 1)
        header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 2, 0, 0)
        record = struct.pack("!HHIH", 1, 1, 30, 4)
        good = b"\xc0\x0c" + record + b"\x01\x02\x03\x04"
        unrelated = proxy.encode_dns_name("other.example") + record + b"\x05\x06\x07\x08"
        reply = header + question + unrelated + good
        self.assertEqual(proxy.parse_dns(reply, 0x1234, "test.example", 1), ["1.2.3.4"])
        with self.assertRaises(ValueError):
            proxy.parse_dns(reply, 0x1234, "other.example", 1)


if __name__ == "__main__":
    unittest.main()
