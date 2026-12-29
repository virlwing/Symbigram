"""Offline checks for the X6 Mac helper. Run python3 tools/test_call_proxy.py."""
import socket
import unittest
from unittest.mock import Mock, patch
import call_proxy as proxy


class CallProxyTest(unittest.TestCase):
    def exchange(self, request, expected, ok):
        client, server = socket.socketpair()
        with client, server:
            client.sendall(request)
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(proxy.handshake(server, b"secret"), ok)
            server.shutdown(socket.SHUT_WR)
            self.assertEqual(client.recv(128), expected)

    def test_auth_and_request(self):
        hello = bytes.fromhex("0501020102783606") + b"secret"
        ok = bytes.fromhex("05020100")
        self.exchange(hello + bytes.fromhex("05030001") + bytes(6), ok, True)
        self.exchange(hello + bytes.fromhex("05010001") + bytes(6),
                      ok + bytes.fromhex("05070001") + bytes(6), False)
        self.exchange(hello[:-1] + b"X", bytes.fromhex("05020101"), False)
        self.exchange(bytes.fromhex("050100"), bytes.fromhex("05ff"), False)

    def test_client_and_destination_limits(self):
        for address in ("0.0.0.0", "8.8.8.8", "224.0.0.1", "::1"):
            with self.assertRaises(ValueError):
                proxy.local_address(address)
        for address in ("0.0.0.0", "127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.1.1", "224.0.0.1"):
            wire = proxy.HEADER + proxy.address_bytes((address, 443)) + b"data"
            self.assertIsNone(proxy.endpoint(wire))

    def test_udp(self):
        control, phone, internet = Mock(), Mock(), Mock()
        client = ("192.168.1.5", 1234)
        relay = ("1.1.1.1", 443)
        header = proxy.HEADER + proxy.address_bytes(relay)
        wire = header + b"data"
        phone.recvfrom.side_effect = [
            (wire, ("192.168.1.7", 1234)),
            (b"\0\0\1" + wire[3:], client),
            (wire, client),
            (wire, (client[0], 5678))]
        internet.recvfrom.side_effect = [(b"bad", (relay[0], 444)), (b"reply", relay)]
        schedule = [[phone]] * 4 + [[internet]] * 2 + [[control]]
        with patch.object(proxy.select, "select", side_effect=[(s, [], []) for s in schedule]):
            self.assertEqual(proxy.forward(control, phone, internet, client[0]), (1, 1))
        internet.sendto.assert_called_once_with(b"data", relay)
        phone.sendto.assert_called_once_with(header + b"reply", client)


if __name__ == "__main__":
    unittest.main()
