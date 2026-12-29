"""Offline checks for the X6 Mac helper. Run python3 tools/test_call_proxy.py."""
import socket
import hmac
import unittest
from unittest.mock import Mock, patch
import call_proxy as proxy


class CallProxyTest(unittest.TestCase):
    def exchange(self, request, expected, result):
        client, server = socket.socketpair()
        with client, server, patch.object(proxy.secrets, "token_bytes", return_value=b"s"*32):
            client.sendall(request)
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(proxy.handshake(server, b"test-code"), result)
            server.shutdown(socket.SHUT_WR)
            self.assertEqual(client.recv(128), expected)
            self.assertNotIn(b"test-code", request + expected)

    def test_auth_and_request(self):
        pairing = b"s"*32 + b"c"*32
        proof = hmac.digest(b"test-code", b"Symbigram client v1" + pairing, "sha256")
        hello = bytes.fromhex("050180") + pairing[32:] + proof
        ok = bytes.fromhex("0580") + pairing[:32] + bytes.fromhex("0100")
        self.exchange(hello + bytes.fromhex("05030001") + bytes(6), ok, pairing)
        self.exchange(hello + bytes.fromhex("05010001") + bytes(6),
                      ok + bytes.fromhex("05070001") + bytes(6), None)
        self.exchange(hello[:-32] + bytes(32), ok[:-1] + b"\1", None)
        for method in (0, 2):
            self.exchange(bytes([5, 1, method]), bytes.fromhex("05ff"), None)

    def test_relay_proof(self):
        pairing = b"s"*32 + b"c"*32
        reply = proxy.association_reply(("127.0.0.1", 1080), b"test-code", pairing)
        self.assertEqual(reply[:10], bytes.fromhex("050000017f0000010438"))
        self.assertEqual(reply[10:], hmac.digest(b"test-code",
                         b"Symbigram relay v1" + pairing + reply[:10], "sha256"))
        self.assertNotEqual(reply[10:], proxy.association_reply(("127.0.0.1", 1081),
                            b"test-code", pairing)[10:])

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
