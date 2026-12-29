#!/usr/bin/env python3
"""Temporary, single-client SOCKS5 UDP relay for Symbigram on trusted Wi-Fi.

Use 127.0.0.1 for EKA2L1 or enter the X6's Wi-Fi IPv4 address. The Mac
must itself have a working route to Telegram's voice relays. No TCP proxy,
port forwarding, changes to network settings or third-party dependencies.
"""
import argparse
import hmac
import ipaddress
import secrets
import select
import socket
import struct
import time

PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
LOOPBACK = "127.0.0.1"
HEADER = b"\x00\x00\x00\x01"


def local_address(value):
    ip = ipaddress.IPv4Address(value)
    if str(ip) != LOOPBACK and not any(ip in net for net in PRIVATE):
        raise ValueError("Enter a private Wi-Fi IPv4 address or 127.0.0.1")
    return str(ip)


def read_exact(control, count):
    data = bytearray()
    while len(data) < count:
        part = control.recv(count - len(data))
        if not part:
            raise EOFError
        data.extend(part)
    return bytes(data)


def handshake(control, password):
    """Private SOCKS method 0x80. Never fall back to plaintext passwords."""
    control.settimeout(8)
    if read_exact(control, 3) != b"\x05\x01\x80":
        control.sendall(b"\x05\xff")
        return None
    nonce = secrets.token_bytes(32)
    control.sendall(b"\x05\x80" + nonce)
    pairing = nonce + read_exact(control, 32)
    expected = hmac.digest(password, b"Symbigram client v1" + pairing, "sha256")
    if not secrets.compare_digest(read_exact(control, 32), expected):
        control.sendall(b"\x01\x01")
        return None
    control.sendall(b"\x01\x00")
    if read_exact(control, 10) != b"\x05\x03\x00\x01" + bytes(6):
        control.sendall(b"\x05\x07\x00\x01" + bytes(6))
        return None
    return pairing


def association_reply(address, password, pairing):
    reply = b"\x05\x00\x00\x01" + address_bytes(address)
    return reply + hmac.digest(password, b"Symbigram relay v1" + pairing + reply, "sha256")


def endpoint(packet):
    if not 10 < len(packet) <= 2200 or not packet.startswith(HEADER):
        return None
    ip = ipaddress.IPv4Address(packet[4:8])
    port = int.from_bytes(packet[8:10], "big")
    if not port or not ip.is_global or ip.is_multicast or ip.is_reserved:
        return None
    return str(ip), port


def address_bytes(addr):
    return socket.inet_aton(addr[0]) + struct.pack("!H", addr[1])


def forward(control, phone, internet, client):
    # Separate sockets let the OS route outgoing UDP over the Mac's active
    # connection while replies to the handset always use the LAN address.
    allowed = set()
    source = None
    sent = received = 0
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        ready, _, _ = select.select([control, phone, internet], [], [], 2)
        if control in ready:  # EOF or unexpected control data ends ASSOCIATE.
            break
        if phone in ready:
            packet, addr = phone.recvfrom(2201)
            if addr[0] == client and (source is None or source == addr):
                dest = endpoint(packet)
                if dest and (dest in allowed or len(allowed) < 32):
                    source = addr
                    internet.sendto(packet[10:], dest)
                    allowed.add(dest)
                    sent += 1
                    deadline = time.monotonic() + 60
        if internet in ready:
            packet, addr = internet.recvfrom(2191)
            if source and addr in allowed and 0 < len(packet) <= 2190:
                phone.sendto(HEADER + address_bytes(addr) + packet, source)
                received += 1
    return sent, received


def serve(listener, client, password):
    host = listener.getsockname()[0]
    while True:
        control, addr = listener.accept()
        with control:
            if addr[0] != client:
                continue
            try:
                pairing = handshake(control, password)
                if pairing is None:
                    continue
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as phone, \
                        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as internet:
                    phone.bind((host, 0))
                    internet.bind(("0.0.0.0", 0))
                    control.sendall(association_reply(phone.getsockname(), password, pairing))
                    print("UDP association accepted", flush=True)
                    sent, received = forward(control, phone, internet, client)
                    print(f"Closed. Sent {sent} packets, received {received}.", flush=True)
            except (OSError, EOFError) as error:
                print("Session closed.", error)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phone", nargs="?", help="X6 private IPv4 address")
    args = parser.parse_args()
    try:
        client = local_address(args.phone or input("X6 Wi-Fi IP (Enter for EKA2L1) > ").strip() or LOOPBACK)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
            route.connect((client, 1080))
            host = local_address(route.getsockname()[0])
        if host == client and host != LOOPBACK:
            parser.error("Enter the X6 address, not the Mac address.")
        with socket.socket() as listener:
            listener.bind((host, 1080))
            listener.listen(2)
            password = secrets.token_hex(16)
            print(f"Call proxy > SOCKS5\nServer {host}\nPort 1080\nUsername x6-pair\nPassword {password}")
            print("Keep this window open. Ctrl+C stops sharing. Password changes each run.")
            serve(listener, client, password.encode("ascii"))
    except (ValueError, OSError) as error:
        parser.error(str(error))
    except KeyboardInterrupt:
        print("Stopped.")


if __name__ == "__main__":
    main()
