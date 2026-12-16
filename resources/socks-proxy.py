#!/usr/bin/env python3
"""Loopback SOCKS5 with outbound TCP and DNS bound to a macOS uplink."""

from __future__ import annotations

import argparse
import ipaddress
import logging
import re
import secrets
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 10808
DNS_SERVERS = ("1.1.1.1", "1.0.0.1")
DNS_TIMEOUT = 2.0
CONNECT_TIMEOUT = 8.0
RELAY_TIMEOUT = 600.0
MAX_CLIENTS = 64
MAX_OUTBOUND_ATTEMPTS = 16
HANDSHAKE_TIMEOUT = 15.0
INTERFACE_TTL = 15.0

# Darwin socket options from netinet/in.h and netinet6/in6.h.
IP_BOUND_IF = 25
IPV6_BOUND_IF = 125

SOCKS_VERSION = 5
CMD_CONNECT = 1
ATYP_IPV4 = 1
ATYP_DOMAIN = 3
ATYP_IPV6 = 4
REP_OK = 0
REP_GENERAL = 1
REP_HOSTUNREACH = 4
REP_REFUSED = 5
REP_CMD = 7
REP_ATYP = 8

LOG = logging.getLogger("wireguard-control-socks")

_interface_lock = threading.Lock()
_interface_cache = {"name": None, "at": 0.0}


def log_setup() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        stream=sys.stdout,
    )


def bind_to_interface(sock: socket.socket, interface: str) -> None:
    if sys.platform != "darwin" or not re.fullmatch(r"en[0-9]+", interface):
        raise OSError("no supported physical interface")
    index = socket.if_nametoindex(interface)
    if sock.family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, IPV6_BOUND_IF, index)
    else:
        sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, index)


def parse_ipv4_interfaces(output: str) -> list[str]:
    # The DNS socket requires an IPv4 uplink. Do not select any IPv6-only entry.
    ipv4 = output.partition("IPv4 network interface information")[2]
    ipv4 = ipv4.partition("IPv6 network interface information")[0]
    return re.findall(r"^\s*(en[0-9]+)\s*:", ipv4, flags=re.MULTILINE)


def detect_physical_interface() -> str | None:
    try:
        output = subprocess.check_output(
            ["/usr/sbin/scutil", "--nwi"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return next(iter(parse_ipv4_interfaces(output)), None)


def physical_interface() -> str | None:
    with _interface_lock:
        now = time.monotonic()
        if now - _interface_cache["at"] >= INTERFACE_TTL or not _interface_cache["at"]:
            _interface_cache["name"] = detect_physical_interface()
            _interface_cache["at"] = time.monotonic()
        return _interface_cache["name"]


def recvall(sock: socket.socket, count: int, deadline: float) -> bytes:
    chunks = []
    got = 0
    while got < count:
        timeout = deadline - time.monotonic()
        if timeout <= 0:
            raise TimeoutError("read deadline exceeded")
        sock.settimeout(timeout)
        part = sock.recv(count - got)
        if not part:
            raise ConnectionError("connection closed")
        chunks.append(part)
        got += len(part)
    return b"".join(chunks)


def encode_dns_name(name: str) -> bytes:
    encoded = name.removesuffix(".").encode("idna").lower()
    labels = encoded.split(b".")
    if len(encoded) > 253 or not all(
        re.fullmatch(rb"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("invalid DNS name")
    return b"".join(bytes((len(label),)) + label for label in labels) + b"\0"


def read_dns_name(data: bytes, offset: int) -> tuple[str, int]:
    labels = []
    hopped = False
    end = offset
    guard = 0
    while guard < 64:
        guard += 1
        if offset >= len(data):
            raise ValueError("dns name truncated")
        length = data[offset]
        if length == 0:
            if not hopped:
                end = offset + 1
            return b".".join(labels).decode("ascii", "replace"), end
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("dns pointer truncated")
            if not hopped:
                end = offset + 2
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            hopped = True
            continue
        if length & 0xC0:
            raise ValueError("dns bad label")
        offset += 1
        if offset + length > len(data):
            raise ValueError("dns name truncated")
        labels.append(data[offset : offset + length])
        offset += length
        if not hopped:
            end = offset
    raise ValueError("dns name loop")


class TruncatedDNSReply(ValueError):
    pass


def parse_dns(data: bytes, transaction: int, query_name: str, query_type: int) -> list[str]:
    if len(data) < 12:
        raise ValueError("short DNS reply")
    reply, flags, questions, answers, _, _ = struct.unpack_from("!HHHHHH", data)
    if reply != transaction or flags & 0xF800 != 0x8000 or questions != 1:
        raise ValueError("DNS response does not match query")
    name, offset = read_dns_name(data, 12)
    suffix = struct.pack("!HH", query_type, 1)
    if encode_dns_name(name) != encode_dns_name(query_name) or data[offset : offset + 4] != suffix:
        raise ValueError("DNS response has a different question")
    if flags & 0x000F:
        return []
    if flags & 0x0200:
        raise TruncatedDNSReply("truncated UDP response")
    offset += 4
    family = socket.AF_INET if query_type == 1 else socket.AF_INET6
    size = 4 if query_type == 1 else 16
    addresses = {}
    aliases = {}
    for _ in range(answers):
        owner, offset = read_dns_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError("truncated DNS record")
        kind, record_class, _, length = struct.unpack_from("!HHIH", data, offset)
        start = offset + 10
        offset = start + length
        if offset > len(data):
            raise ValueError("truncated DNS record")
        if record_class != 1:
            continue
        if kind == query_type and length == size:
            addresses.setdefault(owner.lower(), []).append(socket.inet_ntop(family, data[start:offset]))
        elif kind == 5:
            alias, end = read_dns_name(data, start)
            if end != offset:
                raise ValueError("invalid DNS alias")
            aliases[owner.lower()] = alias.lower()

    name = name.lower()
    visited = set()
    while name in aliases:
        if name in visited:
            raise ValueError("cyclic DNS alias")
        visited.add(name)
        name = aliases[name]
    return addresses.get(name, [])


def dns_query_once(server: str, name: str, query_type: int, interface: str) -> list[str]:
    transaction = secrets.randbits(16)
    packet = struct.pack("!HHHHHH", transaction, 0x0100, 1, 0, 0, 0)
    packet += encode_dns_name(name) + struct.pack("!HH", query_type, 1)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        bind_to_interface(udp, interface)
        udp.settimeout(DNS_TIMEOUT)
        udp.connect((server, 53))
        udp.sendall(packet)
        data = udp.recv(4096)
    try:
        return parse_dns(data, transaction, name, query_type)
    except TruncatedDNSReply:
        pass

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        bind_to_interface(tcp, interface)
        tcp.settimeout(DNS_TIMEOUT)
        tcp.connect((server, 53))
        tcp.sendall(struct.pack("!H", len(packet)) + packet)
        deadline = time.monotonic() + DNS_TIMEOUT
        length = struct.unpack("!H", recvall(tcp, 2, deadline))[0]
        data = recvall(tcp, length, deadline)
    return parse_dns(data, transaction, name, query_type)


def lookup(name: str, interface: str, query_type: int) -> list[str]:
    for server in DNS_SERVERS:
        try:
            addresses = dns_query_once(server, name, query_type, interface)
        except (OSError, ValueError):
            continue
        if addresses:
            return addresses
    return []


def outbound_address(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if "%" in ip:
        raise ValueError("scoped destination")
    address = ipaddress.ip_address(ip)
    if isinstance(address, ipaddress.IPv6Address):
        address = address.ipv4_mapped or address
    if address.is_loopback or address.is_unspecified or address.is_multicast or address.is_link_local:
        raise ValueError("local or non-unicast destination")
    return address


def connect_candidates(candidates: list[str], interface: str, port: int, deadline: float) -> socket.socket:
    last_error = OSError("no usable destination address")
    for ip in dict.fromkeys(candidates[:MAX_OUTBOUND_ATTEMPTS]):
        try:
            address = outbound_address(ip)
        except ValueError:
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("connect deadline exceeded")
        family = socket.AF_INET if address.version == 4 else socket.AF_INET6
        remote = socket.socket(family, socket.SOCK_STREAM)
        try:
            bind_to_interface(remote, interface)
            remote.settimeout(min(DNS_TIMEOUT, remaining))
            remote.connect((str(address), port))
            remote.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return remote
        except OSError as exc:
            last_error = exc
            remote.close()
    raise last_error


def connect_outbound(host: str, port: int) -> socket.socket:
    interface = physical_interface()
    if not interface:
        raise OSError("no physical interface")

    try:
        ipaddress.ip_address(host)
    except ValueError:
        if host.lower().strip(".") == "localhost":
            raise OSError("loopback destinations are unavailable")
        for query_type in (1, 28):
            candidates = lookup(host, interface, query_type)
            if candidates:
                try:
                    return connect_candidates(candidates, interface, port, time.monotonic() + CONNECT_TIMEOUT)
                except OSError:
                    continue
        raise OSError("no reachable address")
    return connect_candidates([host], interface, port, time.monotonic() + CONNECT_TIMEOUT)


def socks_reply(sock: socket.socket, code: int) -> None:
    # This CONNECT forwarder does not expose a server-side bind address.
    sock.sendall(struct.pack("!BBBBIH", SOCKS_VERSION, code, 0, ATYP_IPV4, 0, 0))


def read_request_target(sock: socket.socket, deadline: float) -> tuple[str, int]:
    atyp = recvall(sock, 1, deadline)[0]
    if atyp == ATYP_IPV4:
        host = socket.inet_ntop(socket.AF_INET, recvall(sock, 4, deadline))
    elif atyp == ATYP_IPV6:
        host = socket.inet_ntop(socket.AF_INET6, recvall(sock, 16, deadline))
    elif atyp == ATYP_DOMAIN:
        length = recvall(sock, 1, deadline)[0]
        if length == 0:
            raise ValueError("empty domain")
        host = recvall(sock, length, deadline).decode("utf-8")
    else:
        raise ValueError("bad atyp")
    port = struct.unpack("!H", recvall(sock, 2, deadline))[0]
    if not port:
        raise ValueError("invalid port")
    return host, port


def pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle_client(client: socket.socket) -> None:
    remote = None
    try:
        deadline = time.monotonic() + HANDSHAKE_TIMEOUT
        header = recvall(client, 2, deadline)
        version, nmethods = header
        methods = recvall(client, nmethods, deadline) if nmethods else b""
        if version != SOCKS_VERSION or 0 not in methods:
            client.sendall(bytes((SOCKS_VERSION, 0xFF)))
            return
        client.sendall(bytes((SOCKS_VERSION, 0)))

        version, cmd, reserved = recvall(client, 3, deadline)
        if version != SOCKS_VERSION or reserved != 0:
            socks_reply(client, REP_GENERAL)
            return
        if cmd != CMD_CONNECT:
            socks_reply(client, REP_CMD)
            return
        try:
            host, port = read_request_target(client, deadline)
        except ValueError:
            socks_reply(client, REP_ATYP)
            return

        try:
            remote = connect_outbound(host, port)
        except ConnectionRefusedError:
            socks_reply(client, REP_REFUSED)
            return
        except OSError:
            socks_reply(client, REP_HOSTUNREACH)
            return

        socks_reply(client, REP_OK)
        client.settimeout(RELAY_TIMEOUT)
        remote.settimeout(RELAY_TIMEOUT)
        left = threading.Thread(target=pump, args=(client, remote), daemon=True)
        right = threading.Thread(target=pump, args=(remote, client), daemon=True)
        left.start()
        right.start()
        left.join()
        right.join()
    except (OSError, ValueError):
        pass
    finally:
        for sock in (remote, client):
            if sock is None:
                continue
            try:
                sock.close()
            except OSError:
                pass


def serve(port: int) -> None:
    slots = threading.BoundedSemaphore(MAX_CLIENTS)
    stop = threading.Event()

    def stop_server(_signal, _frame):
        stop.set()

    def handle(client: socket.socket):
        try:
            handle_client(client)
        finally:
            slots.release()

    signal.signal(signal.SIGTERM, stop_server)
    signal.signal(signal.SIGINT, stop_server)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((LISTEN_HOST, port))
        server.listen(64)
        server.settimeout(1.0)
        LOG.info("Listening on %s:%d", LISTEN_HOST, port)
        while not stop.is_set():
            try:
                client, _address = server.accept()
            except socket.timeout:
                continue
            if slots.acquire(blocking=False):
                threading.Thread(target=handle, args=(client,), daemon=True).start()
            else:
                client.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=LISTEN_PORT, help="Local listening port")
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("this proxy requires macOS")
    if not 1024 <= args.port <= 65535:
        parser.error("--port must be between 1024 and 65535")
    log_setup()
    try:
        serve(args.port)
    except OSError as exc:
        # Never include destinations passed by SOCKS clients in the service log.
        LOG.error("Unable to start proxy (system error %s)", exc.errno)
        sys.exit(1)


if __name__ == "__main__":
    main()
