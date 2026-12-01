from __future__ import annotations

import base64
import ipaddress
import socket
from time import perf_counter
from urllib.parse import quote
from urllib.request import Request, urlopen

from . import __version__


def _dns_query() -> bytes:
    # example.com A 查询；固定事务 ID 仅用于连通性和耗时测试。
    return b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"


def test_dns_server(server: str, timeout: float = 5) -> int:
    started = perf_counter()
    value = server.strip()
    if value == "localhost":
        socket.getaddrinfo("example.com", 443, type=socket.SOCK_STREAM)
    elif value.startswith(("https://", "http://")):
        encoded = base64.urlsafe_b64encode(_dns_query()).decode().rstrip("=")
        separator = "&" if "?" in value else "?"
        request = Request(
            f"{value}{separator}dns={quote(encoded)}",
            headers={
                "Accept": "application/dns-message",
                "User-Agent": f"xray-ui/{__version__}",
            },
        )
        with urlopen(request, timeout=timeout) as response:
            response.read(12)
    else:
        host = value
        port = 53
        try:
            ipaddress.ip_address(host.strip("[]"))
            host = host.strip("[]")
        except ValueError:
            if ":" in host:
                host, port_text = host.rsplit(":", 1)
                port = int(port_text)
        address = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0][4]
        with socket.socket(
            socket.AF_INET6 if len(address) == 4 else socket.AF_INET, socket.SOCK_DGRAM
        ) as sock:
            sock.settimeout(timeout)
            sock.sendto(_dns_query(), address)
            sock.recvfrom(512)
    return round((perf_counter() - started) * 1000)
