"""Guards so the scanner cannot be abused to probe internal networks (SSRF)."""
import ipaddress
import socket
from urllib.parse import urlparse


class UnsafeTarget(ValueError):
    pass


def normalize(raw: str) -> str:
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    p = urlparse(raw)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise UnsafeTarget("Only http/https URLs are allowed.")
    return raw


def assert_public_host(host: str) -> None:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise UnsafeTarget(f"Cannot resolve {host}.")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            raise UnsafeTarget("Target resolves to a non-public address.")