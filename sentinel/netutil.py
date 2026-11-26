"""Tell internal (RFC 1918) addresses from outside ones.

``ipaddress.is_private`` is not used on purpose: it also flags documentation
ranges and other special blocks as private, which would hide real outside
sources in tests and in some networks.
"""
from ipaddress import ip_address, ip_network

INTERNAL_NETS = [ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")]


def is_internal(ip: str) -> bool:
    try:
        addr = ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in INTERNAL_NETS)
