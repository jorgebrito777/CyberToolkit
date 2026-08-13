"""
Network security utilities for CyberToolkit.
"""

import socket
from typing import List


def scan_port(host: str, port: int, timeout: float = 1.0) -> bool:
    """
    Check whether a TCP port is open on a host.

    Args:
        host: Target hostname or IP address.
        port: TCP port number.
        timeout: Connection timeout in seconds.

    Returns:
        True if the port is open, otherwise False.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            return result == 0

    except (socket.timeout, socket.error):
        return False


def scan_ports(
    host: str,
    ports: List[int],
    timeout: float = 1.0
) -> List[int]:
    """
    Scan multiple TCP ports on a host.

    Args:
        host: Target hostname or IP address.
        ports: List of TCP ports to scan.
        timeout: Connection timeout in seconds.

    Returns:
        List containing the open TCP ports.
    """
    open_ports = []

    for port in ports:
        if scan_port(host, port, timeout):
            open_ports.append(port)

    return open_ports