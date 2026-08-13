"""
Network scanning module for CyberToolkit.

Provides TCP port scanning and basic service identification.
"""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List


# ============================================================
# COMMON TCP SERVICES
# ============================================================

COMMON_SERVICES = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    69: "tftp",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    119: "nntp",
    123: "ntp",
    135: "epmap",
    137: "netbios-ns",
    138: "netbios-dgm",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    587: "submission",
    636: "ldaps",
    993: "imaps",
    995: "pop3s",
    1433: "ms-sql-s",
    1521: "oracle",
    2049: "nfs",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8080: "http-proxy",
    8443: "https-alt",
}


# ============================================================
# SINGLE PORT SCAN
# ============================================================

def scan_port(
    host: str,
    port: int,
    timeout: float = 0.3
) -> bool:
    """
    Check whether a TCP port is open.

    Args:
        host: Target hostname or IP address.
        port: TCP port number.
        timeout: Connection timeout in seconds.

    Returns:
        True if the port is open, otherwise False.
    """

    if not isinstance(port, int):
        return False

    if not 1 <= port <= 65535:
        return False

    try:
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as sock:

            sock.settimeout(timeout)

            result = sock.connect_ex((host, port))

            return result == 0

    except (
        socket.timeout,
        socket.error,
        OSError
    ):
        return False


# ============================================================
# MULTIPLE PORT SCAN
# ============================================================

def scan_ports(
    host: str,
    ports: List[int],
    timeout: float = 0.3,
    workers: int = 200
) -> List[int]:
    """
    Scan multiple TCP ports concurrently.

    Displays scanning progress while the scan is running.

    Args:
        host: Target hostname or IP address.
        ports: List of TCP ports to scan.
        timeout: Timeout for each connection.
        workers: Maximum number of concurrent workers.

    Returns:
        Sorted list containing the open TCP ports.
    """

    # --------------------------------------------------------
    # Validate and remove duplicated ports
    # --------------------------------------------------------

    valid_ports = sorted(
        {
            port
            for port in ports
            if isinstance(port, int)
            and 1 <= port <= 65535
        }
    )

    if not valid_ports:
        return []

    total_ports = len(valid_ports)

    open_ports = []

    # --------------------------------------------------------
    # Limit number of threads
    # --------------------------------------------------------

    max_workers = min(
        workers,
        total_ports
    )

    print()
    print(f"Scanning {host}...")
    print(
        f"Ports to scan: {total_ports}"
    )
    print(
        f"Workers: {max_workers}"
    )
    print()

    # --------------------------------------------------------
    # Concurrent scanning
    # --------------------------------------------------------

    completed = 0

    with ThreadPoolExecutor(
        max_workers=max_workers
    ) as executor:

        futures = {
            executor.submit(
                scan_port,
                host,
                port,
                timeout
            ): port
            for port in valid_ports
        }

        for future in as_completed(futures):

            port = futures[future]

            try:

                if future.result():
                    open_ports.append(port)

            except Exception:
                # A failed port must not stop the scan.
                pass

            completed += 1

            # ------------------------------------------------
            # Show progress every 100 ports
            # ------------------------------------------------

            if (
                completed % 100 == 0
                or completed == total_ports
            ):

                percentage = (
                    completed /
                    total_ports
                ) * 100

                print(
                    f"\rProgress: "
                    f"{completed}/{total_ports} "
                    f"({percentage:6.2f}%) "
                    f"| Open: {len(open_ports)}",
                    end="",
                    flush=True
                )

    print()
    print()

    return sorted(open_ports)


# ============================================================
# SERVICE IDENTIFICATION
# ============================================================

def get_service_name(port: int) -> str:
    """
    Identify the common TCP service associated with a port.

    Args:
        port: TCP port number.

    Returns:
        Service name or 'unknown'.
    """

    # --------------------------------------------------------
    # First use our own service database
    # --------------------------------------------------------

    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]

    # --------------------------------------------------------
    # Then use the operating system service database
    # --------------------------------------------------------

    try:
        return socket.getservbyport(
            port,
            "tcp"
        )

    except (
        OSError,
        OverflowError,
        ValueError
    ):
        return "unknown"