import platform
import socket
import os
import getpass


def get_system_info() -> dict:
    """
    Collect basic information about the current system.

    Returns:
        dict: System information.
    """
    return {
        "Operating System": platform.system(),
        "OS Version": platform.version(),
        "Architecture": platform.machine(),
        "Hostname": socket.gethostname(),
        "Username": getpass.getuser(),
        "Processor": platform.processor(),
        "Python Version": platform.python_version(),
    }


def display_system_info() -> None:
    """Display basic system information."""
    print("\n" + "=" * 45)
    print("          SYSTEM INFORMATION")
    print("=" * 45)

    system_info = get_system_info()

    for key, value in system_info.items():
        print(f"{key:<20}: {value}")

    print("=" * 45)