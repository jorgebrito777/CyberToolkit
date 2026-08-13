import time

from cybertoolkit.network import scan_ports, get_service_name
from cybertoolkit.system import get_system_info
from cybertoolkit.utils import show_banner


def port_scanner():
    print()
    print("=" * 55)
    print("PORT SCANNER")
    print("=" * 55)

    host = input("\nTarget IP or hostname: ").strip()

    if not host:
        print("\n[!] Target cannot be empty.")
        return

    while True:
        print("\nPort Scan Mode")
        print("-" * 40)
        print("1. Scan specific ports")
        print("2. Scan all TCP ports (1-65535)")
        print("3. Back")

        option = input("\nSelect scan mode: ").strip()

        if option == "3":
            return

        if option == "1":
            ports_input = input(
                "\nPorts to scan (example: 22,80,443): "
            ).strip()

            try:
                ports = [
                    int(p.strip())
                    for p in ports_input.split(",")
                ]
            except ValueError:
                print("\n[!] Invalid port number.")
                continue

            if any(p < 1 or p > 65535 for p in ports):
                print("\n[!] Ports must be between 1 and 65535.")
                continue

            break

        if option == "2":
            print("\n[!] Full TCP scan selected.")
            print("[!] Scanning ports 1-65535.")
            print("[!] This may take some time.")
            ports = list(range(1, 65536))
            break

        print("\n[!] Invalid scan option.")

    print()
    start = time.perf_counter()

    open_ports = scan_ports(host, ports)

    elapsed = time.perf_counter() - start

    total = len(set(ports))
    opened = len(open_ports)
    closed = total - opened

    print()
    print("=" * 55)
    print("SCAN RESULTS")
    print("=" * 55)
    print(f"Target          : {host}")
    print(f"Ports scanned   : {total}")
    print(f"Open ports      : {opened}")
    print(f"Closed ports    : {closed}")
    print("-" * 55)

    if open_ports:
        print(f"{'PORT':<10}{'STATE':<10}SERVICE")
        print("-" * 55)

        for port in open_ports:
            service = get_service_name(port)
            print(f"{port:<10}{'OPEN':<10}{service}")
    else:
        print("[!] No open TCP ports found.")

    print("-" * 55)
    print(f"Scan completed in: {elapsed:.2f} seconds")
    print("=" * 55)


def main():
    while True:
        print()
        show_banner()

        print("1. Port Scanner")
        print("2. System Information")
        print("3. Exit")

        option = input("\nSelect an option: ").strip()

        if option == "1":
            port_scanner()

        elif option == "2":
            print()
            get_system_info()
            input("\nPress Enter to continue...")

        elif option == "3":
            print("\nExiting CyberToolkit...")
            break

        else:
            print("\n[!] Invalid option.")
            input("\nPress Enter to continue...")


if __name__ == "__main__":
    main()