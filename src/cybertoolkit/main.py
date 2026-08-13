from cybertoolkit.network import scan_ports
from cybertoolkit.system import display_system_info


def show_banner():
    """Display the CyberToolkit banner."""
    print("=" * 45)
    print("              CYBERTOOLKIT")
    print("       Professional Security Toolkit")
    print("=" * 45)


def port_scanner():
    """Run the TCP port scanner."""
    host = input("Target IP or hostname: ").strip()

    ports_input = input(
        "Ports to scan (example: 22,80,443): "
    ).strip()

    try:
        ports = [
            int(port.strip())
            for port in ports_input.split(",")
        ]

        print(f"\nScanning {host}...")

        open_ports = scan_ports(host, ports)

        if open_ports:
            print("\nOpen ports:")

            for port in open_ports:
                print(f" [+] TCP/{port}")

        else:
            print("\nNo open ports found.")

    except ValueError:
        print("\n[!] Invalid port number.")


def main():
    """Main CyberToolkit menu."""
    show_banner()

    while True:
        print("\n1. Port Scanner")
        print("2. System Information")
        print("3. Exit")

        option = input("\nSelect an option: ").strip()

        if option == "1":
            port_scanner()

        elif option == "2":
            display_system_info()

        elif option == "3":
            print("\nExiting CyberToolkit...")
            break

        else:
            print("\n[!] Invalid option.")


if __name__ == "__main__":
    main()