"""Network Port Scanner

A multi-threaded TCP port scanner for auditing your own hosts/network.
Only scan systems you own or have explicit permission to test — scanning
systems without authorization may be illegal in your jurisdiction.
"""
import argparse
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}


def scan_port(host: str, port: int, timeout: float) -> tuple[int, bool, str]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        is_open = result == 0
        service = ""
        if is_open:
            service = COMMON_PORTS.get(port, "")
            if not service:
                try:
                    service = socket.getservbyport(port)
                except OSError:
                    service = "unknown"
        return port, is_open, service


def parse_port_range(spec: str) -> list[int]:
    if "-" in spec:
        start, end = spec.split("-", 1)
        ports = list(range(int(start), min(int(end), 65536) + 1))
    else:
        ports = [int(p) for p in spec.split(",")]
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError("ports must be between 1 and 65535, lowest first")
    return ports


def main():
    parser = argparse.ArgumentParser(
        description="TCP port scanner. Only scan hosts you own or have permission to test."
    )
    parser.add_argument("host", help="Target hostname or IP address")
    parser.add_argument(
        "-p", "--ports", default="1-1024",
        help="Port range (e.g. 1-1024) or comma list (e.g. 22,80,443). Default: 1-1024",
    )
    parser.add_argument("-t", "--timeout", type=float, default=0.5, help="Per-port timeout in seconds")
    parser.add_argument("-w", "--workers", type=int, default=200, help="Number of concurrent worker threads")
    args = parser.parse_args()

    if args.workers < 1 or args.timeout <= 0:
        parser.error("workers and timeout must be greater than 0")
    try:
        ports = parse_port_range(args.ports)
    except ValueError as e:
        parser.error(f"invalid ports: {e}")

    try:
        target_ip = socket.gethostbyname(args.host)
    except socket.gaierror:
        print(f"Error: could not resolve host '{args.host}'", file=sys.stderr)
        sys.exit(1)

    print(f"Scanning {args.host} ({target_ip}) — {len(ports)} port(s)\n")

    open_ports = []
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(scan_port, target_ip, p, args.timeout): p for p in ports}
        for future in as_completed(futures):
            port, is_open, service = future.result()
            if is_open:
                open_ports.append((port, service))

    open_ports.sort()
    if open_ports:
        print(f"{'PORT':<8}{'SERVICE'}")
        for port, service in open_ports:
            print(f"{port:<8}{service}")
    else:
        print("No open ports found.")

    print(f"\nScan complete: {len(open_ports)} open / {len(ports)} scanned")


if __name__ == "__main__":
    main()
