import socket
import json
from pathlib import Path


def load_port_data() -> dict[int, str]:
    """load port-to-service mapping from json"""
    data_path = Path(__file__).parent.parent / "data" / "ports.json"
    try:
        with open(data_path, "r") as f:
            raw_data = json.load(f)
            # convert string keys to ints for the scanner
            return {int(k): v for k, v in raw_data.items()}
    except FileNotFoundError:
        print(f"[!] warning: {data_path} not found. using empty port list.")
        return {}
    except Exception as e:
        print(f"[!] error loading port data: {e}")
        return {}


def scan_ports(target: str, ports: list[int] | None = None) -> None:
    """tcp connect scanner with service lookup"""
    port_map = load_port_data()

    if ports is None:
        # scan all ports in ./data/ports.json if none provided
        ports = sorted(port_map.keys())

    print(f"[+] scanning {len(ports)} common ports on: {target}")

    for port in ports:
        # socket.AF_INET = IPv4, socket.SOCK_STREAM = TCP
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)  # wait 1 sec for response
            # connect_ex returns 0 on success (port open)
            result = s.connect_ex((target, port))
            if result == 0:
                service = port_map.get(port, "unknown")
                print(f"  [OPEN] {port} ({service})")
