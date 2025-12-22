import os
import struct
import time
from typing import Optional

try:
    from scapy.all import IP, TCP, ICMP, sr1  # type: ignore

    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


def _check_root() -> bool:
    """check if running with root privileges"""
    return os.geteuid() == 0


def parse_ip_header(raw_bytes: bytes) -> Optional[dict]:
    """parse ip header using struct (gpyc style binary analysis)"""
    if len(raw_bytes) < 20:
        return None

    header = struct.unpack("!BBHHHBBH4s4s", raw_bytes[:20])

    version_ihl = header[0]
    version = version_ihl >> 4
    ihl = version_ihl & 0xF
    tos = header[1]
    total_length = header[2]
    identification = header[3]
    flags_fragment = header[4]
    ttl = header[5]
    protocol = header[6]
    checksum = header[7]
    src_ip = ".".join(str(b) for b in header[8])
    dst_ip = ".".join(str(b) for b in header[9])

    flags = (flags_fragment >> 13) & 0x7
    fragment_offset = flags_fragment & 0x1FFF

    return {
        "version": version,
        "ihl": ihl,
        "tos": tos,
        "total_length": total_length,
        "identification": identification,
        "flags": flags,
        "fragment_offset": fragment_offset,
        "ttl": ttl,
        "protocol": protocol,
        "checksum": checksum,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
    }


def parse_tcp_header(raw_bytes: bytes) -> Optional[dict]:
    """parse tcp header using struct (gpyc style binary analysis)"""
    if len(raw_bytes) < 20:
        return None

    header = struct.unpack("!HHIIBBHHH", raw_bytes[:20])

    src_port = header[0]
    dst_port = header[1]
    seq_num = header[2]
    ack_num = header[3]
    data_offset_reserved = header[4]
    flags = header[5]
    window = header[6]
    checksum = header[7]
    urgent = header[8]

    data_offset = (data_offset_reserved >> 4) & 0xF

    flag_names = []
    if flags & 0x01:
        flag_names.append("FIN")
    if flags & 0x02:
        flag_names.append("SYN")
    if flags & 0x04:
        flag_names.append("RST")
    if flags & 0x08:
        flag_names.append("PSH")
    if flags & 0x10:
        flag_names.append("ACK")
    if flags & 0x20:
        flag_names.append("URG")

    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "seq_num": seq_num,
        "ack_num": ack_num,
        "data_offset": data_offset,
        "flags": flags,
        "flag_names": flag_names,
        "window": window,
        "checksum": checksum,
        "urgent": urgent,
    }


def format_flags(flag_names: list) -> str:
    """format tcp flags for display"""
    if not flag_names:
        return "NONE"
    return ",".join(flag_names)


def icmp_ping(target: str, count: int = 4) -> None:
    """send icmp echo requests and display responses using scapy"""
    if not SCAPY_AVAILABLE:
        print("[!] scapy not installed. run: uv add scapy")
        return

    if not _check_root():
        print(
            "[!] icmp ping requires root privileges. try: sudo uv run main.py ping <target>"
        )
        return

    print(f"[*] sending {count} icmp echo requests to {target}")

    for i in range(count):
        try:
            start_time = time.time()
            pkt = IP(dst=target) / ICMP()
            resp = sr1(pkt, timeout=2, verbose=0)
            elapsed = (time.time() - start_time) * 1000

            if resp:
                print(f"[+] reply from {resp.src}: time={elapsed:.1f}ms ttl={resp.ttl}")

                if resp.haslayer("Raw"):
                    ip_data = parse_ip_header(bytes(resp["IP"]))
                    if ip_data:
                        print(
                            f"    [struct] ip: {ip_data['src_ip']} -> {ip_data['dst_ip']} protocol={ip_data['protocol']}"
                        )
            else:
                print("[!] request timed out")

            if i < count - 1:
                time.sleep(1)

        except Exception as e:
            print(f"[!] error: {e}")
            break


def tcp_syn_scan(target: str, ports: list[int]) -> None:
    """tcp syn port scan using scapy with raw sockets"""
    if not SCAPY_AVAILABLE:
        print("[!] scapy not installed. run: uv add scapy")
        return

    if not _check_root():
        print(
            "[!] syn scan requires root privileges. try: sudo uv run main.py syn-scan <target>"
        )
        return

    print(f"[*] starting syn scan on {target}")
    print(
        f"[*] scanning {len(ports)} ports: {ports[:10]}{'...' if len(ports) > 10 else ''}"
    )

    open_ports = []
    closed_ports = []
    filtered_ports = []

    for port in ports:
        try:
            pkt = IP(dst=target) / TCP(dport=port, flags="S")
            resp = sr1(pkt, timeout=2, verbose=0)

            if resp:
                if resp.haslayer("TCP"):
                    tcp_layer = resp["TCP"]

                    if tcp_layer.flags == "SA":
                        open_ports.append(port)
                        print(f"[OPEN] {port} - syn-ack received")

                        rst_pkt = IP(dst=target) / TCP(dport=port, flags="R")
                        sr1(rst_pkt, timeout=1, verbose=0)

                        if resp.haslayer("Raw"):
                            tcp_data = parse_tcp_header(bytes(resp["TCP"]))
                            if tcp_data:
                                flags_str = format_flags(tcp_data["flag_names"])
                                print(
                                    f"       [struct] tcp flags: {flags_str} seq={tcp_data['seq_num']}"
                                )

                    elif tcp_layer.flags == "RA":
                        closed_ports.append(port)
                        print(f"[CLOSED] {port} - rst-ack received")

                    elif "R" in str(tcp_layer.flags):
                        closed_ports.append(port)

            else:
                filtered_ports.append(port)

        except Exception as e:
            print(f"[!] error scanning port {port}: {e}")

    print("\n[*] scan complete")
    print(f"[+] open ports: {len(open_ports)} ({', '.join(map(str, open_ports))})")
    print(f"[-] closed ports: {len(closed_ports)}")
    print(f"[?] filtered ports: {len(filtered_ports)}")


def craft_packet(spec: str) -> None:
    """craft and send custom packet from specification string"""
    if not SCAPY_AVAILABLE:
        print("[!] scapy not installed. run: uv add scapy")
        return

    if not _check_root():
        print(
            "[!] packet crafting requires root privileges. try: sudo uv run main.py craft <spec>"
        )
        return

    print(f"[*] crafting packet from spec: {spec}")

    try:
        if "/ICMP()" in spec or "/ICMP(" in spec:
            target = (
                spec.split("dst='")[1].split("'")[0]
                if "dst='" in spec
                else spec.split('dst="')[1].split('"')[0]
            )
            pkt = IP(dst=target) / ICMP()
        elif "/TCP()" in spec or "/TCP(" in spec:
            target = (
                spec.split("dst='")[1].split("'")[0]
                if "dst='" in spec
                else spec.split('dst="')[1].split('"')[0]
            )
            dport = 80
            if "dport=" in spec:
                dport = int(spec.split("dport=")[1].split(")")[0].split("/")[0])
            pkt = IP(dst=target) / TCP(dport=dport, flags="S")
        else:
            print(
                "[!] simple spec parser only supports icmp and tcp. use scapy directly for complex packets"
            )
            return

        print(f"[+] packet layers: {pkt.summary()}")
        print(f"[*] packet bytes ({len(bytes(pkt))} bytes):")

        raw = bytes(pkt)
        for i in range(0, len(raw), 16):
            hex_part = " ".join(f"{b:02x}" for b in raw[i : i + 16])
            ascii_part = "".join(
                chr(b) if 32 <= b < 127 else "." for b in raw[i : i + 16]
            )
            print(f"    {i:04x}  {hex_part:<48}  {ascii_part}")

        ip_hdr = parse_ip_header(raw)
        if ip_hdr:
            print("\n[struct analysis] ip header:")
            print(
                f"    version={ip_hdr['version']} ihl={ip_hdr['ihl']} protocol={ip_hdr['protocol']}"
            )
            print(f"    src={ip_hdr['src_ip']} dst={ip_hdr['dst_ip']}")

        print("\n[*] sending packet...")
        resp = sr1(pkt, timeout=3, verbose=0)

        if resp:
            print(f"[+] response received from {resp.src}")
            if resp.haslayer("TCP"):
                tcp_resp = resp["TCP"]
                print(f"    tcp flags: {tcp_resp.flags}")

                tcp_hdr = parse_tcp_header(bytes(tcp_resp))
                if tcp_hdr:
                    print(
                        f"    [struct] flags={format_flags(tcp_hdr['flag_names'])} window={tcp_hdr['window']}"
                    )
        else:
            print("[!] no response received")

    except Exception as e:
        print(f"[!] error crafting packet: {e}")
