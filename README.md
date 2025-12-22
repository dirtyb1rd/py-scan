# py-scan

A modular security scanning toolkit organized into modes.

## Project Structure

```
py-scan/
├── main.py          # CLI entry point
├── modes/           # Scanning modules
│   ├── scanner.py      # Web discovery
│   ├── web_check.py    # Security headers
│   ├── forensics.py    # EXIF & PII analysis
│   ├── dns_recon.py    # DNS reconnaissance
│   ├── port_scanner.py # TCP port scanning
│   └── network.py      # Packet crafting (scapy)
└── tests/           # Test suite
```

## Usage

1. Create virtual environment:
    - `python3 -m venv .venv`
2. Initialize virtual environment:
    - `source .venv/bin/activate`
3. Install packages:
    - `pip install .`

### Web Security
4. Scan for links/forms:
    - `python3 main.py scan https://www.scrapethissite.com/pages/forms/`
5. Check security headers/files:
    - `python3 main.py test-web https://www.scrapethissite.com/pages/forms/`

### Networking & DNS
6. Resolve DNS records:
    - `python3 main.py dns google.com`
7. Scan common TCP ports:
    - `python3 main.py scan-ports 127.0.0.1`

### Packet Crafting (requires root)
8. Ping target with ICMP:
    - `sudo python3 main.py ping 8.8.8.8`
9. TCP SYN scan (raw sockets):
    - `sudo python3 main.py syn-scan 192.168.1.1`
10. Craft custom packet:
    - `sudo python3 main.py craft "IP(dst='8.8.8.8')/ICMP()"`
    - `sudo python3 main.py craft "IP(dst='1.1.1.1')/TCP(dport=80)"`

### Forensics
8. Extract EXIF data:
    - `python3 main.py forensics exif assets/test-img-1.jpg`
    - `python3 main.py forensics exif assets/test-img-2.jpg`
9. Scan for PII:
    - `python3 main.py forensics pii assets/test-txt-1.txt`
    - `python3 main.py forensics pii assets/test-txt-2.txt`
10. Extract strings from binary:
    - `python3 main.py forensics strings assets/test-img-1.jpg | head`
    - `python3 main.py forensics strings assets/test-img-2.jpg | head`

## Development

1. Install development dependencies:
    - `pip install -e ".[dev]"`
2. Run quality checks (linting, types, tests):
    - ``./scripts/check.sh`
3. Auto-format code:
    - ``./scripts/format.sh`
4. Run specific test modules:
    - `pytest tests/test_dns.py` or
    - `pytest tests/test_ports.py` ...

>Note: All code should pass `./scripts/check.sh` before being committed.

