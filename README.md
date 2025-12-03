# py-scan

## Usage

1. Create virtual environment: `python3 -m venv .venv`
2. Initialize virtual environment: `source .venv/bin/activate`
3. Install packages: `pip install .`

### Web Security
4. Scan for links/forms: `python main.py scan https://www.scrapethissite.com/pages/forms/`
5. Check security headers/files: `python main.py test-web https://www.scrapethissite.com/pages/forms/`

### Networking & DNS
6. Resolve DNS records: `python main.py dns google.com`
7. Scan common TCP ports: `python main.py scan-ports 127.0.0.1`

### Forensics
8. Extract EXIF data: `python main.py forensics exif assets/test-img-1.jpg`
9. Scan for PII: `python main.py forensics pii assets/test-txt-1.txt`
10. Extract strings from binary: `python main.py forensics strings assets/test-img-1.jpg`

## Development

1. Install development dependencies: `pip install -e ".[dev]"`
2. Run quality checks (linting, types, tests): `./scripts/check.sh`
3. Auto-format code: `./scripts/format.sh`
4. Run specific test modules: `pytest tests/test_dns.py` or `pytest tests/test_ports.py`

>Note: All code should pass `./scripts/check.sh` before being committed.

