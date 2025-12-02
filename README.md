# py-scan

## Usage

1. Create virtual environment: `python3 -m venv .venv`
2. Initialize virtual environment: `source .venv/bin/activate`
3. Install packages: `pip install .`
4. Scan for links/forms: `python main.py scan https://www.scrapethissite.com/pages/forms/`
5. Check security headers/files: `python main.py test-web https://www.scrapethissite.com/pages/forms/`
6. Extract EXIF data: `python main.py forensics exif assets/test-img-1.jpg`
7. Extract EXIF data: `python main.py forensics exif assets/test-img-2.jpg`
8. Scan for PII: `python main.py forensics pii assets/test-txt-1.txt`
9. Scan for PII: `python main.py forensics pii assets/test-txt-2.txt`

## Development

1. Install development dependencies: `pip install -e ".[dev]"`
2. Run quality checks (linting, types, tests): `./scripts/check.sh`
3. Auto-format code: `./scripts/format.sh`

>Note: All code should pass `./scripts/check.sh` before being committed.

