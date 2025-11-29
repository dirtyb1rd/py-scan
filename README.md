# py-scan

## Usage

1. Create virtual environment: `python3 -m venv .venv`
2. Initialize virtual environment: `source .venv/bin/activate`
3. Install packages: `pip install .`
4. Scan for links/forms: `python main.py scan <url>`
5. Check security headers/files: `python main.py assets/test-web <url>`
6. Extract EXIF data: `python main.py forensics exif assets/test-img-1.jpg`
7. Extract EXIF data: `python main.py forensics exif assets/test-img-2.jpg`
8. Scan for PII: `python main.py forensics pii assets/test-txt-1.txt`
9. Scan for PII: `python main.py forensics pii assets/test-txt-2.txt`

