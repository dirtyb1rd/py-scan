import requests


def check_web_security(url: str):
    """check security headers and sensitive files"""
    print(f"[+] testing security for {url}")

    try:
        resp = requests.get(url, headers={"User-Agent": "Mozilla/5.0"})

        # security headers
        headers_to_check = [
            "X-Frame-Options",
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-Content-Type-Options",
            "X-XSS-Protection",
        ]

        print("\nchecking headers:")
        for h in headers_to_check:
            val = resp.headers.get(h)
            if val:
                print(f"  [FOUND] {h}: {val[:50]}...")
            else:
                print(f"  [MISSING] {h}")

        # sensitive files
        paths = [".env", ".git/config", ".DS_Store", "config.php", "wp-config.php"]

        print("\nchecking sensitive files:")
        base_url = url.rstrip("/")
        for p in paths:
            file_url = f"{base_url}/{p}"
            try:
                f_resp = requests.get(
                    file_url, headers={"User-Agent": "Mozilla/5.0"}, timeout=5
                )
                if f_resp.status_code == 200:
                    print(f"  [!] potentially exposed: {file_url} (200 OK)")
                else:
                    print(f"  [safe] {p} returned {f_resp.status_code}")
            except Exception:
                print(f"  [error] could not check {p}")

    except Exception as e:
        print(f"error connecting to target: {e}")
