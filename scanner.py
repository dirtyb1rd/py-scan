from urllib.parse import urljoin
import requests
from bs4 import BeautifulSoup


def extract_links(html: str, base_url: str) -> list[str]:
    """Pure logic: extracts and resolves links from HTML"""
    soup = BeautifulSoup(html, "html.parser")
    return [urljoin(base_url, a["href"]) for a in soup.find_all("a", href=True)]


def scan_url(url: str) -> None:
    """CLI Logic: fetches page and prints results"""
    # fetch page with user agent to avoid 403
    resp = requests.get(url, headers={"User-Agent": "Mozilla/5.0"})

    print(f"[+] scanning {url}")
    print(f"status: {resp.status_code}")

    # extract all links (hrefs)
    print("\nlinks:")
    links = extract_links(resp.text, url)
    for link in links:
        print(f"  {link}")

    # extract images
    soup = BeautifulSoup(resp.text, "html.parser")
    print("\nimages:")
    for img in soup.find_all("img", src=True):
        print(f"  {img['src']}")

    # extract forms with inputs
    print("\nforms:")
    for form in soup.find_all("form"):
        print(f"  action: {form.get('action')}")
        print(f"  method: {form.get('method', 'GET')}")
        for inp in form.find_all("input"):
            print(f"    input: {inp.get('name')} type={inp.get('type')}")
