import sys
import requests
from bs4 import BeautifulSoup
def scan_url(url):
    # fetch page with user agent to avoid 403
    resp = requests.get(url, headers={'User-Agent': 'Mozilla/5.0'})
    soup = BeautifulSoup(resp.text, 'html.parser')
    
    print(f"[+] scanning {url}")
    print(f"status: {resp.status_code}")
    
    # extract all links (hrefs)
    print("\nlinks:")
    for a in soup.find_all('a', href=True):
        print(f"  {a['href']}")
    
    # extract images
    print("\nimages:")
    for img in soup.find_all('img', src=True):
        print(f"  {img['src']}")
    
    # extract forms with inputs
    print("\nforms:")
    for form in soup.find_all('form'):
        print(f"  action: {form.get('action')}")
        print(f"  method: {form.get('method', 'GET')}")
        for inp in form.find_all('input'):
            print(f"    input: {inp.get('name')} type={inp.get('type')}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: python scanner.py <url>")
        sys.exit(1)
    scan_url(sys.argv[1])
