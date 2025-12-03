import typer
from scanner import scan_url
from web_check import test_web_security
from forensics import extract_exif, scan_pii, get_strings
from dns_recon import resolve_dns
from port_scanner import scan_ports as scan_ports_func

app = typer.Typer()
forensics_app = typer.Typer()


@app.command()
def scan(url: str):
    """discover links images and forms on a webpage"""
    scan_url(url)


@app.command()
def test_web(url: str):
    """check security headers and sensitive files"""
    test_web_security(url)


@forensics_app.command()
def exif(path: str):
    """extract exif metadata from image"""
    extract_exif(path)


@forensics_app.command()
def pii(path: str):
    """scan file for emails and ip addresses"""
    scan_pii(path)


@forensics_app.command()
def strings(path: str, min_len: int = 4):
    """extract printable strings from binary files"""
    get_strings(path, min_len)


@app.command()
def dns(domain: str):
    """perform dns reconnaissance on a domain"""
    resolve_dns(domain)


@app.command()
def scan_ports(target: str):
    """scan common tcp ports on target"""
    scan_ports_func(target)


app.add_typer(forensics_app, name="forensics")

if __name__ == "__main__":
    app()
