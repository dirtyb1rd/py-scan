import typer
from modes.scanner import scan_url
from modes.web_check import check_web_security
from modes.forensics import extract_exif, scan_pii, get_strings
from modes.dns_recon import resolve_dns
from modes.port_scanner import scan_ports as scan_ports_func
from modes.network import icmp_ping, tcp_syn_scan, craft_packet
from modes.brute import ssh_brute, smb_brute, generate_wordlist, quick_check
from modes.engine import run_dast

app = typer.Typer()
forensics_app = typer.Typer()


@app.command()
def scan(url: str):
    """discover links images and forms on a webpage"""
    scan_url(url)


@app.command()
def test_web(url: str):
    """check security headers and sensitive files"""
    check_web_security(url)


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
    """extract printable strings (4+ chars) from binary files"""
    get_strings(path, min_len)


@app.command()
def dns(domain: str):
    """perform basic dns reconnaissance on a domain"""
    resolve_dns(domain)


@app.command()
def scan_ports(target: str):
    """scan common tcp ports on target"""
    scan_ports_func(target)


@app.command()
def ping(target: str, count: int = 4):
    """send icmp echo requests to target"""
    icmp_ping(target, count)


@app.command()
def syn_scan(target: str, ports: str = "80,443,22"):
    """tcp syn scan on specified ports (comma-separated)"""
    port_list = [int(p.strip()) for p in ports.split(",")]
    tcp_syn_scan(target, port_list)


@app.command()
def craft(spec: str):
    """craft and send custom packet (e.g. \"IP(dst='8.8.8.8')/TCP(dport=80)\")"""
    craft_packet(spec)


@app.command()
def brute_ssh(
    host: str,
    users: str,
    passwords: str,
    port: int = 22,
    delay: float = 1.0,
    stop_on_success: bool = False,
):
    """brute force ssh with userlist and password list"""
    ssh_brute(host, users, passwords, port, delay, stop_on_success)


@app.command()
def brute_smb(
    host: str,
    users: str,
    passwords: str,
    port: int = 445,
    delay: float = 1.0,
    stop_on_success: bool = False,
):
    """brute force smb with userlist and password list"""
    smb_brute(host, users, passwords, port, delay, stop_on_success)


@app.command()
def wordlist(base: str, output: str, patterns: str = "123,!,2024,2025"):
    """generate mutated wordlist from base words"""
    generate_wordlist(base, output, patterns)


@app.command()
def quick_check_services(target: str):
    """quick service reconnaissance to identify open ports"""
    quick_check(target)


@app.command()
def dast(
    target: str,
    depth: int = 2,
    max_pages: int = 50,
    workers: int = 3,
    headless: bool = True,
    output_dir: str = "dast-results",
):
    """run async dast scan against target using playwright"""
    import asyncio

    asyncio.run(run_dast(target, depth, max_pages, workers, headless, output_dir))


app.add_typer(forensics_app, name="forensics")

if __name__ == "__main__":
    app()
