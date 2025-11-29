import typer
from scanner import scan_url
from web_check import test_web_security
from forensics import extract_exif, scan_pii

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


app.add_typer(forensics_app, name="forensics")

if __name__ == "__main__":
    app()
