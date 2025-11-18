import typer
from scanner import scan_url
from web_check import test_web_security

app = typer.Typer()


@app.command()
def scan(url: str):
    """discover links images and forms on a webpage"""
    scan_url(url)


@app.command()
def test_web(url: str):
    """check security headers and sensitive files"""
    test_web_security(url)


if __name__ == "__main__":
    app()
