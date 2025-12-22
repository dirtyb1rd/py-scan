import socket
from modes.dns_recon import resolve_dns


def test_resolve_dns_success(mocker, capsys):
    """test successful dns resolution"""
    mocker.patch("socket.gethostbyname", return_value="93.184.216.34")
    mocker.patch(
        "socket.gethostbyaddr",
        return_value=("example.com", ["www.example.com"], ["93.184.216.34"]),
    )

    resolve_dns("example.com")

    captured = capsys.readouterr()
    assert "[+] dns reconnaissance for: example.com" in captured.out
    assert "[A] 93.184.216.34" in captured.out
    assert "[PTR] example.com" in captured.out
    assert "www.example.com" in captured.out


def test_resolve_dns_gaierror(mocker, capsys):
    """test dns resolution with gaierror"""
    mocker.patch("socket.gethostbyname", side_effect=socket.gaierror)

    resolve_dns("invalid.domain")

    captured = capsys.readouterr()
    assert "[!] could not resolve invalid.domain" in captured.out


def test_resolve_dns_generic_error(mocker, capsys):
    """test dns resolution with generic error"""
    mocker.patch("socket.gethostbyname", side_effect=Exception("network error"))

    resolve_dns("example.com")

    captured = capsys.readouterr()
    assert "[error] network error" in captured.out
