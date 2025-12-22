from unittest.mock import MagicMock
from modes.web_check import check_web_security


def test_web_security_headers_present(mocker, capsys):
    """test detection of security headers"""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers.get = (
        lambda h: "strict-origin" if h == "X-Frame-Options" else None
    )

    mocker.patch("requests.get", return_value=mock_resp)

    check_web_security("http://example.com")

    captured = capsys.readouterr()
    assert "[FOUND] X-Frame-Options" in captured.out
    assert "[MISSING] Content-Security-Policy" in captured.out


def test_web_security_exposed_file(mocker, capsys):
    """test detection of exposed sensitive files"""
    mock_main_resp = MagicMock()
    mock_main_resp.status_code = 200
    mock_main_resp.headers.get = lambda h: None

    mock_file_resp = MagicMock()
    mock_file_resp.status_code = 200

    mocker.patch("requests.get", side_effect=[mock_main_resp, mock_file_resp])

    check_web_security("http://example.com")

    captured = capsys.readouterr()
    assert "[!] potentially exposed" in captured.out


def test_web_security_safe_file(mocker, capsys):
    """test detection of non-exposed files"""
    mock_main_resp = MagicMock()
    mock_main_resp.status_code = 200
    mock_main_resp.headers.get = lambda h: None

    mock_file_resp = MagicMock()
    mock_file_resp.status_code = 404

    mocker.patch("requests.get", side_effect=[mock_main_resp, mock_file_resp])

    check_web_security("http://example.com")

    captured = capsys.readouterr()
    assert "[safe]" in captured.out


def test_web_security_connection_error(mocker, capsys):
    """test handling of connection errors"""
    mocker.patch("requests.get", side_effect=Exception("connection failed"))

    check_web_security("http://example.com")

    captured = capsys.readouterr()
    assert "error connecting to target" in captured.out
