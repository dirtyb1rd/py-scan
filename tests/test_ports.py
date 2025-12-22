from unittest.mock import mock_open, patch, MagicMock
from modes.port_scanner import scan_ports, load_port_data


def test_load_port_data_success():
    """test loading port data from json"""
    mock_json = '{"80": "HTTP", "443": "HTTPS"}'
    with patch("builtins.open", mock_open(read_data=mock_json)):
        result = load_port_data()

    assert result == {80: "HTTP", 443: "HTTPS"}


def test_load_port_data_file_not_found(capsys):
    """test handling of missing ports.json"""
    with patch("builtins.open", side_effect=FileNotFoundError):
        result = load_port_data()

    assert result == {}
    captured = capsys.readouterr()
    assert "warning" in captured.out


def test_scan_ports_open(mocker, capsys):
    """test port scanning with open port"""
    mock_socket = MagicMock()
    mock_socket.__enter__ = MagicMock(return_value=mock_socket)
    mock_socket.__exit__ = MagicMock(return_value=False)
    mock_socket.connect_ex.return_value = 0  # port open

    mocker.patch("socket.socket", return_value=mock_socket)
    mocker.patch("modes.port_scanner.load_port_data", return_value={80: "HTTP"})

    scan_ports("127.0.0.1", [80])

    captured = capsys.readouterr()
    assert "[OPEN] 80 (HTTP)" in captured.out


def test_scan_ports_closed(mocker, capsys):
    """test port scanning with closed port"""
    mock_socket = MagicMock()
    mock_socket.__enter__ = MagicMock(return_value=mock_socket)
    mock_socket.__exit__ = MagicMock(return_value=False)
    mock_socket.connect_ex.return_value = 1  # port closed

    mocker.patch("socket.socket", return_value=mock_socket)
    mocker.patch("modes.port_scanner.load_port_data", return_value={80: "HTTP"})

    scan_ports("127.0.0.1", [80])

    captured = capsys.readouterr()
    assert "[OPEN]" not in captured.out
