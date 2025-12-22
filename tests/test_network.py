from unittest.mock import MagicMock
from modes import network


class TestParseIpHeader:
    """test ip header parsing with struct"""

    def test_parse_valid_ip_header(self):
        """test parsing a valid ip header"""
        raw = bytes(
            [
                0x45,
                0x00,
                0x00,
                0x3C,
                0x1C,
                0x46,
                0x40,
                0x00,
                0x40,
                0x06,
                0xB1,
                0xE6,
                0xC0,
                0xA8,
                0x01,
                0x02,
                0xC0,
                0xA8,
                0x01,
                0x01,
            ]
        )

        result = network.parse_ip_header(raw)

        assert result is not None
        assert result["version"] == 4
        assert result["ihl"] == 5
        assert result["protocol"] == 6
        assert result["src_ip"] == "192.168.1.2"
        assert result["dst_ip"] == "192.168.1.1"
        assert result["ttl"] == 64

    def test_parse_ip_header_too_short(self):
        """test parsing truncated ip header"""
        raw = bytes([0x45, 0x00, 0x00])
        result = network.parse_ip_header(raw)
        assert result is None

    def test_parse_ip_header_exact_20_bytes(self):
        """test parsing minimum valid ip header"""
        raw = bytes(20)
        result = network.parse_ip_header(raw)
        assert result is not None
        assert result["version"] == 0
        assert result["src_ip"] == "0.0.0.0"


class TestParseTcpHeader:
    """test tcp header parsing with struct"""

    def test_parse_syn_packet(self):
        """test parsing tcp syn packet header"""
        raw = bytes(
            [
                0x00,
                0x50,
                0xC0,
                0x00,
                0x00,
                0x00,
                0x00,
                0x01,
                0x00,
                0x00,
                0x00,
                0x00,
                0x50,
                0x02,
                0x71,
                0x10,
                0x00,
                0x00,
                0x00,
                0x00,
            ]
        )

        result = network.parse_tcp_header(raw)

        assert result is not None
        assert result["src_port"] == 80
        assert result["dst_port"] == 49152
        assert "SYN" in result["flag_names"]
        assert "ACK" not in result["flag_names"]
        assert result["data_offset"] == 5

    def test_parse_syn_ack_packet(self):
        """test parsing tcp syn-ack packet header"""
        raw = bytes(
            [
                0x00,
                0x50,
                0xC0,
                0x00,
                0x00,
                0x00,
                0x00,
                0x01,
                0x00,
                0x00,
                0x00,
                0x00,
                0x50,
                0x12,
                0x71,
                0x10,
                0x00,
                0x00,
                0x00,
                0x00,
            ]
        )

        result = network.parse_tcp_header(raw)

        assert result is not None
        assert "SYN" in result["flag_names"]
        assert "ACK" in result["flag_names"]

    def test_parse_rst_packet(self):
        """test parsing tcp rst packet header"""
        raw = bytes(
            [
                0x00,
                0x50,
                0xC0,
                0x00,
                0x00,
                0x00,
                0x00,
                0x01,
                0x00,
                0x00,
                0x00,
                0x00,
                0x50,
                0x14,
                0x71,
                0x10,
                0x00,
                0x00,
                0x00,
                0x00,
            ]
        )

        result = network.parse_tcp_header(raw)

        assert result is not None
        assert "RST" in result["flag_names"]
        assert "ACK" in result["flag_names"]

    def test_parse_tcp_header_too_short(self):
        """test parsing truncated tcp header"""
        raw = bytes([0x00, 0x50, 0xC0])
        result = network.parse_tcp_header(raw)
        assert result is None


class TestFormatFlags:
    """test tcp flags formatting"""

    def test_format_single_flag(self):
        """test formatting single flag"""
        result = network.format_flags(["SYN"])
        assert result == "SYN"

    def test_format_multiple_flags(self):
        """test formatting multiple flags"""
        result = network.format_flags(["SYN", "ACK"])
        assert result == "SYN,ACK"

    def test_format_no_flags(self):
        """test formatting empty flags list"""
        result = network.format_flags([])
        assert result == "NONE"


class TestCheckRoot:
    """test root privilege checking"""

    def test_check_root_true(self, mocker):
        """test root detection when root"""
        mocker.patch("os.geteuid", return_value=0)
        assert network._check_root() is True

    def test_check_root_false(self, mocker):
        """test root detection when not root"""
        mocker.patch("os.geteuid", return_value=1000)
        assert network._check_root() is False


class TestIcmpPing:
    """test icmp ping functionality"""

    def test_ping_no_root(self, mocker, capsys):
        """test ping without root privileges"""
        mocker.patch("modes.network._check_root", return_value=False)
        network.icmp_ping("8.8.8.8", count=1)
        captured = capsys.readouterr()
        assert "requires root privileges" in captured.out

    def test_ping_success(self, mocker, capsys):
        """test successful ping with response"""
        mocker.patch("modes.network._check_root", return_value=True)

        mock_resp = MagicMock()
        mock_resp.src = "8.8.8.8"
        mock_resp.ttl = 64
        mock_resp.haslayer = MagicMock(return_value=False)

        mocker.patch("modes.network.sr1", return_value=mock_resp)

        network.icmp_ping("8.8.8.8", count=1)
        captured = capsys.readouterr()
        assert "reply from 8.8.8.8" in captured.out
        assert "ttl=64" in captured.out

    def test_ping_timeout(self, mocker, capsys):
        """test ping with timeout"""
        mocker.patch("modes.network._check_root", return_value=True)
        mocker.patch("modes.network.sr1", return_value=None)

        network.icmp_ping("192.0.2.1", count=1)
        captured = capsys.readouterr()
        assert "timed out" in captured.out

    def test_ping_error(self, mocker, capsys):
        """test ping with error"""
        mocker.patch("modes.network._check_root", return_value=True)
        mocker.patch("modes.network.sr1", side_effect=Exception("network error"))

        network.icmp_ping("invalid", count=1)
        captured = capsys.readouterr()
        assert "error" in captured.out.lower()

    def test_ping_scapy_not_available(self, mocker, capsys):
        """test ping when scapy not available"""
        mocker.patch("modes.network.SCAPY_AVAILABLE", False)
        network.icmp_ping("8.8.8.8")
        captured = capsys.readouterr()
        assert "scapy not installed" in captured.out


class TestTcpSynScan:
    """test tcp syn scan functionality"""

    def test_syn_scan_no_root(self, mocker, capsys):
        """test syn scan without root privileges"""
        mocker.patch("modes.network._check_root", return_value=False)
        network.tcp_syn_scan("127.0.0.1", [80])
        captured = capsys.readouterr()
        assert "requires root privileges" in captured.out

    def test_syn_scan_open_port(self, mocker, capsys):
        """test syn scan detecting open port"""
        mocker.patch("modes.network._check_root", return_value=True)

        mock_resp = MagicMock()
        mock_resp.haslayer = MagicMock(return_value=True)
        mock_resp.__getitem__ = MagicMock(return_value=MagicMock(flags="SA"))

        mocker.patch("modes.network.sr1", return_value=mock_resp)
        mocker.patch("modes.network.IP")
        mocker.patch("modes.network.TCP")

        network.tcp_syn_scan("127.0.0.1", [80])
        captured = capsys.readouterr()
        assert "[OPEN] 80" in captured.out

    def test_syn_scan_closed_port(self, mocker, capsys):
        """test syn scan detecting closed port"""
        mocker.patch("modes.network._check_root", return_value=True)

        mock_resp = MagicMock()
        mock_resp.haslayer = MagicMock(return_value=True)
        mock_resp.__getitem__ = MagicMock(return_value=MagicMock(flags="RA"))

        mocker.patch("modes.network.sr1", return_value=mock_resp)

        network.tcp_syn_scan("127.0.0.1", [443])
        captured = capsys.readouterr()
        assert "[CLOSED] 443" in captured.out

    def test_syn_scan_filtered_port(self, mocker, capsys):
        """test syn scan with no response (filtered)"""
        mocker.patch("modes.network._check_root", return_value=True)
        mocker.patch("modes.network.sr1", return_value=None)

        network.tcp_syn_scan("127.0.0.1", [22])
        captured = capsys.readouterr()
        assert "filtered ports: 1" in captured.out

    def test_syn_scan_multiple_ports(self, mocker, capsys):
        """test syn scan with multiple ports"""
        mocker.patch("modes.network._check_root", return_value=True)

        def mock_sr1(pkt, **kwargs):
            mock = MagicMock()
            mock.haslayer = MagicMock(return_value=True)
            if pkt.dport == 80:
                mock.__getitem__ = MagicMock(return_value=MagicMock(flags="SA"))
            else:
                mock.__getitem__ = MagicMock(return_value=MagicMock(flags="RA"))
            return mock

        mocker.patch("modes.network.sr1", side_effect=mock_sr1)

        network.tcp_syn_scan("127.0.0.1", [80, 443])
        captured = capsys.readouterr()
        assert "scanning 2 ports" in captured.out

    def test_syn_scan_error(self, mocker, capsys):
        """test syn scan with error on one port"""
        mocker.patch("modes.network._check_root", return_value=True)
        mocker.patch("modes.network.sr1", side_effect=Exception("send error"))

        network.tcp_syn_scan("127.0.0.1", [80])
        captured = capsys.readouterr()
        assert "error scanning port 80" in captured.out


class TestCraftPacket:
    """test packet crafting functionality"""

    def test_craft_no_root(self, mocker, capsys):
        """test craft without root privileges"""
        mocker.patch("modes.network._check_root", return_value=False)
        network.craft_packet("IP(dst='8.8.8.8')/ICMP()")
        captured = capsys.readouterr()
        assert "requires root privileges" in captured.out

    def test_craft_icmp_packet(self, mocker, capsys):
        """test crafting icmp packet"""
        mocker.patch("modes.network._check_root", return_value=True)

        mock_pkt = MagicMock()
        mock_pkt.summary.return_value = "IP / ICMP"
        mock_pkt.__bytes__ = MagicMock(return_value=bytes(28))

        mock_resp = MagicMock()
        mock_resp.src = "8.8.8.8"
        mock_resp.haslayer = MagicMock(return_value=False)

        mocker.patch("modes.network.IP", return_value=mock_pkt)
        mocker.patch("modes.network.ICMP", return_value=MagicMock())
        mocker.patch("modes.network.sr1", return_value=mock_resp)

        network.craft_packet("IP(dst='8.8.8.8')/ICMP()")
        captured = capsys.readouterr()
        assert "packet layers" in captured.out

    def test_craft_tcp_packet(self, mocker, capsys):
        """test crafting tcp packet"""
        mocker.patch("modes.network._check_root", return_value=True)

        mock_tcp = MagicMock()
        mock_pkt = MagicMock()
        mock_pkt.summary.return_value = "IP / TCP"
        mock_pkt.__bytes__ = MagicMock(return_value=bytes(40))

        mock_resp = MagicMock()
        mock_resp.src = "1.1.1.1"
        mock_resp.haslayer = MagicMock(return_value=True)
        mock_resp.__getitem__ = MagicMock(return_value=MagicMock(flags="SA"))

        mocker.patch("modes.network.IP", return_value=mock_pkt)
        mocker.patch("modes.network.TCP", return_value=mock_tcp)
        mocker.patch("modes.network.sr1", return_value=mock_resp)

        network.craft_packet("IP(dst='1.1.1.1')/TCP(dport=80)")
        captured = capsys.readouterr()
        assert "response received" in captured.out

    def test_craft_no_response(self, mocker, capsys):
        """test crafting packet with no response"""
        mocker.patch("modes.network._check_root", return_value=True)

        mock_pkt = MagicMock()
        mock_pkt.summary.return_value = "IP / ICMP"
        mock_pkt.__bytes__ = MagicMock(return_value=bytes(28))

        mocker.patch("modes.network.IP", return_value=mock_pkt)
        mocker.patch("modes.network.ICMP", return_value=MagicMock())
        mocker.patch("modes.network.sr1", return_value=None)

        network.craft_packet("IP(dst='192.0.2.1')/ICMP()")
        captured = capsys.readouterr()
        assert "no response received" in captured.out

    def test_craft_invalid_spec(self, mocker, capsys):
        """test crafting with unsupported spec"""
        mocker.patch("modes.network._check_root", return_value=True)
        network.craft_packet("IP(dst='8.8.8.8')/UDP()")
        captured = capsys.readouterr()
        assert "only supports icmp and tcp" in captured.out

    def test_craft_scapy_not_available(self, mocker, capsys):
        """test craft when scapy not available"""
        mocker.patch("modes.network.SCAPY_AVAILABLE", False)
        network.craft_packet("IP(dst='8.8.8.8')/ICMP()")
        captured = capsys.readouterr()
        assert "scapy not installed" in captured.out
