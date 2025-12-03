from unittest.mock import mock_open, patch, MagicMock
from forensics import scan_pii, get_strings, extract_exif


def test_scan_pii_emails(capsys):
    """test email detection in files"""
    mock_content = "contact us at test@example.com or admin@site.org"
    with patch("builtins.open", mock_open(read_data=mock_content)):
        scan_pii("test.txt")

    captured = capsys.readouterr()
    assert "test@example.com" in captured.out
    assert "admin@site.org" in captured.out


def test_scan_pii_ips(capsys):
    """test ip address detection in files"""
    mock_content = "server located at 192.168.1.1 and 10.0.0.1"
    with patch("builtins.open", mock_open(read_data=mock_content)):
        scan_pii("test.txt")

    captured = capsys.readouterr()
    assert "192.168.1.1" in captured.out
    assert "10.0.0.1" in captured.out


def test_get_strings_basic(capsys):
    """test string extraction from binary data"""
    mock_binary = b"test\x00\x01data\xffmore"
    with patch("builtins.open", mock_open(read_data=mock_binary)):
        get_strings("test.bin", min_len=4)

    captured = capsys.readouterr()
    assert "test" in captured.out
    assert "data" in captured.out
    assert "more" in captured.out


def test_get_strings_min_length(capsys):
    """test minimum length filtering"""
    mock_binary = b"ab\x00test\x00hi"
    with patch("builtins.open", mock_open(read_data=mock_binary)):
        get_strings("test.bin", min_len=4)

    captured = capsys.readouterr()
    assert "test" in captured.out
    # short strings should not appear
    assert "ab" not in captured.out or "found 1 strings" in captured.out


def test_extract_exif_with_data(mocker, capsys):
    """test exif extraction with valid data"""
    mock_image = MagicMock()
    mock_exif = {271: "Canon", 272: "EOS"}
    mock_image.getexif.return_value = mock_exif

    mocker.patch("PIL.Image.open", return_value=mock_image)
    mocker.patch(
        "PIL.ExifTags.TAGS.get",
        side_effect=lambda k, d: {271: "Make", 272: "Model"}.get(k, d),
    )

    extract_exif("test.jpg")

    captured = capsys.readouterr()
    assert "Make: Canon" in captured.out
    assert "Model: EOS" in captured.out


def test_extract_exif_no_data(mocker, capsys):
    """test exif extraction with no metadata"""
    mock_image = MagicMock()
    mock_image.getexif.return_value = None

    mocker.patch("PIL.Image.open", return_value=mock_image)

    extract_exif("test.jpg")

    captured = capsys.readouterr()
    assert "no exif found" in captured.out
