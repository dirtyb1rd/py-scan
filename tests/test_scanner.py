# dont need to import pytest for current simple use cases
# import pytest
from modes.scanner import extract_links


def test_extract_links_empty():
    """test that empty html returns empty list"""
    assert extract_links("", "http://example.com") == []


def test_extract_links_basic():
    """test basic link extraction"""
    html = '<a href="/test">link</a>'
    links = extract_links(html, "http://example.com")
    assert "http://example.com/test" in links
