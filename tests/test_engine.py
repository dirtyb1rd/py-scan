import asyncio
import pytest
from unittest.mock import AsyncMock, patch
from modes.engine import (
    DASTEngine,
    DASTConfig,
    XSSScanner,
    PageCrawler,
    ReportGenerator,
    Severity,
    Finding,
    ScanResult,
    CrawlResult,
)


class TestDASTConfig:
    """test dast configuration dataclass"""

    def test_config_creation(self):
        """test creating config with default values"""
        config = DASTConfig(target="https://example.com")
        assert config.target == "https://example.com"
        assert config.max_depth == 2
        assert config.workers == 3
        assert config.headless is True

    def test_config_custom_values(self):
        """test creating config with custom values"""
        config = DASTConfig(
            target="https://test.com", max_depth=5, workers=10, headless=False
        )
        assert config.max_depth == 5
        assert config.workers == 10
        assert config.headless is False


class TestSeverity:
    """test severity enum"""

    def test_severity_values(self):
        """test severity enum has correct values"""
        assert Severity.CRITICAL.value == "critical"
        assert Severity.HIGH.value == "high"
        assert Severity.MEDIUM.value == "medium"
        assert Severity.LOW.value == "low"
        assert Severity.INFO.value == "info"


class TestFinding:
    """test finding dataclass"""

    def test_finding_creation(self):
        """test creating a finding"""
        finding = Finding(
            vuln_type="xss",
            severity=Severity.HIGH,
            url="https://example.com",
            evidence="script tag found",
            remediation="sanitize input",
        )
        assert finding.vuln_type == "xss"
        assert finding.severity == Severity.HIGH
        assert finding.url == "https://example.com"


class TestXSSScanner:
    """test xss scanner functionality"""

    @pytest.fixture
    def mock_page(self):
        """create mock playwright page"""
        page = AsyncMock()
        page.content = AsyncMock(return_value="<html></html>")
        page.query_selector_all = AsyncMock(return_value=[])
        return page

    @pytest.mark.asyncio
    async def test_scanner_creation(self):
        """test xss scanner initialization"""
        scanner = XSSScanner()
        assert len(scanner.PAYLOADS) > 0

    @pytest.mark.asyncio
    async def test_scan_with_mock_page(self, mock_page):
        """test scanning with mocked page"""
        scanner = XSSScanner()
        findings = await scanner.scan(mock_page, "https://example.com")
        assert isinstance(findings, list)


class TestPageCrawler:
    """test page crawler functionality"""

    @pytest.fixture
    def crawler(self):
        """create crawler instance"""
        config = DASTConfig(target="https://example.com", workers=2)
        return PageCrawler(config)

    def test_crawler_initialization(self, crawler):
        """test crawler setup"""
        assert crawler.config.target == "https://example.com"
        assert crawler.base_domain == "example.com"
        assert len(crawler.visited_urls) == 0

    def test_is_same_domain(self, crawler):
        """test domain checking"""
        assert crawler._is_same_domain("https://example.com/page") is True
        assert crawler._is_same_domain("https://other.com/page") is False

    def test_normalize_url(self, crawler):
        """test url normalization"""
        normalized = crawler._normalize_url("https://example.com/page#section")
        assert "#" not in normalized


class TestReportGenerator:
    """test report generation"""

    @pytest.fixture
    def generator(self, tmp_path):
        """create report generator"""
        return ReportGenerator(str(tmp_path))

    def test_report_generation(self, generator):
        """test generating html report"""
        config = DASTConfig(target="https://example.com")
        crawl_result = CrawlResult()

        html = generator.generate_html(crawl_result, config)
        assert "DAST Security Scan Report" in html
        assert "https://example.com" in html

    def test_report_with_findings(self, generator):
        """test report with vulnerabilities"""
        config = DASTConfig(target="https://example.com")
        finding = Finding(
            vuln_type="xss",
            severity=Severity.HIGH,
            url="https://example.com/page",
            evidence="script tag",
        )
        scan_result = ScanResult(url="https://example.com/page", findings=[finding])
        crawl_result = CrawlResult(scan_results=[scan_result])

        html = generator.generate_html(crawl_result, config)
        assert "xss" in html
        assert "HIGH" in html or "high" in html.lower()


class TestDASTEngine:
    """test dast engine main functionality"""

    @pytest.fixture
    def engine(self):
        """create dast engine"""
        config = DASTConfig(target="https://example.com", max_depth=1)
        return DASTEngine(config)

    @pytest.mark.asyncio
    async def test_engine_initialization(self, engine):
        """test engine setup"""
        assert engine.config.target == "https://example.com"
        assert engine.crawler is None
        assert engine.report_gen is None

    @pytest.mark.asyncio
    async def test_run_without_playwright(self, engine):
        """test that engine raises error without playwright"""
        with patch("modes.engine.PLAYWRIGHT_AVAILABLE", False):
            with pytest.raises(ImportError):
                await engine.run()


class TestAsyncPatterns:
    """test async functionality"""

    @pytest.mark.asyncio
    async def test_async_mock_usage(self):
        """test that async mocks work correctly"""
        mock = AsyncMock()
        mock.return_value = "test"
        result = await mock()
        assert result == "test"

    @pytest.mark.asyncio
    async def test_concurrent_execution(self):
        """test basic async concurrency"""

        async def task(n):
            return n * 2

        results = await asyncio.gather(task(1), task(2), task(3))
        assert results == [2, 4, 6]
