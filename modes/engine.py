import asyncio
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlparse

try:
    from playwright.async_api import async_playwright, Page, Browser

    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False


class Severity(Enum):
    """vulnerability severity levels"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Finding:
    """represents a security finding"""

    vuln_type: str
    severity: Severity
    url: str
    evidence: str
    remediation: Optional[str] = None
    request_data: Optional[str] = None
    response_data: Optional[str] = None


@dataclass
class ScanResult:
    """results from scanning a single page"""

    url: str
    findings: list[Finding] = field(default_factory=list)
    scan_time: float = 0.0
    page_html: Optional[str] = None
    screenshot_path: Optional[str] = None
    error: Optional[str] = None


@dataclass
class CrawlResult:
    """results from crawling"""

    urls_discovered: list[str] = field(default_factory=list)
    urls_scanned: list[str] = field(default_factory=list)
    scan_results: list[ScanResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None


@dataclass
class DASTConfig:
    """configuration for dast scan"""

    target: str
    max_depth: int = 2
    max_pages: int = 50
    workers: int = 3
    headless: bool = True
    output_dir: str = "dast-results"
    same_domain_only: bool = True  # todo: add subdomain support
    # todo: add auth support (cookies, tokens, login forms)


class XSSScanner:
    """scanner for xss vulnerabilities"""

    # common xss payloads for testing
    PAYLOADS = [
        "<script>alert('xss')</script>",
        "<img src=x onerror=alert('xss')>",
        "';alert('xss');//",
        "<svg onload=alert('xss')>",
        "javascript:alert('xss')",
    ]

    def __init__(self):
        self.findings: list[Finding] = []

    async def scan(self, page: Page, url: str) -> list[Finding]:
        """scan page for xss vulnerabilities"""
        findings = []

        try:
            # check for reflected xss in url parameters
            findings.extend(await self._check_reflected_xss(page, url))

            # check for dom-based xss
            findings.extend(await self._check_dom_xss(page, url))

            # check for stored xss indicators
            findings.extend(await self._check_stored_xss(page, url))

        except Exception as e:
            # log error and continue
            print(f"[!] error during xss scan of {url}: {e}")

        return findings

    async def _check_reflected_xss(self, page: Page, url: str) -> list[Finding]:
        """check for reflected xss vulnerabilities"""
        findings = []

        try:
            # get all input fields
            inputs = await page.query_selector_all("input, textarea")

            for inp in inputs:
                input_type = await inp.get_attribute("type") or "text"
                input_name = await inp.get_attribute("name") or "unknown"

                # skip non-text inputs
                if input_type not in ["text", "search", "url", "email"]:
                    continue

                # test each payload
                for payload in self.PAYLOADS[:2]:  # use first 2 payloads for speed
                    try:
                        await inp.fill(payload)
                        await inp.press("Enter")
                        await page.wait_for_load_state("networkidle")

                        # check if payload is reflected
                        page_content = await page.content()
                        if payload in page_content:
                            findings.append(
                                Finding(
                                    vuln_type="reflected_xss",
                                    severity=Severity.HIGH,
                                    url=url,
                                    evidence=f"input '{input_name}' reflects payload: {payload[:30]}...",
                                    remediation="validate and sanitize all user input",
                                )
                            )
                            break  # found vuln, move to next input

                        # go back to test next input
                        await page.go_back()
                        await page.wait_for_load_state("networkidle")

                    except Exception as e:
                        print(f"[!] error testing payload on {input_name}: {e}")
                        continue

        except Exception as e:
            print(f"[!] error in reflected xss check: {e}")

        return findings

    async def _check_dom_xss(self, page: Page, url: str) -> list[Finding]:
        """check for dom-based xss vulnerabilities"""
        findings = []

        try:
            # check for dangerous dom sinks
            dangerous_sinks = [
                "innerHTML",
                "outerHTML",
                "document.write",
                "eval(",
                "setTimeout(",
                "setInterval(",
                "location.href",
                "location.replace",
            ]

            page_source = await page.content()

            for sink in dangerous_sinks:
                if sink in page_source:
                    # check if user input reaches sink
                    findings.append(
                        Finding(
                            vuln_type="potential_dom_xss",
                            severity=Severity.MEDIUM,
                            url=url,
                            evidence=f"dangerous dom sink found: {sink}",
                            remediation="avoid using innerHTML with user input, use textContent instead",
                        )
                    )

        except Exception as e:
            print(f"[!] error in dom xss check: {e}")

        return findings

    async def _check_stored_xss(self, page: Page, url: str) -> list[Finding]:
        """check for indicators of stored xss"""
        findings = []

        try:
            # look for common xss indicators in page content
            page_content = await page.content()

            # check for suspicious patterns
            suspicious_patterns = [
                (r"<script>\s*alert\s*\(", "potential stored xss script"),
                (
                    r'on\w+\s*=\s*["\']?javascript:',
                    "inline event handler with javascript",
                ),
            ]

            for pattern, description in suspicious_patterns:
                if re.search(pattern, page_content, re.IGNORECASE):
                    findings.append(
                        Finding(
                            vuln_type="potential_stored_xss",
                            severity=Severity.HIGH,
                            url=url,
                            evidence=description,
                            remediation="sanitize output before rendering in browser",
                        )
                    )

        except Exception as e:
            print(f"[!] error in stored xss check: {e}")

        return findings


class PageCrawler:
    """async page crawler using playwright"""

    def __init__(self, config: DASTConfig):
        self.config = config
        self.visited_urls: set[str] = set()
        self.urls_to_visit: list[str] = []
        self.semaphore = asyncio.Semaphore(config.workers)
        self.base_domain = urlparse(config.target).netloc

    def _is_same_domain(self, url: str) -> bool:
        """check if url is same domain as target"""
        if not self.config.same_domain_only:
            return True
        target_domain = urlparse(url).netloc
        return target_domain == self.base_domain

    def _normalize_url(self, url: str) -> str:
        """normalize url for deduplication"""
        parsed = urlparse(url)
        # remove fragment
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

    async def discover_links(self, page: Page, current_url: str) -> list[str]:
        """discover links on current page"""
        links = []

        try:
            # get all anchor tags
            elements = await page.query_selector_all("a[href]")

            for element in elements:
                try:
                    href = await element.get_attribute("href")
                    if href:
                        # convert relative to absolute
                        full_url = urljoin(current_url, href)
                        normalized = self._normalize_url(full_url)

                        # check if should crawl
                        if (
                            normalized not in self.visited_urls
                            and self._is_same_domain(full_url)
                            and normalized not in self.urls_to_visit
                        ):
                            links.append(normalized)

                except Exception as e:
                    print(f"[!] error getting href: {e}")
                    continue

        except Exception as e:
            print(f"[!] error discovering links: {e}")

        return links

    async def crawl_page(self, browser: Browser, url: str, depth: int) -> ScanResult:
        """crawl single page and scan for vulnerabilities"""
        async with self.semaphore:
            start_time = time.time()

            try:
                context = await browser.new_context()
                page = await context.new_page()

                # navigate to page
                await page.goto(url, wait_until="networkidle", timeout=30000)

                # get page content
                page_html = await page.content()

                # scan for xss
                scanner = XSSScanner()
                findings = await scanner.scan(page, url)

                # save screenshot
                screenshot_path = None
                if findings:
                    screenshot_dir = Path(self.config.output_dir) / "screenshots"
                    screenshot_dir.mkdir(parents=True, exist_ok=True)
                    screenshot_path = str(
                        screenshot_dir / f"finding_{int(time.time())}.png"
                    )
                    await page.screenshot(path=screenshot_path)

                await context.close()

                scan_time = time.time() - start_time

                return ScanResult(
                    url=url,
                    findings=findings,
                    scan_time=scan_time,
                    page_html=page_html if findings else None,
                    screenshot_path=screenshot_path,
                )

            except Exception as e:
                print(f"[!] error crawling {url}: {e}")
                return ScanResult(
                    url=url,
                    error=str(e),
                    scan_time=time.time() - start_time,
                )

    async def crawl(self, browser: Browser) -> CrawlResult:
        """breadth-first crawl starting from target"""
        result = CrawlResult(start_time=datetime.now())

        # initialize with target url
        self.urls_to_visit.append(self.config.target)
        current_depth = 0

        while (
            self.urls_to_visit
            and current_depth < self.config.max_depth
            and len(self.visited_urls) < self.config.max_pages
        ):
            # get urls at current depth level
            level_urls = self.urls_to_visit.copy()
            self.urls_to_visit = []

            print(f"[*] crawling depth {current_depth}: {len(level_urls)} urls")

            # process all urls at this depth concurrently
            tasks = [self.crawl_page(browser, url, current_depth) for url in level_urls]
            scan_results = await asyncio.gather(*tasks, return_exceptions=True)

            # process results
            for url, scan_result in zip(level_urls, scan_results):
                self.visited_urls.add(self._normalize_url(url))

                if isinstance(scan_result, Exception):
                    result.errors.append(f"{url}: {scan_result}")
                    continue

                result.scan_results.append(scan_result)
                result.urls_scanned.append(url)

                # discover new links for next depth level
                if current_depth < self.config.max_depth - 1:
                    # we need to rediscover links - simplified for now
                    # in production, we'd cache the page object
                    pass

            current_depth += 1

            # small delay between depths
            await asyncio.sleep(0.5)

        result.end_time = datetime.now()
        return result


class ReportGenerator:
    """generates html reports from scan results"""

    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate_html(self, crawl_result: CrawlResult, config: DASTConfig) -> str:
        """generate html report"""
        report_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # count findings by severity
        severity_counts = {sev.value: 0 for sev in Severity}
        total_findings = 0

        for scan in crawl_result.scan_results:
            for finding in scan.findings:
                severity_counts[finding.severity.value] += 1
                total_findings += 1

        # build findings table
        findings_html = ""
        for scan in crawl_result.scan_results:
            for finding in scan.findings:
                findings_html += f"""
                <tr>
                    <td>{finding.vuln_type}</td>
                    <td><span class="severity {finding.severity.value}">{finding.severity.value}</span></td>
                    <td><a href="{finding.url}">{finding.url}</a></td>
                    <td>{finding.evidence}</td>
                    <td>{finding.remediation or "N/A"}</td>
                </tr>
                """

        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>DAST Scan Report - {config.target}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 20px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }}
        h1 {{ color: #333; border-bottom: 2px solid #007bff; padding-bottom: 10px; }}
        .summary {{ background: #f8f9fa; padding: 15px; border-radius: 5px; margin: 20px 0; }}
        .severity {{ padding: 3px 8px; border-radius: 3px; font-weight: bold; }}
        .critical {{ background: #dc3545; color: white; }}
        .high {{ background: #fd7e14; color: white; }}
        .medium {{ background: #ffc107; color: black; }}
        .low {{ background: #17a2b8; color: white; }}
        .info {{ background: #6c757d; color: white; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background: #007bff; color: white; }}
        tr:hover {{ background: #f5f5f5; }}
        .error {{ color: #dc3545; }}
        .stats {{ display: flex; gap: 20px; margin: 20px 0; }}
        .stat-box {{ background: #e9ecef; padding: 15px; border-radius: 5px; text-align: center; flex: 1; }}
        .stat-number {{ font-size: 24px; font-weight: bold; color: #007bff; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>DAST Security Scan Report</h1>
        
        <div class="summary">
            <h2>Scan Summary</h2>
            <p><strong>Target:</strong> {config.target}</p>
            <p><strong>Scan Date:</strong> {report_time}</p>
            <p><strong>Pages Scanned:</strong> {len(crawl_result.urls_scanned)}</p>
            <p><strong>Total Findings:</strong> {total_findings}</p>
            
            <div class="stats">
                <div class="stat-box">
                    <div class="stat-number">{severity_counts["critical"]}</div>
                    <div>Critical</div>
                </div>
                <div class="stat-box">
                    <div class="stat-number">{severity_counts["high"]}</div>
                    <div>High</div>
                </div>
                <div class="stat-box">
                    <div class="stat-number">{severity_counts["medium"]}</div>
                    <div>Medium</div>
                </div>
                <div class="stat-box">
                    <div class="stat-number">{severity_counts["low"]}</div>
                    <div>Low</div>
                </div>
            </div>
        </div>
        
        <h2>Vulnerability Details</h2>
        <table>
            <thead>
                <tr>
                    <th>Type</th>
                    <th>Severity</th>
                    <th>URL</th>
                    <th>Evidence</th>
                    <th>Remediation</th>
                </tr>
            </thead>
            <tbody>
                {findings_html}
            </tbody>
        </table>
        
        <h2>Scan Details</h2>
        <p><strong>Scan Duration:</strong> {crawl_result.end_time - crawl_result.start_time if crawl_result.end_time and crawl_result.start_time else "N/A"}</p>
        <p><strong>Max Depth:</strong> {config.max_depth}</p>
        <p><strong>Workers:</strong> {config.workers}</p>
        
        {f'<h3>Errors ({len(crawl_result.errors)})</h3><ul class="error">' + "".join([f"<li>{e}</li>" for e in crawl_result.errors]) + "</ul>" if crawl_result.errors else ""}
    </div>
</body>
</html>"""

        return html

    def save_report(self, crawl_result: CrawlResult, config: DASTConfig) -> str:
        """save html report to file"""
        html = self.generate_html(crawl_result, config)

        report_path = self.output_dir / f"dast-report-{int(time.time())}.html"
        report_path.write_text(html, encoding="utf-8")

        return str(report_path)


class DASTEngine:
    """main dast engine for async web application security testing"""

    def __init__(self, config: DASTConfig):
        self.config = config
        self.crawler: Optional[PageCrawler] = None
        self.report_gen: Optional[ReportGenerator] = None

    async def run(self) -> str:
        """run full dast scan and return report path"""
        if not PLAYWRIGHT_AVAILABLE:
            raise ImportError("playwright not available. run: uv add playwright")

        print(f"[*] starting dast scan of {self.config.target}")
        print(f"[*] max depth: {self.config.max_depth}, workers: {self.config.workers}")

        # initialize components
        self.crawler = PageCrawler(self.config)
        self.report_gen = ReportGenerator(self.config.output_dir)

        # run scan with playwright
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=self.config.headless)

            try:
                # perform crawl and scan
                crawl_result = await self.crawler.crawl(browser)

                # generate report
                report_path = self.report_gen.save_report(crawl_result, self.config)

                # print summary
                total_findings = sum(len(s.findings) for s in crawl_result.scan_results)
                print("[+] scan complete")
                print(f"[+] pages scanned: {len(crawl_result.urls_scanned)}")
                print(f"[+] findings: {total_findings}")
                print(f"[+] report saved: {report_path}")

                return report_path

            finally:
                await browser.close()


async def run_dast(
    target: str,
    max_depth: int = 2,
    max_pages: int = 50,
    workers: int = 3,
    headless: bool = True,
    output_dir: str = "dast-results",
) -> str:
    """convenience function to run dast scan"""
    config = DASTConfig(
        target=target,
        max_depth=max_depth,
        max_pages=max_pages,
        workers=workers,
        headless=headless,
        output_dir=output_dir,
    )

    engine = DASTEngine(config)
    return await engine.run()
