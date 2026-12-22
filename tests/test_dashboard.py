from pathlib import Path
from html.parser import HTMLParser

from opsec_scanner.output.dashboard import render_dashboard, _build_html
from opsec_scanner.analysis.patterns import ScannedMatch
from opsec_scanner.scoring.risk_engine import score_findings
from opsec_scanner.config import TargetProfile
from opsec_scanner.models import RawFinding, SourceType


class _StrictParser(HTMLParser):
    """Fails on malformed tag nesting — catches f-string/template bugs
    that would otherwise only surface as a broken render in a browser."""

    void_elements = {"meta", "link", "br", "img", "input", "hr"}

    def __init__(self):
        super().__init__()
        self.stack = []

    def handle_starttag(self, tag, attrs):
        if tag not in self.void_elements:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        assert self.stack and self.stack[-1] == tag, f"mismatched closing tag </{tag}>, stack was {self.stack}"
        self.stack.pop()


def _sample_scored(profile):
    finding = RawFinding(source_type=SourceType.GIT_PATCH, raw_text="AKIAIOSFODNN7EXAMPLE", origin="repo/secret.txt", context="commit abc123")
    match = ScannedMatch(finding=finding, rule_id="aws_access_key", category="credentials", base_severity=9.5, matched_text="AKIAIOSFODNN7EXAMPLE")
    return score_findings([match], profile)


def test_dashboard_renders_valid_html_with_findings(tmp_path):
    profile = TargetProfile(name="Test")
    scored = _sample_scored(profile)
    output = tmp_path / "report.html"

    render_dashboard(scored, output)

    html = output.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html
    assert "AKIAIOSFODNN7EXAMPLE" in html  # revealed value present (behind <details>)
    assert "█" in html  # redaction bar present

    parser = _StrictParser()
    parser.feed(html)
    assert parser.stack == [], f"unclosed tags: {parser.stack}"


def test_dashboard_renders_clean_record_state(tmp_path):
    output = tmp_path / "report_empty.html"
    render_dashboard([], output)

    html = output.read_text(encoding="utf-8")
    assert "RECORD CLEAN" in html

    parser = _StrictParser()
    parser.feed(html)
    assert parser.stack == []


def test_dashboard_escapes_html_in_matched_text(tmp_path):
    profile = TargetProfile(name="Test")
    finding = RawFinding(
        source_type=SourceType.GIT_PATCH,
        raw_text='<script>alert(1)</script>',
        origin="repo",
        context="test",
    )
    match = ScannedMatch(finding=finding, rule_id="test_rule", category="credentials", base_severity=9.0, matched_text='<script>alert(1)</script>')
    scored = score_findings([match], profile)

    output = tmp_path / "report_xss.html"
    render_dashboard(scored, output)
    html = output.read_text(encoding="utf-8")

    # The raw payload must never appear unescaped — this would be a
    # stored-XSS-in-a-local-file bug if a scanned repo/media file
    # contained a crafted string that got templated straight into the report.
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_interactive_mode_loads_web_fonts(tmp_path):
    profile = TargetProfile(name="Test")
    finding = RawFinding(source_type=SourceType.GIT_PATCH, raw_text="test", origin="repo")
    match = ScannedMatch(finding=finding, rule_id="test_rule", category="credentials", base_severity=9.0, matched_text="test")
    scored = score_findings([match], profile)

    html = _build_html(scored, mode="interactive")
    assert "fonts.googleapis.com" in html


def test_static_modes_have_no_external_font_dependency(tmp_path):
    # Regression test: PDF export (via WeasyPrint) previously always
    # fetched Google Fonts over the network at render time, even though
    # PDF generation is exactly the case that runs unattended (CI, a
    # cron'd scan, a pre-push hook) and shouldn't depend on reaching an
    # external CDN. Static modes must render with zero external requests.
    profile = TargetProfile(name="Test")
    finding = RawFinding(source_type=SourceType.GIT_PATCH, raw_text="test", origin="repo")
    match = ScannedMatch(finding=finding, rule_id="test_rule", category="credentials", base_severity=9.0, matched_text="test")
    scored = score_findings([match], profile)

    for mode in ("static_redacted", "static_revealed"):
        html = _build_html(scored, mode=mode)
        assert "fonts.googleapis.com" not in html, f"mode={mode} should not fetch external fonts"
        assert "googleapis" not in html, f"mode={mode} should have zero external font references"


def test_dashboard_escapes_untrusted_category_label(tmp_path):
    profile = TargetProfile(name="Test")
    finding = RawFinding(source_type=SourceType.GIT_PATCH, raw_text="test", origin="repo")
    match = ScannedMatch(
        finding=finding,
        rule_id="test_rule",
        category="<img src=x onerror=alert(1)>",
        base_severity=9.0,
        matched_text="test",
    )
    html = _build_html(score_findings([match], profile), mode="interactive")
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;Img Src=X Onerror=Alert(1)&gt;" in html


def test_dashboard_shows_note_for_reduced_severity(tmp_path):
    profile = TargetProfile(name="Test")
    finding = RawFinding(source_type=SourceType.GIT_PATCH, raw_text="password=hunter22", origin="repo/config.py", context="commit abc")
    match = ScannedMatch(
        finding=finding,
        rule_id="generic_password",
        category="credentials",
        base_severity=5.0,
        matched_text="password=hunter22",
        entropy_score=1.0,
        note="low-entropy human password",
    )
    scored = score_findings([match], profile)
    output = tmp_path / "report.html"
    render_dashboard(scored, output)
    html = output.read_text(encoding="utf-8")
    assert "low-entropy human password" in html
    assert "Note:" in html
