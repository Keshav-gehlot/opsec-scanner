"""The ScannedMatch.note (why severity was reduced) must reach every report format."""
import json

import pytest

from opsec_scanner.analysis.patterns import ScannedMatch, scan_findings
from opsec_scanner.config import TargetProfile
from opsec_scanner.models import RawFinding, SourceType
from opsec_scanner.output.dashboard import _build_html, render_dashboard
from opsec_scanner.output.json_export import export_json
from opsec_scanner.output.sarif_export import export_sarif
from opsec_scanner.scoring.risk_engine import score_findings

NOTE = "low-entropy human password"


def _scored(note):
    finding = RawFinding(source_type=SourceType.GIT_PATCH, raw_text="password=hunter22", origin="repo/app.py")
    match = ScannedMatch(finding=finding, rule_id="generic_secret", category="credentials",
                         base_severity=5.0, matched_text="hunter22", note=note)
    return score_findings([match], TargetProfile(name="Test"))


def _human_password_scored():
    # Real path: the pattern engine itself attaches the note.
    finding = RawFinding(source_type=SourceType.GIT_PATCH, raw_text="password=hunter22", origin="repo/app.py")
    matches = [m for m in scan_findings([finding]) if m.note]
    assert matches, "scanner no longer notes short human passwords"
    return score_findings(matches, TargetProfile(name="Test"))


def test_json_includes_note(tmp_path):
    out = tmp_path / "r.json"
    export_json(_human_password_scored(), out)
    assert json.loads(out.read_text())["findings"][0]["note"] == NOTE


def test_json_note_is_null_when_absent(tmp_path):
    out = tmp_path / "r.json"
    export_json(_scored(None), out)
    assert json.loads(out.read_text())["findings"][0]["note"] is None


def test_sarif_includes_note_in_message_and_properties(tmp_path):
    out = tmp_path / "r.sarif"
    export_sarif(_human_password_scored(), out)
    result = json.loads(out.read_text())["runs"][0]["results"][0]
    assert result["properties"]["note"] == NOTE
    assert NOTE in result["message"]["text"]
    assert "hunter22" not in out.read_text()  # note must not undo redaction


def test_sarif_omits_note_when_absent(tmp_path):
    out = tmp_path / "r.sarif"
    export_sarif(_scored(None), out)
    result = json.loads(out.read_text())["runs"][0]["results"][0]
    assert "note" not in result["properties"]
    assert "note:" not in result["message"]["text"]


@pytest.mark.parametrize("mode", ["interactive", "static_redacted", "static_revealed"])
def test_html_shows_note(tmp_path, mode):
    html = _build_html(_human_password_scored(), mode=mode)
    assert "Severity note" in html and NOTE in html


def test_html_escapes_note(tmp_path):
    out = tmp_path / "r.html"
    render_dashboard(_scored("<b>x</b>"), out)
    html = out.read_text(encoding="utf-8")
    assert "<b>x</b>" not in html and "&lt;b&gt;x&lt;/b&gt;" in html


def test_html_has_no_note_row_when_absent(tmp_path):
    out = tmp_path / "r.html"
    render_dashboard(_scored(None), out)
    assert "Severity note" not in out.read_text(encoding="utf-8")
