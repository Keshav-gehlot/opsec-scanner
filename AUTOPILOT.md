# AUTOPILOT — OPSEC Scanner
## Queue
- [x] 1. Short human passwords: keep low-entropy `password=` values that look human-chosen (reduced severity 5.0, with a note) instead of dropping them as placeholders; placeholder detection; tests and README.
- [x] 2. Show the `note` field (e.g. "low-entropy human password") in the HTML, JSON and SARIF reports so users see why severity is reduced.
- [x] 3. Fuzzy identity correlation: match name and handle variants (case, separators, digits, transliteration) across findings, with tests for false merges.
- [x] 4. Document the risk-weight calibration (base severities, identity multiplier, exposure factor) in docs/RISK_CALIBRATION.md with worked examples taken from the tests.
- [ ] 5. Port unique features from the legacy repos OPSEC_leak_scanner, opsec-scan and opsec-scanning (read only; list what each has that this repo lacks, then port one at a time); tell Keshav when each is safe to archive.
- [x] 6. Local mypy run fails on numpy 2.x stubs with `python_version = "3.10"` (CI runs mypy on 3.12 only); pin or adjust the mypy config so it passes locally too.
## Run log
- 2026-12-21 (IST) ? app ? adjusted mypy python_version to 3.12 (matches CI) and fixed scan_routes target_label type so local mypy passes ? PENDING ? tests: pass (mypy clean: 65 source files) ? skills: none ? next: done (2,3,4,6 complete) ? blockers: platform_client tests + WeasyPrint PDF tests fail in this env (preexisting/env deps)
- 2026-12-21 (IST) ? app ? documented risk-weight calibration (actual severities/multipliers/exposure/bands) with worked examples from real code values ? PENDING ? tests: pass (value spot-checks via code; no code behavior change) ? skills: none ? next: 6 ? blockers: none
- 2026-12-21 (IST) ? app ? fuzzy identity correlation for name/handle variants (case/separators/digits/Latin transliteration) with false-merge guards/tests ? 70775bb ? tests: pass (11 passed identity_graph; 28 passed identity/pattern/risk) ? skills: none ? next: 4 ? blockers: none
- 2026-12-21 (IST) ? app ? surfaced ScannedMatch.note in HTML/JSON/SARIF reports (note field + message/note line) with tests ? 0f0d71a ? tests: pass (18 passed; targeted report tests) ? skills: none ? next: 3 ? blockers: none
- 2026-12-07 (IST) · app · short human passwords kept at severity 5.0 with a note; placeholder detection (template markers, bare placeholder words, sequences); 15 new tests; README · 709a7e3 (main) · tests: pass (173 passed, 1 skipped; mypy --python-version 3.12 clean; 3 of 3 mutations of the new branch caught) · skills: engineering:testing-strategy, anthropic-skills:ponytail · next: 2 · blockers: none
