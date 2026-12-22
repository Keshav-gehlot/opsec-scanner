# Risk-weight calibration

This document records the **actual** scoring constants used by `opsec_scanner` (code + `rules/patterns.yaml`) and shows worked examples derived from them. It is not a claim that the weights are empirically perfect; they are calibrated defaults meant to surface real leaks before public exposure.

## Formula (code)

From `opsec_scanner/scoring/risk_engine.py`:

- `risk_score = S_base * C_target * V_exposure`
- The score is clamped to `10.0` for display (`min(risk_score, 10.0)`).
- Findings are sorted descending by `risk_score`.

Where:
- `S_base` = rule `base_severity` (from `opsec_scanner/rules/patterns.yaml`, or a reduced severity set by code for special cases).
- `C_target` = identity correlation multiplier (from `opsec_scanner/analysis/identity_graph.py`).
- `V_exposure` = exposure reach factor (from `opsec_scanner/scoring/risk_engine.py`).

## Base severities (`S_base`)

Source: `opsec_scanner/rules/patterns.yaml` (loaded by `analysis/patterns.py`). Values below are the rule defaults in the repo.

| Rule | Category | Base severity | Entropy check |
|---|---:|---:|:---:|
| private_key_block | credentials | 10.0 | no |
| aws_access_key | credentials | 9.5 | no |
| gcp_service_account_key | credentials | 9.5 | no |
| github_pat | credentials | 9.5 | no |
| anthropic_api_key | credentials | 9.0 | no |
| azure_connection_string | credentials | 9.0 | no |
| db_connection_string | credentials | 9.0 | no |
| openai_api_key | credentials | 9.0 | no |
| stripe_key | credentials | 9.0 | no |
| credit_card_number | financial | 8.5 | no |
| generic_jwt | credentials | 8.5 | no |
| sendgrid_api_key | credentials | 8.5 | no |
| slack_token | credentials | 8.5 | no |
| aadhaar_number | personal_id | 8.0 | no |
| google_api_key | credentials | 8.0 | no |
| npm_token | credentials | 8.0 | no |
| ssh_private_key_indicator | credentials | 8.0 | no |
| telegram_bot_token | credentials | 8.0 | no |
| twilio_api_key | credentials | 8.0 | no |
| us_ssn | personal_id | 8.0 | no |
| chat_webhook_url | credentials | 7.5 | no |
| internal_hostname | infrastructure | 7.5 | no |
| generic_api_key_assignment | credentials | 7.0 | yes |
| iban | financial | 7.0 | no |
| generic_bearer_token | credentials | 6.5 | yes |
| indian_pan | personal_id | 6.5 | no |
| internal_ip_range | infrastructure | 6.5 | no |
| staging_dev_url | infrastructure | 6.0 | no |
| personal_email_domain | personal | 4.5 | no |
| phone_number | personal | 3.5 | no |
| macos_local_hostname | system | 3.0 | no |
| unix_home_path | system | 2.5 | no |
| windows_home_path | system | 2.5 | no |

### Special-case severity adjustment

`analysis/patterns.py` keeps low-entropy human passwords (detected by `looks_like_human_password`) instead of dropping them as placeholders:

- rule: `generic_api_key_assignment` (base 7.0, entropy-checked)
- kept human-password severity: `HUMAN_PASSWORD_SEVERITY = 5.0`
- note attached to the match: `"low-entropy human password"`

## Identity multiplier (`C_target`)

Source: `opsec_scanner/analysis/identity_graph.py`.

| Constant | Value | Meaning |
|---|---:|---|
| CONFIDENCE_DIRECT_MATCH | 1.5 | Exact match against a known identity string (word-bounded for names/handles) |
| CONFIDENCE_VARIANT_MATCH | 1.4 | Normalized variant match (case, separators, trailing digits, Latin transliteration) for names/handles |
| CONFIDENCE_PROXIMITY_MATCH | 1.3 | GPS within `GPS_PROXIMITY_RADIUS_KM = 5.0` km of a known home/office coordinate |
| CONFIDENCE_DOMAIN_MATCH | 1.2 | Domain-level match (finding contains a known domain) |
| CONFIDENCE_GENERIC | 0.5 | No correlation to target profile |

Variant matching is deliberately conservative: it compares normalized whole tokens (not substrings), requires length guards, and keeps emails/domains on exact/substring rules to avoid false merges.

## Exposure factor (`V_exposure`)

Source: `opsec_scanner/scoring/risk_engine.py`.

| Exposure level | Weight | Meaning |
|---|---:|---|
| PUBLIC_REACHABLE | 1.0 | Public repo/HEAD, public web content (or `--public-repo`) |
| LOCAL_ONLY | 0.75 | Scanned locally with no known public exposure (default) |
| ARCHIVED_OR_HIDDEN | 0.6 | Dangling/orphaned commit (deleted-but-recoverable) |

Note (from code comment): `LOCAL_ONLY` was raised from 0.4 to 0.75 because discounting local self-audit findings too much hid real leaks (e.g. a DB connection string) before publication.

## Risk bands (labels)

Source: `opsec_scanner/scoring/risk_engine.py`.

| Score >= | Label |
|---:|---|
| 9.0 | CRITICAL |
| 6.5 | HIGH |
| 4.0 | MEDIUM |
| 0.0 | LOW |

## Worked examples (from actual code values/tests)

1. **DB connection string in local scan, no identity match** (matches `test_risk_engine` local-default case):
   - `S_base = 9.0` (`db_connection_string`)
   - `C_target = 0.5` (`CONFIDENCE_GENERIC`)
   - `V_exposure = 0.75` (`LOCAL_ONLY`)
   - score = `9.0 * 0.5 * 0.75 = 3.375` -> **3.38, LOW** (local, not correlated)

2. **Same DB connection string, public + direct identity match** (the calibration case noted in code):
   - `S_base = 9.0`, `C_target = 1.5` (`CONFIDENCE_DIRECT_MATCH`), `V_exposure = 1.0` (`PUBLIC_REACHABLE`)
   - score = `9.0 * 1.5 * 1.0 = 13.5`, clamped to **10.0, CRITICAL**

3. **AWS access key, public, generic identity** (from `test_sarif_export` style fixture):
   - `S_base = 9.5`, `C_target = 0.5`, `V_exposure = 1.0`
   - score = `9.5 * 0.5 * 1.0 = 4.75` -> **4.75, MEDIUM** (real secret shape, but not tied to target identity)

4. **Low-entropy human password kept (reduced severity)** (from `test_patterns` / `test_entropy` behavior):
   - rule base = 7.0 (`generic_api_key_assignment`), but kept human password uses `S_base = 5.0` and note `"low-entropy human password"`
   - local generic: `5.0 * 0.5 * 0.75 = 1.875` -> **1.88, LOW**
   - public direct identity: `5.0 * 1.5 * 1.0 = 7.5` -> **7.5, HIGH** (important because a human-chosen password can still be a real leak)

5. **Internal hostname, direct identity match, local** (from `test_risk_engine`):
   - `S_base = 7.5`, `C_target = 1.5`, `V_exposure = 0.75`
   - score = `7.5 * 1.5 * 0.75 = 8.4375` -> **8.44, HIGH**

These examples show why the multiplier exists: the same technical indicator is more urgent when it is tied to the target and/or publicly reachable, while generic/local hits are de-emphasized but not discarded.
