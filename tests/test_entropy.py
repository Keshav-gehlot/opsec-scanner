from opsec_scanner.analysis.entropy import calculate_entropy, is_high_entropy, extract_high_entropy_tokens


def test_empty_string_zero_entropy():
    assert calculate_entropy("") == 0.0


def test_repeated_char_low_entropy():
    assert calculate_entropy("aaaaaaaaaa") == 0.0


def test_random_looking_string_high_entropy():
    # Entropy is capped by log2(length) for all-unique-character strings,
    # so this needs to be long enough to clear the 3.5 threshold — see
    # the calibration note in entropy.py for why 4.5 was too strict.
    assert is_high_entropy("aB3xK9mZ2pQ7wRcD5fH8jL1nP6qS4tV", threshold=3.5)


def test_human_password_low_entropy():
    # Plausible human-typed "secret" — should NOT trip the high-entropy gate,
    # this is the exact case that motivated the entropy check in the first place.
    assert not is_high_entropy("SuperSecretValue2024", threshold=4.5)


def test_extract_high_entropy_tokens_filters_short_tokens():
    text = "key=AKIAIOSFODNN7EXAMPLE short=ab"
    tokens = extract_high_entropy_tokens(text, threshold=3.0, min_length=12)
    matched = [t for t, _ in tokens]
    assert any("AKIA" in t for t in matched)
    assert not any(t == "ab" for t in matched)


# --- short human passwords --------------------------------------------------
import pytest  # noqa: E402

from opsec_scanner.analysis.entropy import looks_like_human_password, looks_like_placeholder  # noqa: E402
from opsec_scanner.analysis.patterns import HUMAN_PASSWORD_SEVERITY, scan_findings  # noqa: E402
from opsec_scanner.models import RawFinding, SourceType  # noqa: E402


@pytest.mark.parametrize("v", ["changeme", "changeme!", "your_password_here", "example123",
                               "password123", "Password1", "secret_123", "aaaaaaaa",
                               "12345678", "abcdefgh1", "qwertyuiop", "xxxxxxxx"])
def test_placeholders_recognised(v):
    assert looks_like_placeholder(v)
    assert not looks_like_human_password(v)


@pytest.mark.parametrize("v", ["hunter22", "Summer2024", "Tr0ub4dor", "Welcome@1", "MyDogRex2024"])
def test_human_passwords_recognised(v):
    assert not looks_like_placeholder(v)
    assert looks_like_human_password(v)


def test_single_class_or_short_is_not_a_human_password():
    assert not looks_like_human_password("correcthorse")   # one class
    assert not looks_like_human_password("ab12")           # too short


def _scan(text):
    return scan_findings([RawFinding(source_type=SourceType.GIT_PATCH, raw_text=text, origin="app.py")])


def _generic(ms):
    return [m for m in ms if m.rule_id == "generic_api_key_assignment"]


def test_human_password_kept_at_reduced_severity():
    ms = _generic(_scan("password=hunter22"))
    assert len(ms) == 1
    assert ms[0].base_severity == HUMAN_PASSWORD_SEVERITY < 7.0
    assert ms[0].note == "low-entropy human password"


def test_placeholder_password_still_dropped():
    assert _generic(_scan("password=changeme123")) == []
    assert _generic(_scan("password=aaaaaaaa")) == []


def test_low_entropy_non_password_key_still_dropped():
    # The exception is for password keys only: a low-entropy api_key is a placeholder.
    assert _generic(_scan("api_key=Summer2024")) == []


def test_random_secret_keeps_full_severity_and_no_note():
    ms = _generic(_scan("password=aB3xK9mZ2pQ7wRcD5fH8jL1nP6qS4tV"))
    assert len(ms) == 1 and ms[0].base_severity == 7.0 and ms[0].note is None
