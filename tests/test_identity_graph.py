from opsec_scanner.config import TargetProfile
from opsec_scanner.analysis.identity_graph import match_identity, CONFIDENCE_DIRECT_MATCH, CONFIDENCE_GENERIC


def _profile(**kwargs):
    return TargetProfile(name=kwargs.get("name", "Test User"), **{k: v for k, v in kwargs.items() if k != "name"})


def test_short_alias_does_not_false_positive_on_substring():
    profile = _profile(aliases=["sam"])
    result = match_identity("this is a sample of the data", profile)
    assert result.confidence_multiplier == CONFIDENCE_GENERIC


def test_short_alias_matches_as_standalone_word():
    profile = _profile(aliases=["sam"])
    result = match_identity("reach out to sam directly", profile)
    assert result.confidence_multiplier == CONFIDENCE_DIRECT_MATCH


def test_email_matches_as_substring():
    profile = _profile(emails=["john.doe@gmail.com"])
    result = match_identity("author: john.doe@gmail.com <john.doe@gmail.com>", profile)
    assert result.confidence_multiplier == CONFIDENCE_DIRECT_MATCH


def test_domain_matches_subdomain():
    profile = _profile(domains=["staging.co"])
    result = match_identity("postgres://admin:pw@db.internal.staging.co:5432/main", profile)
    assert result.confidence_multiplier == CONFIDENCE_DIRECT_MATCH


def test_gps_proximity_match():
    profile = _profile(home_coordinates=(37.7749, -122.4194))
    # ~0.5km away from the home coordinate
    result = match_identity("37.7790,-122.4150", profile)
    assert result.confidence_multiplier > CONFIDENCE_GENERIC


def test_no_match_returns_generic():
    profile = _profile(aliases=["johndoe"])
    result = match_identity("completely unrelated string with no overlap", profile)
    assert result.confidence_multiplier == CONFIDENCE_GENERIC


def test_handle_variant_case_separator_and_digits():
    profile = _profile(aliases=["keshav_gehlot"])
    assert match_identity("commit by Keshav-Gehlot", profile).confidence_multiplier == CONFIDENCE_DIRECT_MATCH or match_identity("commit by Keshav-Gehlot", profile).confidence_multiplier == 1.4
    result = match_identity("user keshavgehlot2 pushed", profile)
    assert result.confidence_multiplier == 1.4
    assert "variant" in result.reason.lower()


def test_name_transliteration_variant_matches():
    profile = _profile(aliases=["Ren\u00e9e"])
    result = match_identity("author: Renee signed off", profile)
    # direct boundary match may catch Renee vs Ren?e depending; either direct or variant is acceptable, but must not be generic
    assert result.confidence_multiplier >= 1.4


def test_short_alias_does_not_merge_similar_word():
    profile = _profile(aliases=["sam"])
    # "same" is a different word; should not become a variant merge
    result = match_identity("the same value appears", profile)
    assert result.confidence_multiplier == CONFIDENCE_GENERIC


def test_different_short_names_do_not_false_merge():
    profile = _profile(aliases=["alex"])
    for text in ["contact alix now", "hello axel here", "see alexa profile"]:
        result = match_identity(text, profile)
        assert result.confidence_multiplier == CONFIDENCE_GENERIC, text


def test_digit_only_difference_does_not_merge_short_names():
    profile = _profile(aliases=["jo"])
    result = match_identity("user jo2 committed", profile)
    assert result.confidence_multiplier == CONFIDENCE_GENERIC
