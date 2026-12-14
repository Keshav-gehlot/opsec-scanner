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


# --- fuzzy name/handle variants ---------------------------------------------
import pytest  # noqa: E402

from opsec_scanner.analysis.identity_graph import (  # noqa: E402
    CONFIDENCE_DIRECT_MATCH,
    CONFIDENCE_VARIANT_MATCH,
)


@pytest.mark.parametrize("text", [
    "author: keshav_gehlot99",          # separators + digits
    "KeshavGehlot committed this",      # camelCase, no separator
    "keshav.gehlot@example.org",        # email local part
    "KESHAV-GEHLOT",                    # case + hyphen
    "Késhav Gehlöt",                    # accents
    "github.com/keshavgehlot",          # joined handle form
])
def test_name_variants_match(text):
    r = match_identity(text, _profile(name="Keshav Gehlot"))
    assert r.confidence_multiplier == CONFIDENCE_VARIANT_MATCH, text


def test_camel_case_short_name_matches_by_words():
    # 7-letter key: too short to join, so this only matches if camelCase is split into words.
    r = match_identity("committer RaviDas", _profile(name="Ravi Das"))
    assert r.confidence_multiplier == CONFIDENCE_VARIANT_MATCH


def test_handle_variant_matches_split_name():
    r = match_identity("Signed-off-by: Night Owl Dev", _profile(github_handles=["nightowldev"]))
    assert r.confidence_multiplier == CONFIDENCE_VARIANT_MATCH


def test_direct_match_still_wins_over_variant():
    r = match_identity("by Keshav Gehlot", _profile(name="Keshav Gehlot"))
    assert r.confidence_multiplier == CONFIDENCE_DIRECT_MATCH


@pytest.mark.parametrize("profile_kwargs,text", [
    ({"name": "Keshav Gehlot"}, "keshavgehlotfan_account"),   # identity inside a longer token
    ({"name": "Keshav Gehlot"}, "keshav sharma"),             # shares only a first name
    ({"name": "Ann Abel"}, "annabel@example.org"),           # short key joined across a boundary
    ({"name": "Annabel"}, "ann_abel"),                        # short key split across a boundary
    ({"aliases": ["sam"]}, "sam_2024 sample samuel"),         # too short for fuzzy matching
    ({"github_handles": ["kgehlot"]}, "k-gehlo-t"),           # 7 chars, re-split -> no
    ({"name": "Keshav Gehlot"}, "gehlot keshav"),             # order matters
    ({"name": "José Ruiz"}, "joser uiz"),                     # re-split of an 8-char key mid-word
])
def test_no_false_merge(profile_kwargs, text):
    r = match_identity(text, _profile(**profile_kwargs))
    assert r.confidence_multiplier != CONFIDENCE_VARIANT_MATCH, (profile_kwargs, text)
