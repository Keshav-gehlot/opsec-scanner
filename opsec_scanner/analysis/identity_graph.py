"""
Identity Graph Matcher.

This is what stops "internal IP found in some unrelated public repo"
from scoring identically to "internal IP found in a repo the target
actually owns". Every finding gets checked against the TargetProfile's
known aliases/emails/domains/handles (and optionally GPS proximity to
a known home/office location) to produce a confidence multiplier.

This module is intentionally simple string/geo matching rather than
NLP — spaCy NER is a v2 upgrade once there's a reason to disambiguate
fuzzy name matches; for now exact/substring matching against a known
identity set already kills most false positives cheaply.
"""

from __future__ import annotations

import math
import re
import unicodedata
from dataclasses import dataclass

from opsec_scanner.config import TargetProfile

# Confidence multiplier tiers — used directly as C_target in the risk formula.
CONFIDENCE_DIRECT_MATCH = 1.5      # exact match against a known identity string
CONFIDENCE_VARIANT_MATCH = 1.4     # normalized variant match (case/separators/digits/transliteration)
CONFIDENCE_DOMAIN_MATCH = 1.2      # domain-level match (e.g. email domain matches a known internal domain)
CONFIDENCE_PROXIMITY_MATCH = 1.3   # GPS within proximity radius of a known home/office coordinate
CONFIDENCE_GENERIC = 0.5           # no correlation to the target profile at all

GPS_PROXIMITY_RADIUS_KM = 5.0  # findings within this radius of home_coordinates get boosted


@dataclass
class IdentityMatchResult:
    confidence_multiplier: float
    reason: str


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance between two lat/lon points, in km."""
    r = 6371.0  # Earth radius km
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def _extract_gps(raw_text: str) -> tuple[float, float] | None:
    """Parses 'lat,lon' or 'lat lon' style strings from media_engine GPS findings."""
    m = re.match(r"\s*(-?\d+\.?\d*)[,\s]+(-?\d+\.?\d*)\s*$", raw_text)
    if not m:
        return None
    try:
        return float(m.group(1)), float(m.group(2))
    except ValueError:
        return None


def _fold(text: str) -> str:
    # NFKD + ASCII fold gives cheap transliteration for Latin names (Renee <- Ren?e).
    folded = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    return folded.lower()


def _norm_alnum(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", _fold(text))


def _norm_alpha(text: str) -> str:
    return re.sub(r"[^a-z]+", "", _fold(text))


def _is_name_or_handle(identity: str) -> bool:
    # Emails/domains are handled by exact/substring rules; fuzzy variants apply to names/handles.
    return "@" not in identity and "." not in identity


def _token_variants(raw_text: str) -> list[str]:
    # Capture handle/name-like tokens, including accented Latin chars and common separators.
    return re.findall(r"[A-Za-z0-9?-?][A-Za-z0-9?-?._\-]{2,}", raw_text)


def match_identity(raw_text: str, profile: TargetProfile) -> IdentityMatchResult:
    """
    Scores a single piece of matched text against the target's identity
    profile. Returns the confidence multiplier to feed into risk scoring,
    plus a human-readable reason for the dashboard/report.

    Matching uses word boundaries, not naive substring containment —
    a short alias like "sam" must not match inside "sample" or
    "username". Emails/domains still match as substrings since they're
    inherently multi-token and false-positive risk is much lower there.
    """
    text_lower = raw_text.lower()
    identity_strings = profile.all_identity_strings()

    # Direct match: the finding literally contains one of the target's
    # known names/aliases/emails/handles, bounded so short aliases don't
    # false-positive inside unrelated longer words.
    for identity_str in identity_strings:
        if not identity_str:
            continue
        if "@" in identity_str or "." in identity_str:
            # Emails/domains: substring match is fine, they're distinctive enough.
            if identity_str in text_lower:
                return IdentityMatchResult(
                    confidence_multiplier=CONFIDENCE_DIRECT_MATCH,
                    reason=f"Direct match against known identity string '{identity_str}'",
                )
        else:
            # Plain names/aliases/handles: require a word boundary so
            # "sam" doesn't match inside "sample" or "username".
            if re.search(rf"\b{re.escape(identity_str)}\b", text_lower):
                return IdentityMatchResult(
                    confidence_multiplier=CONFIDENCE_DIRECT_MATCH,
                    reason=f"Direct match against known identity string '{identity_str}'",
                )

    # Fuzzy variant match for names/handles: normalizes case, separators,
    # trailing digits, and simple Latin transliteration (e.g. renee/ren?e,
    # keshav_gehlot/keshav-gehlot, johndoe2/johndoe). This only compares
    # normalized tokens as whole values (never substring) to avoid false merges.
    tokens = _token_variants(raw_text)
    norm_tokens_alnum = {_norm_alnum(t) for t in tokens}
    norm_tokens_alpha = {_norm_alpha(t) for t in tokens}
    norm_tokens_alnum.discard("")
    norm_tokens_alpha.discard("")
    for identity_str in identity_strings:
        if not identity_str or not _is_name_or_handle(identity_str):
            continue
        ident_alnum = _norm_alnum(identity_str)
        ident_alpha = _norm_alpha(identity_str)
        if len(ident_alnum) >= 4 and ident_alnum in norm_tokens_alnum:
            return IdentityMatchResult(
                confidence_multiplier=CONFIDENCE_VARIANT_MATCH,
                reason=f"Normalized variant match against known identity string '{identity_str}'",
            )
        # Digit-insensitive match only for sufficiently long handles/names to
        # avoid merging short common words by accident.
        if len(ident_alpha) >= 5 and ident_alpha in norm_tokens_alpha:
            return IdentityMatchResult(
                confidence_multiplier=CONFIDENCE_VARIANT_MATCH,
                reason=f"Normalized variant match against known identity string '{identity_str}'",
            )

    # Domain-level match: an email or hostname in the finding shares a
    # domain with one of the target's known domains, even if the exact
    # string isn't in the profile (e.g. new-employee@company.internal
    # when only company.internal itself is listed).
    for domain in profile.domains:
        if domain and domain.lower() in text_lower:
            return IdentityMatchResult(
                confidence_multiplier=CONFIDENCE_DOMAIN_MATCH,
                reason=f"Domain-level match against known domain '{domain}'",
            )

    # GPS proximity: if this finding is a GPS coordinate pair and the
    # profile has a home/office location on file, check distance.
    if profile.home_coordinates:
        coords = _extract_gps(raw_text)
        if coords:
            distance = _haversine_km(coords[0], coords[1], *profile.home_coordinates)
            if distance <= GPS_PROXIMITY_RADIUS_KM:
                return IdentityMatchResult(
                    confidence_multiplier=CONFIDENCE_PROXIMITY_MATCH,
                    reason=f"GPS coordinates within {distance:.2f}km of known home/office location",
                )

    return IdentityMatchResult(
        confidence_multiplier=CONFIDENCE_GENERIC,
        reason="No correlation found against target identity profile (generic/low-confidence match)",
    )
