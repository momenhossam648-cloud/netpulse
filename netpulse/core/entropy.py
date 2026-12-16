"""Entropy and structural heuristics for domain labels.

This module provides transparent, explainable measurements used by detectors.
High entropy/length alone is not proof of maliciousness; CDNs, cloud services,
and randomized vendor telemetry can be legitimate. Detectors combine these
signals with baseline and context.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Dict, List


_HEX_RE = re.compile(r"^[0-9a-f-]+$", re.IGNORECASE)
_ALNUM_RE = re.compile(r"[^a-z0-9]")


def shannon_entropy(text: str) -> float:
    """Return Shannon entropy (bits per char) for the given text.

    Empty strings return 0.0. The calculation is case-insensitive.
    """
    if not text:
        return 0.0
    normalized = text.lower()
    length = len(normalized)
    counts: Dict[str, int] = {}
    for ch in normalized:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def normalized_entropy(text: str) -> float:
    """Entropy normalized to [0, 1] by maximum possible entropy for the text."""
    if not text:
        return 0.0
    unique = len(set(text.lower()))
    if unique <= 1:
        return 0.0
    max_entropy = math.log2(unique)
    raw = shannon_entropy(text)
    # Also normalize against alphabet-sized ceiling to keep short strings reasonable.
    alphabet_ceiling = math.log2(min(max(unique, 2), 36))
    denom = max(max_entropy, alphabet_ceiling, 1e-9)
    return min(raw / denom, 1.0)


def digit_ratio(text: str) -> float:
    if not text:
        return 0.0
    digits = sum(ch.isdigit() for ch in text)
    return digits / len(text)


def vowel_ratio(text: str) -> float:
    letters = [ch for ch in text.lower() if ch.isalpha()]
    if not letters:
        return 0.0
    vowels = sum(ch in "aeiou" for ch in letters)
    return vowels / len(letters)


def label_features(label: str) -> Dict[str, float | int | bool | str]:
    """Compute structural features for a single DNS label."""
    clean = label.strip(".").lower()
    return {
        "label": clean,
        "length": len(clean),
        "entropy": round(shannon_entropy(clean), 4),
        "normalized_entropy": round(normalized_entropy(clean), 4),
        "digit_ratio": round(digit_ratio(clean), 4),
        "vowel_ratio": round(vowel_ratio(clean), 4),
        "has_digit": any(ch.isdigit() for ch in clean),
        "is_hex_like": bool(_HEX_RE.fullmatch(clean)) and len(clean) >= 8,
        "alnum_length": len(_ALNUM_RE.sub("", clean)),
    }


@dataclass(slots=True)
class DomainScore:
    domain: str
    suspicious_label: str
    score: float
    reasons: List[str]
    features: Dict[str, float | int | bool | str]


def score_domain_for_suspicious_subdomain(
    domain: str,
    *,
    entropy_threshold: float = 3.5,
    min_label_length: int = 12,
    max_label_length: int = 40,
    min_digit_ratio: float = 0.30,
) -> DomainScore:
    """Score a domain for suspiciously structured subdomain labels.

    The score is heuristic and explainable. It is intended for triage, not as a
    standalone verdict. Benign CDNs/cloud hosts can produce high scores.
    """
    labels = [p for p in domain.lower().strip(".").split(".") if p]
    # Ignore the base domain (last two labels) and very common prefixes like www.
    candidate_labels = labels[:-2] if len(labels) > 2 else []
    candidate_labels = [l for l in candidate_labels if l not in {"www", "m", "api"}]
    if not candidate_labels:
        return DomainScore(domain=domain.lower(), suspicious_label="", score=0.0, reasons=[], features={})

    best: DomainScore | None = None
    for label in candidate_labels:
        feats = label_features(label)
        reasons: List[str] = []
        score = 0.0
        ent = float(feats["entropy"])
        length = int(feats["length"])
        dr = float(feats["digit_ratio"])
        vr = float(feats["vowel_ratio"])

        if length >= min_label_length:
            score += 0.2
            reasons.append(f"long label ({length} chars)")
        if length >= max_label_length:
            score += 0.25
            reasons.append("very long label")
        if ent >= entropy_threshold:
            score += 0.35
            reasons.append(f"high entropy ({ent:.2f})")
        if ent >= entropy_threshold + 0.7:
            score += 0.15
            reasons.append("very high entropy")
        if dr >= min_digit_ratio and length >= 8:
            score += 0.15
            reasons.append(f"high digit ratio ({dr:.2f})")
        if vr <= 0.15 and length >= 10 and not bool(feats["is_hex_like"]):
            score += 0.1
            reasons.append("low vowel ratio")
        if bool(feats["is_hex_like"]):
            score += 0.2
            reasons.append("hex-like token")
        # Discount common benign service tokens.
        if any(token in label for token in ("cdn", "edge", "cache", "static", "media")):
            score -= 0.2
            reasons.append("contains common CDN/service token (discounted)")

        score = max(0.0, min(score, 1.0))
        candidate = DomainScore(
            domain=domain.lower(),
            suspicious_label=label,
            score=round(score, 3),
            reasons=reasons,
            features=feats,
        )
        if best is None or candidate.score > best.score:
            best = candidate

    assert best is not None
    return best
