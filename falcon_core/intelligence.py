"""Small, explainable risk scorer.

Scores describe supplied evidence; they are not malware verdicts. No action is
taken by this module. Unknown signals are ignored rather than guessed at.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Indicator:
    key: str
    points: int
    explanation: str


@dataclass(frozen=True)
class RiskAssessment:
    score: int
    level: str
    explanations: tuple[str, ...]
    matched_indicators: tuple[str, ...]


# These are deliberately conservative example weights. They require trusted
# collectors to supply evidence; a process name alone is never a verdict.
INDICATORS: dict[str, Indicator] = {
    "known_malicious_hash": Indicator("known_malicious_hash", 90, "File hash matched a trusted malware intelligence source."),
    "decoy_resource_access": Indicator("decoy_resource_access", 65, "A monitored decoy resource was accessed."),
    "unexpected_autostart_change": Indicator("unexpected_autostart_change", 35, "An unexpected autostart location changed."),
    "suspicious_parent_child": Indicator("suspicious_parent_child", 25, "The process relationship matched a configured suspicious pattern."),
    "rapid_file_rewrite": Indicator("rapid_file_rewrite", 35, "A high rate of file rewrites was observed."),
    "unsigned_binary": Indicator("unsigned_binary", 10, "The executable lacks a verified signature; this alone is weak evidence."),
}


def assess(signals: list[str] | tuple[str, ...]) -> RiskAssessment:
    """Score known indicators with a 0-100 cap and human-readable reasons."""
    matched = [INDICATORS[key] for key in dict.fromkeys(signals) if key in INDICATORS]
    score = min(100, sum(item.points for item in matched))
    if score >= 70:
        level = "high"
    elif score >= 35:
        level = "medium"
    elif score > 0:
        level = "low"
    else:
        level = "informational"
    return RiskAssessment(
        score=score,
        level=level,
        explanations=tuple(item.explanation for item in matched),
        matched_indicators=tuple(item.key for item in matched),
    )
