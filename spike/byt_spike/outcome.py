"""Decision_Outcome for BYT-SPIKE-00-B1 (D4, task 4.2).

Requirements 7.1-7.11 (and the Claim_Register parts of 8.3, 8.5).

``decide`` applies the outcome table from design.md, first match wins:

| Order | Condition                         | Outcome                                              |
|-------|-----------------------------------|------------------------------------------------------|
| 1     | len(captures) < 2                 | FAIL                                                 |
| 2     | len(counted_same_session) >= 2    | PASS                                                 |
| 3     | len(counted_sampled) >= 2         | PASS_LIMITED                                         |
| 4     | otherwise                         | RENDERED_INSPECTION_PROVEN; INDIA_EXIT_UNCONFIRMED   |

- ``captures``: cases whose ``capture_success`` is True.
- ``counted_sampled``: captures whose location is adequate with level
  ``"sampled"``.
- ``counted_same_session``: captures whose location is adequate with level
  ``"same_session"``. No code in this spike creates such evidence, so this
  set is always empty in B1 and ``PASS`` cannot be reached.

Location input is duck-typed (this module does not import location.py): a
location counts only when ``adequate is True`` and ``level`` matches. When
``pre`` / ``post`` sub-evidence is present, both must also be adequate, so
inadequate, contradictory or unverifiable evidence is never counted (7.5).

``mock=True`` prefixes the human-readable ``display_outcome`` with
``"MOCK: "``. The ``outcome`` value used for logic is unchanged.
"""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Sequence

PASS = "PASS"
PASS_LIMITED = "PASS_LIMITED"
INDIA_EXIT_UNCONFIRMED = "RENDERED_INSPECTION_PROVEN; INDIA_EXIT_UNCONFIRMED"
FAIL = "FAIL"
OUTCOMES = (PASS, PASS_LIMITED, INDIA_EXIT_UNCONFIRMED, FAIL)

LEVEL_SAMPLED = "sampled"
LEVEL_SAME_SESSION = "same_session"
MOCK_PREFIX = "MOCK: "

# Fixed report statements (design.md outcome.py)
STATEMENT_PROGRESSION_ONLY = (
    "Permits progression to a product specification only. Does not approve production "
    "launch, deployment, marketing claims, paid usage, new spending, fallback providers, "
    "wallet reservation, or new feature scope."
)
STATEMENT_SAMPLED_LIMITS = (
    "Demo, README, and investigative-screen claims must stay limited to sampled evidence. "
    "This is not same-session proof and does not establish anti-cloaking."
)
STATEMENT_STOP = (
    "Before You Tap stops at this spike. The Indian-exit differentiator is not validated. "
    "The Forkline fallback is considered only after the Operator reviews this evidence."
)

GEO_CLOAKING_NOT_DEMONSTRATED = "not demonstrated"


@dataclass
class Decision:
    outcome: str                       # one of OUTCOMES; used for logic
    counted_cases: List[str]           # cases counted toward PASS / PASS_LIMITED
    statements: List[str]
    claims: List[Dict[str, str]]
    capture_cases: List[str] = field(default_factory=list)   # Capture_Success cases
    mock: bool = False
    display_outcome: str = ""          # outcome text for reports; "MOCK: " prefix on mock runs


def _counts_at_level(location: Any, level: str) -> bool:
    if location is None:
        return False
    if getattr(location, "adequate", False) is not True:
        return False
    if getattr(location, "level", None) != level:
        return False
    for side in ("pre", "post"):
        sub = getattr(location, side, None)
        if sub is not None and getattr(sub, "adequate", False) is not True:
            return False
    return True


def _claims(outcome: str) -> List[Dict[str, str]]:
    if outcome == FAIL:
        rendered = "not demonstrated: fewer than 2 of 3 cases were Capture_Success"
    else:
        rendered = "demonstrated for at least 2 of 3 feed-reported candidate cases"
    if outcome == PASS:
        india = "same-session Indian exit observed for at least 2 counted cases"
    elif outcome == PASS_LIMITED:
        india = ("sampled exit only (sampled exit\u2014not same-session confirmation); "
                 "claims limited to sampled evidence")
    else:
        india = "not validated"
    return [
        {"claim": "Rendered remote inspection", "status": rendered},
        {"claim": "Indian-exit differentiator", "status": india},
        {"claim": "Indian-targeted anti-cloaking",
         "status": "not claimed: Phishing_Case results cannot establish it"},
        {"claim": "Geo-cloaking resistance", "status": GEO_CLOAKING_NOT_DEMONSTRATED,
         "basis": "B1 contains no Indian versus non-Indian Geo_Control_Page comparison"},
    ]


def decide(cases: Sequence[Any], *, mock: bool = False) -> Decision:
    """Return the Decision_Outcome for the case results (table in module docstring)."""
    captures = [c for c in cases if getattr(c, "capture_success", False) is True]
    counted_same_session = [c for c in captures
                            if _counts_at_level(getattr(c, "location", None), LEVEL_SAME_SESSION)]
    counted_sampled = [c for c in captures
                       if _counts_at_level(getattr(c, "location", None), LEVEL_SAMPLED)]

    if len(captures) < 2:
        outcome, counted = FAIL, []
    elif len(counted_same_session) >= 2:
        outcome, counted = PASS, counted_same_session
    elif len(counted_sampled) >= 2:
        outcome, counted = PASS_LIMITED, counted_sampled
    else:
        outcome, counted = INDIA_EXIT_UNCONFIRMED, []

    statements: List[str] = []
    if outcome in (PASS, PASS_LIMITED):
        statements.append(STATEMENT_PROGRESSION_ONLY)
    if outcome == PASS_LIMITED:
        statements.append(STATEMENT_SAMPLED_LIMITS)
    if outcome in (INDIA_EXIT_UNCONFIRMED, FAIL):
        statements.append(STATEMENT_STOP)

    return Decision(
        outcome=outcome,
        counted_cases=[getattr(c, "case", "") for c in counted],
        statements=statements,
        claims=_claims(outcome),
        capture_cases=[getattr(c, "case", "") for c in captures],
        mock=mock,
        display_outcome=(MOCK_PREFIX + outcome) if mock else outcome,
    )
