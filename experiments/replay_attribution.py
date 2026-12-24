"""Chronological replay shift-share attribution and counterfactual summary loader."""
from __future__ import annotations

import json
from pathlib import Path

OUTPUT = Path(__file__).resolve().parents[1] / "data/scenarios/dated_replay_attribution.json"
RELEASE = "b4411a2767ffaab18e75a27d0407a7d1d7bc80a9a5051b9c3a6b2690a4bb202b"
SCHEDULES = "9fd7addc64fd570a60b207768312d105fac19a3ddacda1eaac39ce1e97a279bb"
EVIDENCE = "3501c667eed7dc01f2a8652379162e946b6bd3746de1e8bd68124d6783bd111d"
VARIANTS = (
    "Dated-EL (baseline)",
    "Dated-EL (fixed-denom-1.0)",
    "Dated-EL (X-gated-out-when-0)",
    "Dated-EL + Freshness-Tier",
)
YEARS = range(2021, 2027)


def shift_share(start: dict, end: dict) -> dict:
    """Symmetric two-factor shift-share decomposition in percentage points."""
    prevalence = within = 0.0
    for x in (0, 1):
        p, q = (row[f"addressable_x{x}"] / row["addressable"] for row in (start, end))
        a, b = (row[f"dated_el_capture_x{x}"] for row in (start, end))
        prevalence += 50.0 * (q - p) * (a + b)
        within += 50.0 * (p + q) * (b - a)
    delta = 100.0 * (end["dated_el_capture"] - start["dated_el_capture"])
    return dict(delta_pp=delta, prevalence_shift_pp=prevalence, within_stratum_pp=within)


def load(path: Path = OUTPUT) -> dict:
    if not path.exists():
        raise FileNotFoundError(f"Missing frozen replay attribution summary: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    data = load()
    print(json.dumps(data["shift_share_2023_2026"], indent=2))
