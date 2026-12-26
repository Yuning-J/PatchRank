"""Frozen disclosure-queue attribution and two-factor decomposition."""
import json
from pathlib import Path

RELEASE = "b4411a2767ffaab18e75a27d0407a7d1d7bc80a9a5051b9c3a6b2690a4bb202b"
SCHEDULES = "9fd7addc64fd570a60b207768312d105fac19a3ddacda1eaac39ce1e97a279bb"
EVIDENCE = "3501c667eed7dc01f2a8652379162e946b6bd3746de1e8bd68124d6783bd111d"
OUTPUT = Path(__file__).resolve().parents[1] / "data/scenarios/dated_replay_attribution.json"
VARIANTS = ("Dated-EL (baseline)", "Dated-EL (fixed-denom-1.0)",
            "Dated-EL (X-gated-out-when-0)", "Dated-EL + Freshness-Tier")


def shift_share(start, end):
    """Symmetric two-factor decomposition in percentage points."""
    prevalence = within = 0.
    for x in (0, 1):
        p, q = (r[f"addressable_x{x}"] / r["addressable"] for r in (start, end))
        a, b = (r[f"dated_el_capture_x{x}"] for r in (start, end))
        prevalence += 50 * (q - p) * (a + b)
        within += 50 * (p + q) * (b - a)
    delta = 100 * (end["dated_el_capture"] - start["dated_el_capture"])
    return dict(delta_pp=delta, prevalence_shift_pp=prevalence, within_stratum_pp=within)


def load():
    return json.loads(OUTPUT.read_text(encoding="utf-8"))
