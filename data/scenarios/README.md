# Scenario Fixtures and Chronological Replay Summaries

This directory contains the self-contained benchmark inputs used by the `vulrg` engine and the E1--E6 evaluation suite:

- `s1_openplc.json` — `OpenPLC` single-host PLC deployment fixture (snapshot date `2024-08-08`).
- `s2_network_np.json` — `NP` enterprise/DMZ topology fixture with $2 \times 2$ factorial variants (`NP-1`, `NP-1a`, `NP-1b`, `NP-2`).
- `s3_ics_scada.json` — `SCADA` multi-zone industrial control system fixture.
- `es_enterprise.json` — `ES` nine-asset enterprise enclave fixture (24 components, 55 vulnerability instances, cross-host service dependencies, and stateful firewall forwarding links).
- `synthetic_generator.py` — Deterministic seeded generator for multi-pod `Enterprise-120` (and scalability `10..2,000`-asset) dual-graph inventories.
- `dated_replay.json` & `dated_replay_attribution.json` — Day-sealed chronological CVE replay aggregates (2021--2026, 2,022 days) and symmetric shift-share attribution summaries for E2.

Generate a standalone synthetic scenario JSON from the command line:

```bash
python data/scenarios/synthetic_generator.py 120 13100 --kind enterprise
```
