# PatchRank (`vulrg`): Budgeted Patch Planning with Exact Incremental Dual-Graph Evaluation

**PatchRank (`vulrg`)** is a reproducible reference implementation and benchmark suite for **budgeted vulnerability patch planning, exact incremental counterfactual evaluation, and service-disruption risk attribution** across enterprise enclaves, segmented multi-pod networks, and industrial control systems (ICS/SCADA/PLC).

The framework couples:
1. **A Service- and Forwarding-Aware Communication Graph ($G_N$)**: gating link compromise by exposed network services and foothold capability (separating remote code-execution footholds from availability-only DoS and permitted intermediate firewall transit forwarding) under top-$k$ Noisy-OR route exposure; and
2. **An Availability-Driven Functional Dependency Graph ($G_{\mathrm{FD}} / G_{\mathrm{prop}}$)**: propagating bounded cross-host service disruption cascades ($H \le 3$ hops, with optional active-standby redundancy discounting) while closing local risk accounting exactly across **deployment instances $\to$ components $\to$ assets $\to$ hosts**.

Every single-instance patch or integer-cost component upgrade receives an **exact three-channel counterfactual explanation card** ($\Delta R_{\mathrm{system}} = \Delta R_{\mathrm{dir}} + \Delta R_{\mathrm{ind}} + \Delta R_{\mathrm{net}}$) with concrete attack-route and cross-host dependency witnesses, accelerated by **component-wise weighted Brandes centrality**, an **exact route-skipping incremental certificate**, a **knapsack-guarded cost-bucketed beam optimizer**, and an **exact pod-decomposed residual-threshold knapsack solver** (`exact_oracle_portfolios`) for fixed-budget optimality benchmarking.

---

## Repository Structure

| Path | Description |
| --- | --- |
| `vulrg/` | Core dual-graph risk engine (`model.py`, `optimizer.py`, `paths.py`, `priors.py`, `scenario.py`) and CLI entry point (`__main__.py`) |
| `data/scenarios/` | Self-contained dated (`2024-08-08`) scenario fixtures (`es_enterprise.json`, `s1_openplc.json`, `s2_network_np.json`, `s3_ics_scada.json`), seeded synthetic multi-architecture `Enterprise-120` generator (`synthetic_generator.py`), and frozen E2 chronological replay summaries (`dated_replay.json`, `dated_replay_attribution.json`) |
| `experiments/` | Full E1--E7 benchmark runners, stochastic simulator, controlled 6-architecture shared-service and depth-budget runner (`architecture.py`), counterfactual witness interventions, scalability diagnostics, topology and foothold-label perturbation stress tests (`noise.py`), vector PDF plotter (`figures.py`), and Markdown report generator (`report.py`) |
| `tests/` | Automated unit tests for dual-graph accounting, service/foothold link gating, incremental equivalence, guarded knapsack and exact threshold-knapsack solvers, simulation protocols, and CLI execution |
| `requirements.txt` | Minimal Python 3.11+ package dependencies (`numpy`, `scipy`, `networkx`, `matplotlib`, `cvss`) |

---

## Quick Start

### 1. Installation

Requires Python 3.11+:

```bash
pip install -r requirements.txt
```

### 2. Command-Line Prioritization & Counterfactual Explanation Cards

Rank single-instance patches or integer-cost component upgrades on any built-in benchmark (`ES`, `OpenPLC`, `NP-1`, `NP-1a`, `NP-1b`, `NP-2`, `SCADA`) or custom scenario JSON file:

```bash
# Single-instance prioritization on Enterprise System (ES) with Pure-EPSS node prior
python -m vulrg --scenario ES --mode instance --prior Pure-EPSS

# Integer-cost component upgrade (bundle) prioritization on NP-1 or SCADA
python -m vulrg --scenario NP-1 --mode bundle --prior VulRG-EL
python -m vulrg --scenario SCADA --mode instance --prior Two-tier
```

Supported `--prior` choices: `VulRG-EL`, `Two-tier`, `Pure-EPSS`, `Pure-CVSS`.

### 3. Running the Automated Test Suite

```bash
python -m unittest discover -s tests -v
```

### 4. Reproducing the E1--E7 Experimental Suite and Figures

All experiments run completely offline and write JSON/CSV tables, a SHA-256 `manifest.json`, `SUMMARY_REPORT.md`, and 8 vector PDF plots into `results/` (`results/figures/`):

```bash
# Fast smoke verification (512 trials, 1 synthetic seed -> results/smoke/)
python experiments/run_all.py --quick --workers 4

# Full benchmark suite (5,000 trials, 20 Enterprise-120 seeds, 1,000 bootstrap draws -> results/)
python experiments/run_all.py --workers 6

# Re-render vector PDF figures from an existing results directory
python experiments/figures.py --results results --output results/figures
```

Experimental blocks reproduced by `experiments/run_all.py`:
- **E1 & E1b (`evaluation.py`, `threat_regime.py`)**: Single-instance and integer-cost component-upgrade AURC across reconstructed deployments and 20 `Enterprise-120` inventories, exact fixed-budget threshold-knapsack optimality gaps, all-subset index-to-outcome Spearman alignment, $2 \times 2$ `NP` topology factorial contrasts, and assumed-breach internal foothold regimes ($\pi \in \{0\%, 25\%, 50\%, 75\%\}$).
- **E2 (`replay_attribution.py`, `evaluation.py`)**: Prior-agnostic dual-graph pairing across four node priors and chronological replay shift-share / counterfactual freshness attribution (2021--2026).
- **E3 (`evaluation.py`)**: Same-optimizer sequential dual-graph mechanism ablations across priors and one-at-a-time + Dirichlet joint parameter sensitivity sweeps.
- **E4 (`faithfulness.py`)**: Four-level / three-channel additive accounting closure and virtual witness-edge hardening in both the analytical model and the independent stochastic simulator.
- **E5 (`scalability.py`)**: Fresh-process snapshot construction and incremental ranking timings from 10 to 2,000 assets, component-wise vs. whole-graph Brandes diagnostics, $2 \times 2$ certificate $\times$ memoization ablation, multi-step sequential runtime, and $4\times$ dense cross-pod mesh stress tests.
- **E6 (`noise.py`)**: Defender dual-graph topology, mitigation, and foothold-annotation perturbation robustness ($10\%\text{--}30\%$ missing edges, spurious edges, mitigation jitter, combined noise, and random foothold-label flips), plus single-finding foothold audits, paired $2\times 2$ advisory-uncertainty comparisons, and forwarding-reachable remote-DoS exposure validation (`remote_dos_reachability`) on `ES`.
- **E7 (`architecture.py`)**: Controlled 120-asset shared-service comparison across six designs (`isolated`, 1-hop `shared_spof`, 1-broker `shared_transitive`, 2-broker `shared_two_brokers`, 4-replica `shared_redundant` failover, and `shared_spof_dos` availability-only providers) matching the same 24 consumer assets (`pods 4..11`), orthogonally separating cascade propagation depth ($H \in \{1, 2, 3\}$) from component centrality (`Direct-Consumer (1-Hop)`, `One-Hop+DepCentrality`, `Multi-Hop (Uniform-Cent)`, `Full-VulRG`), evaluating per-budget (`10%--80%`) residual-risk contrasts and two-denominator Shapley depth shares against exact fixed-budget `Oracle-Index`, and sweeping shared-service fan-out ($F \in \{0, 1, 2, 4, 8, 11\}$).

---

## License

Released under the [MIT License](LICENSE).
