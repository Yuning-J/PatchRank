# VulRG

**When Does Modeling Service Dependencies Improve Budgeted Patch Planning?**

VulRG evaluates patch portfolios against both network compromise and exploitation-induced service outages. On isolated pods, network cuts limit compromise. Holding exposure conditioning fixed across 60 simulated instances of a 120-asset network in primary, second, and confirmation cohorts isolates when modeling service dependencies helps: at a 10% budget across non-redundant on-path, crash-only (DoS), and leaf-provider chains, dependency tracing cuts M3 business loss by 19.3--26.3 percentage points against the strongest non-dependency comparator (at a +0.1 to +6.1 pp compromise tradeoff), and preserves 2.7--6.4 pp gains at 20% off-path once reachability catches up on-path. Under reliable four-replica failover, nominal replica weighting (`gamma_red = 1.0`) over-allocates tight budgets to replicas (8.25 vs. 3.80 of 35 patches under primary EPSS) and raises loss, whereas reducing `gamma_red` from `1.0` to `0.25` lowers both 10% compromise (-4.10 to -6.77 pp) and ideal-failover loss (-0.82 to -12.66 pp) across all six cohort-prior checks yet forfeits continuity when failover faults occur and reverses sign at 20% under CVSS. Live Chaos Mesh trials on Online Boutique (124/124 runs) confirm clean single-pod kills map to low switchover fault (`t approx 0.006--0.41`), while pinned gRPC stalls (97.7%) and shared-Redis outages (98.8%) exceed the sweep ceiling. Across 12 quarterly Realized-KEV cohorts, EPSS prioritizes known backlogs while short future-KEV differences depend on individual CVEs and background dilution (`p_bg = 0` yields 0/24 nonzero 25-CVE clustered CIs). Route skipping cuts 2,000-asset ranking from 277.95 s to 0.154 s (1,803x) and scales 10,000-asset 20% planning to 86.2 s within 893.4 MiB.

[![arXiv 2502.11143](https://img.shields.io/badge/arXiv-2502.11143-b31b1b)](https://arxiv.org/abs/2502.11143)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-0072B2)](pyproject.toml)
[![License MIT](https://img.shields.io/badge/License-MIT-009E73)](LICENSE)
[![CI passing](https://img.shields.io/github/actions/workflow/status/Yuning-J/PatchRank/ci.yml?label=CI)](https://github.com/Yuning-J/PatchRank/actions/workflows/ci.yml)

![Communication and service graphs feed a three-channel explanation and a budgeted patch plan](assets/dual_graph_overview.svg)

- **Compare interventions.** Rank unit-cost vulnerability patches or upgrade a component once at integer cost to clear all its findings.
- **Audit the change.** Inspect route replacements, forwarding gateways (`f_e = 1`), foothold gating, and bounded cross-host service cascades behind each reduction.
- **Plan under a cap.** Re-evaluate marginal benefits after each commitment, propose m-way edge-clearing prefixes, guard integer upgrade budgets with a cost-bucketed beam, and benchmark against an exact threshold-knapsack index solver.
- **Work offline.** Run deterministic experiments over day-sealed benchmarks, external Realized-KEV cohorts (2023-2025), and exact Homer Boolean path-union models without network access.

## 60-Second Quick Start

From a checkout with Python 3.11 or newer, run the following commands in a virtual environment.

```sh
pip install -e .
patchrank scenarios
patchrank rank --scenario ES --prior Pure-EPSS --top 3
patchrank plan --scenario Boutique --mode bundle --budget 12 --oracle
patchrank explain --scenario Boutique --mode bundle --action postgres.db
patchrank validate examples/minimal_enclave.json
```

The Boutique plan spends 12 cost units across four component upgrades:

```text
s4_cloud_boutique | bundle | spent 12/12 | system risk 4.3452 -> 2.2383
ops_gw.sshd (cost 2)  reduction 0.4664  network EXT -> ops_gw
ad.app (cost 3)  reduction 0.6692  network ingress -> ad
postgres.db (cost 3)  reduction 0.4954  dependency postgres.db -> productcatalog.app
frontend.app (cost 4)  reduction 0.4759  network ingress -> frontend
Oracle reduction 2.1069 | gap 0.0000
```

Here the planner matches the exact index optimum. Add `--format json` for machine-readable output. Both `patchrank` and `python -m vulrg` expose the same CLI commands.

## Python API Quick Start

```python
from vulrg import Config, load_named_scenario, plan_portfolio, explain_action

scenario = load_named_scenario("Boutique")
locked = Config(
    prior="Pure-EPSS",
    phi_mode="connected",
    uniform_centrality=True,
    criticality_weights=(0.0, 1.0),
)
plan = plan_portfolio(
    scenario, mode="bundle", budget=0.25, config=locked, include_oracle=True
)
print(plan["spent_cost"], plan["budget_cap"])
print(plan["risk_reduction"], plan["oracle"]["index_gap"])

first = plan["selected_actions"][0]
card = explain_action(scenario, first["action"], mode="bundle", config=locked)
print(card["direct"], card["indirect"], card["network"])
for path in card["path_witnesses"]:
    print(path["path"], path["replacement"], path["contribution"])
```

Setting `phi_mode="connected"` with business-only criticality (`uniform_centrality=True, criticality_weights=(0.0, 1.0)`) aligns baseline scales strictly over communication-connected assets, guaranteeing exact invariance when disconnected local-only hosts are added to an inventory. See [examples/plan_custom_inventory.py](examples/plan_custom_inventory.py) for end-to-end ranking and planning on a custom JSON snapshot.

## Built-In Benchmarks & Custom Scenario Schema

All base scenario fixtures are sealed at cutoff `2024-08-08`, complemented by annual 2023-2025 Realized-KEV product cohorts in `data/scenarios/realized_cohorts.json`.

| Label | Assets | Findings | Question |
| :--- | ---: | ---: | :--- |
| ES | 9 | 55 | How do forwarding gateways, foothold labels, and parallel DMZ routes interact? |
| OpenPLC | 1 | 5 | What does intra-host component propagation add without network routing? |
| NP-1, NP-1a, NP-1b, NP-2 | 6 | 11 | How do perimeter and internal topology changes shift three-channel reductions? |
| SCADA | 7 | 10 | How do industrial control zones shape patch selection? |
| Boutique | 15 | 34 | When does deeper dependency tracing help on a Kubernetes microservice call graph? |
| Enterprise-120 (generated) | 120 | Seeded | Compare isolated pods, shared providers, one- and two-broker chains, and four-replica failover. |
| Realized-120 (2023-2025) | 120 | Dated cohorts | Mix backlog and fresh disclosures, holding KEV labels out for window-new and all-365-day outcomes. |

Start with [minimal_enclave.json](examples/minimal_enclave.json), read the [scenario guide](docs/scenario-format.md), and validate custom inventories against [scenario.schema.json](schemas/scenario.schema.json):

```sh
python data/scenarios/synthetic_generator.py 120 13100 --architecture shared_two_brokers --output inventory.json
patchrank validate inventory.json
patchrank plan --scenario inventory.json --prior Pure-EPSS --phi-mode connected --business-only --budget-fraction 0.2 --max-hops 3
python examples/plan_custom_inventory.py
```

## Offline Experimental Suite (RQ1-RQ5)

Install dependencies once; all tests, evaluations, and figure scripts run offline from local fixtures and locked protocol [experiments/protocol_v5.json](experiments/protocol_v5.json).

```sh
pip install -r requirements.txt
python -m unittest discover -s tests -v
python experiments/v5_walkthrough.py
python experiments/v5_suite.py --workers 6 --skip-scaling --resume
python experiments/v5_c1_c3.py --workers 6
python experiments/v5_dep_failover.py --workers 6
python experiments/v5_review_controls.py --workers 6
python experiments/v5_scaling.py
python experiments/v5_figures.py
```

The repository distributes both the reproduction code and the generated JSON archives, decision report, live Chaos Mesh failover telemetry under `results/chaos_boutique/` (`raw_trials.csv`, `summary_metrics.json`, `env_versions.json`), and all ten vector PDFs in `results/figures/` (`results/v5_*.json`, `results/v5_decision_report.md`, and `results/figures/*.pdf`). `experiments/v5_suite.py` runs the locked `VulRG` (`exposure_conditioned_local=True`) protocol with vector-consistent real NVD CVSS v3.1 findings, `v5_c1_c3.py` adds matched prior comparisons and the `Exp-No-Dep` / `VulRG (No-Exp)` ablations across shared and `M1` scenarios, `v5_dep_failover.py` runs the 2x2 `Exp-No-Dep` factorial across on-path and off-path (`DoS` and `Leaf`) designs, the 11-step fixed-plan failover sweep, common-scale control, redundancy calibration (`gamma_red in {1.0, 0.25, 0.0}`), and same-cohort prior decomposition (`v5_dep_failover.json`), and `v5_review_controls.py` runs horizon depth (`H in {1,2,3}`), legacy-CVSS controls, relocated 3-replica layouts, `M1` / Online Boutique `Exp-No-Dep`, and relay perturbation controls (`v5_review_controls.json`). `v5_scaling.py` runs fresh single-worker processes with one BLAS thread and adaptive 5-to-10-run IQR stability checks into `v5_r6_scaling.json`, and `v5_figures.py` writes all ten vector PDFs (eight main and two supplementary) into `results/figures/`.

| Evaluation Block | Outputs under `results/` | Outcome Models |
| :--- | :--- | :--- |
| Walkthrough & Oracles | ES 55-finding ledger, BIND foothold audit, exhaustive 1,485-pair synergy, NP 2x2 factorial, and threshold-knapsack state counts (`v5_walkthrough.json`; Tables IV, S2--S4) | Exact index, M2, M3 |
| RQ1 & RQ2: Baselines, Architecture & Failover | Sequential vs. static comparators (`Reachability-Seq`, `Homer-Hardening-Seq`, `Oracle-Index`), `Pair / m-way x Beam` switches, on-path & off-path (`DoS`, `Leaf`) shared topologies, horizon depth (`H in {1,2,3}`), 2x2 `Exp-No-Dep` factorial, 11-step failover sweep, redundancy calibration (`gamma_red in {1.0, 0.25, 0.0}`), legacy CVSS control, relocated 3-replica layout, tie perturbation, Online Boutique, and 124-trial live Kubernetes Chaos Mesh failover telemetry (`v5_r1_r2_baselines.json`, `v5_r3_factorial.json`, `v5_rq3_architecture.json`, `v5_c1_c3.json`, `v5_dep_failover.json`, `v5_review_controls.json`, `chaos_boutique/`; Tables VI--IX, S5--S19, S25) | M2, M3, k8s / Chaos Mesh |
| RQ3: External Cohorts & Priors | 12 quarterly mixed Realized-KEV cohorts (2023-2025), 7-way prior switches with 25-CVE clustered + leave-one-CVE-out CIs, `p_bg in {0, 0.002}` background controls, `Exp-No-Dep` on mixed `M1`, SSVC audit, floor sensitivity, and 500-portfolio Spearman alignment (`v5_r1_r2_baselines.json`, `v5_r5_alignment.json`, `v5_c1_c3.json`, `v5_review_controls.json`; Tables X--XI, S20--S22) | M1, M2, M3 |
| RQ4: Design Parameters, Invariance & Noise | Sequential `lambda` sweep, `+60/+120` disconnected-host invariance, pod-connected local-only drift, assumed breach (`pi in [0, 0.75]`), and `0%--30%` link/foothold error breakevens (`v5_r9_pareto_invariance.json`, `v5_rq4_noise_breach.json`, `v5_c1_c3.json`; Tables XII--XIII, S23) | M1, M2, M3 |
| RQ5: Five-Level Runtime Scaling | Median [IQR] over 150 idle single-worker processes (five repeats per configuration), 2,000-asset attribution, scaling from 10 to 10,000 assets, and `shared_chokepoint` / `dense_mesh` stress tests (`v5_r6_scaling.json`; Table XIV, S24) | Exact incremental evaluator |

Note: `Reachability-Seq` weights agent priors by analytical shortest-path reachability without dependency cascades. `Homer-Hardening-Seq` (`experiments/homer_mulval.py`) implements exact Boolean conjunctive simple-path union evaluation and greedy sequential hardening following Homer et al. (2013).

## Background & Relationship to the Original Preprint

VulRG extends the dual-graph vulnerability prioritization line introduced in [*VulRG: Multi-Level Explainable Vulnerability Patch Ranking for Complex Systems Using Graphs*](https://arxiv.org/abs/2502.11143) (the Python package retains the `vulrg` import name for compatibility).

Compared with the initial static per-finding preprint, this codebase adds forwarding-aware transit semantics (`f_e in {0, 1}`), service-gated foothold eligibility, bounded cross-host availability cascades with replica failover groups, connected-asset baseline scaling with exact disconnected-host invariance, a guarded sequential portfolio planner (`Pair / m-way x Beam`), an exact route-skipping incremental evaluator, an exact threshold-knapsack fixed-budget reference solver, and multi-outcome evaluation across external Realized-KEV cohorts and exact Homer path unions.

## Citation

```bibtex
@article{jiang2025vulrg,
  title   = {{VulRG}: Multi-Level Explainable Vulnerability Patch Ranking for Complex Systems Using Graphs},
  author  = {Jiang, Yuning and Oo, Nay and Meng, Qiaoran and Lim, Hoon Wei and Sikdar, Biplab},
  journal = {arXiv preprint arXiv:2502.11143},
  year    = {2025},
  doi     = {10.48550/arXiv.2502.11143},
  url     = {https://arxiv.org/abs/2502.11143}
}
```

## License

VulRG is available under the [MIT License](LICENSE).
