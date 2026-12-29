# VulRG

**When Does Modeling Service Dependencies Improve Budgeted Patch Planning?**

VulRG evaluates patch portfolios against both network compromise and exploitation-induced service outages. On isolated pods, network cuts limit compromise. Holding exposure weighting fixed across 60 simulated instances of a 120-asset network in primary, second, and confirmation cohorts isolates when modeling dependencies helps: at a 10% budget, tracing dependencies lowers business loss in four of five shared-service designs; under ideal four-replica failover, uncalibrated full replica weighting (`gamma_red = 1.0`) over-allocates tight budgets to replicas and raises loss, whereas reducing `gamma_red` from `1` to `0.25` lowers both compromise and loss across all six cohort-prior checks yet raises loss under faulty failover with EPSS and flips sign between 10% and 20% budgets under CVSS. At 20%, dependency tracing lowers loss across all five shared topologies and faulty failover, while exposure conditioning yields consistent improvements over unconditioned planning under EPSS (36/36 evaluations) rather than CVSS M3 (-0.01 to +0.53 pp). In 12 quarterly Realized-KEV cohorts, EPSS prioritizes known backlogs while CVSS reduces new-listing loss in 16 of 20 comparisons.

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
python experiments/v5_suite.py --workers 6 --timing-workers 1
python experiments/v5_c1_c3.py --workers 6
python experiments/v5_dep_failover.py --workers 6
python experiments/v5_review_controls.py --workers 6
python experiments/v5_figures.py
```

The suite writes the locked `5.2.0` outputs, `v5_c1_c3.py` adds matched prior comparisons and the `VulRG-Exp` ablation, `v5_dep_failover.py` runs the post-hoc 2x2 `Exp-No-Dep` factorial, 11-step fixed-plan failover sweep, common-scale control, redundancy-discount calibration, and same-cohort prior decomposition (`v5_dep_failover.json`), and `v5_review_controls.py` runs the post-hoc horizon depth (`H in {1,2,3}`), vector-consistent CVSS v3.1, relocated 3-replica layout, `M1` / Online Boutique `Exp-No-Dep`, and synthetic relay perturbation controls (`v5_review_controls.json`). All nine vector figure PDFs (eight main and one supplementary) are reproduced into `results/figures/` (`experiments/v5_figures.py`), while LaTeX manuscript tables are exported from these JSON archives during manuscript builds. To refresh only the timing archive and its plots, run:

```sh
python experiments/v5_scaling.py
python experiments/v5_figures.py
```

| Evaluation Block | Main / Supplement Mapping & Outputs under `results/` | Outcome Models |
| :--- | :--- | :--- |
| Walkthrough & Oracles | ES 55-finding ledger, BIND foothold audit, exhaustive 1,485-pair synergy, NP 2x2 factorial, and threshold-knapsack state counts (`v5_walkthrough.json`; Table IV, Tables S2--S7) | Exact index, M2, M3 |
| RQ1: Baselines & Planner Factorial | Sequential vs. static comparators (`EPSS-Reachability-Seq`, `Homer-Hardening-Seq`, `Oracle-Index`), `Pair / m-way x Beam` switches, and synthetic relay tie-breaking (`v5_r1_r2_baselines.json`, `v5_r3_factorial.json`, `v5_c1_c3.json`, `v5_review_controls.json`; Tables VI--VIII, Tables S8, S10, S16--S18, S46) | M1, M2, M3 |
| RQ2: Service Architecture, Controls & Failover | Matched `1-Hop SPOF`, `1-Broker`, `2-Broker`, `4-Replica HA`, exposure-matched depth horizons (`H in {1,2,3}`), 2x2 `Exp-No-Dep` factorial, 11-step failover sweep, common-scale control, redundancy-discount calibration (`gamma_red in {1.0, 0.25, 0.0}`), consistent CVSS v3.1 vectors, relocated 3-replica layout, provider arc omission, transfer misspecification, and Online Boutique (`v5_rq3_architecture.json`, `v5_c1_c3.json`, `v5_dep_failover.json`, `v5_review_controls.json`; Table IX, Tables S19--S26, S36--S45) | M2, M3 |
| RQ3: External Cohorts & Priors | 12 quarterly mixed Realized-KEV cohorts (2023-2025), EPSS vs. CVSS priors, `Exp-No-Dep` on mixed `M1`, SSVC audit, floor sensitivity, seed-cluster + positive-CVE jackknife inference, and 500-portfolio fixed-cost Spearman alignment (`v5_r1_r2_baselines.json`, `v5_r5_alignment.json`, `v5_c1_c3.json`, `v5_review_controls.json`; Tables X--XI, Tables S9, S11--S15, S35, S45) | M1, M2, M3 |
| RQ4: Network Mix, Invariance & Noise | Sequential `lambda` sweep, `+60/+120` disconnected-host invariance, pod-connected local-only drift, internal assumed breach, and `0%-30%` link/foothold error breakevens (`v5_r9_pareto_invariance.json`, `v5_rq4_noise_breach.json`, `v5_c1_c3.json`; Tables XII--XIII, Tables S27--S33) | M1, M2, M3 |
| RQ5: Five-Level Runtime Scaling | Median [IQR] over 150 fresh processes (five repeats per configuration), single-worker attribution at 2,000 assets, scaling from 10 to 10,000 assets, and `shared_chokepoint` / `dense_mesh` stress tests (`v5_r6_scaling.json`; Table XIV, Table S34) | Exact incremental evaluator |

Note: `EPSS-Reachability-Seq` and `EPSS-Reachability-Static` weight archived EPSS by analytical shortest-path reachability rather than a proprietary neural-logic model. `Homer-Hardening-Seq` (`experiments/homer_mulval.py`) implements exact Boolean conjunctive simple-path union evaluation and greedy sequential hardening following Homer et al. (2013).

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
