# VulRG

**When Does Modeling Service Dependencies Improve Budgeted Patch Planning?**

VulRG evaluates patch portfolios against both network compromise and exploitation-induced service outages. On isolated pods, network cuts limit compromise. Holding initial exposure conditioning fixed against `Exp-No-Dep` on 60 simulated instances of a 120-asset network across three cohorts isolates when modeling service dependencies helps: at a 10% instance budget under Pure-EPSS and M3 across nine original non-redundant designs, dependency tracing cuts normalized business loss by 18.3--26.7 percentage points while critical-asset compromise changes range from -0.4 to +4.3 pp (rising in 26 of 27 comparisons), and preserves off-path 20% gains (2.65--6.41 pp) once reachability catches up on-path. Even without redundancy, gains depend on placement: for a 24-consumer provider, Primary loss cuts fall from 20.6 pp to 0.1 pp in a relocated layout (direct paired difference 20.53 pp, 95% CI [19.81, 21.26]; matched 24-consumer controls preserve 13.3--20.4 pp drops across 12/12 checks; common-`Phi_conn` checks across 780 units preserve 18.22--26.58 / 18.54--28.74 pp across 27/27 nonredundant cells and 16.08--20.33 pp across 6/6 matched checks; component bundles drop from 7.70 to 0.15 pp), and `Reserved-3` slot reservation diverges across outcome models (`+1.21` to `+1.64` pp M3 vs. `-5.02` to `-7.07` pp M2 loss change on Alt-SPOF). For a service with four replicas, giving each replica less weight (`gamma_red = 0.25` vs. `1.0`) lowers 10% compromise (-4.10 to -6.77 pp) and ideal-failover loss (-0.82 to -12.66 pp) across all six cohort-prior checks under M3, yet increases EPSS loss at the highest fault rates tested, reverses sign under M2 EPSS or 20% CVSS budgets, and attenuates within 0.18 pp (all CIs spanning zero) under original-cost component bundles (`V - N` flips from `+2.27..+2.79` pp under count-priced $Q$ to `-1.14..-2.17` pp under $B$ due to higher effective coverage, `54.6` vs. `35` findings in Primary). At full replica weight under $Q$, guarded Beam improves planning objective on `37/60` seeds yet increases ideal HA loss on `36/37`, both L and C on `32/37`, and reverses loss direction across fault regimes on `35/37`; tripling costs and caps changes `541/2,160` action sets (`I,B,Q`) at `(12,30)` vs. `0/2,160` at `(36,90)`, preserving `34/36` cohort signs (`24/24` in `I,B`, `10/12` in `Q`). Live Online Boutique Chaos Mesh trials (97 three-replica, 24 single-replica, and 3 baseline runs) show pinned catalog termination yields only 0.12% (21/18,000) 60 s failures, whereas gray-failure pinned HTTP/2 gRPC stalls fail 97.7% (17,589/18,000) and shared-Redis outages fail 98.8% (`37/724` over endpoint-recovery windows in 20 random kills). Feeding those measured rates back into the simulator across `q_marg in [0, 1]` and `Boutique` (`0.766 / 0.9974 / 0.9902`) shows replica discounting (`gamma_red = 0.25`) helps under fail-stop kills (`q_marg = 0.0012`, `D - V = -0.78` to `-1.97` pp) yet incurs large penalties under gray failures (`q_marg = 0.9772`, `D - V = +13.70` to `+17.57` pp), while missing dependency edges breach pure EPSS at 7.4% (C) and 11.1% (L) under 10% budgets (`19.0%/20.9%` AURC). Across 12 quarterly Realized-KEV cohorts, 19/20 within-planner backlog loss intervals favor EPSS over CVSS, whereas Window-New favors CVSS on 2/20 loss CIs and 12/20 compromise CIs at `p_bg = 0.002` and `0/20` each at `p_bg = 0` (`0/48` Holm-adjusted intervals combined). The incremental certificate-and-memoization engine accelerates 2,000-asset ranking by 340x over uncertified incremental evaluation (0.154 s vs. 52.46 s; 1,803x vs. full recomputation) and scales 10,000-asset 20% planning to 86.2 s within 893.4 MiB.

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
python experiments/v5_r14_controls.py --workers 6
python experiments/v5_r15_controls.py --workers 6
python experiments/v5_r16_controls.py --workers 6
python experiments/v5_r20_controls.py --workers 6
python experiments/v5_scaling.py
python experiments/v5_figures.py
```

The repository distributes both the reproduction code and the generated JSON archives, decision report, live Chaos Mesh failover telemetry under `results/chaos_boutique/` (`raw_trials.csv`, `summary_metrics.json`, `env_versions.json`), and all ten vector PDFs in `results/figures/` (`results/v5_*.json`, `results/v5_decision_report.md`, and `results/figures/*.pdf`). `experiments/v5_suite.py` runs the locked `VulRG` (`exposure_conditioned_local=True`) protocol with vector-consistent real NVD CVSS v3.x findings (6,269 v3.0 and 14,851 v3.1 across 484 distinct vectors), `v5_c1_c3.py` adds matched prior comparisons and `Exp-No-Dep` / `VulRG (No-Exp)` ablations, `v5_dep_failover.py` runs the 2x2 `Exp-No-Dep` factorial, 11-step failover sweep, common-scale control, redundancy calibration, and prior mechanism decomposition, `v5_review_controls.py` runs horizon depth, legacy-CVSS controls, relocated layouts, `M1`/Boutique `Exp-No-Dep`, and relay perturbation controls, `v5_r14_controls.py` adds `Reserved-3`, 11-step `gamma_red` crossover brackets, and 4-cell bundle controls, `v5_r15_controls.py` adds cross-layout paired tests, count-priced vs. original bundle controls, `3x` cost-unit scaling sensitivity checks, and quarterly `KEV-prefix` audits, and `v5_r16_controls.py` adds locked 24-consumer Set1/Set2 layout controls (with fixed-Phi checks) plus Beam vs. Ratio-Only objective divergence under count-priced bundles Q, and `v5_r20_controls.py` resolves `Alt-SPOF` `M2`/`M3` divergence across `M3` depth decays `{0.86, 0.90, 0.95, 1.00}`, extends four-replica failover calibration across `q_marg in [0, 1]` bridging fail-stop kills (`0.0012`) to gray-failure gRPC stalls (`0.9772`) and shared-Redis outages (`0.9881`), and re-evaluates `Boutique` under Chaos-measured single-replica cascade rates (`0.766 / 0.9974 / 0.9902`). `v5_scaling.py` runs fresh single-worker processes with one BLAS thread and adaptive 5-to-10-run IQR stability checks into `v5_r6_scaling.json`, and `v5_figures.py` writes all ten vector PDFs (eight main and two supplementary) into `results/figures/`.

| Evaluation Block | Outputs under `results/` | Outcome Models |
| :--- | :--- | :--- |
| Walkthrough & Oracles | ES 55-finding ledger, BIND foothold audit, exhaustive 1,485-pair synergy, NP 2x2 factorial, and threshold-knapsack state counts (`v5_walkthrough.json`; Tables IV, S2--S4) | Exact index, M2, M3 |
| RQ1 & RQ2: Baselines, Architecture & Failover | Sequential vs. static comparators (`Reachability-Seq`, `Homer-Hardening-Seq`, `Oracle-Index`), `Pair / m-way x Beam` switches, on-path & off-path (`DoS`, `Leaf`) shared topologies, horizon depth (`H in {1,2,3}`), 2x2 `Exp-No-Dep` factorial, relocated & locked 24-consumer layouts + cross-layout paired CIs + `Reserved-3` + `Alt-SPOF` `M3` decay sweep, count-priced vs. component-cost bundle controls + Q Beam-vs.-Ratio + `3x` tail-window check, 11-step & extended `[0, 1]` failover sweeps (`0.0012` fail-stop to `0.9772`/`0.9881` gray failure), redundancy calibration (`gamma_red in {1.0, 0.25, 0.0}`), legacy CVSS control, tie perturbation, Online Boutique (`assumed` and Chaos-measured cascades), and 124-trial live Kubernetes Chaos Mesh telemetry (`v5_r1_r2_baselines.json`, `v5_r3_factorial.json`, `v5_rq3_architecture.json`, `v5_c1_c3.json`, `v5_dep_failover.json`, `v5_review_controls.json`, `v5_r14_controls.json`, `v5_r15_controls.json`, `v5_r16_controls.json`, `v5_r20_controls.json`, `chaos_boutique/`; Tables V--XII, S5--S19, S25--S26, S28) | M2, M3, k8s / Chaos Mesh |
| RQ3: External Cohorts & Priors | 12 quarterly mixed Realized-KEV cohorts (2023-2025), 7-way prior switches with 25-CVE clustered + leave-one-CVE-out CIs, `p_bg in {0, 0.002}` background controls, `Exp-No-Dep` on mixed `M1`, SSVC audit, floor sensitivity, and 500-portfolio Spearman alignment (`v5_r1_r2_baselines.json`, `v5_r5_alignment.json`, `v5_c1_c3.json`, `v5_review_controls.json`; Tables XI, S20--S22) | M1, M2, M3 |
| RQ4: Design Parameters, Invariance & Noise | Sequential `lambda` sweep, `+60/+120` disconnected-host invariance, pod-connected local-only drift, assumed breach (`pi in [0, 0.75]`), and `0%--30%` link/foothold error breakevens (`v5_r9_pareto_invariance.json`, `v5_rq4_noise_breach.json`, `v5_c1_c3.json`; Tables XII, S23, S27) | M1, M2, M3 |
| RQ5: Five-Level Runtime Scaling | Median [IQR] over 150 isolated single-worker processes (five repeats per configuration), 2,000-asset attribution, scaling from 10 to 10,000 assets, and `shared_chokepoint` / `dense_mesh` stress tests (`v5_r6_scaling.json`; Table XIII, S24) | Exact incremental evaluator |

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
