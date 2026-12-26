# PatchRank

PatchRank turns a dated software inventory into a patch plan that fits a maintenance budget. Each recommendation shows how much risk it removes locally, which downstream services benefit and which communication routes change.

[![arXiv 2502.11143](https://img.shields.io/badge/arXiv-2502.11143-b31b1b)](https://arxiv.org/abs/2502.11143)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-0072B2)](pyproject.toml)
[![License MIT](https://img.shields.io/badge/License-MIT-009E73)](LICENSE)
[![CI passing](https://img.shields.io/github/actions/workflow/status/Yuning-J/PatchRank/ci.yml?label=CI)](https://github.com/Yuning-J/PatchRank/actions/workflows/ci.yml)

![Communication and service graphs feed a three-channel explanation and a budgeted patch plan](assets/dual_graph_overview.svg)

- **Compare interventions.** Rank individual findings or upgrade a component once to cover all its findings.
- **Audit the change.** Inspect route replacements, edges whose exposure fell and dependency paths behind each reduction.
- **Plan under a cap.** Recompute gains after each choice. Compare a guarded plan with the exact optimum for the model index.
- **Work offline.** Reuse frozen observations, bring a JSON inventory or generate a segmented enterprise with shared suppliers.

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

The Boutique plan spends 12 cost units across four component upgrades. Its text output is shown below.

```text
s4_cloud_boutique | bundle | spent 12/12 | system risk 4.3452 -> 2.2383
ops_gw.sshd (cost 2)  reduction 0.4664  network EXT -> ops_gw
ad.app (cost 3)  reduction 0.6692  network ingress -> ad
postgres.db (cost 3)  reduction 0.4954  dependency postgres.db -> productcatalog.app
frontend.app (cost 4)  reduction 0.4759  network ingress -> frontend
Oracle reduction 2.1069 | gap 0.0000
```

Here the planner ties the exact index optimum at the displayed precision. The index is a model score. Simulated business loss and critical compromise are evaluated separately. Add `--format json` for machine-readable output. The `vulrg` executable and `python -m vulrg` expose the same commands.

## Python API Quick Start

```python
from vulrg import load_named_scenario, plan_portfolio, explain_action

scenario = load_named_scenario("Boutique")
plan = plan_portfolio(
    scenario, mode="bundle", budget=0.25, include_oracle=True
)
print(plan["spent_cost"], plan["budget_cap"])
print(plan["risk_reduction"])
print(plan["oracle"]["index_gap"])

first = plan["selected_actions"][0]
card = explain_action(scenario, first["action"], mode="bundle")
print(card["direct"], card["indirect"], card["network"])
for path in card["path_witnesses"]:
    print(path["path"], path["replacement"], path["contribution"])
```

An integer such as `1` buys one cost unit. A float such as `1.0` covers the entire inventory. Each step in `selected_actions` accounts for earlier selections, while `explain_action` starts at the original snapshot. See the [custom inventory example](examples/plan_custom_inventory.py) for ranking and planning together.

## Built-In Benchmarks & Custom Scenario Schema

The five inventory files use a 2024-08-08 cutoff. Eight named cases include four topologies over the same NP inventory.

| Label | Assets | Findings | Question |
| :--- | ---: | ---: | :--- |
| ES | 9 | 55 | Which shared services connect local and network risk? |
| OpenPLC | 1 | 5 | What does propagation add within one host? |
| NP-1, NP-1a, NP-1b, NP-2 | 6 | 11 | How do entry and internal link removals interact? |
| SCADA | 7 | 10 | How do zone crossings affect the ranking? |
| Boutique | 15 | 34 | What changes on a Kubernetes service call graph modeled on Online Boutique? |
| Enterprise-120 (generated) | 120 | Seeded | Compare isolated pods, a shared supplier, one or two brokers, four replicas and availability-only findings. |

Start with [minimal_enclave.json](examples/minimal_enclave.json), read the [scenario guide](docs/scenario-format.md) and check the [JSON Schema](schemas/scenario.schema.json). Dependency records point from a consumer to its prerequisite. Outages travel in the opposite direction. The [fixture notes](data/scenarios/README.md) describe placement assumptions and the six generator settings.

```sh
python data/scenarios/synthetic_generator.py 120 13100 --architecture shared_two_brokers --output inventory.json
patchrank validate inventory.json
patchrank plan --scenario inventory.json --budget-fraction 0.1 --max-hops 3
python examples/plan_custom_inventory.py
```

## Offline Experimental Suite (E1–E8) & Reproduction Matrix

Install the experiment and test dependencies once. All benchmark runs then use local inputs.

```sh
pip install -r requirements.txt
python -m unittest discover -s tests -v
python experiments/run_all.py --quick --workers 4
python experiments/run_all.py --workers 6
python experiments/figures.py --results results --output results/figures
python experiments/run_all.py --stage external
```

The smoke profile writes to `results/smoke/`. The full run writes tables, a summary, a manifest and figures under `results/`. Use the external stage alone to recompute E8. It uses 5,000 trials, 20 inventory seeds and 1,000 paired bootstrap draws at full size. Its quick profile uses 512 trials, two seeds and 200 draws.

| Study | Inputs and outputs | Reproduction |
| :--- | :--- | :--- |
| E1 | Residual curves, budget schedules and index oracles | Recomputed |
| E1b | Initial internal foothold sensitivity | Recomputed |
| E2 priors | Matched node priors on the same portfolios and trials | Recomputed |
| E2 disclosure queues | Day-sealed historical coverage, contrasts, availability and attribution | Frozen aggregates copied to tables. Individual queue events are unavailable. |
| E3 | Graph ablations and parameter sensitivity | Recomputed |
| E4 | Explanation accounting and witness interventions | Recomputed |
| E5 | Timing, memory and acceleration diagnostics | Measured locally, dependent on hardware |
| E6 | Missing or incorrect inventory observations | Recomputed |
| E7 | Matched architectures, supplier fan-out and cascade depth | Recomputed |
| E8 | Boutique, alternative outcome assumptions and correlated provider omissions | Recomputed |

E8 tests imperfect and correlated failover. Once a replica disruption reaches a failover group, a consumer can lose service through a failed switchover (15%) or a failover breakdown shared across the pool (10%). Neither event independently disables healthy replicas.

Lower area under the normalized residual curve (AURC) means less simulated harm over the budget grid. Paired differences subtract the comparator from the named policy. E8 holds plans fixed when varying outcome assumptions and evaluates missing records on the intact system. These are controlled simulations. They do not measure incident reductions in a production deployment.

## Background & Relationship to the arXiv:2502.11143 Paper

PatchRank implements the graph-based patch ranking approach introduced in [*VulRG: Multi-Level Explainable Vulnerability Patch Ranking for Complex Systems Using Graphs*](https://arxiv.org/abs/2502.11143). The Python package retains the `vulrg` name.

This release extends the preprint with service-specific link exposure, forwarding rules that distinguish relay traffic from terminal access, bounded cross-host disruption cascades and failover groups. An incremental evaluator certifies when route calculations can be skipped without changing a marginal score. A guarded budgeted planner and an exact threshold-knapsack solver support portfolio comparisons. The E1–E8 suite evaluates predictions, explanations and sensitivity to modeling assumptions.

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

PatchRank is available under the [MIT License](LICENSE).
