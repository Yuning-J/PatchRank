"""Command-line interface for VulRG prioritization and counterfactual explanation cards."""
from __future__ import annotations

import argparse

from .model import Config, RiskModel
from .optimizer import IncrementalEvaluator, actions_for, static_order
from .priors import PRIORS
from .scenario import load_named_scenario


def top_witness(card: dict) -> str:
    """Return the primary witness edge of an action's dominant graph channel."""
    cuts, dependencies = card["cut_witnesses"], card["dependency_witnesses"]
    if cuts and (card["network"] >= card["indirect"] or not dependencies):
        source, target = cuts[0]["changed_edges"][0]
        return f"network {source} -> {target}"
    if dependencies:
        source, target = dependencies[0]["path"][:2]
        return f"dependency {source} -> {target}"
    return "none (direct channel only)"


def run_cli(scenario_name: str, mode: str = "instance", prior: str = "VulRG-EL", top_k: int = 10) -> dict:
    scenario = load_named_scenario(scenario_name)
    model = RiskModel(scenario, Config(prior=prior))
    initial = model.initial
    evaluator = IncrementalEvaluator(model)
    ranked_actions = []
    for action in static_order(model, actions_for(scenario, mode))[:top_k]:
        card = model.explain(initial, evaluator.preview(action.instances))
        ranked_actions.append(
            dict(
                action=action.id,
                cost=action.cost,
                direct=card["direct"],
                indirect=card["indirect"],
                network=card["network"],
                total=card["total"],
                witness=top_witness(card),
            )
        )

    print(f"VulRG | scenario {scenario.id} | snapshot {scenario.snapshot_date} | mode {mode} | prior {prior}")
    print(
        f"Inventory: {len(scenario.assets)} assets, {len(scenario.components)} components, "
        f"{len(scenario.vulnerabilities)} vulnerability instances, {len(model.targets)} high-value targets"
    )
    print(
        f"Initial system risk: direct {initial.direct:.4f} | indirect {initial.indirect:.4f} | "
        f"network {initial.network:.4f} | system {initial.system:.4f}"
    )
    print(f"Top {len(ranked_actions)} actions by system-risk reduction per unit cost:")
    for rank, row in enumerate(ranked_actions, start=1):
        print(f"{rank:2}. {row['action']} (cost {row['cost']})")
        print(
            f"    reduction {row['total']:.4f} = direct {row['direct']:.4f} + "
            f"indirect {row['indirect']:.4f} + network {row['network']:.4f}"
        )
        print(f"    top witness edge: {row['witness']}")
    return {
        "scenario": scenario.id,
        "mode": mode,
        "prior": prior,
        "initial_risk": {
            "direct": initial.direct,
            "indirect": initial.indirect,
            "network": initial.network,
            "system": initial.system,
        },
        "ranked_actions": ranked_actions,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--scenario",
        required=True,
        help="Scenario label (ES, OpenPLC, NP-1, NP-1a, NP-1b, NP-2, SCADA) or path to a scenario JSON file",
    )
    parser.add_argument(
        "--mode",
        choices=("instance", "bundle"),
        default="instance",
        help="Prioritize individual vulnerability instances or integer-cost component upgrades",
    )
    parser.add_argument(
        "--prior",
        choices=PRIORS,
        default="VulRG-EL",
        help="Exploit-likelihood node prior",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Number of top-ranked actions to display",
    )
    args = parser.parse_args()
    if args.top < 1:
        parser.error("--top must be positive")
    run_cli(args.scenario, args.mode, args.prior, args.top)


if __name__ == "__main__":
    main()
