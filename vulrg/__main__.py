"""Rank patch actions, plan a portfolio or inspect an inventory."""
import argparse
import json
import sys

from .api import _metadata, explain_action, list_scenarios, plan_portfolio, rank_actions, validate_scenario
from .model import Config
from .priors import PRIORS


def _print_rank(data):
    inv, initial, rows = data["inventory"], data["initial_risk"], data["ranked_actions"]
    print(f"VulRG | scenario {data['scenario']} | snapshot {data['snapshot_date']} | "
          f"mode {data['mode']} | prior {data['prior']}")
    print(f"Inventory: {inv['assets']} assets, {inv['components']} components, "
          f"{inv['vulnerabilities']} vulnerability instances, {data['network_targets']} network targets")
    print(f"Initial system risk: direct {initial['direct']:.4f} | indirect {initial['indirect']:.4f} | "
          f"network {initial['network']:.4f} | system {initial['system']:.4f}")
    print(f"Top {len(rows)} actions by system-risk reduction per unit cost:")
    for rank, row in enumerate(rows, start=1):
        print(f"{rank:2}. {row['action']} (cost {row['cost']})")
        print(f"    reduction {row['total']:.4f} = direct {row['direct']:.4f} + "
              f"indirect {row['indirect']:.4f} + network {row['network']:.4f}")
        print(f"    top witness edge: {row['witness']}")


def run_cli(scenario_name: str, mode: str = "instance", prior: str = "VulRG-EL", top_k: int = 10) -> dict:
    data = rank_actions(scenario_name, mode=mode, prior=prior, top_k=top_k)
    _print_rank(data)
    return {k: data[k] for k in ("scenario", "mode", "prior", "initial_risk", "ranked_actions")}


def _text(command, data):
    if command == "rank":
        _print_rank(data)
    elif command == "scenarios":
        for row in data:
            print(f"{row['name']:10} {row['snapshot_date']}  {row['assets']:2} assets  "
                  f"{row['vulnerabilities']:2} instances  {row['id']}")
    elif command == "validate":
        print(f"Valid: {data['id']} ({data['assets']} assets, {data['vulnerabilities']} instances)")
    elif command == "plan":
        print(f"{data['scenario']} | {data['mode']} | spent {data['spent_cost']}/{data['budget_cap']} | "
              f"system risk {data['initial_risk']['system']:.4f} -> {data['final_risk']['system']:.4f}")
        for row in data["selected_actions"]:
            print(f"{row['action']} (cost {row['cost']})  reduction {row['total']:.4f}  {row['witness']}")
        if "oracle" in data:
            oracle = data["oracle"]
            print(f"Oracle reduction {oracle['oracle_total_reduction']:.4f} | gap {oracle['index_gap']:.4f}")
    else:
        print(f"{data['action']} (cost {data['cost']}) | reduction {data['total']:.4f}")
        print(f"Direct {data['direct']:.4f} | indirect {data['indirect']:.4f} | network {data['network']:.4f}")
        for key in ("dependency_witnesses", "path_witnesses"):
            for witness in data[key]:
                print(f"{witness['contribution']:.6f}  {' -> '.join(witness['path'])}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("scenarios", "validate", "rank", "plan", "explain"):
        sub = commands.add_parser(command)
        sub.add_argument("--format", choices=("text", "json"), default="text")
        if command in ("rank", "plan", "explain"):
            sub.add_argument("--scenario", required=True, help="Benchmark label or JSON file")
            sub.add_argument("--mode", choices=("instance", "bundle"), default="instance")
            sub.add_argument("--prior", choices=PRIORS, default="VulRG-EL")
            sub.add_argument("--phi-mode", choices=("global", "connected", "unit"), default="global")
            sub.add_argument("--business-only", action="store_true",
                             help="Use pure business criticality without topological centrality")
            sub.add_argument("--max-hops", type=int, default=3)
        if command == "validate":
            sub.add_argument("path")
        elif command == "rank":
            sub.add_argument("--top", type=int, default=10)
        elif command == "plan":
            budget = sub.add_mutually_exclusive_group(required=True)
            budget.add_argument("--budget", type=int)
            budget.add_argument("--budget-fraction", type=float)
            sub.add_argument("--oracle", action="store_true")
        elif command == "explain":
            sub.add_argument("--action", required=True)
    argv = sys.argv[1:]
    if argv and argv[0].startswith("-") and argv[0] not in ("-h", "--help"):
        argv.insert(0, "rank")
    args = parser.parse_args(argv)
    try:
        if args.command == "scenarios":
            data = list_scenarios()
        elif args.command == "validate":
            data = dict(valid=True, **_metadata(validate_scenario(args.path)))
        else:
            cfg = Config(prior=args.prior, max_cascade_hops=args.max_hops, phi_mode=args.phi_mode,
                         uniform_centrality=args.business_only,
                         criticality_weights=(0.0, 1.0) if args.business_only else (0.5, 0.5))
            options = dict(mode=args.mode, config=cfg)
            if args.command == "rank":
                data = rank_actions(args.scenario, top_k=args.top, **options)
            elif args.command == "plan":
                cap = args.budget if args.budget is not None else args.budget_fraction
                data = plan_portfolio(args.scenario, budget=cap, include_oracle=args.oracle, **options)
            else:
                data = explain_action(args.scenario, args.action, **options)
    except ValueError as exc:
        parser.error(str(exc))
    if args.format == "json":
        print(json.dumps(data, indent=2, allow_nan=False))
    else:
        _text(args.command, data)


if __name__ == "__main__":
    main()
