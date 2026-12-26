"""Run from a repository checkout or after installing PatchRank."""
from importlib.util import find_spec
from pathlib import Path
import sys

if find_spec("vulrg") is None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vulrg import explain_action, plan_portfolio, rank_actions, validate_scenario

inventory = validate_scenario(Path(__file__).with_name("minimal_enclave.json"))
ranking = rank_actions(inventory, mode="bundle", top_k=3)
for row in ranking["ranked_actions"]:
    print(row["action"], row["cost"], round(row["total"], 4))

plan = plan_portfolio(inventory, mode="bundle", budget=3, include_oracle=True)
print("Spent", plan["spent_cost"], "of", plan["budget_cap"])
print("System reduction", plan["risk_reduction"]["total"])
print("Gap to optimum", plan["oracle"]["index_gap"])

for step in plan["selected_actions"]:
    print(step["action"], step["instances"], step["witness"])

# Explain the first intervention against the unpatched snapshot.
first = plan["selected_actions"][0]
card = explain_action(inventory, first["action"], mode="bundle")
for channel in ("direct", "indirect", "network"):
    print(channel, card[channel])
for witness in card["path_witnesses"] + card["dependency_witnesses"]:
    print(" -> ".join(witness["path"]), witness["contribution"])
