"""Shared frozen model and result-loader utilities for evaluation and plotting."""
from dataclasses import asdict
import json
from pathlib import Path

from vulrg import Config

ROOT = Path(__file__).resolve().parents[1]
PROTOCOL = json.loads(Path(__file__).with_name("protocol_v5.json").read_text(encoding="utf-8"))
DEFAULTS = PROTOCOL["locked_default_model"]
BUSINESS_ONLY = DEFAULTS["criticality_mode"] == "business_only"
MAIN_CONFIG = Config(
    planner_edge_floor=DEFAULTS["planner_edge_floor"],
    edge_bundle_cap=DEFAULTS["edge_bundle_cap"],
    phi_mode=DEFAULTS["phi_mode"],
    uniform_centrality=BUSINESS_ONLY,
    criticality_weights=(0.0, 1.0) if BUSINESS_ONLY else (0.5, 0.5),
    prior=DEFAULTS["prior"],
    network_mix=DEFAULTS["network_mix_lambda"],
    max_cascade_hops=DEFAULTS["max_cascade_hops_H"],
    k=DEFAULTS["yen_k_paths"],
    respect_forwarding=DEFAULTS["respect_forwarding"],
    foothold_mode={"service_gated": "annotated"}[DEFAULTS["foothold_mode"]],
    exposure_conditioned_local=DEFAULTS.get("exposure_conditioned_local", True),
    assumed_breach_pi=DEFAULTS.get("assumed_breach_pi", 0.0),
)

MAIN = DEFAULTS["planner"]
EXP = MAIN
NO_EXP = "VulRG (No-Exp)"
EXP_NO_DEP = "Exp-No-Dep"
NO_DEP = "No-Dep"
SEQ = PROTOCOL["comparators"]["sequential_primary"]
REACH, HOMER = SEQ[1], SEQ[-1]
PLANNERS = (MAIN, EXP_NO_DEP, SEQ[2], "Reachability-Seq", HOMER)
C, L = PROTOCOL["endpoints"]
AREA = "aurc_21pt"
ENTERPRISE = "Enterprise-120"
FACTORS = [x["name"] for x in PROTOCOL["planner_factorial_R3"]]
DESIGNS = {
    "isolated": "Isolated",
    "shared_spof": "1-Hop SPOF",
    "shared_transitive": "1-Broker",
    "shared_two_brokers": "2-Broker",
    "shared_redundant": "4-Replica HA",
    "shared_redundant_faults": "HA faults",
    "shared_spof_dos": "1-Hop SPOF (DoS)",
    "shared_transitive_dos": "1-Broker (DoS)",
    "shared_two_brokers_dos": "2-Broker (DoS)",
    "shared_redundant_dos": "4-Replica HA (DoS)",
    "shared_redundant_dos_faults": "HA faults (DoS)",
    "shared_spof_leaf": "1-Hop SPOF (Leaf)",
    "shared_transitive_leaf": "1-Broker (Leaf)",
    "shared_two_brokers_leaf": "2-Broker (Leaf)",
    "shared_redundant_leaf": "4-Replica HA (Leaf)",
    "shared_redundant_leaf_faults": "HA faults (Leaf)",
}
ON_PATH_DESIGNS = ("shared_spof", "shared_transitive", "shared_two_brokers", "shared_redundant", "shared_redundant_faults")
OFF_PATH_DESIGNS = (
    "shared_spof_dos", "shared_transitive_dos", "shared_two_brokers_dos", "shared_redundant_dos", "shared_redundant_dos_faults",
    "shared_spof_leaf", "shared_transitive_leaf", "shared_two_brokers_leaf", "shared_redundant_leaf", "shared_redundant_leaf_faults",
)
DEPTH = ["No-Dep", "1-Hop", "2-Hop", MAIN]


def one(rows, **tags):
    matches = [r for r in rows if all(r[k] == v for k, v in tags.items())]
    if len(matches) != 1:
        raise ValueError((tags, len(matches)))
    return matches[0]


def residual(row, key, endpoint=L, policy=MAIN):
    return (row["points"][key].get(endpoint, {}).get("policies") or {}).get(policy, {}).get("ratio_of_means")


class Data:
    def __init__(self, folder):
        def read(key):
            d = json.loads((folder / f"v5_{key}.json").read_text(encoding="utf-8"))
            # Only the two optional exposure fields postdate the frozen archives.
            config = {"exposure_conditioned_local": False, "assumed_breach_pi": 0.0} | d["config"]
            if (type(config["exposure_conditioned_local"]) is not bool
                    or type(config["assumed_breach_pi"]) not in (int, float)
                    or d["version"] != PROTOCOL["version"]
                    or config != json.loads(json.dumps(asdict(MAIN_CONFIG)))
                    or d["grid"] != PROTOCOL["budget_protocol"]["planning_grid_fractions"]):
                raise ValueError(f"Inconsistent protocol for {key}")
            return d

        self.base = read("r1_r2_baselines")
        self.factors = read("r3_factorial")["results"]
        self.align = read("r5_alignment")
        self.arch = read("rq3_architecture")
        self.noise = read("rq4_noise_breach")
        self.front = read("r9_pareto_invariance")
        self.scaling = read("r6_scaling") if (folder / "v5_r6_scaling.json").exists() else None
        self.scale = self.scaling["measurements"] if self.scaling else []
        self.walk = read("walkthrough")
        self.c1_c3 = read("c1_c3") if (folder / "v5_c1_c3.json").exists() else None
        self.dep = read("dep_failover") if (folder / "v5_dep_failover.json").exists() else None
        self.controls = read("review_controls") if (folder / "v5_review_controls.json").exists() else None
        self.r14 = read("r14_controls") if (folder / "v5_r14_controls.json").exists() else None
        self.r15 = read("r15_controls") if (folder / "v5_r15_controls.json").exists() else None
        self.r16 = read("r16_controls") if (folder / "v5_r16_controls.json").exists() else None
        self.r20 = read("r20_controls") if (folder / "v5_r20_controls.json").exists() else None
        chaos_dir = folder / "chaos_boutique"
        self.chaos = (json.loads((chaos_dir / "summary_metrics.json").read_text(encoding="utf-8"))
                      if (chaos_dir / "summary_metrics.json").exists() else None)
        self.chaos_env = (json.loads((chaos_dir / "env_versions.json").read_text(encoding="utf-8"))
                          if (chaos_dir / "env_versions.json").exists() else None)
        self.grid = self.base["grid"]

    def baseline(self, inventory=ENTERPRISE, model="M3", mode="instance"):
        return one(self.base["results"], inventory=inventory, model=model, mode=mode)

    def design(self, name, mode="instance", model="M3"):
        return one(self.arch["results"], design=name, mode=mode, model=model)
