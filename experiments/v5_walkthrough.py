"""Section five ledgers, common-scale factorial and oracle diagnostics."""
from dataclasses import replace
import math

from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from data.scenarios.synthetic_generator import generate
from experiments.evaluation import budgets_for
from experiments.v5_arch_noise import outcomes
from experiments.v5_suite import CONFIG, GRID, SEEDS, Planner, curves, mixed_jobs, write_payload
from experiments.v5_outcomes import realized_inventory
from experiments.walkthrough import es_pair_audit, np_factorial, walkthrough
from vulrg import RiskModel, actions_for, load_named_scenario
from vulrg.optimizer import oracle_state_stats
from vulrg.scenario import scenario_from_dict

BIND = "dns.bind:CVE-2020-8625"
NP = ("NP-1", "NP-1a", "NP-1b", "NP-2")


def closure(model, ledger):
    errors = {}
    for card in ledger["explanation_cards"].values():
        tests = {"system": abs(card["system_before"] - card["system_after"] - card["total"])}
        for channel, rows in (("indirect", "dependency_witnesses"), ("network", "asset_effects"),
                              ("network", "path_witnesses")):
            tests[rows] = abs(card[channel] - math.fsum(x["contribution"] for x in card[rows]))
        for name, value in tests.items():
            errors[name] = max(value, errors.get(name, 0.))
    levels = {}
    mix = model.config.network_mix
    for patches in [()] + [c["patches"] for c in ledger["explanation_cards"].values()]:
        state = model.full(patches)
        values = model.levels(state)
        checks = {
            "component": max(abs(value - math.fsum(model.risks[v.id].direct + model.risks[v.id].indirect
                             for v in model.instances_by_component.get(c, ()) if v.id not in state.patched))
                             for c, value in values["component"].items()),
            "asset": max(abs(values["asset"][a] - math.fsum(values["component"][c.id] for c in components))
                         for a, components in model.components_by_asset.items()),
            "host": max(abs(values["host"][h] - math.fsum(model.criticality[a.id] * values["asset"][a.id]
                        for a in assets)) for h, assets in model.assets_by_host.items()),
            "system": abs(state.system - ((1-mix)*math.fsum(values["host"].values()) +
                                          mix*model.phi*state.network))}
        for name, value in checks.items():
            levels[name] = max(value, levels.get(name, 0.))
    return dict(max_residual=max(*levels.values(), *errors.values()), by_level=levels, witnesses=errors,
                actions=len(ledger["explanation_cards"]))


def advisory(model):
    base = model.scenario
    original = base.vulnerabilities[BIND]

    def changed(vector):
        v = replace(original, foothold=False, cvss_vector=vector)
        return replace(base, vulnerabilities=base.vulnerabilities | {BIND: v})

    off = changed(original.cvss_vector)
    dos = changed(original.cvss_vector.split("/C:")[0] + "/C:N/I:N/A:H")
    remote = RiskModel(dos, replace(CONFIG, remote_dos_reachability=True))
    actions = actions_for(base)
    budgets = budgets_for(actions, GRID)
    plans, ranks, observed = {}, {}, {}
    for label, fitted in (("FH=1", model), ("FH=0", RiskModel(off, CONFIG)),
                          ("DoS", RiskModel(dos, CONFIG)), ("Reach", remote)):
        ranks[label] = next(r for r in walkthrough(fitted)["instance_ranking"] if r["id"] == BIND)
        plans[label] = Planner(fitted, actions).run(budgets)
    for name, truth in (("FH=1", base), ("FH=0", off), ("DoS", dos)):
        observed[name] = {k: curves(plans, budgets, f) for k, f in outcomes(truth, 0)}
    return dict(ranks=ranks, rank_drop=ranks["FH=0"]["rank"]-ranks["FH=1"]["rank"],
                budgets=budgets, curves=observed, external_delivery=remote.r_ext[original.component],
                reach="Pure availability vector and remote delivery weighting",
                endpoints=["critical_compromise", "business_loss"])


def three_way(model):
    base = model.scenario
    sample = base.vulnerabilities["web.http:CVE-2021-41773"]
    scenario = replace(base, vulnerabilities=base.vulnerabilities
                       | {"web.http:extra0": replace(sample, id="web.http:extra0")})
    actions = actions_for(scenario)
    pair_model = RiskModel(scenario, replace(CONFIG, edge_bundle_cap=2))
    mway_model = RiskModel(scenario, CONFIG)
    pair_plan = Planner(pair_model, actions).run([3], beam=False)[0]
    mway_plan = Planner(mway_model, actions).run([3], beam=False)[0]
    from vulrg.optimizer import exact_oracle_portfolios
    oracle_plan = exact_oracle_portfolios(mway_model, actions, [3])[3]
    base_sys = mway_model.full(()).system
    gain = lambda plan: base_sys - mway_model.full(frozenset(i for a in plan for i in a.instances)).system
    return dict(
        budget=3,
        pair_actions=[a.id for a in pair_plan],
        pair_gain=gain(pair_plan),
        mway_actions=[a.id for a in mway_plan],
        mway_gain=gain(mway_plan),
        oracle_actions=[a.id for a in oracle_plan],
        oracle_gain=gain(oracle_plan),
        matches_oracle=set(mway_plan) == set(oracle_plan),
    )


def pairs(model):
    audit = es_pair_audit(model)
    names = ("unpatched", "best_pair", "top2", "direct_b2", "rolling_b1_b2")
    for metric, fn in outcomes(model.scenario, 0):
        values = fn([frozenset(audit[k]["actions"]) for k in names])
        for name, (comp, loss) in zip(names, values, strict=True):
            audit[name][metric] = dict(critical_compromise=comp, business_loss=loss)
    return audit


def build():
    models = {n: RiskModel(load_named_scenario(n), CONFIG) for n in
              ("ES", *NP, "SCADA", "Boutique", "OpenPLC")}
    es = walkthrough(models["ES"])
    es["top_18_bundles"] = es["bundle_ranking"][:18]
    multi = [r for r in es["bundle_ranking"] if len(es["explanation_cards"][r["id"]]["patches"]) > 1]
    es["multi_instance_bundles"] = [r | dict(rank=i, component_rank=r["rank"])
                                    for i, r in enumerate(multi, 1)]
    cases = {n: walkthrough(models[n]) for n in NP}
    factorial = np_factorial(cases)
    for row in factorial["instances"]:
        row["channels"] = {}
        for n in NP:
            card = cases[n]["explanation_cards"][row["id"]]
            row["channels"][n] = dict(direct=card["direct"], indirect=card["indirect"],
                                      network=card["network"] * factorial["common_phi"] / models[n].phi)
    stats = []

    def record(name, model, seed):
        for mode in ("instance", "bundle"):
            counts = oracle_state_stats(model, actions_for(model.scenario, mode))
            stats.append(dict(inventory=name, mode=mode, seed=seed, **counts))

    census = {}
    ties_detail = {}

    def count(name, model):
        row = census.setdefault(name, dict(snapshots=0, edges=0, ge2=0, ge3=0,
                                           top_tied_ge2=0, top_tied_ge3=0))
        row["snapshots"] += 1
        for e, keys in model.edge_instances.items():
            strengths = [model.exploit_values[k] for k in keys if model.exploit_values[k] > model.edge_floor(e)]
            row["edges"] += 1
            for n in (2, 3):
                row[f"ge{n}"] += len(strengths) >= n
                row[f"top_tied_ge{n}"] += len(strengths) >= n and strengths[0] == strengths[n-1]

    def count_ties(key, model):
        row = ties_detail.setdefault(key, dict(
            snapshots=0, multi_edges=0, active_edges=0,
            all_tie_eq0=0, all_tie_le001=0, all_tie_le005=0,
            above_tie_eq0=0, above_tie_le001=0, above_tie_le005=0,
        ))
        row["snapshots"] += 1
        for e, keys in model.edge_instances.items():
            all_s = sorted((model.exploit_values[k] for k in keys), reverse=True)
            abv_s = sorted((model.exploit_values[k] for k in keys if model.exploit_values[k] > model.edge_floor(e)),
                           reverse=True)
            if len(all_s) >= 2:
                row["multi_edges"] += 1
                gap = all_s[0] - all_s[1]
                row["all_tie_eq0"] += gap == 0.0
                row["all_tie_le001"] += gap <= 0.01 + 1e-12
                row["all_tie_le005"] += gap <= 0.05 + 1e-12
            if len(abv_s) >= 2:
                row["active_edges"] += 1
                gap = abv_s[0] - abv_s[1]
                row["above_tie_eq0"] += gap == 0.0
                row["above_tie_le001"] += gap <= 0.01 + 1e-12
                row["above_tie_le005"] += gap <= 0.05 + 1e-12

    cvss_cfg = replace(CONFIG, prior="Pure-CVSS")
    count("ES", models["ES"])
    count_ties("ES/Pure-EPSS", models["ES"])
    count_ties("ES/Pure-CVSS", RiskModel(models["ES"].scenario, cvss_cfg))
    for _, seed, quarter, rep in mixed_jobs():
        scenario, _ = realized_inventory(seed, quarter, placement_rep=rep)
        m_epss = RiskModel(scenario, CONFIG)
        count("M1", m_epss)
        count_ties("M1/Pure-EPSS", m_epss)
        count_ties("M1/Pure-CVSS", RiskModel(scenario, cvss_cfg))
    for name, model in models.items():
        record(name, model, 0)
    for seed in SEEDS:
        sc_planted = scenario_from_dict(generate(120, seed))
        model = RiskModel(sc_planted, CONFIG)
        record("Enterprise-120", model, seed)
        count("Enterprise-120", model)
        count_ties("Enterprise-120 (planted)/Pure-EPSS", model)
        count_ties("Enterprise-120 (planted)/Pure-CVSS", RiskModel(sc_planted, cvss_cfg))
        sc_untied = scenario_from_dict(generate(120, seed, untied_relays=True))
        count_ties("Enterprise-120 (untied)/Pure-EPSS", RiskModel(sc_untied, CONFIG))
        count_ties("Enterprise-120 (untied)/Pure-CVSS", RiskModel(sc_untied, cvss_cfg))
    return dict(tie_census=census, ties_detail=ties_detail, es=es, closure=closure(models["ES"], es),
                pairs=pairs(models["ES"]), three_way=three_way(models["ES"]), bind=advisory(models["ES"]),
                np_factorial=factorial, oracle_states=stats,
                counting="All budgets, one empty state per unconstrained block, attainable block cost cells")


if __name__ == "__main__":
    write_payload("walkthrough", build())
