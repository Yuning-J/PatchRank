"""E6. Plan with noisy inventory observations and evaluate on clean trials."""
from dataclasses import replace
import math
import random

from experiments.evaluation import _curve, _make_config, _portfolios, budgets_for, sweep_summary
from experiments.policies import SEQ_PRIORS
from experiments.simulation import Simulator
from experiments.statistics import BOOTSTRAP_SEED, METRICS, TrialBootstrap, interval, paired_difference
from vulrg import IncrementalEvaluator, RiskModel, actions_for, load_scenario, static_order
from vulrg.scenario import EXT, can_gain_foothold, is_pure_dos_vector, scenario_from_dict

RATES = (0., .10, .20, .30)
KINDS = ("missing_edges", "spurious_edges", "mitigation_jitter", "combined", "foothold_flips")
POLICIES = ("EPSS", "Two-tier (KEV-first)", "VulRG-Seq (EPSS)", "VulRG-Seq")


def perturb(raw, kind, rate, seed):
    """Return a validated observation of an Enterprise inventory without mutating it."""
    if kind not in KINDS or not 0 <= rate <= 1:
        raise ValueError("Unknown noise kind or invalid rate")
    if rate == 0:
        return scenario_from_dict(raw)
    rng = random.Random(seed)
    if kind == "foothold_flips":
        findings = raw["vulnerabilities"].copy()
        eligible = [i for i, v in enumerate(findings) if v["av"] in ("N", "A")
                    and not is_pure_dos_vector(v.get("cvss_vector"))]
        for i in rng.sample(eligible, round(rate * len(eligible))):
            v = findings[i]
            findings[i] = v | {"foothold": not bool(v.get("foothold", True))}
        return scenario_from_dict(raw | {"vulnerabilities": findings})
    fraction = rate / 2 if kind == "combined" else rate
    assets = [a["id"] for a in raw["assets"]]
    observed = raw.copy()
    for field, source, target in (("network", "source", "target"),
                                  ("dependencies", "prerequisite", "dependent")):
        edges = raw[field]
        eligible = [i for i, edge in enumerate(edges) if edge[source] != EXT]
        count = round(fraction * len(eligible))
        removed = set(rng.sample(eligible, count)) if kind in ("missing_edges", "combined") else set()
        rows = [edge.copy() for i, edge in enumerate(edges) if i not in removed]
        if kind in ("spurious_edges", "combined"):
            # Preserve plausible observed edge attributes and exclude even deleted pairs.
            existing = {(edge[source], edge[target]) for edge in edges}
            nodes = assets if field == "network" else [a + ".service" for a in assets]
            candidates = [(u, v) for u in nodes for v in nodes if u != v and (u, v) not in existing]
            for u, v in rng.sample(candidates, min(count, len(candidates))):
                if field == "network":
                    edge = edges[rng.choice(eligible)] | {source: u, target: v}
                    if edge.get("exposed_components"):
                        # Synthetic service scopes must follow the new destination.
                        edge["exposed_components"] = [v + ".service"]
                    rows.append(edge)
                else:
                    rows.append(dict(prerequisite=u, dependent=v, mitigation=.82, rules=["DR"]))
        if kind in ("mitigation_jitter", "combined"):
            for edge in rows:
                factor = math.exp(rng.uniform(-2 * rate, 2 * rate))
                edge["mitigation"] *= min(1., max(.05, factor))
        observed[field] = rows
    return scenario_from_dict(observed)


def evaluate(raw, seed, trials, draws):
    true = scenario_from_dict(raw)
    simulator = Simulator(true, seed, trials)
    bootstrap = TrialBootstrap(trials, draws, BOOTSTRAP_SEED + seed)
    actions = actions_for(true)
    budgets = budgets_for(actions)

    def curve(model, policy):
        return _curve(simulator, _portfolios(policy, model, actions, budgets), bootstrap)

    base = RiskModel(true)
    clean = {policy: curve(base, policy) for policy in POLICIES if policy not in SEQ_PRIORS}
    results = {}
    for index, kind in enumerate(KINDS):
        for rate in RATES:
            observed = true if not rate else perturb(raw, kind, rate, seed + 1000 * (index + 1))
            for policy in POLICIES:
                if policy in SEQ_PRIORS and (rate or policy not in clean):
                    fitted = RiskModel(observed, _make_config(prior=SEQ_PRIORS[policy]))
                    value = curve(fitted, policy)
                    if not rate:
                        clean[policy] = value
                else:
                    value = clean[policy]
                results[kind, rate, policy] = value
    return results


def aggregate(systems, draws):
    return sweep_summary(systems, ("noise_kind", "noise_rate", "policy"), draws)


def es_advisory_sensitivity(scenarios_dir, trials=5000, draws=1000):
    """Audit individual labels, then cross planner assumptions with paired ES trials."""
    es = load_scenario(scenarios_dir / "es_enterprise.json")
    actions = actions_for(es)
    budgets = budgets_for(actions)

    def without_foothold(key, *, dos=False):
        finding = es.vulnerabilities[key]
        vector = finding.cvss_vector
        if dos:
            # Keep scalar scores and trial draws fixed. A bare False annotation
            # on a mixed-impact vector denotes a non-inbound client finding.
            vector = vector.split("/C:")[0] + "/C:N/I:N/A:H"
        changed = replace(finding, foothold=False, cvss_vector=vector)
        return replace(es, vulnerabilities=es.vulnerabilities | {key: changed})

    rows = []
    base = RiskModel(es)
    evaluator = IncrementalEvaluator(base)
    for rank, action in enumerate(static_order(base, actions), 1):
        key = action.id
        if not can_gain_foothold(es.vulnerabilities[key]):
            continue
        flipped = RiskModel(without_foothold(key))
        after = static_order(flipped, actions).index(action) + 1
        delta = evaluator.marginal(action.instances)
        rows.append(dict(statistic="single_finding", id=key, rank_before=rank, rank_after=after,
                         rank_drop=after - rank, delta_before=delta.total, network_before=delta.network,
                         delta_after=IncrementalEvaluator(flipped).marginal(action.instances).total))

    key = "dns.bind:CVE-2020-8625"
    seed = 50231
    bootstrap = TrialBootstrap(trials, draws, BOOTSTRAP_SEED + seed)
    assumptions = {"assumed_rce_fh1": es, "dos_only_fh0": without_foothold(key)}
    dos_scenario = without_foothold(key, dos=True)
    remote_label = "dos_only_remote_reach"
    # Append the extra planner after the original audit and paired matrix.
    remote_rows = []
    truths = {"truth_rce": ("assumed_rce_fh1", es),
              "truth_dos_only": ("dos_only_fh0", dos_scenario)}
    for prior in ("VulRG-EL", "Pure-EPSS"):
        plans = {label: _portfolios("VulRG-Seq", RiskModel(scenario, _make_config(prior=prior)),
                                    actions, budgets) for label, scenario in assumptions.items()}
        remote = RiskModel(dos_scenario, _make_config(prior=prior, remote_dos_reachability=True))
        rank = next(i for i, a in enumerate(static_order(remote, actions), 1) if a.id == key)
        delta = IncrementalEvaluator(remote).marginal([key])
        remote_rows.append(dict(statistic="single_finding_remote_dos", id=key, mode="instance",
                                prior=prior, planner=remote_label, rank_after=rank, delta_after=delta.total,
                                network_after=delta.network, r_ext=remote.r_ext[es.vulnerabilities[key].component]))
        plans[remote_label] = _portfolios("VulRG-Seq", remote, actions, budgets)
        for truth, (matched, scenario) in truths.items():
            simulator = Simulator(scenario, seed, trials)
            curves = {label: _curve(simulator, plan, bootstrap) for label, plan in plans.items()}
            for planner, curve in curves.items():
                target = remote_rows if planner == remote_label else rows
                diff = paired_difference(curve, curves[matched], "aurc")
                for i, endpoint in enumerate(METRICS):
                    regret = interval(diff["aurc"][i], diff["aurc_draws"][i])
                    target.append(dict(statistic="aurc", id=key, mode="instance", prior=prior,
                                       planner=planner, truth=truth, endpoint=endpoint,
                                       **interval(curve["aurc"][i], curve["aurc_draws"][i]),
                                       regret=regret["mean"], regret_lower_95=regret["lower_95"],
                                       regret_upper_95=regret["upper_95"]))
    return rows + remote_rows
