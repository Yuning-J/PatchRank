"""E6. Plan with noisy inventory observations and evaluate on clean trials."""
import math
import random

from experiments.evaluation import _curve, _make_config, _portfolios, budgets_for, sweep_summary
from experiments.policies import SEQ_PRIORS
from experiments.simulation import Simulator
from experiments.statistics import BOOTSTRAP_SEED, TrialBootstrap
from vulrg import RiskModel
from vulrg.optimizer import actions_for
from vulrg.scenario import EXT, scenario_from_dict

RATES = (0., .10, .20, .30)
KINDS = ("missing_edges", "spurious_edges", "mitigation_jitter", "combined")
POLICIES = ("EPSS", "Two-tier (KEV-first)", "VulRG-Seq (EPSS)", "VulRG-Seq")


def perturb(raw, kind, rate, seed):
    """Return a validated observation of an Enterprise inventory without mutating it."""
    if kind not in KINDS or not 0 <= rate <= 1:
        raise ValueError("Unknown noise kind or invalid rate")
    if rate == 0:
        return scenario_from_dict(raw)
    rng = random.Random(seed)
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
