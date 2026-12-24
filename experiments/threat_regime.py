"""E1b. Compare identical instance portfolios across assumed-breach regimes."""
from experiments.evaluation import _curve, _make_config, _portfolios, budgets_for, sweep_summary
from experiments.policies import SEQ_PRIORS
from experiments.simulation import Simulator
from experiments.statistics import BOOTSTRAP_SEED, TrialBootstrap
from vulrg import RiskModel
from vulrg.optimizer import actions_for

PROBABILITIES = (0., .25, .5, .75)
MIXES = (0., .25, .5, .75, 1.)
COMPARATORS = ("EPSS", "Two-tier (KEV-first)", "EPSS-ILLATION")
SEQUENTIAL = ("VulRG-Seq", "VulRG-Seq (EPSS)")


def evaluate(scenario, name, seed, trials, draws):
    actions = actions_for(scenario)
    budgets = budgets_for(actions)
    base = RiskModel(scenario)
    plans = {(policy, None): _portfolios(policy, base, actions, budgets) for policy in COMPARATORS}
    for policy in SEQUENTIAL:
        for mix in MIXES:
            config = _make_config(prior=SEQ_PRIORS[policy], network_mix=mix)
            model = base if config == base.config else RiskModel(scenario, config)
            plans[policy, mix] = _portfolios(policy, model, actions, budgets)

    # The default 0.5 grid point also serves in the five-policy comparison.
    bootstrap = TrialBootstrap(trials, draws, BOOTSTRAP_SEED + seed)
    curves = {}
    for pi in PROBABILITIES:
        simulator = Simulator(scenario, seed, trials, internal_foothold_prob=pi)
        for (policy, mix), portfolios in plans.items():
            curves[name, pi, policy, mix] = _curve(simulator, portfolios, bootstrap)
    return curves


def aggregate(systems, draws):
    return sweep_summary(systems, ("scenario", "pi", "policy", "network_mix"), draws)
