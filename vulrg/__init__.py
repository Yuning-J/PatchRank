"""VulRG dual-graph vulnerability prioritization and counterfactual explanation engine."""
from .api import explain_action, list_scenarios, plan_portfolio, rank_actions, validate_scenario
from .model import Config, RiskModel, horizon_decomposition
from .optimizer import (
    IncrementalEvaluator,
    actions_for,
    exact_oracle_portfolios,
    independent_portfolios,
    nested_oracle_portfolios,
    oracle_portfolios,
    sequential_extend,
    static_order,
)
from .scenario import NAMED_SCENARIOS, load_named_scenario, load_scenario

__all__ = [
    "Config",
    "explain_action",
    "list_scenarios",
    "plan_portfolio",
    "rank_actions",
    "validate_scenario",
    "horizon_decomposition",
    "IncrementalEvaluator",
    "NAMED_SCENARIOS",
    "RiskModel",
    "actions_for",
    "exact_oracle_portfolios",
    "independent_portfolios",
    "load_named_scenario",
    "load_scenario",
    "nested_oracle_portfolios",
    "oracle_portfolios",
    "sequential_extend",
    "static_order",
]
