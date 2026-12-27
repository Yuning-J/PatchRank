"""Data-only entry points for dated inventories and counterfactual planning."""
from dataclasses import replace
from datetime import date
import json
from pathlib import Path

from .model import Config, RiskModel
from .optimizer import IncrementalEvaluator, actions_for, exact_oracle_portfolios, sequential_extend, static_order
from .scenario import NAMED_SCENARIOS, Scenario, load_named_scenario, scenario_from_dict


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


def _metadata(scenario):
    return dict(id=scenario.id, snapshot_date=scenario.snapshot_date, assets=len(scenario.assets),
                components=len(scenario.components), vulnerabilities=len(scenario.vulnerabilities),
                network_links=len(scenario.links), dependencies=len(scenario.dependencies))


def list_scenarios() -> list[dict]:
    return [dict(name=name, **_metadata(load_named_scenario(name)))
            for name in NAMED_SCENARIOS if not name.endswith(".json")]


def _check_structure(raw):
    fields = {"hosts", "assets", "components", "vulnerabilities", "dependencies", "network", "external_entries"}
    unknown = raw.keys() - fields - {"id", "provenance", "snapshot_date", "variants"}
    if unknown:
        raise ValueError(f"Unexpected scenario fields: {sorted(unknown)}")
    for key in sorted(fields):
        if not isinstance(raw[key], list):
            raise ValueError(f"{key} must be an array")
    for key in ("id", "provenance"):
        if not isinstance(raw[key], str) or not raw[key]:
            raise ValueError(f"{key} must be a nonempty string")

    def check_date(value, field):
        if not isinstance(value, str) or date.fromisoformat(value).isoformat() != value:
            raise ValueError(f"{field} must use YYYY-MM-DD")

    check_date(raw["snapshot_date"], "snapshot_date")
    for row in raw["vulnerabilities"]:
        check_date(row["signal_date"], "signal_date")
        if row.get("cvss_vector_date") is not None:
            check_date(row["cvss_vector_date"], "cvss_vector_date")
        if row.get("cvss_vector") == "":
            raise ValueError("cvss_vector cannot be empty")
    for section, columns in (("assets", ("name", "zone")), ("components", ("product", "version")),
                             ("vulnerabilities", ("cve", "provenance"))):
        for row in raw[section]:
            if any(not isinstance(row[k], str) or not row[k] for k in columns):
                raise ValueError(f"Invalid text in {section}: {row.get('id')}")
    for section, key in (("dependencies", "rules"), ("network", "exposed_components"),
                         ("vulnerabilities", "reported_products")):
        for row in raw[section]:
            items = row.get(key, [])
            if (not isinstance(items, list) or not all(isinstance(x, str) and x for x in items)
                    or (key != "reported_products" and len(set(items)) != len(items))):
                raise ValueError(f"Invalid {key} in {section}")
    if len(set(raw["external_entries"])) != len(raw["external_entries"]):
        raise ValueError("Duplicate external entry")
    for name, variant in raw.get("variants", {}).items():
        if (not isinstance(name, str) or not name or set(variant) != {"remove_links"}
                or not isinstance(variant["remove_links"], list)
                or any(not isinstance(pair, list) or len(pair) != 2 for pair in variant["remove_links"])):
            raise ValueError(f"Invalid variant: {name}")


def validate_scenario(target: str | Path | dict) -> Scenario:
    """Validate the JSON contract, including graph references and snapshot dates."""
    try:
        raw = target if isinstance(target, dict) else json.loads(Path(target).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Expected a JSON object")
        _check_structure(raw)
        return scenario_from_dict(raw)
    except (KeyError, TypeError, ValueError, AttributeError, OSError, OverflowError) as exc:
        raise ValueError(f"Invalid scenario: {exc}") from exc


def _prepare(target, mode, prior, config):
    if isinstance(target, Scenario):
        scenario = target
    elif isinstance(target, str) and target in NAMED_SCENARIOS:
        scenario = load_named_scenario(target)
    else:
        scenario = validate_scenario(target)
    cfg = config or Config()
    if prior is not None:
        cfg = replace(cfg, prior=prior)
    model = RiskModel(scenario, cfg)
    return model, actions_for(scenario, mode)


def _risk(state):
    return {field: getattr(state, field) for field in ("direct", "indirect", "network", "system")}


def _summary(model, mode):
    return dict(scenario=model.scenario.id, snapshot_date=model.scenario.snapshot_date,
                mode=mode, prior=model.config.prior, initial_risk=_risk(model.initial))


def _step(action, card):
    return dict(action=action.id, cost=action.cost, direct=card["direct"], indirect=card["indirect"],
                network=card["network"], total=card["total"], witness=top_witness(card))


def rank_actions(scenario_or_name, *, mode="instance", prior: str | None = None, top_k: int | None = 10,
                 config: Config | None = None) -> dict:
    """Rank independent baseline interventions by marginal benefit per cost unit."""
    if top_k is not None and (type(top_k) is not int or top_k < 1):
        raise ValueError("--top must be positive")
    model, actions = _prepare(scenario_or_name, mode, prior, config)
    evaluator = IncrementalEvaluator(model)
    rows = [_step(action, model.explain(model.initial, evaluator.preview(action.instances)))
            for action in static_order(model, actions)[:top_k]]
    return dict(_summary(model, mode), inventory=_metadata(model.scenario),
                network_targets=len(model.targets), ranked_actions=rows)


def plan_portfolio(scenario_or_name, *, budget: int | float, mode="instance", prior: str | None = None,
                   config: Config | None = None, include_oracle: bool = False) -> dict:
    """Plan at one cap. Each action's card is conditional on all preceding actions."""
    model, actions = _prepare(scenario_or_name, mode, prior, config)
    total = sum(a.cost for a in actions)
    if type(budget) is int and budget > 0:
        cap = budget
    elif isinstance(budget, float) and 0 < budget <= 1:
        cap = round(total * budget)
    else:
        raise ValueError("Budget must be a positive integer or a fraction in (0, 1]")
    selected = sequential_extend(IncrementalEvaluator(model), actions, cap)
    replay = IncrementalEvaluator(model)
    steps = []
    for action in selected:
        before = replay.state
        card = model.explain(before, replay.apply(action.instances))
        steps.append(dict(_step(action, card), instances=sorted(action.instances)))
    spent = sum(a.cost for a in selected)
    reduction = model.reduction(model.initial, replay.state)
    result = dict(_summary(model, mode), budget_cap=cap, total_inventory_cost=total,
                  spent_cost=spent, remaining_budget=cap - spent, selected_actions=steps,
                  final_risk=_risk(replay.state), risk_reduction=dict(vars(reduction), total=reduction.total))
    if include_oracle:
        optimal = exact_oracle_portfolios(model, actions, (cap,))[cap]
        gain = IncrementalEvaluator(model).marginal(frozenset().union(*(a.instances for a in optimal))).total
        result["oracle"] = dict(actions=[a.id for a in optimal], oracle_total_reduction=gain,
                                index_gap=max(0., gain - reduction.total))
    return result


def explain_action(scenario_or_name, action_id: str, *, mode="instance", prior: str | None = None,
                   config: Config | None = None) -> dict:
    """Explain one baseline action, accepting any constituent instance ID for a bundle."""
    model, actions = _prepare(scenario_or_name, mode, prior, config)
    action = next((a for a in actions if a.id == action_id), None)
    if action is None:
        action = next((a for a in actions if action_id in a.instances), None)
    if action is None:
        raise ValueError(f"Unknown {mode} action: {action_id}")
    card = model.explain(model.initial, model.full(action.instances))
    return dict(_summary(model, mode), action=action.id, cost=action.cost,
                instances=sorted(action.instances), witness=top_witness(card), **card)
