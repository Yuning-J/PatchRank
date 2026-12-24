"""E5. Repeated fresh-process timing and correctness checks."""
from concurrent.futures import ProcessPoolExecutor
from inspect import signature
from itertools import product
import multiprocessing as mp
import platform
import resource
import sys
from time import perf_counter

import networkx as nx
import numpy as np
import scipy.sparse  # noqa: F401 - preload before timing RiskModel PageRank in fresh child processes

from data.scenarios.synthetic_generator import generate
from vulrg.model import RiskModel, _exact_weighted_betweenness
from vulrg.optimizer import IncrementalEvaluator, actions_for, sequential_extend
from vulrg.scenario import scenario_from_dict

SIZES = (10, 50, 100, 250, 500, 1000, 2000)
TOGGLES = {"use_certificate", "use_memo"} <= signature(IncrementalEvaluator).parameters.keys()


def _benchmark(size, method, dense_mesh=False, certificate=True, memo=True):
    scenario = scenario_from_dict(generate(size, 5419, "ics", dense_mesh=dense_mesh))
    start = perf_counter()
    model = RiskModel(scenario)
    build = perf_counter() - start
    actions = actions_for(scenario)
    info = dict(assets=size, actions=len(actions), targets=len(model.targets), links=len(scenario.links),
                seed=5419, dense_mesh=dense_mesh, build_seconds=build)
    if method == "portfolio":
        budget = sum(a.cost for a in actions) // 5
        start = perf_counter()
        selected = sequential_extend(IncrementalEvaluator(model), actions, budget)
        elapsed = perf_counter() - start
        spent = sum(a.cost for a in selected)
        if spent != budget:
            raise RuntimeError(f"Expected {budget} unit-cost actions, got {spent}")
        return dict(**info, budget=budget, spent=spent, portfolio_seconds=elapsed,
                    end_to_end_seconds=build + elapsed)
    if method == "brandes":
        start = perf_counter()
        comp_bt = _exact_weighted_betweenness(model.propagation)
        comp_elapsed = perf_counter() - start
        start = perf_counter()
        whole_bt = nx.betweenness_centrality(model.propagation, weight="distance", normalized=True)
        whole_elapsed = perf_counter() - start
        max_diff = max(abs(comp_bt[node] - whole_bt[node]) for node in model.propagation)
        if max_diff >= 1e-12:
            raise RuntimeError(f"Betweenness mismatch at {size}: {max_diff}")
        return dict(**info, component_brandes_seconds=comp_elapsed, whole_brandes_seconds=whole_elapsed,
                    whole_build_estimate_seconds=build - comp_elapsed + whole_elapsed,
                    speedup=whole_elapsed / max(comp_elapsed, 1e-9), max_error=max_diff)

    start = perf_counter()
    model.full(())
    score = perf_counter() - start
    options = dict(use_certificate=certificate, use_memo=memo) if TOGGLES else {}
    start = perf_counter()
    if method == "full":
        scores = {a.id: model.reduction(model.initial, model.full(a.instances)).total / a.cost
                  for a in actions}
    else:
        evaluator = IncrementalEvaluator(model, **options)
        scores = {a.id: evaluator.marginal(a.instances).total / a.cost for a in actions}
    sorted(scores, key=lambda key: (-scores[key], key))
    elapsed = perf_counter() - start
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return dict(**info, scoring_seconds=score, ranking_seconds=elapsed, scores=scores,
                peak_rss_bytes=int(peak if sys.platform == "darwin" else peak * 1024))


def _fresh(*args):
    with ProcessPoolExecutor(max_workers=1, mp_context=mp.get_context("spawn")) as pool:
        return pool.submit(_benchmark, *args).result()


def _summarize(samples):
    row = dict(samples[0], repeats=len(samples), hardware=platform.machine(), platform=platform.platform())
    for key in samples[0]:
        if key.endswith("_seconds") or key == "speedup":
            values = [s[key] for s in samples]
            q1, median, q3 = np.percentile(values, (25, 50, 75))
            row[key] = row[key + "_median"] = float(median)
            row[key + "_mean"] = float(np.mean(values))
            row[key + "_iqr"] = float(q3 - q1)
        elif key.endswith("_bytes") or key == "max_error":
            row[key] = max(s[key] for s in samples)
    if "full_seconds" in row and "incremental_seconds" in row:
        row["paired_speedup_median"] = row["speedup"]
        row["speedup"] = row["speedup_median"] = float(row["full_seconds"] / max(row["incremental_seconds"], 1e-9))
    elif "whole_brandes_seconds" in row and "component_brandes_seconds" in row:
        row["paired_speedup_median"] = row["speedup"]
        row["speedup"] = row["speedup_median"] = float(
            row["whole_brandes_seconds"] / max(row["component_brandes_seconds"], 1e-9)
        )
    return row


def _error(reference, scores, size):
    maximum = max(abs(value - scores[key]) for key, value in reference.items())
    if not np.isfinite(maximum) or maximum >= 1e-12:
        raise RuntimeError(f"Ranking mismatch at {size}: {maximum}")
    return maximum


def _rankings(size, repeats, dense):
    samples = []
    for _ in range(repeats):
        incremental = _fresh(size, "incremental", dense)
        full = _fresh(size, "full", dense)
        error = _error(full.pop("scores"), incremental["scores"], size)
        elapsed = full.pop("ranking_seconds")
        peak = full.pop("peak_rss_bytes")
        samples.append(dict(**full, full_seconds=elapsed, incremental_seconds=incremental["ranking_seconds"],
                            full_peak_rss_bytes=peak,
                            incremental_peak_rss_bytes=incremental["peak_rss_bytes"],
                            speedup=elapsed / incremental["ranking_seconds"], max_error=error))
    row = _summarize(samples)
    print(f"E5 {size:4} assets, dense={dense}, median speedup {row['speedup']:.2f}x", flush=True)
    return row


def _repeats_for(size, repeats, quick):
    if quick:
        return 1
    return min(repeats, 3) if size >= 1000 else repeats


def measure(sizes=SIZES, repeats=5, quick=False):
    if repeats < 1:
        raise ValueError("Positive repetition count required")
    if quick and sizes == SIZES:
        sizes = SIZES[:3]
    return [_rankings(size, _repeats_for(size, repeats, quick), False) for size in sizes]


def diagnostics(repeats=5, quick=False):
    if repeats < 1:
        raise ValueError("Positive repetition count required")
    rows = []
    for size in ((10, 50) if quick else (500, 1000, 2000)):
        r = _repeats_for(size, repeats, quick)
        reference = None
        for certificate, memo in product((True, False), repeat=2):
            samples = []
            for _ in range(r):
                sample = _fresh(size, "incremental", False, certificate, memo)
                scores = sample.pop("scores")
                if reference is None:
                    reference = scores
                sample["max_error"] = _error(reference, scores, size)
                sample["incremental_seconds"] = sample.pop("ranking_seconds")
                samples.append(sample)
            rows.append(dict(experiment="ablation", use_certificate=certificate, use_memo=memo,
                             toggles_supported=TOGGLES, **_summarize(samples)))
        portfolio = [_fresh(size, "portfolio") for _ in range(r)]
        rows.append(dict(experiment="portfolio", budget_fraction=.2, **_summarize(portfolio)))
        brandes = [_fresh(size, "brandes") for _ in range(r)]
        rows.append(dict(experiment="brandes", **_summarize(brandes)))
    for size in ((10, 50) if quick else (100, 250, 500, 1000)):
        rows.append(dict(experiment="dense_mesh", **_rankings(size, _repeats_for(size, repeats, quick), True)))
    return rows


if __name__ == "__main__":
    import argparse
    import json
    from pathlib import Path

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    arguments = parser.parse_args()
    table = measure()
    arguments.output.write_text(json.dumps(table, indent=2, allow_nan=False) + "\n", encoding="utf-8")
