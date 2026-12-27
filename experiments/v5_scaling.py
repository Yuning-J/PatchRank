"""Fresh interpreter measurements for the frozen index and planner."""
from concurrent.futures import ProcessPoolExecutor, as_completed
import json
import multiprocessing as mp
from pathlib import Path
import platform
import resource
import sys
from time import perf_counter

import numpy as np
import scipy.sparse

from data.scenarios.synthetic_generator import generate
from experiments.v5_config import MAIN_CONFIG, PROTOCOL
from vulrg import RiskModel, IncrementalEvaluator, actions_for, sequential_extend
from vulrg.scenario import scenario_from_dict

LEVELS = {"Full-4Layer+Yen": None, "IncLocal+NoCertNoMemo": (False, False),
          "IncLocal+MemoOnly": (False, True), "IncLocal+CertOnly": (True, False),
          "IncLocal+Cert+Memo": (True, True)}
FAST = "IncLocal+Cert+Memo"
ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "results/.v5"


def topology(size, name, seed=5419):
    raw = generate(size, seed, dense_mesh=name == "dense_mesh", allow_large=True)
    if name == "shared_chokepoint":
        hubs = ["a0001", "a0011"]
        for e in raw["network"]:
            if e["source"] == "EXT" and e["target"] not in hubs:
                # Route the remaining entries through shared non-forwarding gateways.
                hub = hubs[(int(e["target"][1:]) // 10 + 1) % 2]
                e.update(source=hub, forwarding=False)
        raw["external_entries"] = hubs
    return scenario_from_dict(raw)


def measure(size, name, level):
    scenario = topology(size, name)
    t = perf_counter()
    model = RiskModel(scenario, MAIN_CONFIG)
    build = perf_counter() - t
    actions = actions_for(scenario)
    row = dict(assets=size, topology=name, level=level, build_s=build, actions=len(actions),
               links=len(scenario.links), cache_size=model._cached_paths.cache_info().maxsize)
    start = perf_counter()
    if level == "Portfolio":
        budget = len(actions) // 5
        selected = sequential_extend(IncrementalEvaluator(model), actions, budget)
        row.update(selection_s=perf_counter() - start, budget=budget, spent=sum(a.cost for a in selected))
        row["end_to_end_s"] = row["selection_s"] + build
        if row["spent"] != budget:
            raise RuntimeError("Incomplete unit-cost portfolio")
    else:
        if LEVELS[level] is None:
            scores = [model.reduction(model.initial, model.full(a.instances)).total for a in actions]
        else:
            evaluator = IncrementalEvaluator(model, None, *LEVELS[level])
            scores = [evaluator.marginal(a.instances).total for a in actions]
        sorted(zip(scores, actions), key=lambda p: (-p[0], p[1].id))
        row.update(ranking_s=perf_counter() - start, scores=scores)
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    row["peak_rss_bytes"] = int(rss if sys.platform == "darwin" else rss * 1024)
    return row


def jobs():
    for n in PROTOCOL["diagnostics"]["R6_scale_sizes"]:
        names = ["segmented_pods"]
        if n in (1000, 2000):
            names.extend(("shared_chokepoint", "dense_mesh"))
        for name in names:
            levels = list(LEVELS) if n == 2000 and name == "segmented_pods" else [FAST]
            for level in levels + ["Portfolio"]:
                repeats = 3 if n <= 1000 else 2 if n == 2000 else 1
                if level in ("Full-4Layer+Yen", "IncLocal+NoCertNoMemo"):
                    repeats = 1
                for i in range(repeats):
                    yield n, name, level, i


def sample_path(job):
    return CACHE / PROTOCOL["version"] / ("scale_" + "_".join(map(str, job)) + ".json")


def run(workers=1, resume=False, subset=None):
    if workers != 1:
        raise ValueError("Timing requires a single worker")
    (CACHE / PROTOCOL["version"]).mkdir(parents=True, exist_ok=True)
    tasks = [j for j in jobs() if (subset is None or subset(j)) and
             not (resume and sample_path(j).exists())]
    with ProcessPoolExecutor(max_workers=workers, mp_context=mp.get_context("spawn"),
                             max_tasks_per_child=1) as pool:
        pending = {pool.submit(measure, *j[:3]): j for j in tasks}
        for future in as_completed(pending):
            job = pending[future]
            row = future.result()
            sample_path(job).write_text(json.dumps(row, allow_nan=False))
            print(job, row.get("ranking_s", row.get("selection_s")), flush=True)


def summary():
    groups = {}
    for job in jobs():
        row = json.loads(sample_path(job).read_text())
        if "scores" in row:
            ref = json.loads(sample_path((*job[:2], FAST, 0)).read_text())
            error = np.max(np.abs(np.subtract(row.pop("scores"), ref["scores"])))
            if error > 1e-10:
                raise ArithmeticError((job, error))
            row["max_error"] = float(error)
        groups.setdefault(job[:3], []).append(row)
    output = []
    for rows in groups.values():
        result = dict(rows[0], repeats=len(rows))
        for key in rows[0]:
            if key.endswith("_s") or key in ("peak_rss_bytes", "max_error"):
                values = [r[key] for r in rows]
                result[key] = float(np.median(values)) if key.endswith("_s") else max(values)
                result[key + "_samples"] = values
        output.append(result)
    return dict(machine=platform.machine(), system=platform.system(), python=platform.python_version(),
                seed=5419, mode="instance", workers=1, statistics="Median seconds, maximum RSS and ranking error",
                measurements=output)
