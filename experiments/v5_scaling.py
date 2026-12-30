"""Fresh interpreter measurements for the frozen index and planner."""
import os

for variable in ("OMP_NUM_THREADS", "VECLIB_MAXIMUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ.setdefault(variable, "1")

import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
import json
import multiprocessing as mp
from pathlib import Path
import platform
import resource
import subprocess
import sys
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT))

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
    if hasattr(os, "getloadavg"):
        row["loadavg_1m"] = os.getloadavg()[0]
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


def jobs(repeats=5):
    for n in PROTOCOL["diagnostics"]["R6_scale_sizes"]:
        names = ["segmented_pods"]
        if n in (1000, 2000):
            names.extend(("shared_chokepoint", "dense_mesh"))
        for name in names:
            levels = list(LEVELS) if n == 2000 and name == "segmented_pods" else [FAST]
            for level in levels + ["Portfolio"]:
                for i in range(repeats):
                    yield n, name, level, i


def sample_path(job):
    return CACHE / (PROTOCOL["version"] + "_r5") / ("scale_" + "_".join(map(str, job)) + ".json")


def _run_jobs(tasks, resume=False):
    todo = [j for j in tasks if not (resume and sample_path(j).exists())]
    if not todo:
        return
    with ProcessPoolExecutor(max_workers=1, mp_context=mp.get_context("spawn"),
                             max_tasks_per_child=1) as pool:
        pending = {pool.submit(measure, *j[:3]): j for j in todo}
        for future in as_completed(pending):
            job = pending[future]
            row = future.result()
            path = sample_path(job)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(row, allow_nan=False))
            tmp.replace(path)
            print(job, row.get("ranking_s", row.get("selection_s")), flush=True)


def run(workers=1, resume=False, subset=None):
    if workers != 1:
        raise ValueError("Timing requires a single worker")
    (CACHE / (PROTOCOL["version"] + "_r5")).mkdir(parents=True, exist_ok=True)
    first5 = [j for j in jobs() if subset is None or subset(j)]
    _run_jobs(first5, resume=resume)
    if subset is not None:
        return
    # Extend from 5 to 10 repeats for any configuration whose IQR > 10% of median.
    groups = {}
    for j in first5:
        groups.setdefault(j[:3], []).append(json.loads(sample_path(j).read_text()))
    extra = []
    for (n, name, level), rows in groups.items():
        if any(_iqr_ratio(rows, k) > 0.10 for k in rows[0] if k.endswith("_s")):
            extra.extend((n, name, level, i) for i in range(5, 10))
    if extra:
        print(f"Extending {len(extra) // 5} high-variance timing configs to 10 repeats...", flush=True)
        _run_jobs(extra, resume=resume)


def _iqr_ratio(rows, key):
    values = [r[key] for r in rows]
    med = float(np.median(values))
    if med <= 0:
        return 0.0
    q25, q75 = np.percentile(values, [25, 75])
    return float((q75 - q25) / med)


def _sysctl(name):
    try:
        return subprocess.check_output(["sysctl", "-n", name], text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def hardware():
    system = platform.system()
    brand, cores, memory = None, None, None
    if system == "Darwin":
        brand = _sysctl("machdep.cpu.brand_string")
        cores = _sysctl("hw.ncpu")
        memory = _sysctl("hw.memsize")
    elif system == "Linux":
        try:
            with Path("/proc/cpuinfo").open() as cpu:
                brand = next((line.partition(":")[2].strip() for line in cpu if line.startswith("model name")), None)
        except OSError:
            pass
    if not memory:
        try:
            memory = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
        except (OSError, ValueError, AttributeError):
            pass
    return dict(cpu_brand=brand or platform.processor() or platform.machine(), cpu_cores=int(cores or os.cpu_count() or 1),
                ram_gib=int(memory) / 2**30 if memory and int(memory) > 0 else None,
                os_version=platform.mac_ver()[0] if system == "Darwin" else platform.release(),
                machine=platform.machine(), system=system, python=platform.python_version(),
                blas_threads=int(os.environ.get("OMP_NUM_THREADS", "1")))


def summary():
    groups = {}
    loads = []
    for key in dict.fromkeys(j[:3] for j in jobs()):
        for i in range(10):
            job = (*key, i)
            path = sample_path(job)
            if not path.exists():
                if i < 5:
                    raise FileNotFoundError(path)
                break
            row = json.loads(path.read_text())
            if "loadavg_1m" in row:
                loads.append(row.pop("loadavg_1m"))
            if "scores" in row:
                ref = json.loads(sample_path((*job[:2], FAST, 0)).read_text())
                error = np.max(np.abs(np.subtract(row.pop("scores"), ref["scores"])))
                if error > 1e-10:
                    raise ArithmeticError((job, error))
                row["max_error"] = float(error)
            groups.setdefault(key, []).append(row)
    output = []
    for rows in groups.values():
        result = dict(rows[0], repeats=len(rows))
        for key in rows[0]:
            if key.endswith("_s") or key in ("peak_rss_bytes", "max_error"):
                values = [r[key] for r in rows]
                result[key] = float(np.median(values)) if key.endswith("_s") else max(values)
                result[key + "_samples"] = values
                if key.endswith("_s"):
                    q25, q75 = np.percentile(values, [25, 75])
                    result[key + "_q25"] = float(q25)
                    result[key + "_q75"] = float(q75)
                    result[key + "_iqr"] = float(q75 - q25)
        output.append(result)
    return dict(**hardware(), median_loadavg_1m=float(np.median(loads)) if loads else None,
                max_loadavg_1m=max(loads, default=None),
                seed=5419, mode="instance", workers=1, statistics="Median seconds, maximum RSS and ranking error",
                measurements=output)


def main():
    from experiments.v5_suite import write_payload

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--output", type=Path, default=ROOT / "results/v5_r6_scaling.json")
    args = parser.parse_args()
    run(resume=args.resume)
    write_payload("r6_scaling", summary(), output=args.output)


if __name__ == "__main__":
    main()
