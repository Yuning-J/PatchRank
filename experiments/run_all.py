"""Run the E1–E8 benchmark and regenerate its report and figures."""
from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
import csv
import hashlib
import json
import multiprocessing as mp
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
SMOKE_ROOT = Path(os.environ["PATCHRANK_SMOKE_ROOT"]) if "PATCHRANK_SMOKE_ROOT" in os.environ else None
CACHE = (SMOKE_ROOT or ROOT / "results") / ".matplotlib"
os.environ.setdefault("MPLCONFIGDIR", str(CACHE))
os.environ.setdefault("XDG_CACHE_HOME", str(CACHE))
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("VECLIB_MAXIMUM_THREADS", "1")

import matplotlib
import networkx
import numpy
import scipy

from data.scenarios.synthetic_generator import generate
from experiments import architecture, external_validity, faithfulness, noise, replay_attribution, threat_regime
from experiments.evaluation import CASES, aggregate, worker
from experiments.scalability import SIZES, diagnostics, measure
from experiments.walkthrough import np_factorial, walkthrough
from vulrg import Config, RiskModel, load_scenario
from vulrg.scenario import scenario_from_dict

SCENARIOS = ROOT / "data/scenarios"
TRIALS = 5000
DRAWS = 1000
SYNTHETIC_SEEDS = tuple(range(13100, 13120))
RANDOM_PERTURBATIONS = 20


def write_json(path, record):
    path.write_text(json.dumps(record, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def write_csv(path, rows):
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    keys = list(dict.fromkeys(key for row in rows for key in row))
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=keys)
        writer.writeheader()
        writer.writerows({key: json.dumps(value, separators=(",", ":")) if isinstance(value, (dict, list, tuple))
                          else value for key, value in row.items()} for row in rows)


def table(directory, name, rows):
    write_json(directory / (name + ".json"), rows)
    write_csv(directory / (name + ".csv"), rows)


def historical_replay(directory):
    attribution = replay_attribution.load()
    table(directory, "e2_attribution_strata", attribution["yearly_strata"])
    table(directory, "e2_attribution_counterfactuals", attribution["counterfactuals"])
    table(directory, "e2_attribution_shift_share", [attribution["shift_share_2023_2026"]])
    replay = json.loads((SCENARIOS / "dated_replay.json").read_text(encoding="utf-8"))
    for key in ("outcomes", "contrasts", "availability"):
        table(directory, "e2_dated_replay_" + key, replay[key])


def _case(name, file, variant, seed, trials, draws, perturbations, sensitivity):
    record = worker(SCENARIOS, name, file, variant, seed, trials, draws, perturbations, sensitivity)
    if seed is not None:
        raw = generate(120, seed)
        scenario = scenario_from_dict(raw)
        record["noise"] = noise.evaluate(raw, record["trial_seed"], trials, draws)
    elif name == "ES":
        scenario = load_scenario(SCENARIOS / file, variant)
    else:
        return record
    record["threat"] = threat_regime.evaluate(scenario, name, record["trial_seed"], trials, draws)
    return record


def benchmark(directory, workers, quick):
    trials = 512 if quick else TRIALS
    draws = 50 if quick else DRAWS
    seeds = SYNTHETIC_SEEDS[:1] if quick else SYNTHETIC_SEEDS
    perturbations = 2 if quick else RANDOM_PERTURBATIONS
    jobs = [(name, filename, variant, None, True) for name, filename, variant in CASES]
    jobs.extend(("Enterprise-120", None, None, seed, index < 5) for index, seed in enumerate(seeds))
    arch_jobs = [(seed, mode, prior, trials, draws) for seed in seeds
                 for mode in ("instance", "bundle") for prior in ("Pure-EPSS", "VulRG-EL")]
    depth_jobs = [(seed, prior, trials, draws) for seed in seeds for prior in ("Pure-EPSS", "VulRG-EL")]
    outputs = {}
    if workers == 1:
        for index, (name, file, variant, seed, sens) in enumerate(jobs):
            outputs[index] = _case(name, file, variant, seed, trials, draws, perturbations, sens)
            print(f"E1–E3 {name} {seed or ''} ({index + 1}/{len(jobs)})", flush=True)
        arch_records = [architecture.evaluate(*job) for job in arch_jobs]
        depth_records = [architecture.evaluate_depth_and_budget(*job) for job in depth_jobs]
    else:
        with ProcessPoolExecutor(max_workers=workers, mp_context=mp.get_context("spawn")) as pool:
            futures = {pool.submit(_case, name, file, variant, seed, trials, draws,
                                   perturbations, sens): index
                       for index, (name, file, variant, seed, sens) in enumerate(jobs)}
            arch_futures = [pool.submit(architecture.evaluate, *job) for job in arch_jobs]
            depth_futures = [pool.submit(architecture.evaluate_depth_and_budget, *job) for job in depth_jobs]
            for future in as_completed(futures):
                index = futures[future]
                row = future.result()
                outputs[index] = row
                print(f"E1–E3 {row['name']} {row['seed'] or ''} ({len(outputs)}/{len(jobs)})", flush=True)
            arch_records = [future.result() for future in arch_futures]
            depth_records = [future.result() for future in depth_futures]
    print(f"E7 architectures and fan-out ({len(seeds)} seeds)", flush=True)
    records = [outputs[index] for index in range(len(jobs))]
    summary = aggregate(records, draws)
    summary.update(architecture.aggregate(arch_records, draws))
    summary["e7_depth_budget"] = architecture.aggregate_depth_and_budget(depth_records, draws)
    summary["e1_threat_regime"] = [
        row for scenario in ("ES", "Enterprise-120")
        for row in threat_regime.aggregate([r["threat"] for r in records if r["name"] == scenario], draws)]
    summary["e6_foothold_advisory"] = noise.es_advisory_sensitivity(SCENARIOS, trials, draws)
    summary["e6_noise"] = noise.aggregate([r["noise"] for r in records if "noise" in r], draws)
    summary["e8_external_validity"] = external_validity.evaluate(quick=quick)
    summary["e8_checkpoint_sensitivity"] = external_validity.evaluate_checkpoint_sensitivity(quick=quick)
    summary["e8_enterprise_grid_sensitivity"] = external_validity.evaluate_enterprise_grid_sensitivity(
        quick=quick, workers=workers)
    for name, rows in summary.items():
        table(directory, name, rows)
    tables = {}
    models = {}
    for name, file, variant in CASES:
        model = RiskModel(load_scenario(SCENARIOS / file, variant))
        models[name] = model
        tables[name] = walkthrough(model)
    write_json(directory / "walkthrough.json", tables)
    for name in ("components", "assets", "instance_ranking", "bundle_ranking", "network_edges",
                 "dependency_edges"):
        write_csv(directory / (f"walkthrough_{name}.csv"),
                  [dict(scenario=scenario, **row) for scenario, ledger in tables.items() for row in ledger[name]])
    write_csv(directory / "walkthrough_levels.csv",
              [dict(scenario=scenario, level=level, **row) for scenario, ledger in tables.items()
               for level, items in ledger["level_rankings"].items() for row in items]
              + [dict(scenario=scenario, level="system", id="system", rank=1,
                      risk=ledger["system"]["system"]) for scenario, ledger in tables.items()])
    factorial = np_factorial(tables)
    write_json(directory / "np_factorial.json", factorial)
    write_csv(directory / "np_factorial_instances.csv", factorial["instances"])
    faithful = faithfulness.evaluate(models, tables, trials=trials)
    write_json(directory / "e4_faithfulness.json", faithful)
    for key in ("closures", "interventions", "summary", "external_summary", "external_restricted_summary"):
        write_csv(directory / (f"e4_{key}.csv"), faithful[key])
    historical_replay(directory)
    manifest = dict(
        profile="smoke" if quick else "full", trials_per_configuration=trials, bootstrap_draws=draws,
        cascade_mode=getattr(Config(), "cascade_mode", "v1"),
        synthetic_seeds=seeds, sensitivity_seeds=seeds[:5], random_perturbations=perturbations,
        trial_seeds=[dict(name=outputs[i]["name"], fixture=outputs[i]["system"],
                          seed=outputs[i]["trial_seed"]) for i in range(len(jobs))],
        package_versions=dict(python=sys.version.split()[0], numpy=numpy.__version__,
                              scipy=scipy.__version__, networkx=networkx.__version__,
                              matplotlib=matplotlib.__version__))
    refresh_manifest(directory, quick, manifest)


def refresh_manifest(directory, quick=False, manifest=None):
    """Hash frozen inputs and result files, excluding this self-referencing manifest."""
    path = directory / "manifest.json"
    if manifest is None:
        manifest = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    inputs = sorted(SCENARIOS.glob("*.json"))
    outputs = [p for p in sorted(directory.iterdir()) if p != path
               and (p.suffix in (".json", ".csv") or p.name == "SUMMARY_REPORT.md")]
    manifest["e8"] = dict(trials=512 if quick else TRIALS, draws=200 if quick else DRAWS,
                          boutique_seed=external_validity.BOUTIQUE_SEED,
                          synthetic_seeds=SYNTHETIC_SEEDS[:2] if quick else SYNTHETIC_SEEDS)
    manifest["input_sha256"] = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                                for p in inputs if p.is_file()}
    manifest["output_sha256"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                 for p in outputs if p.is_file()}
    write_json(path, manifest)


def _render(results, figures):
    from experiments.figures import render_all

    render_all(results, figures)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--stage", choices=("all", "benchmarks", "assemble", "external"), default="all")
    parser.add_argument("--scalability-input", type=Path, help="Reuse measured E5 results from the same protocol")
    parser.add_argument("--quick", action="store_true", help="Isolated smoke test with 512 trials")
    args = parser.parse_args()
    if args.workers < 1:
        parser.error("--workers must be positive")
    results = ROOT / "results"
    figures = ROOT / "results/figures"
    if args.quick:
        results = SMOKE_ROOT or results / "smoke"
        figures = SMOKE_ROOT / "figures" if SMOKE_ROOT else figures / "smoke"
    results.mkdir(parents=True, exist_ok=True)
    if args.stage == "external":
        table(results, "e8_external_validity", external_validity.evaluate(quick=args.quick))
        table(results, "e8_checkpoint_sensitivity",
              external_validity.evaluate_checkpoint_sensitivity(quick=args.quick))
        table(results, "e8_enterprise_grid_sensitivity",
              external_validity.evaluate_enterprise_grid_sensitivity(quick=args.quick, workers=args.workers))
        if (results / "e7_architecture.json").exists() and (results / "e5_scalability.json").exists():
            from experiments.report import write_report
            write_report(results)
        refresh_manifest(results, args.quick)
        return
    if args.stage in ("all", "benchmarks"):
        benchmark(results, args.workers, args.quick)
    if args.stage == "benchmarks":
        return
    if args.scalability_input:
        scaling = json.loads(args.scalability_input.read_text())
        if [row["assets"] for row in scaling] != list(SIZES):
            parser.error("Premeasured E5 input must contain all seven required sizes")
    else:
        scaling = measure(quick=args.quick)
    table(results, "e5_scalability", scaling)
    extra = diagnostics(quick=args.quick)
    table(results, "e5_diagnostics", extra)
    table(results, "e5_ablation_and_dense", extra)
    from experiments.report import write_report

    figures.mkdir(parents=True, exist_ok=True)
    _render(results, figures)
    write_report(results)
    refresh_manifest(results, args.quick)
    print(f"Results and report written to {results}", flush=True)


if __name__ == "__main__":
    main()
