"""Readable decision tables from the same data structures as the machine-readable results."""
import json
from pathlib import Path
from collections import Counter
from numpy import mean

from experiments.v5_statistics import ENDPOINTS, SEQ, LABELS


def number(x):
    return "N/A" if x is None else f"{x:.4f}"


def dual(row, label, policy):
    point = row["points"][label]
    if not point["feasible"]:
        return "N/A"
    return " / ".join(number((point[e]["policies"] or {}).get(policy, {}).get("ratio_of_means"))
                      for e in ENDPOINTS)


def decision_report(baseline, factorial, alignment, scaling, diagnostics, walkthrough, architecture, stress, chaos=None):
    lines = ["# Empirical audit", "",
             "The locked protocol specifies hypotheses and multiplicity control. It gives no pass thresholds. "
             "The decisions below use a two-sided 5% family level for primary tests and descriptive comparisons "
             "for the remaining questions.", "",
             "Each pair reports critical compromise / business loss. Lower residuals are better. "
             "Residual tables use ratios of cohort means except for the sensitivity sweep. "
             "The data files also give means of system ratios over positive "
             "baselines. N/A marks an infeasible checkpoint or an undefined ratio. The area uses all 21 points, "
             "including the unpatched origin.", ""]
    def table(header, rows):
        lines.append("| " + " | ".join(header) + " |")
        lines.append("| " + " | ".join([":--:"]*len(header)) + " |")
        lines.extend("| " + " | ".join(map(str, row)) + " |" for row in rows)
        lines.append("")

    es, pairs = walkthrough["es"], walkthrough["pairs"]
    bind = walkthrough["bind"]["ranks"]
    lines += ["## ES and NP walkthrough", "",
              f"ES contains {len(es['instance_ranking'])} instances and {len(es['bundle_ranking'])} component "
              f"actions, including {len(es['multi_instance_bundles'])} multi-instance actions. "
              f"The maximum closure residual is {walkthrough['closure']['max_residual']:.3g}. "
              f"BIND ranks {bind['FH=1']['rank']} with the annotated foothold, {bind['FH=0']['rank']} "
              f"without it and {bind['Reach']['rank']} under remote delivery weighting.", "",
              f"The {pairs['total_pairs']} pairs include {pairs['additive_pairs']} additive, "
              f"{pairs['subadditive_pairs']} subadditive and {pairs['superadditive_pairs']} "
              f"superadditive combinations.", ""]
    table(["Decision", "Ranks", "Gain", "M2 compromise / loss", "M3 compromise / loss"],
          [[k, ", ".join(map(str, v["ranks"])), number(v["joint"])] +
           [" / ".join(number(v[m][e]) for e in ENDPOINTS) for m in ("M2_cvss", "M3")]
           for k in ("top2", "direct_b2", "rolling_b1_b2") for v in [pairs[k]]])
    table(["Topology", "Aligned index", "Own scale"],
          [[r["topology"], number(r["risk_common_scale"]), number(r["own_scale"])]
           for r in walkthrough["np_factorial"]["topologies"]])

    def label(row):
        return [row["inventory"], row["mode"], row["model"]]

    multi = [r for r in baseline["results"] if r["systems"] > 1]
    lines += ["## R1 and R2. Comparative residuals", "",
              "VulRG uses Pure-EPSS, exposure-conditioned local weights, connected scaling, and business criticality. M1 uses 2,000 shared CVE trials. "
              "Only the KEV-prefix supplement exposes known KEV. "
              "Primary M2 uses exact path unions with CVSS probabilities. Homer hardening evaluates its own critical objective on M2 with EPSS. "
              "M3 uses 5,000 common trials. The synthetic fleet assignments do not establish enterprise incidence.", ""]
    table(["Inventory", "Mode", "Model", "5%", "10%", "20%", "Area"],
          [label(r)+[dual(r, x, SEQ[0]) for x in LABELS] for r in multi])
    source = baseline["realized"]["source_selection"]
    lines += ["### External outcome coverage", "",
              "Each quarter combines backlog with fresh disclosures across 20 topology seeds and three placements. "
              "The following counts precede placement. New KEV excludes records known at cutoff.", ""]
    table(["Quarter", "Matched", "Fresh", "Known KEV", "New KEV", "All KEV"],
          [[q] + [source[q][key] for key in ("included", "fresh_12m", "kev_known_t0", "kev_new_365d", "kev_all_365d")]
           for q in baseline["realized"]["quarters"]])
    table(["Design", "Slice", "Systems", "With positive CVEs", "Unique positive CVEs", "Valid loss draws"],
          [[r["design"], r["model"], r["systems"], r["snapshots_with_positive"],
            r["positive_cve_clusters"], r["points"]["10%"][ENDPOINTS[1]]["policies"][SEQ[1]]["valid_draws"]]
           for r in multi if "positive_cve_clusters" in r])
    lines += ["### Primary paired tests", "",
              "Each cell counts significantly lower / indistinguishable / significantly higher residuals "
              "against four sequential comparators on two endpoints. Holm correction is separate for each "
              "inventory, model, action mode and budget. Intervals and p-values use 10,000 paired seed resamples. "
              "M1 shares seed weights across quarters and adds centered Poisson weights on global CVE influences.", ""]
    counts = Counter()

    def tally(row, label):
        c = Counter()
        for e in ENDPOINTS:
            for name in SEQ[1:]:
                entry = row["points"][label][e]["policies"][name]
                if entry["p_holm"] is None:
                    continue
                key = "tie" if entry["p_holm"] >= .05 else "lower" if entry["delta"] < 0 else "higher"
                c[key] += 1
                counts[key] += 1
        return " / ".join(str(c[k]) for k in ("lower", "tie", "higher"))

    table(["Inventory", "Mode", "Model", "10%", "20%"],
          [label(r)+[tally(r, x) for x in ("10%", "20%")] for r in multi if r["primary_holm"]])
    lines += [f"R1 found {counts['lower']} significant advantages, {counts['higher']} significant disadvantages "
              f"and {counts['tie']} inconclusive contrasts across the listed families. "
              "These counts include correlated sensitivity slices.", ""]
    lines += ["### Instance comparisons at 20% expenditure", "",
              "Each estimate is the residual for VulRG minus the comparator, followed by its "
              "95% interval and adjusted p-value. Negative differences favor VulRG.", ""]
    def contrast(row):
        return (f"{number(row['delta'])} [{number(row['ci95'][0])}, {number(row['ci95'][1])}] "
                f"p={number(row['p_holm'])}")

    table(["Model", "Comparator", "Compromise", "Loss"],
          [[r["model"], policy] + [contrast(r["points"]["20%"][e]["policies"][policy]) for e in ENDPOINTS]
           for r in multi if r["mode"] == "instance" and r["primary_holm"]
           and r["model"] in ("M3", "M2_cvss", "M1_new_0.002")
           for policy in SEQ[1:]])
    focal = [r for r in multi if r["model"] in ("M1_new_0.002", "M2_cvss", "M3")]
    table(["Inventory", "Mode", "Model", "Best compromise at 20%", "Best loss at 20%", "Static area", "Index oracle area"],
          [label(r)+[min(r["points"]["20%"][e]["policies"], key=lambda k:
                    r["points"]["20%"][e]["policies"][k]["ratio_of_means"]) for e in ENDPOINTS]
           +[dual(r, LABELS[-1], p) for p in ("VulRG-Static", "Oracle-Index")] for r in focal])
    differences = [r["points"][LABELS[-1]][e]["policies"]["VulRG-Static"]["delta"]
                   for r in focal for e in ENDPOINTS]
    lines += [f"R2 found lower area than the static index in {sum(d < -1e-12 for d in differences)} "
              f"of {len(differences)} focal comparisons. The index oracle optimizes each budget independently. "
              "The small-system outcome oracle minimizes loss first, then compromise. M3 uses independent "
              "planning trials for that oracle.", "", "### Individual cases", ""]
    table(["Case", "Mode", "Model", "5%", "10%", "20%", "Area", "Outcome oracle area"],
          [label(r)+[dual(r, x, SEQ[0]) for x in LABELS]+[dual(r, LABELS[-1], "Oracle-Opt")]
           for r in baseline["results"] if r["systems"] == 1 and r["model"] in ("M2_cvss", "M3")])
    lines += ["OpenPLC appears only in the supplement block of the baseline results.", "",
              "## R3. Planner decomposition", "",
              "The pair and beam columns average the change in area from enabling each switch across the "
              "two states of the other switch. Negative values indicate improvement.", ""]
    rows = []
    for r in factorial["results"]:
        if r["systems"] == 1 or r["model"] not in ("M3", "M2_cvss", "M1_new_0.002"):
            continue
        point = r["points"][LABELS[-1]]
        effects = [" / ".join(number(point[e]["effects"][k]) for e in ENDPOINTS)
                   for k in ("pair", "beam", "interaction")]
        rows.append(label(r)+[dual(r, LABELS[-1], k) for k in
                              ("Seq-Greedy", "Seq+Pair+Beam", "Seq+mWay+Beam")]+effects)
    table(["Inventory", "Mode", "Model", "Greedy", "Pair + beam", "m-way + beam", "Pair", "Beam", "Interaction"], rows)
    stress_case = next(r for r in factorial["results"] if r["inventory"] == "Stress-120"
                  and r["mode"] == "bundle" and r["model"] == "M3")
    point = stress_case["points"][LABELS[-1]]
    lines += ["R3 on integer stress bundles under M3 found " + ", ".join(
        f"{k} reduced area on {sum(point[e]['effects'][k] < -1e-12 for e in ENDPOINTS)} of 2 endpoints"
        for k in ("pair", "beam")) + ".", "",
        "## R5. Matched expenditure", "",
        "Each seed contributes 500 random portfolios at exactly the specified cost. With constant spending, "
        "partial rank correlation reduces to ordinary Spearman correlation. IQR gives the quartile endpoints. "
        "Constant outcomes are excluded. M1 alignment uses the first placement of 2024-Q1 at background probability 0.002.", ""]
    table(["Model", "Mode", "Budget", "Endpoint", "Valid seeds", "Mean", "IQR"],
          [[r["model"], r["mode"], f'{r["fraction"]:.0%}', r["endpoint"], r["valid"], number(r["mean"]),
            ", ".join(map(number, r["iqr"])) if r["iqr"] else "N/A"] for r in alignment["alignment"]])
    valid = [r["mean"] for r in alignment["alignment"] if r["mean"] is not None]
    lines += [f"R5 found positive mean rank association in {sum(x>0 for x in valid)} of {len(valid)} "
              "estimable cells. Rank agreement alone cannot establish portfolio optimality.", "",
              "### Boutique rolling commitments", ""]
    traces = alignment["boutique"]
    table(["Prior", "Mode", "Grid", "Largest index gap", "Budget", "Locked actions at peak"],
          [[*key, number(row["index_gap"]), row["budget"], ", ".join(row["locked_in"]) or "None"]
           for key in sorted({(r["prior"], r["mode"], r["schedule"]) for r in traces})
           for row in [max((r for r in traces if (r["prior"], r["mode"], r["schedule"]) == key),
                           key=lambda x: x["index_gap"])]])
    lines += ["Locked actions were chosen at an earlier checkpoint and are absent from the independent optimum. "
              "The trace separates local and scaled network gaps and records both M3 outcomes.", "",
              "## R6. Timing and memory", "",
              "Each sample starts a fresh process on the same machine with five repeats per configuration (extended to ten "
              "when IQR exceeds 10% of median). Timing uses one worker and single-threaded BLAS on an idle machine. "
              "Peak memory is the maximum process RSS. Portfolio rows use a 20% unit-cost ceiling. "
              "The total includes model construction and selection.", ""]
    table(["Assets", "Topology", "Level", "Build s", "Rank s", "Select s", "Total s", "Peak MiB"],
          [[r["assets"], r["topology"], r["level"]]+[number(r.get(k)) for k in
            ("build_s", "ranking_s", "selection_s", "end_to_end_s")]+[round(r["peak_rss_bytes"]/2**20, 1)]
           for r in sorted(scaling["measurements"], key=lambda x:(x["assets"], x["topology"], x["level"]))])
    lines += ["Full recomputes every host and target with Yen per candidate. Incremental local scoring updates "
              "the affected hosts. Certification restricts work to affected top paths. Memoization reuses "
              "identical target weight vectors. The two switches are tested separately and together.", "",
              "## R9. Tradeoffs and irrelevant hosts", "",
              "The instance frontier includes the sequential alternatives and EPSS. A point is dominated if another "
              "has no higher residual on either endpoint and improves at least one.", ""]
    table(["Inventory", "Model", "Budget", "Nondominated", "Default compromise / loss"],
          [[r["inventory"], r["model"], x, ", ".join(r["points"][x]["nondominated"]),
            dual(r, x, "lambda=0.5")] for r in diagnostics["pareto"] for x in LABELS[1:]])
    mixes = [r for r in diagnostics["sensitivity"] if r["parameter"] == "network_mix"]
    lines += ["### Enterprise M3 area by network weight", "",
              "The sensitivity sweep averages normalized areas over individual systems.", ""]
    table(["Weight", "Static", "Sequential"],
          [[r["value"]]+[" / ".join(map(number, r["results"][k][-1])) for k in ("VulRG-Static", SEQ[0])]
           for r in mixes])
    winners = sum(a < b for row in mixes for a, b in
                  zip(row["results"][SEQ[0]][-1], row["results"]["VulRG-Static"][-1]))
    lines += [f"Sequential selection lowered area in {winners} of {2*len(mixes)} matched endpoint comparisons. "
              "This comparison holds the network weight fixed within each pair.", ""]
    old = diagnostics.get("historical_static", [])
    if old:
        lines += ["The earlier static sweep used five seeds, the composite prior and seven checkpoints. "
                  "Its business loss areas were " + ", ".join(
                      f"{number(x['business_loss'])} at weight {x['mix']}" for x in old) +
                  ". A frozen order keeps the initial network benefit even after earlier patches change routes. "
                  "The new sweep recomputes those benefits for the sequential policy and holds the prior, "
                  "20 seeds and grid fixed across both policies. The historical contrast changes several factors.", ""]
    joint = [r["results"][SEQ[0]][-1] for r in diagnostics["sensitivity"] if r["parameter"] == "dirichlet"]
    lines += ["Across the 20 joint draws, mean sequential areas were " +
              " / ".join(number(mean(v)) for v in zip(*joint)) + ".", ""]
    table(["Model", "Sum area", "Host noisy OR area"],
          [[r["model"], dual(r, LABELS[-1], SEQ[0]), dual(r, LABELS[-1], "noisy_or")]
           for r in diagnostics["rollup"]])
    table(["Scale and centrality", "Attachment", "Added", "Mean tau", "Max shift", "Jaccard 5%, 10%, 20%"],
          [[r["setting"], r["attachment"], r["added"], number(r["mean_tau"]), f'{r["max_score_shift"]:.3g}',
            ", ".join(map(number, r["jaccard"].values()))] for r in diagnostics["invariance"]])
    passed = [r["setting"] for r in diagnostics["invariance"] if r["added"] == 120 and
              r["max_score_shift"] <= 1e-12 and abs(r["min_tau"]-1) <= 1e-12 and min(r["jaccard"].values()) == 1]
    defaults = [x for r in diagnostics["pareto"] for x in LABELS[1:]
                if "lambda=0.5" in r["points"][x]["nondominated"]]
    lines += ["R9 kept the original actions and budgets fixed. At 120 extra hosts, the configurations meeting "
              "the score tolerance and retaining every original selection were " + (", ".join(passed) or "none") +
              f". The default weight was nondominated in {len(defaults)} of {3*len(diagnostics['pareto'])} "
              "model and budget combinations.", ""]
    lines += ["## RQ3. Matched architecture and commitment", "",
              "The following M3 instance areas use 20 paired systems for each architecture. "
              "Boutique is a single-system case. The full horizon uses three dependency hops.", ""]
    table(["Design", "No dependencies", "Exp-No-Dep", "One hop", "Two hops", "Full", "No-Exp", "Mix 0.75", SEQ[2], SEQ[1], SEQ[-1]],
          [[r["design"]] + [dual(r, LABELS[-1], p) for p in
           ("No-Dep", "Exp-No-Dep", "1-Hop", "2-Hop", SEQ[0], "VulRG (No-Exp)", "VulRG-0.75", SEQ[2], SEQ[1], SEQ[-1])]
           for r in architecture["results"] if r["mode"] == "instance" and r["model"] == "M3"])
    for r in architecture["results"]:
        if r["design"] == "Boutique" and r["model"] == "M3":
            match = r["single_window"]
            lines.append(f"Boutique, {r['mode']} mode. Single-window actions match the independent index "
                         f"optimum at {match['matches']} of {match['total']} integer budgets including zero.")
    lines += ["", "## RQ4. Assumed breach and planner input errors", ""]
    table(["Inventory", "Breach probability", "Default area", "EPSS area"],
          [[r["inventory"], r["pi"], dual(r, LABELS[-1], "lambda=0.5"), dual(r, LABELS[-1], "EPSS")]
           for r in stress["breach"]])
    lines += ["The crossing is the first observed loss of advantage over EPSS, interpolated between "
              "neighboring error rates. Zero means no initial advantage. N/A indicates no crossing through 30%.", ""]
    table(["Outcome", "Budget", "Endpoint", "Foothold flip rate"],
          [[r["model"], r["budget"], r["endpoint"], "N/A" if r["rate"] is None else f"{r['rate']:.2%}"]
           for r in stress["breakeven"] if r["kind"] == "foothold_flips"])
    lines += ["## Supplement. Prior portability", ""]
    table(["Prior", "Mode", "Model", "Prior-only area", "Sequential area"],
          [[r["prior"], r["mode"], r["model"], dual(r, LABELS[-1], "Prior-Only"), dual(r, LABELS[-1], SEQ[0])]
           for r in baseline["portability"]])
    lines += ["## Floor sensitivity and transfer uncertainty", ""]
    table(["Design", "Model", "Floor", "Above (%)", "Active (%)", "J10", "Loss AURC"],
          [[r["design"], r["model"], "fixture" if r["floor"] is None else r["floor"],
            number(r["above_pct"]), number(r["positive_pct"]), number(r["jaccard"][0]),
            number(r["residuals"][ENDPOINTS[1]][-1])] for r in baseline["floor_sensitivity"]])
    table(["Design", "Model", "Perturbation", "Budget", SEQ[0], SEQ[2], SEQ[1]],
          [[r["design"], r["model"], r["delta"], k] + [dual(r, k, p) for p in (SEQ[0], SEQ[2], SEQ[1])]
           for r in architecture["misspecification"] for k in LABELS[:2]])
    if chaos is None:
        chaos_path = Path(__file__).resolve().parents[1] / "results/chaos_boutique/summary_metrics.json"
        if chaos_path.exists():
            chaos = json.loads(chaos_path.read_text(encoding="utf-8"))
    if chaos:
        lines += ["", "## Live Microservice Failover Telemetry (Online Boutique / Chaos Mesh)", "",
                  f"Executed {chaos['trials_analysed']} / {chaos['trials_scheduled']} scheduled trials on Online Boutique v0.10.8 "
                  "(3 replicas, default probes, ClusterIP).", ""]
        table(["Arm", "Trials", "W60 failed / total", "q", "Outage >=1s"],
              [[arm, info["trials"],
                f"{info['windows']['W60']['failed']} / {info['windows']['W60']['total']}",
                f"{info['windows']['W60']['pooled_rate']:.4f}",
                f"{info['events']['outage_ge_1s']['trials_with_event']}/{info['trials']}"]
               for arm, info in chaos["arms"].items()])
    return "\n".join(lines)
