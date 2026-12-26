"""Generate comprehensive v3 summary report directly from the frozen result files."""
import json


def _read(root, name):
    return json.loads((root / (name + ".json")).read_text(encoding="utf-8"))


def _read_optional(root, name):
    path = root / (name + ".json")
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def _interval(row, scale=1):
    low_key = "lower_95" if "lower_95" in row else "low"
    high_key = "upper_95" if "upper_95" in row else "high"
    if row["mean"] is None:
        return "undefined"
    return f"{scale * row['mean']:.4f} [{scale * row[low_key]:.4f}, {scale * row[high_key]:.4f}]"


def _architecture_rows(rows, scale=1):
    values = {}
    for row in rows:
        policy = row["policy"]
        if "comparator" in row:
            policy += f" minus {row['comparator']}"
        key = row["mode"], row["prior"], row["architecture"], policy
        values.setdefault(key, {})[row["endpoint"]] = _interval(row, scale)
    for (mode, prior, name, policy), pair in values.items():
        yield (f"| {mode} | {prior} | {name} | {policy} | {pair['critical_compromise']} "
               f"| {pair['business_loss']} |")


def _depth_report(rows):
    yield from ["", "### Broker depth and patch budgets", "",
                "Both designs use instance patches and the same 24 consumers. From the core service, the consumers "
                "are two hops away with one broker and three hops away with two brokers. "
                "H1, H2 and H3 use uniform centrality. Full uses graph centrality at depth three. "
                "All intervals pair trials and resample inventories.", "",
                "| Mode | Prior | Architecture | Policy | Compromise AURC [95% CI] | Loss AURC [95% CI] |",
                "|---|---|---|---|---:|---:|"]
    yield from _architecture_rows(r for r in rows if r["statistic"] == "aurc")
    yield from ["", "| Mode | Prior | Architecture | Policy minus comparator | Compromise (pp) [95% CI] | Loss (pp) [95% CI] |",
                "|---|---|---|---|---:|---:|"]
    yield from _architecture_rows((r for r in rows if "_minus_" in r["statistic"]
                                   and "budget_fraction" not in r), 100)
    yield from ["", "The Shapley depth contribution averages the H3 minus H1 loss difference under "
                "uniform and graph centrality. Each share divides that contribution by Full minus "
                "the indicated reference on the same resample.", "",
                "| Prior | Architecture | Reference | Depth share of loss change (%) [95% CI] |",
                "|---|---|---|---:|"]
    for r in rows:
        if r["statistic"].startswith("shapley_depth_share"):
            yield f"| {r['prior']} | {r['architecture']} | {r['comparator']} | {_interval(r, 100)} |"
    yield from ["", "At each budget, negative differences indicate lower normalized residual risk "
                "than Direct-Consumer (1-Hop).", "",
                "| Prior | Architecture | Policy | Budget | Compromise (pp) [95% CI] | Loss (pp) [95% CI] |",
                "|---|---|---|---:|---:|---:|"]
    slices = {}
    for r in rows:
        if "budget_fraction" in r:
            key = r["prior"], r["architecture"], r["policy"], r["budget_fraction"]
            slices.setdefault(key, {})[r["endpoint"]] = _interval(r, 100)
    for (prior, design, policy, budget), pair in slices.items():
        yield (f"| {prior} | {design} | {policy} | {budget:.0%} | {pair['critical_compromise']} "
               f"| {pair['business_loss']} |")


def write_report(root):
    run = _read(root, "manifest")
    walkthrough = _read(root, "walkthrough")
    e1 = _read(root, "e1_summary")
    e1_schedules = _read_optional(root, "e1_schedules")
    e1_threat = _read_optional(root, "e1_threat_regime")
    e2 = _read(root, "e2_priors")
    e2_shift = _read_optional(root, "e2_attribution_shift_share")
    e2_counter = _read_optional(root, "e2_attribution_counterfactuals")
    e3 = _read(root, "e3_ablation")
    sensitivity = _read(root, "e3_sensitivity")
    factorial = _read(root, "np_factorial")
    e4 = _read(root, "e4_faithfulness")
    e5 = _read(root, "e5_scalability")
    e5_diag = _read_optional(root, "e5_diagnostics")
    e6_noise = _read_optional(root, "e6_noise")

    smoke = run["profile"] == "smoke"
    lines = [
        "# PatchRank empirical summary",
        "",
        f"The {run['profile']} profile used {run['trials_per_configuration']:,} Monte Carlo trials per "
        f"configuration, {len(run['synthetic_seeds'])} Enterprise-120 seed(s), and "
        f"{run['bootstrap_draws']:,} paired bootstrap draws. Lower AURC represents lower residual risk.",
        "",
        "## Reproduction",
        "",
        "```sh",
        "python -m unittest tests/test_model.py tests/test_cli.py tests/test_experiments.py -v",
        "python experiments/run_all.py --quick --workers 4" if smoke else "python experiments/run_all.py --workers 6",
        "```",
        "",
        "The default pipeline runs offline. JSON and CSV files provide unrounded values. "
        "E5 wall-clock and peak RSS vary with hardware and load. The manifest records input SHA-256 digests, "
        "package versions, and random seeds.",
        "",
        "## Walkthrough and NP controls",
        "",
        "| Scenario | Assets | Components | Instances | Baseline system index | Network targets |",
        "|---|---:|---:|---:|---:|---|",
    ]
    for scenario, ledger in walkthrough.items():
        lines.append(f"| {scenario} | {len(ledger['assets'])} | {len(ledger['components'])} | "
                     f"{len(ledger['instance_ranking'])} | {ledger['system']['system']:.6f} | "
                     f"{', '.join(ledger['targets']) or 'none'} |")
    effects = factorial["system_effects"]
    lines += [
        "",
        "The NP factorial holds the NP-1 scale factor fixed across configurations. "
        f"The VPN–DC cut changed the system index by {effects['vpn_dc_at_baseline']:+.6f}, "
        f"the EXT–FW2 cut by {effects['ext_fw2_at_baseline']:+.6f}, "
        f"and their interaction was {effects['interaction']:+.6f}. "
        f"The joint change was {effects['total']:+.6f}.",
        "",
        "## E1 · Independent simulated outcomes and schedule variants",
        "",
        "The simulator samples susceptibility, reachability, interruption, and service failures on abstract "
        "inventories using a prespecified logistic susceptibility model, communication controls, forwarding "
        "flags, hop-dependent detection, and separately specified Bernoulli service failures. "
        "These simulation outcomes evaluate mechanistic portfolio behavior without field dollar calibration.",
        "",
        "Critical assets have inventory business levels of five or six. Business interruption loss sums the "
        "business levels of affected assets. AURC integrates normalized residual risk across seven budget "
        "fractions via linear interpolation. Actionable budgets round down; static and sequential policies "
        "extend nested rolling portfolios across progressive budgets, whereas independent-budget comparators "
        "(VulRG-Ind, Oracle-Index, and Oracle-Opt) solve each budget ceiling independently from the empty set.",
        "",
        "| Scenario | Mode | VulRG-Seq loss AURC [95% CI] | VulRG-Seq loss reduction at 20% [95% CI], % |",
        "|---|---|---:|---:|",
    ]
    seq = {(a["scenario"], a["mode"], a["statistic"]): a for a in e1
           if a["policy"] == "VulRG-Seq" and a["endpoint"] == "business_loss"}
    for scenario in (*walkthrough, "Enterprise-120"):
        for mode in ("instance", "bundle"):
            lines.append(f"| {scenario} | {mode} | {_interval(seq[scenario, mode, 'aurc'])} | "
                         f"{_interval(seq[scenario, mode, 'reduction20'], 100)} |")
    lines += [
        "",
        "| Enterprise-120 instance policy | Loss AURC [95% CI] | Compromise AURC [95% CI] |",
        "|---|---:|---:|",
    ]
    enterprise = [r for r in e1 if r["scenario"] == "Enterprise-120"
                  and r["mode"] == "instance" and r["statistic"] == "aurc"]
    for loss in (r for r in enterprise if r["endpoint"] == "business_loss"):
        critical = next(r for r in enterprise if r["policy"] == loss["policy"]
                        and r["endpoint"] == "critical_compromise")
        lines.append(f"| {loss['policy']} | {_interval(loss)} | {_interval(critical)} |")
    if e1_schedules:
        lines += [
            "",
            "### Bundle schedule and mechanism comparison (Compromise AURC)",
            "",
            "| Scenario | Policy | Compromise AURC | Business loss AURC |",
            "|---|---|---:|---:|",
        ]
        sched_rows = [r for r in e1_schedules if r["mode"] == "bundle" and r["statistic"] == "aurc"
                      and r["scenario"] in ("ES", "NP-1", "NP-2", "Enterprise-120")]
        by_key = {(r["scenario"], r["policy"], r["endpoint"]): r["mean"] for r in sched_rows}
        seen = []
        for r in sched_rows:
            k = (r["scenario"], r["policy"])
            if k not in seen:
                seen.append(k)
                lines.append(f"| {k[0]} | {k[1]} | {by_key[k[0], k[1], 'critical_compromise']:.4f} | "
                             f"{by_key[k[0], k[1], 'business_loss']:.4f} |")
    synergy = [r for r in _read(root, "e1_synergy") if r["kind"] == "edge_bundle"]
    best = max(synergy, key=lambda r: r["excess"], default=None)
    if best:
        lines += ["", f"The largest edge-bundle excess was {best['excess']:+.6f} risk units in "
                  f"{best['system']} ({best['mode']} mode). The joint reduction was {best['joint']:.6f} "
                  f"versus {best['sum_of_singles']:.6f} for the sum of the single-action reductions."]
    comparisons = _read_optional(root, "e1_schedule_compare")
    if comparisons and "optimality_gap" in comparisons[0]:
        lines += ["", "### Fixed-budget index optimality", "",
                  "Gaps subtract the sequential reduction from the exact fixed-budget reduction. "
                  "The maximum covers all seven checkpoints and every inventory in each row.", "",
                  "| Scenario | Mode | Maximum index gap |", "|---|---|---:|"]
        for scenario in (*walkthrough, "Enterprise-120"):
            for mode in ("instance", "bundle"):
                gaps = [r["optimality_gap"] for r in comparisons if r["scenario"] == scenario
                        and r["mode"] == mode and r["policy"] == "VulRG-Seq"]
                lines.append(f"| {scenario} | {mode} | {max(gaps):.6g} |")
    alignment = _read_optional(root, "e1_alignment")
    if alignment:
        lines += ["", "### Index and simulated reductions across all subsets", "",
                  "Spearman correlations use the same trials for both criticality thresholds.", "",
                  "| Scenario | Mode | Subsets | Threshold | Compromise | Loss |",
                  "|---|---|---:|---:|---:|---:|"]
        matched = {}
        for r in alignment:
            key = r["scenario"], r["mode"], r["subsets"], r["criticality_threshold"]
            rho = r["spearman_rho"]
            matched.setdefault(key, {})[r["endpoint"]] = "undefined" if rho is None else f"{rho:.4f}"
        for (name, mode, count, threshold), values in matched.items():
            lines.append(f"| {name} | {mode} | {count} | {threshold} | "
                         f"{values['critical_compromise']} | {values['business_loss']} |")
    if e1_threat:
        lines += [
            "",
            "## E1b · Assumed-breach threat regimes",
            "",
            "| Scenario | Foothold pi | Policy | Mix lambda | Compromise AURC [95% CI] | Loss AURC [95% CI] |",
            "|---|---:|---|---:|---:|---:|",
        ]
        t_idx = {(r["scenario"], r["pi"], r["policy"], r["network_mix"], r["endpoint"]): r for r in e1_threat}
        for scen in ("ES", "Enterprise-120"):
            for pi in (0.0, 0.75):
                for pol, mix in (("EPSS", None), ("EPSS-Topology", None),
                                 ("VulRG-Seq (EPSS)", 0.25), ("VulRG-Seq (EPSS)", 0.75), ("VulRG-Seq (EPSS)", 1.0),
                                 ("VulRG-Seq", 0.75), ("VulRG-Seq", 1.0)):
                    if (scen, pi, pol, mix, "critical_compromise") in t_idx:
                        comp = t_idx[scen, pi, pol, mix, "critical_compromise"]
                        loss = t_idx[scen, pi, pol, mix, "business_loss"]
                        mix_str = "–" if mix is None else f"{mix:.2f}"
                        lines.append(f"| {scen} | {pi:.2f} | {pol} | {mix_str} | "
                                     f"{_interval(comp)} | {_interval(loss)} |")
    lines += [
        "",
        "## E2 · Node priors and day-sealed chronological replay",
        "",
        "AURC gain is prior-only AURC minus dual-graph AURC on identical evaluation trials and budgets.",
        "",
        "| Prior | Enterprise-120 loss AURC gain [95% CI], pp | Enterprise-120 compromise AURC gain [95% CI], pp |",
        "|---|---:|---:|",
    ]
    loss_gains = [r for r in e2 if r["scenario"] == "Enterprise-120" and r["endpoint"] == "business_loss"
                  and r["variant"] == "gain"]
    comp_gains = {r["prior"]: r for r in e2 if r["scenario"] == "Enterprise-120"
                  and r["endpoint"] == "critical_compromise" and r["variant"] == "gain"}
    for row in loss_gains:
        lines.append(f"| {row['prior']} | {_interval(row, 100)} | {_interval(comp_gains[row['prior']], 100)} |")
    positive = sum(all(x["lower_95"] is not None and x["lower_95"] > 0
                       for x in (r, comp_gains[r["prior"]])) for r in loss_gains)
    lines += ["", f"{positive}/{len(loss_gains)} Enterprise-120 priors had descriptive unadjusted paired 95% "
              "intervals entirely above zero on both business loss and critical compromise."]
    historical = {key: _read_optional(root, "e2_dated_replay_" + key)
                  for key in ("outcomes", "contrasts", "availability")}
    if all(historical.values()):
        lines += [
            "",
            "The corrected /3.9 chronological replay uses the pinned day-sealed schema-7 archive and a shared "
            "CISA KEV prefix. Coverage counts addressable listings pre-empted before KEV within complete 60-day "
            "follow-up; contrast intervals use paired publication-week resampling.",
            "",
            "| Capacity | Dated-EL coverage | Two-tier coverage | Dated-EL minus Two-tier [95% CI], pp |",
            "|---|---:|---:|---:|",
        ]
        for capacity in (.15, .20):
            pool = {r["policy"]: r for r in historical["outcomes"]
                    if r["capacity"] == capacity and r["cohort"] == "pooled"}
            contrast = next(r for r in historical["contrasts"] if r["capacity"] == capacity
                            and r["cohort"] == "pooled" and r["second"] == "Two-tier")
            lines.append(f"| {capacity:.2f} | {pool['Dated-EL']['coverage']:.2%} | "
                         f"{pool['Two-tier']['coverage']:.2%} | "
                         f"{100 * contrast['difference']:+.2f} [{100 * contrast['lower_95']:+.2f}, "
                         f"{100 * contrast['upper_95']:+.2f}] |")
        publication = [r for r in historical["availability"] if r["scope"] == "publication"]
        total = sum(r["total"] for r in publication)
        complete = sum(r["components_3"] for r in publication)
        lines += ["", f"All three signals were available on publication day for {complete:,}/{total:,} "
                  f"entries ({complete / total:.2%})."]
    if e2_shift and e2_counter:
        sh = e2_shift[0]
        pooled_cf = {r["policy"]: r for r in e2_counter if r["cohort"] == "pooled"}
        lines += [
            "",
            f"Shift-share attribution (2023 -> 2026 at 15% capacity): total delta {sh['delta_pp']:+.2f} pp = "
            f"{sh['prevalence_shift_pp']:+.2f} pp (pre-KEV X=1 prevalence shift) + "
            f"{sh['within_stratum_pp']:+.2f} pp (within-stratum shift). "
            f"Pooled capture: baseline {100 * pooled_cf['Dated-EL (baseline)']['capture']:.2f}%, "
            f"fixed-denom-1.0 {100 * pooled_cf['Dated-EL (fixed-denom-1.0)']['capture']:.2f}%, "
            f"+Freshness-Tier {100 * pooled_cf['Dated-EL + Freshness-Tier']['capture']:.2f}%.",
        ]
    lines += [
        "",
        "## E3 · VulRG-Seq ablations under VulRG-EL and static sensitivity",
        "",
        "| Enterprise-120 ablation | Loss AURC [95% CI] | Difference from full [95% CI], pp |",
        "|---|---:|---:|",
    ]
    abal = [r for r in e3 if r["scenario"] == "Enterprise-120" and r["endpoint"] == "business_loss"
            and r.get("prior", "VulRG-EL") == "VulRG-EL"]
    for row in (r for r in abal if r["statistic"] == "aurc"):
        delta = next(r for r in abal if r["ablation"] == row["ablation"] and r["statistic"] == "delta_vs_full")
        lines.append(f"| {row['ablation']} | {_interval(row)} | {_interval(delta, 100)} |")
    perturbations = [r for r in sensitivity if r["scenario"] == "Enterprise-120"
                     and r["parameter"] == "joint_random"]
    all_ent_sens = [r for r in sensitivity if r["scenario"] == "Enterprise-120"]
    if perturbations:
        lines += [
            "",
            f"Across {len(perturbations)} joint Dirichlet draws on Enterprise-120, mean Kendall’s tau spanned "
            f"[{min(r['kendall_mean'] for r in perturbations):.4f}, {max(r['kendall_mean'] for r in perturbations):.4f}] "
            f"and mean top-10 overlap spanned [{min(r['overlap_mean'] for r in perturbations):.4f}, "
            f"{max(r['overlap_mean'] for r in perturbations):.4f}] "
            f"(across all OAT + joint sweeps: tau [{min(r['kendall_mean'] for r in all_ent_sens):.4f}, "
            f"{max(r['kendall_mean'] for r in all_ent_sens):.4f}], overlap "
            f"[{min(r['overlap_mean'] for r in all_ent_sens):.4f}, {max(r['overlap_mean'] for r in all_ent_sens):.4f}]).",
        ]
    closures = e4["closures"]
    error_keys = [k for k in closures[0] if k.endswith("_error")]
    max_all_closure = max(row[k] for row in closures for k in error_keys)
    lines += [
        "",
        "## E4 · Accounting closure and internal/external witness interventions",
        "",
        f"{sum(row['passed'] for row in closures)}/{len(closures)} explanation cards passed all "
        f"<1e-12 closure checks (maximum system residual {max(row['closure_error'] for row in closures):.3g}; "
        f"maximum across all four ledger layers and three channels {max_all_closure:.3g}).",
        "",
        "| Witness / Evaluation | Cases | Spearman | Wins | Ties |",
        "|---|---:|---:|---:|---:|",
    ]
    for label, block in (("internal full", e4["summary"]), ("internal restricted", e4.get("restricted_summary", ()))):
        for row in block:
            rank = f"{row['spearman']:.4f}" if row["spearman"] is not None else "undefined"
            lines.append(f"| {row['kind']} ({label}) | {row['cases']} | {rank} | "
                         f"{row['win_rate']:.2%} | {row['tie_rate']:.2%} |")
    for label, key in (("external full", "external_summary"), ("external restricted", "external_restricted_summary")):
        for row in e4.get(key, ()):
            corr = row.get("model_spearman_raw")
            rank = f"{corr:.4f}" if corr is not None else "undefined"
            lines.append(f"| {row['kind']} ({label}, {row['endpoint']}) | {row['cases']} | {rank} | "
                         f"{row['win_rate']:.2%} | {row['tie_rate']:.2%} |")
    lines += [
        "",
        "## E5 · Measured scalability and acceleration diagnostics",
        "",
        "| Assets | Actions | Build (s) | Score (s) | Full ranking (s) | Local ranking (s) | Speedup | Full/local peak RSS (MiB) | Max score error |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in e5:
        lines.append(f"| {row['assets']:,} | {row['actions']:,} | {row['build_seconds']:.4f} | "
                     f"{row['scoring_seconds']:.4f} | {row['full_seconds']:.4f} | {row['incremental_seconds']:.4f} | "
                     f"{row['speedup']:.1f}× | {row['full_peak_rss_bytes'] / 2**20:.1f} / "
                     f"{row['incremental_peak_rss_bytes'] / 2**20:.1f} | {row['max_error']:.3g} |")
    if e5_diag:
        brandes_rows = [r for r in e5_diag if r.get("experiment") == "brandes"]
        if brandes_rows:
            lines += [
                "",
                "| Assets | Component Brandes (s) | Whole-graph Brandes (s) | Estimated whole build (s) | Speedup | Max centrality diff |",
                "|---:|---:|---:|---:|---:|---:|",
            ]
            for r in brandes_rows:
                lines.append(f"| {r['assets']:,} | {r['component_brandes_seconds']:.4f} | "
                             f"{r['whole_brandes_seconds']:.4f} | {r['whole_build_estimate_seconds']:.4f} | "
                             f"{r['speedup']:.1f}× | {r['max_error']:.3g} |")
    if e6_noise:
        lines += [
            "",
            "## E6 · Observed dual-graph noise robustness on Enterprise-120",
            "",
            "| Noise kind | Rate | Policy | Compromise AURC [95% CI] | Business loss AURC [95% CI] |",
            "|---|---:|---|---:|---:|",
        ]
        n_idx = {(r["noise_kind"], r["noise_rate"], r["policy"], r["endpoint"]): r for r in e6_noise}
        for (kind, rate, pol, endpoint), comp in n_idx.items():
            if endpoint == "critical_compromise":
                loss = n_idx[kind, rate, pol, "business_loss"]
                lines.append(f"| {kind} | {rate:.2f} | {pol} | {_interval(comp)} | {_interval(loss)} |")
    advisory = _read_optional(root, "e6_foothold_advisory")
    if advisory:
        audit = [r for r in advisory if r["statistic"] == "single_finding"]
        dns = next(r for r in audit if r["id"] == "dns.bind:CVE-2020-8625")
        lines += ["", "### ES advisory sensitivity", "",
                  f"Of {len(audit)} single-finding changes, switching off foothold capability for "
                  f"{dns['id']} moves the finding from rank {dns['rank_before']} to {dns['rank_after']} "
                  f"and its index reduction from {dns['delta_before']:.4f} to {dns['delta_after']:.4f}.", "",
                  "The DoS-only truth retains remote disruption and the original numeric scores."]
        for row in advisory:
            if row["statistic"] == "single_finding_remote_dos":
                lines += ["", f"With dos_only_remote_reach and {row['prior']}, external delivery "
                          f"({row['r_ext']:.6f}) raises BIND to rank {row['rank_after']} with an index "
                          f"reduction of {row['delta_after']:.4f} and network credit of {row['network_after']:.4f}."]
        lines += ["", "Paired differences use assumed_rce_fh1 for RCE truth and dos_only_fh0 for "
                  "DoS-only truth as references. Negative values indicate lower simulated residual risk.", "",
                  "| Prior | Planner | Truth | Endpoint | AURC [95% CI] | Diff. vs matched (pp) [95% CI] |",
                  "|---|---|---|---|---:|---:|"]
        for row in advisory:
            if row["statistic"] == "aurc":
                regret = dict(mean=row["regret"], lower_95=row["regret_lower_95"],
                              upper_95=row["regret_upper_95"])
                lines.append(f"| {row['prior']} | {row['planner']} | {row['truth']} | {row['endpoint']} "
                             f"| {_interval(row)} | {_interval(regret, 100)} |")
    architecture = _read_optional(root, "e7_architecture")
    if architecture:
        lines += ["", "## E7 · Shared services on Enterprise-120", "",
                  "All four shared designs serve the same 24 consumers in pods 4 through 11. "
                  "The transitive design places a broker between consumers and the core. "
                  "The DoS control replaces the co-located RCE on each of four provider components. "
                  "Direct-Consumer (1-Hop) and Multi-Hop (Uniform-Cent) use uniform centrality at "
                  "depths 1 and 3. One-Hop+DepCentrality and Full-VulRG use graph centrality at "
                  "the same respective depths. "
                  "Oracle-Index optimizes the index independently at each budget. "
                  "The calibrated model multiplies grouped dependency weights by 0.25. "
                  "The simulator requires all replicas in a group to fail. "
                  "Each architecture uses its own unpatched loss as the normalization baseline.", ""]
        if len(run["synthetic_seeds"]) == 1:
            lines += ["This smoke run measures trial variation for one inventory. "
                      "It cannot estimate variation between inventories.", ""]
        lines += ["| Mode | Prior | Architecture | Policy | Compromise AURC [95% CI] | Loss AURC [95% CI] |",
                  "|---|---|---|---|---:|---:|"]
        lines.extend(_architecture_rows(architecture))
        contrasts = _read_optional(root, "e7_contrasts")
        if contrasts:
            lines += ["", "### Paired policy contrasts", "",
                      "Each difference pairs trial draws within a seed before resampling seeds. "
                      "Negative differences favor the first policy.", "",
                      "| Mode | Prior | Architecture | Policy minus comparator | Compromise (pp) [95% CI] | Loss (pp) [95% CI] |",
                      "|---|---|---|---|---:|---:|"]
            lines.extend(_architecture_rows(contrasts, 100))
        lines += ["", "### Full-VulRG minus Network+BizCrit without the dependency graph", "",
                  "| Mode | Prior | Shared pods | Endpoint | Paired AURC difference [95% CI] |",
                  "|---|---|---:|---|---:|"]
        for row in _read(root, "e7_fanout"):
            if row["statistic"] == "full_minus_no_dep":
                lines.append(f"| {row['mode']} | {row['prior']} | {row['shared_fanout']} "
                             f"| {row['endpoint']} | {_interval(row)} |")
    depth = _read_optional(root, "e7_depth_budget")
    if depth:
        lines.extend(_depth_report(depth))
    e8 = _read_optional(root, "e8_external_validity")
    if e8:
        lines.extend(_external_report(e8))
    (root / "SUMMARY_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

def _external_report(rows):
    yield from ["", "## E8 · External validity and outcome sensitivity", "",
                "Paired business-loss AURC differences in percentage points. Negative values favor "
                "the first planner. Boutique intervals resample trial blocks. Enterprise intervals "
                "also resample inventories. The omission controls use the intact simulator.", "",
                "Imperfect and correlated failover lets a replica disruption reach a consumer "
                "if its switchover fails (15%) or a pool-wide failover fault occurs (10%). "
                "Healthy replicas remain online.", "",
                "| Setting | Prior | Comparison | Difference [95% CI], pp |",
                "|---|---|---|---:|"]
    for row in rows:
        if row["endpoint"] != "business_loss":
            continue
        name = row["statistic"]
        if row["experiment"] == "cloud_boutique":
            if name not in ("full_minus_no_dep", "full_minus_direct_1hop"):
                continue
            setting = "Boutique " + row["mode"]
        elif row["prior"] != "Pure-EPSS":
            continue
        elif row["experiment"] == "outcome_misspecification":
            if name not in ("full_minus_no_dep", "calibrated_minus_no_dep"):
                continue
            regime = row["regime"]
            if regime == "imperfect_failover_ccf":
                regime = "imperfect and correlated failover"
            setting = row["architecture"] + " / " + regime
        else:
            if name != "correlated_minus_random":
                continue
            setting = f"{row['architecture']} / {row['removed_arcs']} omitted"
        yield f"| {setting} | {row['prior']} | {name.replace('_', ' ')} | {_interval(row, 100)} |"
    yield ""
    yield ("The E8 tables include both priors, critical compromise, Boutique budget residuals "
           "and fixed-centrality horizon increments.")
