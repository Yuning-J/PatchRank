"""Matplotlib vector figures sized for a 7.16-inch IEEE two-column block."""
from collections import defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
from matplotlib.ticker import PercentFormatter
import numpy as np

BLUE = "#0072B2"
TEAL = "#009E73"
ORANGE = "#D55E00"
GREEN = "#00836B"
PURPLE = "#79549B"
RED = "#B8332A"
GRAY = "#545B62"
LIGHT_GRAY = "#EAEEF1"
BLACK = "#202328"
GOLD = "#D69A00"
FIG_WIDTH = 7.16

STYLES = {
    "CVSS-Base": (GRAY, ":"),
    "EPSS": (GREEN, "--"),
    "EPSS-ILLATION": (PURPLE, "-."),
    "VulRG-Static": (ORANGE, "--"),
    "VulRG-Seq (EPSS)": (TEAL, "-"),
    "VulRG-Seq": (BLUE, "-"),
    "Oracle-Opt": (BLACK, ":"),
}


def _read(root, filename):
    return json.loads((root / (filename + ".json")).read_text(encoding="utf-8"))


def _save(fig, root, name, title):
    date = datetime(2024, 8, 8, tzinfo=timezone.utc)
    fig.savefig(root / (name + ".pdf"), format="pdf", metadata={
        "Title": title, "Author": "VulRG benchmark", "CreationDate": date, "ModDate": date})
    plt.close(fig)


def _grid(ax, axis="y"):
    ax.set_axisbelow(True)
    ax.grid(axis=axis, color="#E3E6E8", linewidth=.55)
    ax.spines[["right", "top"]].set_visible(False)


def _box(ax, x, y, w, h, text, facecolor="white", edgecolor=GRAY, fontsize=6.6,
         weight="normal", textcolor=BLACK, lw=.75, pad=.012):
    patch = FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad={pad},rounding_size=0.018",
                           facecolor=facecolor, edgecolor=edgecolor, linewidth=lw)
    ax.add_patch(patch)
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center",
            fontsize=fontsize, weight=weight, color=textcolor, linespacing=1.15)


def _arrow(ax, p0, p1, color=GRAY, style="-", lw=.85, rad=0.0):
    if style == "--" and rad == 0.0:
        dx, dy = p1[0] - p0[0], p1[1] - p0[1]
        dist = max((dx * dx + dy * dy) ** 0.5, 1e-6)
        ux, uy = dx / dist, dy / dist
        shaft_end = (p1[0] - 0.006 * ux, p1[1] - 0.006 * uy)
        ax.plot([p0[0], shaft_end[0]], [p0[1], shaft_end[1]], color=color, lw=lw + 0.15,
                linestyle=(0, (1.55, 1.15)), solid_capstyle="butt")
        head_start = (p1[0] - 0.008 * ux, p1[1] - 0.008 * uy)
        arrow = FancyArrowPatch(head_start, p1, arrowstyle="-|>", mutation_scale=7.0,
                                linestyle="-", linewidth=lw, color=color, shrinkA=0, shrinkB=0)
        ax.add_patch(arrow)
        return
    arrow = FancyArrowPatch(p0, p1, arrowstyle="-|>", mutation_scale=7.5,
                            linestyle=style, linewidth=lw, color=color,
                            connectionstyle=f"arc3,rad={rad}", shrinkA=1, shrinkB=1)
    ax.add_patch(arrow)


def _architecture(walks, root):
    es = walks["ES"]
    card = es["explanation_cards"]["db.os:CVE-2023-36028"]
    by_id = {r["id"]: r for r in es["instance_ranking"]}
    db_row = by_id["db.os:CVE-2023-36028"]
    adm_row = by_id["admin.os:CVE-2023-36028"]

    fig = plt.figure(figsize=(FIG_WIDTH, 2.50))
    ax = fig.add_axes([0.005, 0.015, 0.99, 0.97])
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Panel frames
    panels = (
        (0.006, 0.03, 0.355, 0.93, "(a) Dual-Graph System View (ES Case)"),
        (0.373, 0.03, 0.335, 0.93, "(b) Counterfactual Card (CVE-2023-36028)"),
        (0.720, 0.03, 0.274, 0.93, "(c) Certificate & Guarded Optimizer"),
    )
    for px, py, pw, ph, title in panels:
        rect = FancyBboxPatch((px, py), pw, ph, boxstyle="round,pad=0.006,rounding_size=0.015",
                              facecolor="#FAFBFD", edgecolor="#CFD6DC", linewidth=.65)
        ax.add_patch(rect)
        ax.text(px + 0.010, py + ph - 0.048, title, fontsize=6.7, weight="bold", color=BLACK, va="center")

    # --- Panel (a): Communication Graph (top) + Dependency Propagation (bottom) ---
    ax.text(0.018, 0.855, r"Communication graph $G_N$ (transit vs. terminal)", fontsize=6.4,
            weight="bold", color=BLUE)
    _box(ax, 0.016, 0.67, 0.044, 0.11, "EXT", facecolor="#EEF3F7", edgecolor=GRAY, fontsize=6.1, weight="bold")
    _box(ax, 0.086, 0.67, 0.054, 0.11, "FW_ext\n(fwd)", facecolor="#E8F6F2", edgecolor=TEAL, fontsize=5.7)
    _box(ax, 0.165, 0.745, 0.050, 0.092, "Web", facecolor="white", edgecolor=GRAY, fontsize=6.0)
    _box(ax, 0.165, 0.605, 0.050, 0.092, "DNS", facecolor="white", edgecolor=GRAY, fontsize=6.0)
    _box(ax, 0.242, 0.67, 0.049, 0.11, "FW_int\n(fwd)", facecolor="#E8F6F2", edgecolor=TEAL, fontsize=5.6)
    _box(ax, 0.310, 0.75, 0.041, 0.10, "App*", facecolor="#FFF2E8", edgecolor=ORANGE, fontsize=6.0, weight="bold")
    _box(ax, 0.310, 0.60, 0.041, 0.10, "DB*", facecolor="#FFF2E8", edgecolor=RED, fontsize=6.0, weight="bold", lw=1.0)

    _arrow(ax, (0.060, 0.725), (0.086, 0.725), color=TEAL, style="--", lw=.9)
    _arrow(ax, (0.140, 0.748), (0.165, 0.782), color=BLUE, lw=.85)
    _arrow(ax, (0.140, 0.702), (0.165, 0.658), color=BLUE, lw=.85)
    _arrow(ax, (0.215, 0.782), (0.242, 0.738), color=TEAL, style="--", lw=.9)
    _arrow(ax, (0.215, 0.658), (0.242, 0.710), color=TEAL, style="--", lw=.9)
    _arrow(ax, (0.291, 0.738), (0.310, 0.790), color=ORANGE, lw=.9)
    _arrow(ax, (0.330, 0.750), (0.330, 0.700), color=RED, lw=1.15)
    ax.plot([0.018, 0.043], [0.550, 0.550], color=TEAL, lw=1.05, linestyle=(0, (1.55, 1.15)))
    ax.text(0.047, 0.550, "Transit ($f_e=1$)", fontsize=5.35, color=GRAY, va="center")
    ax.plot([0.176, 0.200], [0.550, 0.550], color=BLUE, lw=1.05, linestyle="-")
    ax.text(0.204, 0.550, "Exploit ($q_e^{\\mathrm{term}}$)", fontsize=5.35, color=GRAY, va="center")

    ax.plot([0.018, 0.348], [0.505, 0.505], color="#DCE1E5", lw=.6)
    ax.text(0.018, 0.455, r"Propagation graph $G_{\mathrm{prop}}$ ($H\leq 3$ cross-host hops)",
            fontsize=6.4, weight="bold", color=ORANGE)
    _box(ax, 0.018, 0.255, 0.070, 0.122, "db.os\n(patched)", facecolor="#FDECEC", edgecolor=RED,
         fontsize=5.9, weight="bold", lw=.95)
    _box(ax, 0.114, 0.255, 0.068, 0.122, "db.sql\n(ER: .75)", facecolor="white", edgecolor=ORANGE, fontsize=5.8)
    _box(ax, 0.208, 0.255, 0.138, 0.122, "app.weblogic\n(cross-host SR/DR)", facecolor="#FFF2E8",
         edgecolor=ORANGE, fontsize=5.8, weight="bold")
    _arrow(ax, (0.088, 0.316), (0.114, 0.316), color=ORANGE, lw=.95)
    _arrow(ax, (0.182, 0.316), (0.208, 0.316), color=ORANGE, lw=.95)
    ax.text(0.018, 0.118,
            "Same CVE: admin.os (#7, $\\Delta R=0.0872$, $\\Delta R_{\\mathrm{net}}=0$)\n"
            "vs. db.os (#3, $\\Delta R=0.1781$, cuts App$\\to$DB & DB$\\to$App)",
            fontsize=5.45, color=BLACK, linespacing=1.25)

    # --- Panel (b): Live ES Explanation Card for db.os:CVE-2023-36028 ---
    d_dir, d_ind, d_net = card["direct"], card["indirect"], card["network"]
    total = card["total"]
    ax.text(0.385, 0.842,
            f"Action: db.os:CVE-2023-36028 (#{db_row['rank']}/55; admin #{adm_row['rank']})",
            fontsize=5.65, weight="bold", color=BLACK)
    ax.text(0.386, 0.780,
            f"$R_{{\\mathrm{{sys}}}}(\\emptyset)={card['system_before']:.4f} \\rightarrow "
            f"R_{{\\mathrm{{sys}}}}(\\mathcal{{P}})={card['system_after']:.4f}$   "
            f"($\\Delta R={total:.4f}$)",
            fontsize=6.15, color=BLACK)

    # Horizontal stacked bar inside [0.388, 0.692] x [0.62, 0.70]
    bx, by, bw, bh = 0.388, 0.622, 0.302, 0.080
    w_dir = bw * (d_dir / total)
    w_ind = bw * (d_ind / total)
    w_net = bw * (d_net / total)
    ax.add_patch(plt.Rectangle((bx, by), w_dir, bh, facecolor=BLUE, edgecolor="white", lw=.5))
    ax.add_patch(plt.Rectangle((bx + w_dir, by), w_ind, bh, facecolor=ORANGE, edgecolor="white", lw=.5))
    ax.add_patch(plt.Rectangle((bx + w_dir + w_ind, by), w_net, bh, facecolor=TEAL, edgecolor="white", lw=.5))
    ax.text(bx + w_dir / 2, by + bh / 2, f"Direct\n{d_dir:.4f}", ha="center", va="center",
            fontsize=5.65, color="white", weight="bold")
    ax.text(bx + w_dir + w_ind / 2, by + bh + 0.031, f"Cascade {d_ind:.4f}", ha="center", va="center",
            fontsize=5.55, color=ORANGE, weight="bold")
    ax.text(bx + w_dir + w_ind + w_net / 2, by + bh / 2, f"Network\n{d_net:.4f}", ha="center", va="center",
            fontsize=5.65, color="white", weight="bold")

    top_cut = card["cut_witnesses"][0]
    top_dep = card["dependency_witnesses"][0]
    route_txt = "->".join(top_cut["path"])
    dep_txt = "->".join(top_dep["path"])
    _box(ax, 0.386, 0.115, 0.308, 0.445,
         f"Network witness (edge app->db):\n"
         f"  Route: {route_txt}\n"
         f"  Route prob: {top_cut['probability_before']:.3f} -> {top_cut['same_path_probability_after']:.3f}; "
         f"DB $\\Delta E_{{\\mathrm{{net}}}}={card['asset_effects'][1]['delta_exposure']:.4f}$\n"
         f"Cross-host cascade witness ($Q={top_dep['attenuation']:.3f}$):\n"
         f"  Path: {dep_txt} (+{top_dep['contribution']:.4f})\n"
         f"4-level closure residual: $< 10^{{-15}}$",
         facecolor="white", edgecolor="#CFD6DC", fontsize=5.55, lw=.65, pad=.018)

    # --- Panel (c): Route-Skipping Certificate & Guarded Optimizer ---
    _box(ax, 0.734, 0.67, 0.246, 0.19,
         "1. Route-Skipping Certificate\n"
         "Inverted index $J^{\\mathrm{term}}(e), J^{\\mathrm{tran}}(e)$\n"
         "skips targets $\\mathcal{A}_H \\setminus \\mathcal{T}(S)$ exactly",
         facecolor="#EEF5FA", edgecolor=BLUE, fontsize=5.9)
    _box(ax, 0.734, 0.39, 0.246, 0.20,
         "2. Edge-Bundle Synergy\n"
         "Detects tied remote alternatives\n"
         "sustaining a shared incoming cut",
         facecolor="#E8F6F2", edgecolor=TEAL, fontsize=5.9)
    _box(ax, 0.734, 0.10, 0.246, 0.21,
         "3. Knapsack-Guarded Beam\n"
         "Competes ratio-greedy against\n"
         "cost-bucketed beam ($c(u)\\in\\mathbb{Z}_+$)",
         facecolor="#FFF4E8", edgecolor=ORANGE, fontsize=5.9)
    _arrow(ax, (0.857, 0.67), (0.857, 0.59), color=BLUE, lw=.85)
    _arrow(ax, (0.857, 0.39), (0.857, 0.31), color=TEAL, lw=.85)

    _save(fig, root, "fig_architecture", "VulRG dual-graph architecture, explanation card, and incremental optimizer")


def _aurc(data, root):
    names = ("ES", "OpenPLC", "NP-1", "SCADA", "Enterprise-120")
    seeds = next(r["systems"] for r in data if r["scenario"] == "Enterprise-120")
    titles = ("Enterprise case (ES)", "OpenPLC", "Network example (NP-1)", "SCADA",
              f"Enterprise-120 ({seeds} seeds)")
    rows = defaultdict(list)
    for row in data:
        if row["mode"] == "instance" and row["scale"] == "raw":
            rows[row["scenario"], row["endpoint"], row["policy"]].append(row)
    fig, axes = plt.subplots(len(names), 2, figsize=(FIG_WIDTH, 7.65), sharex=True)
    fig.subplots_adjust(left=.095, right=.967, bottom=.112, top=.925, wspace=.27, hspace=.66)
    for i, (name, title) in enumerate(zip(names, titles, strict=True)):
        for j, endpoint in enumerate(("critical_compromise", "business_loss")):
            ax = axes[i, j]
            _grid(ax)
            ax.set_title(title, loc="left", fontsize=8, pad=3)
            for policy, (color, linestyle) in STYLES.items():
                curve = sorted(rows.get((name, endpoint, policy), ()), key=lambda r: r["budget_fraction"])
                if not curve:
                    continue
                x = [r["budget_fraction"] for r in curve]
                y, lo, hi = ([r[key] for r in curve] for key in ("mean", "lower_95", "upper_95"))
                if policy in ("VulRG-Seq", "VulRG-Seq (EPSS)", "Oracle-Opt"):
                    ax.fill_between(x, lo, hi, color=color, alpha=.11, linewidth=0)
                ax.plot(x, y, linestyle, color=color,
                        linewidth=1.3 if policy in ("VulRG-Seq", "VulRG-Seq (EPSS)", "Oracle-Opt") else .9)
            ax.set_ylim(bottom=0)
            ax.set_xlim(0, 1)
            if endpoint == "critical_compromise":
                ax.yaxis.set_major_formatter(PercentFormatter(xmax=1, decimals=1 if name == "SCADA" else 0))
            if i == len(names) - 1:
                ax.xaxis.set_major_formatter(PercentFormatter(1, decimals=0))
                ax.set_xticks([0, .2, .4, .6, .8, 1])
                ax.set_xlabel("Vulnerability-instance budget")
    fig.text(.265, .963, "Critical asset compromise rate", ha="center", fontsize=9, weight="bold")
    fig.text(.755, .963, "Expected business interruption loss", ha="center", fontsize=9, weight="bold")
    handles = [Line2D([0], [0], color=color, linestyle=style, label=policy)
               for policy, (color, style) in STYLES.items()]
    fig.legend(handles=handles, loc="lower center", ncol=4, bbox_to_anchor=(.51, .004),
               frameon=False, columnspacing=1.6)
    _save(fig, root, "fig_aurc_curves", "Critical compromise and interruption across patch budgets")


def _error(ax, x, y, lo, hi, **kwargs):
    ax.errorbar(x, y, xerr=[[max(0, x - lo)], [max(0, hi - x)]], **kwargs)


def _ablation(ablations, priors, root):
    labels = {
        "Prior-Only": "Prior only",
        "No-Network-Graph": "No network term",
        "Uniform-BizCrit": "Uniform business weights",
        "No-Mitigation": "No mitigation",
        "Legacy-PL-Cascade": "Scope-gated cascade (v1)",
        "Uniform-Centrality": "Uniform centrality",
        "Same-Host-Cascade": "Same-host cascade",
        "No-Dependency-Graph": "No cascade term",
        "Full-VulRG": "Full VulRG",
    }
    raw_ablation = {
        r["ablation"]: r for r in ablations
        if r["scenario"] == "Enterprise-120" and r["endpoint"] == "business_loss"
        and r["statistic"] == "delta_vs_full" and r["ablation"] in labels
    }
    ablation = [raw_ablation[k] for k in labels if k in raw_ablation]
    baseline = [r for r in priors if r["scenario"] == "Enterprise-120" and r["endpoint"] == "business_loss"]
    fig, (ax, pair) = plt.subplots(1, 2, figsize=(FIG_WIDTH, 3.0))
    fig.subplots_adjust(left=.23, right=.98, top=.85, bottom=.23, wspace=.54)
    for axis in (ax, pair):
        _grid(axis, "x")
    ax.axvline(0, color=GRAY, lw=.75)
    for i, r in enumerate(ablation):
        _error(ax, r["mean"] * 100, i, r["lower_95"] * 100, r["upper_95"] * 100,
               fmt="o", color=BLUE if r["ablation"] == "Full-VulRG" else ORANGE, markersize=3.8,
               elinewidth=1, capsize=2.0)
    ax.set_yticks(range(len(ablation)), [labels[row["ablation"]] for row in ablation])
    ax.invert_yaxis()
    ax.set_xlabel("Loss AURC difference from full (pp)")
    ax.set_title("(a) Dual-graph mechanism ablations", loc="left", pad=8)
    prior_names = {"VulRG-EL": "VulRG-EL", "Two-tier": "Two-tier", "Pure-EPSS": "EPSS", "Pure-CVSS": "CVSS"}
    for i, name in enumerate(prior_names):
        values = {r["variant"]: r for r in baseline if r["prior"] == name}
        without, with_graph = values["prior"], values["graph"]
        pair.plot([without["mean"], with_graph["mean"]], [i, i], color="#9EA8AE", lw=1.5, zorder=2)
        pair.scatter(without["mean"], i, s=28, facecolors="white", edgecolors=GRAY, zorder=3)
        pair.scatter(with_graph["mean"], i, s=24, color=BLUE, zorder=4)
    pair.set_yticks(range(len(prior_names)), prior_names.values())
    pair.set_ylim(-.68, len(prior_names) - .32)
    pair.invert_yaxis()
    pair.set_xlabel("Business loss AURC")
    pair.set_title("(b) Prior-agnostic dual-graph gain", loc="left", pad=8)
    markers = [Line2D([0], [0], marker="o", markerfacecolor=face, markeredgecolor=color, color="none",
                      label=label, markersize=4.5) for color, face, label in (
                          (GRAY, "white", "Prior only"), (BLUE, BLUE, "+ VulRG-Seq"))]
    fig.legend(handles=markers, loc="lower right", bbox_to_anchor=(.99, .01), ncols=2, frameon=False)
    _save(fig, root, "fig_ablation_priors", "Dual-graph ablation and node priors on Enterprise-120")


def _np(factorial, walks, root):
    fig, (ax, explain) = plt.subplots(1, 2, figsize=(FIG_WIDTH, 2.94))
    fig.subplots_adjust(left=.238, right=.985, top=.865, bottom=.26, wspace=.73)
    _grid(ax, "x")
    _grid(explain, "x")
    effects = factorial["system_effects"]
    values = [effects[key] for key in ("vpn_dc_at_baseline", "ext_fw2_at_baseline", "interaction", "total")]
    labels = ["VPN–DC cut", "EXT–FW2 cut", "Interaction", "Joint change"]
    ax.barh(range(len(values)), values, color=[ORANGE, PURPLE, GOLD, BLUE], height=.54)
    ax.axvline(0, color=GRAY, lw=.75)
    ax.set_yticks(range(len(labels)), labels)
    ax.invert_yaxis()
    ax.set_xlabel("Change in system risk")
    ax.set_title("(a) NP topology effects", loc="left", pad=7)
    ax.margins(x=.16)

    baseline = walks["NP-1"]["instance_ranking"]
    fixed = ("CVE-2019-11510", "CVE-2020-1472", "CVE-2019-19781")
    show = [next(r for r in baseline if r["cve"] == key) for key in fixed]
    parts = (("delta_direct", BLUE, "Direct", None),
             ("delta_indirect", ORANGE, "Dependency cascade", "///"),
             ("delta_network", GREEN, "Attack-path cut", None))
    left = np.zeros(len(show))
    for key, color, label, hatch in parts:
        widths = [row[key] for row in show]
        explain.barh(range(len(show)), widths, left=left, color=color, label=label,
                     hatch=hatch, edgecolor="white", linewidth=.28, height=.55)
        left += widths
    explain.set_yticks(range(len(show)), [row["cve"] for row in show])
    explain.invert_yaxis()
    explain.set_xlabel("System risk reduction")
    explain.set_title("(b) NP-1 patch explanations", loc="left", pad=7)
    handles, labels = explain.get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncols=3, frameon=False,
               bbox_to_anchor=(.59, .01), columnspacing=1.3)
    _save(fig, root, "fig_np_explainability", "NP factorial contrasts and patch risk decomposition")


def _sensitivity(data, root):
    keys = (("network_mix", r"(a) Network mix $\lambda$"),
            ("k", r"(b) Number of paths $k$"),
            ("scope_bonus", r"(c) Scope multiplier $\kappa$"),
            ("criticality_weights", r"(d) Centrality weight $w_c$"),
            ("propagation_weights", r"(e) Propagation weight $\delta$"),
            ("joint_random", "(f) Joint perturbations"))
    rows = [r for r in data if r["scenario"] == "Enterprise-120"]
    fig, axes = plt.subplots(2, 3, figsize=(FIG_WIDTH, 4.0), sharey=True)
    fig.subplots_adjust(left=.086, right=.982, top=.90, bottom=.175, wspace=.18, hspace=.52)
    for ax, (key, title) in zip(axes.flat, keys, strict=True):
        _grid(ax)
        selection = sorted((row for row in rows if row["parameter"] == key), key=lambda row: row["value"])
        x = [r["value"] + (1 if key == "joint_random" else 0) for r in selection]
        for metric, color, marker in (
            ("kendall", BLUE, "o"), ("curve_business_loss", ORANGE, "^"),
        ):
            y, lo, hi = ([row[metric + "_" + summary] for row in selection]
                         for summary in ("mean", "lower_95", "upper_95"))
            ax.fill_between(x, lo, hi, color=color, alpha=.14, linewidth=0)
            ax.plot(x, y, color=color, marker=marker, markersize=2.8, linewidth=1.0)
        if key == "k":
            ax.set_xticks(x)
        if key == "joint_random":
            ax.set_xlabel("Perturbation index")
        ax.set_title(title, loc="left", pad=6, fontsize=8)
    for ax in axes[:, 0]:
        ax.set_ylabel("Statistic")
    handles = [Line2D([0], [0], color=color, marker=marker, label=label, markersize=3)
               for color, marker, label in ((BLUE, "o", "Ranking Kendall $\\tau$"),
                                             (ORANGE, "^", "Business loss AURC"))]
    fig.legend(handles=handles, loc="lower center", bbox_to_anchor=(.52, .012), ncol=2, frameon=False)
    _save(fig, root, "fig_sensitivity", "Parameter sensitivity of rankings and simulated risk")


def _scaling(data, root):
    x = [r["assets"] for r in data]
    fig, (time, speedup) = plt.subplots(1, 2, figsize=(FIG_WIDTH, 2.56))
    fig.subplots_adjust(left=.083, right=.98, top=.84, bottom=.24, wspace=.38)
    for axis in (time, speedup):
        axis.set_xscale("log")
        axis.set_yscale("log")
        _grid(axis)
        axis.set_xticks(x)
        axis.set_xticklabels([f"{a:,}" for a in x], rotation=35, ha="right")
        axis.set_xlabel("Assets")
    time.plot(x, [r["full_seconds"] for r in data], "o-", color=ORANGE, label="Full recomputation", ms=3.5)
    time.plot(x, [r["incremental_seconds"] for r in data], "s-", color=BLUE,
              label="Local update", ms=3.4)
    if "build_seconds" in data[0]:
        time.plot(x, [r["build_seconds"] for r in data], "^--", color=GRAY,
                  label="Snapshot build", ms=3.0, lw=.85)
    time.set_ylabel("Wall-clock time (s)")
    time.set_title("(a) Construction and one-step ranking", loc="left", pad=6)
    time.legend(loc="upper left", frameon=False)
    speedup.plot(x, [r["speedup"] for r in data], "D-", color=GREEN, ms=3.2)
    speedup.set_ylabel("Full / incremental time")
    speedup.set_title("(b) Empirical speedup", loc="left", pad=6)
    _save(fig, root, "fig_scalability", "Full and incremental ranking time")


def _regime_and_noise(regime_rows, noise_rows, root):
    fig, (ax_reg, ax_noise) = plt.subplots(1, 2, figsize=(FIG_WIDTH, 2.75))
    fig.subplots_adjust(left=.090, right=.982, top=.835, bottom=.255, wspace=.34)
    _grid(ax_reg)
    _grid(ax_noise)

    # Panel (a): ES Compromise AURC across assumed-breach probability pi
    pis = (0.0, 0.25, 0.5, 0.75)
    reg_series = (
        ("VulRG-Seq (EPSS)", 0.25, TEAL, "o-", r"VulRG-Seq (EPSS, $\lambda=0.25$)"),
        ("VulRG-Seq (EPSS)", 0.5, BLUE, "s-", r"VulRG-Seq (EPSS, $\lambda=0.50$)"),
        ("VulRG-Seq (EPSS)", 1.0, ORANGE, "^--", r"Attack-only ($\lambda=1.0$)"),
        ("EPSS-ILLATION", None, PURPLE, "d-.", "EPSS-ILLATION"),
        ("EPSS", None, GRAY, ":", "EPSS (prior only)"),
    )
    for pol, mix, color, style, label in reg_series:
        pts = [next(r["mean"] for r in regime_rows
                    if r["scenario"] == "ES" and r["pi"] == pi and r["policy"] == pol
                    and r["network_mix"] == mix and r["statistic"] == "aurc"
                    and r["endpoint"] == "critical_compromise") for pi in pis]
        ax_reg.plot(pis, pts, style, color=color, label=label, ms=3.4, lw=1.1)
    ax_reg.set_xticks(pis)
    ax_reg.xaxis.set_major_formatter(PercentFormatter(1, decimals=0))
    ax_reg.set_xlabel(r"Internal assumed-breach foothold rate $\pi$")
    ax_reg.set_ylabel("Compromise AURC")
    ax_reg.set_title("(a) Assumed-breach regime alignment (ES)", loc="left", pad=6)
    ax_reg.legend(loc="upper left", frameon=False, fontsize=6.2)

    # Panel (b): E6 Enterprise-120 Loss AURC across inventory noise rates
    rates = (0.0, 0.10, 0.20, 0.30)
    noise_series = (
        ("mitigation_jitter", "VulRG-Seq (EPSS)", TEAL, "o-", "Mitigation jitter"),
        ("spurious_edges", "VulRG-Seq (EPSS)", BLUE, "s-", "Spurious edges"),
        ("combined", "VulRG-Seq (EPSS)", PURPLE, "D-", "Combined noise"),
        ("missing_edges", "VulRG-Seq (EPSS)", ORANGE, "^--", "Missing edges"),
    )
    for kind, pol, color, style, label in noise_series:
        pts = [next(r["mean"] for r in noise_rows
                    if r["noise_kind"] == kind and r["noise_rate"] == rate and r["policy"] == pol
                    and r["statistic"] == "aurc" and r["endpoint"] == "business_loss") for rate in rates]
        ax_noise.plot(rates, pts, style, color=color, label=label, ms=3.4, lw=1.1)
    epss_base = next(r["mean"] for r in noise_rows
                     if r["noise_kind"] == "combined" and r["noise_rate"] == 0.0
                     and r["policy"] == "EPSS" and r["statistic"] == "aurc"
                     and r["endpoint"] == "business_loss")
    tt_base = next(r["mean"] for r in noise_rows
                   if r["noise_kind"] == "combined" and r["noise_rate"] == 0.0
                   and r["policy"] == "Two-tier (KEV-first)" and r["statistic"] == "aurc"
                   and r["endpoint"] == "business_loss")
    ax_noise.axhline(epss_base, color=GREEN, ls="--", lw=.9, label="EPSS (graph-free)")
    ax_noise.axhline(tt_base, color=GRAY, ls=":", lw=.9, label="Two-tier (graph-free)")
    ax_noise.set_xticks(rates)
    ax_noise.set_ylim(0.130, 0.169)
    ax_noise.xaxis.set_major_formatter(PercentFormatter(1, decimals=0))
    ax_noise.set_xlabel("Observed dual-graph perturbation rate $p$")
    ax_noise.set_ylabel("Business loss AURC")
    ax_noise.set_title("(b) Inventory noise robustness (Enterprise-120)", loc="left", pad=6)
    ax_noise.legend(loc="upper left", frameon=False, fontsize=5.8, ncol=2, columnspacing=.7)

    _save(fig, root, "fig_regime_noise", "Threat-regime alignment and inventory noise robustness")


def render_all(results, root):
    with plt.rc_context({"font.family": "DejaVu Sans", "font.size": 8, "axes.labelsize": 8,
                         "axes.titlesize": 8.5, "xtick.labelsize": 7, "ytick.labelsize": 7,
                         "legend.fontsize": 7, "axes.linewidth": .6, "pdf.fonttype": 42,
                         "xtick.major.width": .6, "ytick.major.width": .6,
                         "text.color": BLACK, "axes.labelcolor": BLACK}):
        walks = _read(results, "walkthrough")
        _architecture(walks, root)
        _aurc(_read(results, "e1_curves"), root)
        _ablation(_read(results, "e3_ablation"), _read(results, "e2_priors"), root)
        _np(_read(results, "np_factorial"), walks, root)
        _sensitivity(_read(results, "e3_sensitivity"), root)
        _scaling(_read(results, "e5_scalability"), root)
        if (results / "e1_threat_regime.json").exists() and (results / "e6_noise.json").exists():
            _regime_and_noise(_read(results, "e1_threat_regime"), _read(results, "e6_noise"), root)


if __name__ == "__main__":
    import argparse

    project = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=project / "results", help="Results directory")
    parser.add_argument("--output", type=Path, default=None, help="Output directory for generated PDF figures")
    args = parser.parse_args()
    out_dir = args.output or (args.results / "figures")
    out_dir.mkdir(parents=True, exist_ok=True)
    render_all(args.results, out_dir)
