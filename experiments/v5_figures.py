"""Print-scale vector plates for the frozen protocol."""
from datetime import datetime, timezone
import re

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle
from matplotlib.lines import Line2D
from matplotlib.ticker import MaxNLocator
import numpy as np

from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from experiments.v5_config import (AREA, C, L, DEPTH, DESIGNS, ENTERPRISE, EXP, FACTORS, HOMER, PLANNERS,
                                   MAIN, NO_EXP, REACH, ROOT, Data, one, residual)

BLUE, RED, GREEN, GOLD, PURPLE, SKY, INK = COLORS = (
    "#0072B2", "#D55E00", "#009E73", "#E69F00", "#CC79A7", "#56B4E9", "#182833")
GRID = "#D3DEE4"
MARKS = "os^DvPX"
DASH = ["-", "--", "-.", ":", (0, (5, 1.5)), (0, (2, 1)), "-"]
BUDGET = np.arange(0, 101, 5)
FIXED = datetime(2026, 1, 1, tzinfo=timezone.utc)
RANK = "IncLocal+Cert+Memo"
SEQ_ATTACK = "AttackGraph-Only-Seq"


def figure(height):
    return plt.figure(figsize=(7.16, height), layout="constrained")


def title(ax, label, text):
    ax.set_title(f"({label})  {text}", loc="left", pad=5, fontweight="bold", fontsize=8.1)
    ax.set_axisbelow(True)
    ax.grid(axis="y", color=GRID, lw=.5)
    ax.yaxis.set_major_locator(MaxNLocator(4))


def budget(ax):
    ax.set_xticks([0, 20, 40, 60, 80, 100])
    ax.set_xlim(-1, 101)
    ax.set_xlabel("Patch budget (%)")


def line(ax, x, y, i, name, **kw):
    return ax.plot(x, y, label=name, color=COLORS[i], marker=MARKS[i], ls=DASH[i],
                   lw=1.3 if i == 0 else 1.0, ms=3.1, mec="white", mew=.4, **kw)[0]


def legend(ax, **kw):
    ax.legend(frameon=True, edgecolor="none", facecolor="white", framealpha=.94,
              borderpad=.22, labelspacing=.28, handlelength=1.85, columnspacing=.75, **kw)


def bars(ax, labels, series, colors=COLORS):
    x = np.arange(len(labels))
    w = .8 / len(series)
    for i, (name, values) in enumerate(series):
        ax.bar(x + w*(i-(len(series)-1)/2), values, w*.94, label=name, color=colors[i])
    ax.set_xticks(x, labels)


def save(fig, folder, key):
    path = folder / ("fig_" + key + ".pdf")
    fig.canvas.draw()
    renderer = fig.canvas.get_renderer()
    for ax in fig.axes:
        artists = [ax.xaxis.label, ax.yaxis.label, *ax.texts]
        artists.extend(ax.findobj(matplotlib.legend.Legend))
        artists.extend(x for x in ax.findobj(matplotlib.text.Text) if x.get_fontweight() == "bold")
        for obj in artists:
            if obj.get_visible():
                bounds = obj.get_window_extent(renderer)
                if bounds.width and (bounds.x0 < 0 or bounds.y0 < 0 or
                                     bounds.x1 > fig.bbox.width or bounds.y1 > fig.bbox.height):
                    raise ValueError((key, obj, bounds))
    for obj in fig.legends:
        if obj.get_visible():
            bounds = obj.get_window_extent(renderer)
            if bounds.width and (bounds.x0 < 0 or bounds.y0 < 0 or
                                 bounds.x1 > fig.bbox.width or bounds.y1 > fig.bbox.height):
                raise ValueError((key, obj, bounds))
    fig.savefig(path, metadata={"CreationDate": FIXED, "ModDate": FIXED,
                                "Title": key.replace("_", " ").title()})
    plt.close(fig)
    data = path.read_bytes()
    if (not re.search(rb"/MediaBox\s*\[\s*0\s+0\s+515\.52\s", data)
            or re.search(rb"/Subtype\s*/Image\b", data)):
        raise ValueError(path)
    print(path.name)


def architecture(d):
    fig = plt.figure(figsize=(7.16, 2.80))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set(xlim=(0, 515.52), ylim=(0, 198))
    ax.axis("off")

    def text(x, y, msg, size=6.9, **kw):
        ax.text(x, y, msg, fontsize=size, va="center", **kw)

    def box(x, y, w, h, fc, ec=GRID):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=3",
                                    lw=.65, facecolor=fc, edgecolor=ec))

    def arrow(a, b, color, style="-", bend=0):
        ax.annotate("", b, a, arrowprops=dict(arrowstyle="-|>", color=color, lw=1.05, ls=style,
                                            shrinkA=0, shrinkB=0, connectionstyle=f"arc3,rad={bend}"))

    box(4, 65, 267, 129, "#F6FAFC")
    box(277, 65, 234, 129, "#F6FAFC")
    box(4, 4, 507, 56, "#F6FAFC")
    for x, y, label in [(12, 182, "(a)  ES communication and service dependencies"),
                        (285, 182, "(b)  BIND   /   CVE-2020-8625"),
                        (12, 50, "(c)  Incremental scoring and portfolio selection")]:
        text(x, y, label, 8.0, weight="bold")
    pos = {"EXT": (23, 128), "fw_ext": (66, 128), "dns": (110, 152), "web": (110, 103),
           "fw_int": (155, 128), "app": (201, 128), "user": (155, 92),
           "admin": (247, 157), "db": (247, 128), "ftp": (247, 99)}
    for e in d.walk["es"]["network_edges"]:
        u, v = e["source"], e["target"]
        if u not in pos or v not in pos:
            continue
        x, y = pos[u]
        xx, yy = pos[v]
        if (u, v) == ("app", "dns"):
            arrow((x-5, y+8), (xx+15, yy+1), RED, "-", .20)
        elif v == "user":
            arrow((x-4, y-8), (xx-4, yy+8), RED)
        elif u == "user":
            arrow((x+4, y+8), (xx+4, yy-8), BLUE)
        else:
            arrow((x+15, y), (xx-15, yy), BLUE if e["forwarding"] else RED)
    arrow((110, 144), (110, 111), GREEN, "--")
    arrow((120, 160), (204, 137), GREEN, "--", -.42)
    for key, (x, y) in pos.items():
        box(x-14.5, y-7.5, 29, 15, "white", BLUE if "fw" in key else "#94A8B4")
        text(x, y, key, 6.6, weight="bold", ha="center")
    text(113, 125, "BIND", 6.2, color=GREEN)
    for x, label, color in [(13, r"Transit $f_e=1$", BLUE), (103, "Foothold", RED), (175, "Cascade", GREEN)]:
        arrow((x, 76), (x+16, 76), color, "--" if color == GREEN else "-")
        text(x+19, 76, label, 6.7)
    cards = d.walk["bind"]["ranks"]
    row = cards["FH=1"]
    text(285, 167, "Pure-EPSS  /  Connected scale  /  dns.bind", 7.0)
    text(285, 150, f"Rank {row['rank']}   ·   total reduction {row['delta_system']:.5f}", 8.2, weight="bold")
    left = 285
    for i, (key, label) in enumerate(zip(("direct", "indirect", "network"), ("Direct", "Cascade", "Network"))):
        value = row["delta_"+key]
        width = 215 * value / row["delta_system"]
        color = [RED, GREEN, BLUE][i]
        ax.add_patch(Rectangle((left, 131), width, 10, fc=color))
        left += width
        x = 285+74*i
        ax.add_patch(Rectangle((x, 117), 4.5, 4.5, fc=color))
        text(x+7, 119, label, 6.7)
        text(x, 107, f"{value:.5f}", 7.4, weight="bold")
    text(285, 91, f"FH = 0   rank {cards['FH=0']['rank']}       Reach   rank {cards['Reach']['rank']}", 7.3)
    text(285, 76, r"Four-level closure  $< 10^{-14}$  (all actions)", 7.0)
    for x, w, caption, lines in [
            (12, 152, "Route-skipping certificate", ["Skip unaffected target routes", "Exact exposure reuse"]),
            (178, 151, "Guarded planner  /  m-way", ["Edge clearing  ×  cost beam", "Nested budget commitments"]),
            (343, 160, "Threshold-knapsack oracle", ["Block edge-threshold states", "Exact 0/1 DP convolution"])]:
        box(x, 8, w, 35, "white")
        text(x+6, 35, caption, 7.2, color=BLUE, weight="bold")
        for i, label in enumerate(lines):
            text(x+6, 24-9.5*i, label, 6.5)
    arrow((165, 25), (177, 25), BLUE)
    return fig


def comparison(d):
    fig = figure(3.50)
    a, b, c, e = fig.subplots(2, 2).flat
    r = d.baseline()
    policies = [MAIN, "VulRG-Static", REACH, HOMER, SEQ_ATTACK, "EPSS"]
    for ax, key, letter, name in [(a, C, "a", "Critical compromise"), (b, L, "b", "Business loss")]:
        title(ax, letter, name+"  /  Enterprise-120")
        for x in (5, 10, 20):
            ax.axvline(x, color="#9EB2BE", lw=.6, ls=":")
        for i, p in enumerate(policies):
            line(ax, BUDGET, r["trajectories"][p][key], i, p, markevery=[1, 2, 4, 8, 12, 16, 20])
        ax.set_ylabel("Residual")
        budget(ax)
        ax.set_xticks([0, 10, 20, 40, 60, 80, 100])
        legend(ax, loc="upper right", fontsize=5.9)
    settings = [(ENTERPRISE, "instance", "5%"), ("ES", "instance", "10%"), ("Stress-120", "bundle", "10%"),
                ("Stress-3Way", "instance", "10%")]
    for ax, key, letter, name in [(c, C, "c", "Compromise"), (e, L, "d", "Loss")]:
        title(ax, letter, name+"  /  edge clearing and beam")
        rows = [(one(d.factors, inventory=n, mode=m, model="M3"), k) for n, m, k in settings]
        bars(ax, ["Ent. 5%", "ES 10%", "Stress 10%", "3-way 10%"],
             [(p, [residual(r, k, key, p) for r, k in rows]) for p in FACTORS],
             [SKY, GOLD, GREEN, RED, PURPLE, INK, BLUE])
        ax.set_ylabel("Residual")
        ax.set_ylim(0, 1.65)
        legend(ax, ncol=3, loc="upper center", fontsize=5.7)
    return fig


def external(d):
    fig = figure(3.24)
    a, b, c, e = fig.subplots(2, 2).flat
    arms = d.c1_c3["factorial"]
    psw = {(r["metric"], r["design"], r["planner"], r["budget"], r["endpoint"]): r
           for r in d.c1_c3["m1_prior_switch"]}
    for ax, key, letter in ((a, "10%", "a"), (b, "20%", "b")):
        title(ax, letter, f"{key}  /  CVSS − EPSS (pp; * CI≠0)")
        ax.grid(False)
        for group, (model, design, name) in enumerate((
                ("M1_new_0.002", "isolated", "New(25)/I"), ("M1_new_0.002", "shared_transitive", "New(25)/B"),
                ("M1_all_0.002", "isolated", "All(282)/I"), ("M1_all_0.002", "shared_transitive", "All(282)/B"))):
            epss, cvss = [one(arms, prior=prior, model=model, design=design)
                          for prior in ("Pure-EPSS", "Pure-CVSS")]
            ax.text(2*group+1, 5.18, name, ha="center", fontsize=6.4)
            for j, endpoint in enumerate((C, L)):
                x = 2*group+j
                for i, policy in enumerate(PLANNERS):
                    delta = 100*(residual(cvss, key, endpoint, policy)-residual(epss, key, endpoint, policy))
                    ci = psw[(model, design, policy, key, endpoint)]["ci95"]
                    sig = "*" if ci and (ci[0] > 0 or ci[1] < 0) else ""
                    color = BLUE if delta < 0 else RED
                    ax.add_patch(Rectangle((x, 4-i), 1, 1, color=color, alpha=min(.85, abs(delta)/45), lw=0))
                    ax.text(x+.5, 4.5-i, f"{delta:+.1f}{sig}", fontsize=6.1, ha="center", va="center",
                            color="white" if abs(delta) > 29 else INK)
            if group:
                ax.axvline(2*group, color="white", lw=1.6)
        ax.set(xlim=(0, 8), ylim=(0, 5.65))
        ax.set_xticks(np.arange(8)+.5, ["C", "L"]*4)
        ax.set_yticks(np.arange(5)+.5, PLANNERS[::-1], fontsize=6.4)
        ax.tick_params(length=0)
    title(c, "c", "M1 window-new KEV  /  12 quarters")
    for j, design in enumerate(("Realized-120", "Realized-120 (1-Broker)")):
        quarters = d.baseline(design, "M1_new_0.002")["by_quarter"]
        line(c, range(12), [residual(row, AREA) for row in quarters.values()], j, ["Isolated", "1-Broker"][j])
    c.set_xticks(range(0, 12, 2), [q[2:] for q in list(quarters)[::2]])
    c.set_xlabel("Observation quarter")
    c.set_ylabel("Loss AURC")
    c.margins(y=.25)
    legend(c, loc="best", fontsize=6, ncol=2)
    title(e, "d", "Planner floor and network activity")
    for j, (design, model) in enumerate((("isolated", "M1_new_0.002"), (ENTERPRISE, "M3"))):
        arms = [r for r in d.base["floor_sensitivity"] if r["design"] == design and r["model"] == model]
        for i, (key, label) in enumerate((("above_pct", "above floor"), ("positive_pct", "active"))):
            line(e, range(4), [r[key] for r in arms], 2*j+i, ["M1", "Ent."][j]+" "+label)
    e.set_xticks(range(4), ["Fixture", "0.01", "0.001", "0"])
    e.set_xlabel("Planner edge floor")
    e.set_ylabel("Findings / actions (%)")
    e.set_ylim(-3, 152)
    e.set_yticks([0, 25, 50, 75, 100])
    legend(e, loc="upper center", ncol=2, fontsize=5.8)
    return fig


def service(d):
    fig = figure(2.94)
    a, b, c, e = fig.subplots(2, 2).flat
    title(a, "a", "Enterprise-120 / M3 loss (2×2 matched)")
    matched = d.dep["matched_factorial"]
    panel_designs = [
        "isolated", "shared_spof", "shared_spof_dos", "shared_spof_leaf",
        "shared_transitive", "shared_two_brokers", "shared_redundant", "shared_redundant_faults",
    ]
    policies = [(MAIN, MAIN, 0), ("Exp-No-Dep", "Exp-No-Dep", 2), (NO_EXP, NO_EXP, 1), ("No-Dep", "No-Dep", 4)]
    rows = [one(matched, split="primary", prior="Pure-EPSS", design=n, model="M3") for n in panel_designs]
    for i, (key, label, c_idx) in enumerate(policies):
        y = np.arange(len(rows)) + .18*(i-1.5)
        start, end = [[residual(r, k, L, key) for r in rows] for k in ("10%", "20%")]
        a.hlines(y, end, start, colors=COLORS[c_idx], lw=.75)
        for j, x in enumerate((start, end)):
            a.scatter(x, y, s=9.5, edgecolors=COLORS[c_idx], marker=MARKS[i], zorder=3,
                      facecolors=COLORS[c_idx] if not j else "white", lw=.75, label=label if not j else None)
    a.set_yticks(range(len(rows)), [DESIGNS[n] for n in panel_designs], fontsize=6.8)
    a.set_ylim(len(rows) - 0.3, -3.1)
    a.set_xlabel("Residual loss (solid 10%, open 20%)", fontsize=7.2)
    a.tick_params(axis="x", labelsize=6.8)
    legend(a, loc="upper center", fontsize=6.1, ncol=2)

    title(b, "b", "4-Replica HA / failover sweep (M3)")
    t_vals = [0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0]
    if d.r14:
        gsweep = d.r14["gamma_failover_sweep"]
        g_series = [
            ("Pure-EPSS", "10%", "g100_vs_nodep", "EPSS 10% (γ=1)", 0),
            ("Pure-EPSS", "10%", "g025_vs_nodep", "EPSS 10% (γ=0.25)", 2),
            ("Pure-CVSS", "10%", "g100_vs_nodep", "CVSS 10% (γ=1)", 1),
            ("Pure-EPSS", "20%", "g100_vs_nodep", "EPSS 20% (γ=1)", 4),
        ]
        for prior, budget_key, c_key, label, c_idx in g_series:
            for split, ls in (("primary", "-"), ("confirmation", "--")):
                pts = [one(gsweep, split=split, prior=prior, model="M3", budget=budget_key, t=tv)
                       for tv in t_vals]
                ys = [100 * p["business_loss"][c_key]["delta"] for p in pts]
                b.plot(t_vals, ys, color=COLORS[c_idx], ls=ls,
                       marker=MARKS[c_idx] if split == "primary" else None,
                       ms=2.8, lw=1.15 if split == "primary" else 0.95,
                       label=label if split == "primary" else None)
    else:
        sweep = d.dep["failover_sweep"]
        series = [
            ("Pure-EPSS", "10%", "EPSS 10%", 2),
            ("Pure-CVSS", "10%", "CVSS 10%", 1),
            ("Pure-EPSS", "20%", "EPSS 20%", 0),
            ("Pure-CVSS", "20%", "CVSS 20%", 4),
        ]
        for prior, budget_key, label, c_idx in series:
            for split, ls in (("primary", "-"), ("confirmation", "--")):
                pts = [one(sweep, split=split, prior=prior, model="M3", budget=budget_key, t=tv)
                       for tv in t_vals]
                ys = [100 * p["business_loss"]["dep_under_exp"]["delta"] for p in pts]
                b.plot(t_vals, ys, color=COLORS[c_idx], ls=ls,
                       marker=MARKS[c_idx] if split == "primary" else None,
                       ms=2.8, lw=1.15 if split == "primary" else 0.95,
                       label=label if split == "primary" else None)
    b.axhline(0, color=INK, lw=.75, ls=":")
    b.set_xticks([0.0, 0.2, 0.4, 0.6, 0.8, 1.0])
    b.tick_params(labelsize=6.8)
    b.set_ylim(-12.5, 19.5)
    b.set_xlabel("Failover fault scale t (Primary / Confirm)", fontsize=7.0)
    b.set_ylabel("Policy − Exp-No-Dep (pp)", fontsize=6.7)
    legend(b, loc="upper right", fontsize=5.8, ncol=2)

    title(c, "c", "Dependency cut vs. best non-dep (M3)")
    delta_specs = [
        ("shared_transitive", "1-Broker (on-path)", 0),
        ("shared_transitive_dos", "1-Broker (DoS)", 1),
        ("shared_transitive_leaf", "1-Broker (Leaf)", 2),
        ("shared_redundant", "4-Rep HA (ideal)", 4),
        ("shared_redundant_faults", "HA (with faults)", 3),
    ]
    for design, label, c_idx in delta_specs:
        r_d = one(matched, split="primary", prior="Pure-EPSS", design=design, model="M3")
        pts = r_d["vs_best_non_dep_curves"][L][:11]
        xs = [pt["budget_pct"] for pt in pts]
        ys = [100.0 * pt["delta"] for pt in pts]
        line(c, xs, ys, c_idx, label)
    c.axhline(0, color=INK, lw=.75, ls=":")
    c.set_xticks([0, 10, 20, 30, 40, 50])
    c.tick_params(labelsize=6.8)
    c.set_xlim(-1, 51)
    c.set_xlabel("Patch budget (%)", fontsize=7.2)
    c.set_ylabel("VulRG − best (pp)", fontsize=7.2)
    legend(c, loc="lower right", fontsize=6.0, ncol=1)

    if d.chaos:
        title(e, "d", "Online Boutique (3-rep cluster)")
        arms = d.chaos["arms"]
        specs = [
            ("C1_cart_kill1", "Kill cart (20)", GREEN),
            ("C2_pc_killpinned", "Kill pinned (12)", BLUE),
            ("C1_pc_kill1", "Kill random (20)", SKY),
            ("D_pc_killall", "Kill all 3 (10)", GOLD),
            ("C2_pc_stallpinned", "Stall pinned (12)", RED),
            ("D_redis_outage", "Shared Redis (10)", PURPLE),
        ]
        vals = [100.0 * arms[k]["windows"]["W60"]["pooled_rate"] for k, _, _ in specs]
        los = [v - 100.0 * arms[k]["windows"]["W60"]["per_trial"]["min"] for (k, _, _), v in zip(specs, vals)]
        his = [100.0 * arms[k]["windows"]["W60"]["per_trial"]["max"] - v for (k, _, _), v in zip(specs, vals)]
        y_pos = np.arange(len(specs))
        e.barh(y_pos, vals, color=[col for _, _, col in specs], height=.62,
               xerr=[los, his], error_kw=dict(ecolor=INK, capsize=2, lw=.8))
        e.set_yticks(y_pos, [lbl for _, lbl, _ in specs], fontsize=6.7)
        e.invert_yaxis()
        e.set_xlim(0, 126)
        e.set_xticks([0, 25, 50, 75, 100])
        e.tick_params(axis="x", labelsize=6.8)
        e.set_xlabel("60 s failure share (%, whisker: trial range)", fontsize=7.2)
        for yi, (k, _, _), v in zip(y_pos, specs, vals):
            hi_end = 100.0 * arms[k]["windows"]["W60"]["per_trial"]["max"]
            lbl = f"{v:.2f}%" if v < 1.0 else f"{v:.1f}%"
            e.text(hi_end + 1.8, yi, lbl, va="center", ha="left", fontsize=6.7)
    else:
        title(e, "d", "2-Broker / matched horizon H (M3)")
        matched_d = one(matched, split="primary", prior="Pure-EPSS", design="shared_two_brokers", model="M3")
        exp_d = one(d.controls["exp_depth"], split="primary", prior="Pure-EPSS", design="shared_two_brokers", model="M3")
        depth_series = [
            (exp_d, "Exp-H3", "VulRG (H=3)", 0),
            (exp_d, "Exp-H2", "Exp H=2", 3),
            (exp_d, "Exp-H1", "Exp H=1", 4),
            (exp_d, "Exp-No-Dep", "Exp-No-Dep", 2),
            (matched_d, NO_EXP, NO_EXP, 1),
        ]
        for src, pol, lbl, ci in depth_series:
            line(e, BUDGET[1:7], src["trajectories"][pol][L][1:7], ci, lbl)
        e.set_xticks(BUDGET[1:7])
        e.set_xlabel("Patch budget (%)")
        e.set_ylabel("Residual loss")
        legend(e, loc="upper right", fontsize=5.3)
    return fig


def cases(d):
    fig = figure(3.35)
    a, b, c, e = fig.subplots(2, 2).flat
    npcase = d.walk["np_factorial"]
    title(a, "a", "NP topology  /  common scale")
    rows = npcase["topologies"]
    scores = [r["risk_common_scale"] for r in rows]
    a.bar(range(4), scores, color=[BLUE, SKY, GREEN, GOLD], width=.62)
    for x, value in enumerate(scores):
        a.text(x, value+.05, f"{value:.3f}", ha="center", fontsize=6.4)
    a.set_ylim(0, 2.9)
    a.set_xticks(range(4), [r["topology"] for r in rows])
    a.set_ylabel("System index")
    title(b, "b", "NP patch channels  /  VPN patch")
    focus = max(npcase["instances"], key=lambda x: abs(x["total"]))
    bottom = np.zeros(4)
    for i, channel in enumerate(("direct", "indirect", "network")):
        values = [focus["channels"][r["topology"]][channel] for r in rows]
        b.bar(range(4), values, bottom=bottom, width=.6, color=[RED, GREEN, BLUE][i], label=channel.title())
        bottom += values
    b.set_xticks(range(4), [r["topology"] for r in rows])
    b.set_ylabel("Index reduction")
    b.set_ylim(top=max(bottom)*1.38)
    legend(b, loc="upper center", ncol=3, fontsize=5.9)
    title(c, "c", "Online Boutique  /  instance plans")
    row = d.design("Boutique")
    for i, (p, lbl) in enumerate([("Exp-No-Dep", "Exp-No-Dep"), ("1-Hop", "1-Hop"), ("2-Hop", "2-Hop"), (MAIN, "VulRG (H=3)")]):
        for end, style in ((C, "--"), (L, "-")):
            c.plot(BUDGET, row["trajectories"][p][end], color=COLORS[i], ls=style,
                   marker=MARKS[i], markevery=(i, 4), ms=2.8, lw=.95, label=lbl if end == L else None)
    budget(c)
    c.set_ylabel("Residual")
    c.set_xlabel("Budget (%)  [solid L, dashed C]")
    legend(c, loc="upper right", ncol=2, fontsize=5.4)
    title(e, "d", "Boutique  /  rolling commitments")
    for i, mode in enumerate(("instance", "bundle")):
        trace = [r for r in d.align["boutique"] if r["mode"] == mode and r["prior"] == d.base["prior"]
                 and r["schedule"] == "nested_21"]
        hits = d.design("Boutique", mode)["single_window"]
        line(e, BUDGET, [r["index_gap"] for r in trace], i,
             f"{mode.title()} ({hits['matches']}/{hits['total']} exact)")
    budget(e)
    e.set_ylabel("Rolling − oracle")
    legend(e, loc="upper right", fontsize=5.9)
    return fig


def pareto(d):
    fig = figure(2.25)
    g = fig.add_gridspec(1, 3, width_ratios=[1.05, .9, 1.35])
    a, b, c = [fig.add_subplot(g[0, i]) for i in range(3)]
    title(a, "a", "10%-budget λ sweep")
    r = one(d.front["pareto"], inventory=ENTERPRISE, model="M3", mode="instance")
    names = list(r["trajectories"])

    def vector(policies, end):
        return [residual(r, "10%", end, p) for p in policies]

    x, y = [vector(names[:7], end) for end in (C, L)]
    frontier = sorted((residual(r, "10%", C, p), residual(r, "10%", L, p))
                      for p in r["points"]["10%"]["nondominated"])
    a.plot(*zip(*frontier), ls=":", color="#8395A1", lw=1, zorder=0)
    line(a, x, y, 0, MAIN)
    for i, p in enumerate(names[7:], 1):
        line(a, vector([p], C), vector([p], L), i, p)
    for i in [0, 3, 6]:
        a.annotate("λ="+names[i].split("=")[1], (x[i], y[i]), xytext={0: (-4, 6), 3: (2, 6), 6: (-2, -10)}[i],
                   ha="center", textcoords="offset points", color=BLUE, fontsize=6.0)
    a.margins(x=.18, y=.18)
    a.set_xlabel("Residual compromise")
    a.set_ylabel("Residual loss")
    legend(a, loc="upper right", fontsize=5.3)
    title(b, "b", "Local-only hosts")
    for i, (setting, label) in enumerate([("connected_uniform", "Connected+BizOnly"),
                                            ("global", "Global+3Cent"), ("connected_local", "Connected+Local")]):
        rows = [r for r in d.front["invariance"] if r["setting"] == setting and r["attachment"] == "disconnected"]
        b.plot([r["added"] for r in rows], [r["mean_tau"] for r in rows],
               color=COLORS[i], marker=MARKS[i], ms=4.5-i*.7, ls=DASH[i], label=label,
               mfc="white" if i == 0 else COLORS[i])
    attached = [r for r in d.front["invariance"] if r["attachment"] == "connected_local_only"
                and r["setting"] == "connected_uniform"]
    line(b, [0, 30, 60], [1.] + [r["mean_tau"] for r in attached], 3, "Pod + BizOnly")
    b.set_xticks([0, 30, 60, 120])
    b.set_xlabel("Additional hosts")
    b.set_ylabel("Mean Kendall τ")
    b.set_ylim(bottom=min(.995, b.get_ylim()[0])-.004, top=1.002)
    b.yaxis.set_major_formatter("{x:.3f}")
    legend(b, loc="lower left", fontsize=5.5)
    title(c, "c", "Parameter & Dirichlet stability")
    definitions = [("network_mix", "λ"), ("scope_bonus", "κ"), ("k", "k"),
                   ("criticality_weights", "3-Cent"), ("propagation_weights", "δ"),
                   ("availability_gate", "η_A"), ("max_cascade_hops", "H"), ("dirichlet", "Dir(20)")]
    for i, name in enumerate(["Compromise", "Loss"]):
        for j, (param, _) in enumerate(definitions):
            values = [r["results"][MAIN][-1][i] for r in d.front["sensitivity"] if r["parameter"] == param]
            c.scatter(j+np.linspace(-.2, .2, len(values)), values, color=COLORS[i],
                      s=9, marker=MARKS[i], label=name if not j else None)
    c.set_xticks(range(len(definitions)), [x[1] for x in definitions])
    c.set_ylabel("Mean AURC")
    c.margins(y=.24)
    legend(c, loc="upper right", ncol=2, fontsize=5.8)
    return fig


def breach(d):
    fig = figure(3.30)
    axes = fig.subplots(2, 2)
    for j, name in enumerate(("ES", ENTERPRISE)):
        a = axes[0, j]
        title(a, "ab"[j], name+"  /  assumed breach")
        rows = [r for r in d.noise["breach"] if r["inventory"] == name]
        for i, p in enumerate(rows[0]["trajectories"]):
            line(a, [r["pi"]*100 for r in rows], [residual(r, AREA, L, p) for r in rows],
                 i, p.replace("lambda=", "λ="))
        a.set_xticks([0, 25, 50, 75])
        a.set_xlabel("Internal foothold rate (%)")
        a.set_ylabel("Loss AURC")
        a.margins(y=.12)
        a.set_ylim(top=a.get_ylim()[1]+.82*np.ptp(a.get_ylim()))
        legend(a, ncol=2, loc="upper center", fontsize=5.6)
    for j, endpoint in enumerate((C, L)):
        a = axes[1, j]
        label = ["Compromise", "Business loss"][j]
        title(a, "cd"[j], label+"  /  5% budget")
        for i, (kind, short) in enumerate([("missing_edges", "Missing links"), ("spurious_edges", "Spurious links"),
                                           ("foothold_flips", "Foothold flips"), ("combined", "Combined")]):
            r = one(d.noise["breakeven"], kind=kind, budget="5%", endpoint=endpoint, model="M3")
            line(a, np.array(d.noise["rates"])*100, np.array(r["deltas"])*100, i, short)
            if i == 2 and r["rate"] is not None:
                x = 100*r["rate"]
                a.scatter(x, 0, s=30, facecolor="white", edgecolor=INK, zorder=4)
                a.annotate(f"{x:.2f}%", (x, 0), xytext=(-5, 5), ha="right", textcoords="offset points", fontsize=6.2)
        a.axhline(0, color=INK, lw=.8, ls="--")
        a.set_xlabel("Planner input error (%)")
        a.set_ylabel("VulRG − EPSS (pp)")
        a.set_ylim(top=a.get_ylim()[1]+.50*np.ptp(a.get_ylim()))
        legend(a, loc="upper left", ncol=2, fontsize=5.8)
    return fig


def quartile_errors(rows, key):
    return [[r[key]-r[key+"_q25"] for r in rows], [r[key+"_q75"]-r[key] for r in rows]]


def scaling(d):
    fig = figure(2.25)
    g = fig.add_gridspec(1, 3, width_ratios=[1.05, .95, 1.25])
    a, b, c = [fig.add_subplot(g[0, i]) for i in range(3)]
    title(a, "a", "2,000-asset ranking")
    rows = [r for r in d.scale if r["assets"] == 2000 and r["topology"] == "segmented_pods"
            and "ranking_s" in r]
    values = [r["ranking_s"] for r in rows]
    a.barh(range(5), values, color=[RED, GOLD, SKY, GREEN, BLUE], height=.6,
           xerr=quartile_errors(rows, "ranking_s"), error_kw=dict(ecolor=INK, capsize=2, lw=.85))
    a.set_yticks(range(5), [r["level"].replace("IncLocal+", "+").replace("Full-4Layer+Yen", "Full+Yen") for r in rows],
                 fontsize=6.0)
    a.invert_yaxis()
    a.set_xscale("log")
    a.set_xlim(min(values)*.4, max(values)*18)
    for i, v in enumerate(values):
        a.text(rows[i]["ranking_s_q75"]*1.25, i, f"{v:.3g}", va="center", fontsize=6.0)
    a.set_xlabel("Seconds (+ = IncLocal)")
    title(b, "b", "10 to 10,000 assets")
    for i, (level, metric, label) in enumerate([(RANK, "build_s", "Build"), (RANK, "ranking_s", "Rank"),
                                               ("Portfolio", "end_to_end_s", "20% plan")]):
        rows = [r for r in d.scale if r["level"] == level and r["topology"] == "segmented_pods"]
        x, y = [r["assets"] for r in rows], [r[metric] for r in rows]
        line(b, x, y, i, label)
        b.errorbar(x, y, yerr=quartile_errors(rows, metric), fmt="none", ecolor=COLORS[i],
                   capsize=2, capthick=.7, lw=.8, zorder=4)
    b.set(xscale="log", yscale="log", ylabel="Seconds", xlabel="Assets")
    b.set_xticks([10, 100, 1000, 10000], ["10", "100", "1k", "10k"])
    legend(b, loc="upper left", fontsize=5.8)
    title(c, "c", "Topology & peak RSS")
    rows = [one(d.scale, assets=n, topology=t, level="Portfolio") for n in (1000, 2000)
            for t in ("segmented_pods", "shared_chokepoint", "dense_mesh")]
    x = np.arange(6)
    c.bar(x-.12, [r["end_to_end_s"] for r in rows], width=.44, color=BLUE,
          yerr=quartile_errors(rows, "end_to_end_s"), error_kw=dict(ecolor=INK, capsize=2, lw=.85))
    c.set(yscale="log", ylabel="20%-plan (s)")
    c.set_xticks(x, [f"{name}\n{n//1000}k" for n in (1000, 2000) for name in ("Pods", "Choke", "Mesh")])
    c.tick_params(axis="y", colors=BLUE)
    c.yaxis.label.set_color(BLUE)
    right = c.twinx()
    right.scatter(x+.18, [r["peak_rss_bytes"]/2**20 for r in rows], marker="D", color=RED, s=22)
    right.set_ylabel("Peak RSS (MiB)", color=RED)
    right.tick_params(axis="y", colors=RED)
    right.set_ylim(0, max(620, 1.1*max(r["peak_rss_bytes"]/2**20 for r in rows)))
    return fig


def supp_redundancy_cal(d):
    fig = plt.figure(figsize=(7.16, 2.75), layout="constrained")
    axes = fig.subplots(1, 2, sharey=True)
    splits = [("primary", "Primary"), ("second", "Second"), ("confirmation", "Confirmation")]
    priors = [("Pure-EPSS", "EPSS"), ("Pure-CVSS", "CVSS")]
    rows = d.dep["redundancy_calibration"]
    y_pos, y_labels, sep_y = [], [], []
    y = 0.0
    for p_idx, (p_key, p_lbl) in enumerate(priors):
        for s_key, s_lbl in splits:
            y_pos.append(y)
            y_labels.append(f"{p_lbl} / {s_lbl}")
            y += 1.0
        if p_idx == 0:
            sep_y.append(y - 0.5)
            y += 0.25
    series = [
        ("shared_redundant", "business_loss", "Loss, ideal failover", BLUE, "o", True, -0.22),
        ("shared_redundant_faults", "business_loss", "Loss, both HA faults", RED, "D", False, 0.00),
        ("shared_redundant", "critical_compromise", "Compromise (either setting)", PURPLE, "s", True, 0.22),
    ]
    for ax, (b_lbl, b_title) in zip(axes, (("10%", "10% budget"), ("20%", "20% budget"))):
        ax.set_title(f"({'a' if b_lbl == '10%' else 'b'})  {b_title}", loc="left", pad=5,
                     fontweight="bold", fontsize=8.1)
        ax.axhspan(-0.45, sep_y[0], color="#EEF3F6", zorder=0)
        ax.axvline(0, color=INK, lw=0.85, zorder=1)
        ax.grid(axis="x", color=GRID, lw=0.5, zorder=0)
        ax.set_axisbelow(True)
        for pos, (p_key, _), (s_key, _) in zip(y_pos,
                                               [pr for pr in priors for _ in splits],
                                               [sp for _ in priors for sp in splits]):
            for design, ep, lbl, col, mk, filled, off in series:
                r = one(rows, design=design, split=s_key, prior=p_key, model="M3", budget=b_lbl)
                rec = r[ep]["cal_025_vs_100"]
                dx = 100.0 * rec["delta"]
                lo = 100.0 * (rec["delta"] - rec["ci95"][0])
                hi = 100.0 * (rec["ci95"][1] - rec["delta"])
                ax.errorbar(dx, pos + off, xerr=[[lo], [hi]], fmt=mk, color=col,
                            mfc=col if filled else "white", mec=col, ms=3.5, mew=0.9,
                            elinewidth=1.0, capsize=2.0, zorder=3,
                            label=lbl if (b_lbl == "10%" and pos == 0.0) else None)
        ax.set_xlim(-14.5, 10.5)
        ax.set_xticks([-12, -8, -4, 0, 4, 8])
        ax.set_xlabel("Quarter minus full replica weight (pp)")
    axes[0].set_yticks(y_pos, y_labels)
    axes[0].set_ylim(y_pos[-1] + 0.55, -0.55)
    axes[0].tick_params(axis="y", length=0)
    axes[1].tick_params(axis="y", length=0)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="outside upper center", ncol=3, frameon=False,
               fontsize=6.4, handletextpad=0.4, columnspacing=1.2)
    return fig


def supp_fanout_switches(d):
    fig = figure(2.35)
    a, b = fig.subplots(1, 2)
    title(a, "a", "1-Hop SPOF / consumer fan-out (M3)")
    rows = [r for r in d.arch["fanout"] if r["mode"] == "instance" and r["model"] == "M3"]
    for i, p in enumerate([MAIN, "Exp-No-Dep", "No-Dep", REACH]):
        line(a, [r["fanout"] for r in rows], [residual(r, AREA, L, p) for r in rows], i, p)
    a.set_xticks([0, 1, 2, 4, 8, 11])
    a.set_xlabel("Consumer pods F (3 services/pod)")
    a.set_ylabel("Loss AURC")
    legend(a, loc="upper left", fontsize=5.4)

    title(b, "b", "Exact-tie clearing switches (EPSS vs. CVSS)")
    import json
    fac = json.loads((ROOT / "results/v5_r3_factorial.json").read_text())["extended_switches"]
    labels = ["Ent Planted\nEPSS (5%)", "Ent Untied\nEPSS (5%)", "Ent Untied\nCVSS (10%)", "M1 Iso\nCVSS (20%)"]
    src_rows = [
        (one(fac, variant="planted", prior="Pure-EPSS", model="M3"), "5%"),
        (one(fac, variant="untied", prior="Pure-EPSS", model="M3"), "5%"),
        (one(fac, variant="untied", prior="Pure-CVSS", model="M3"), "10%"),
        (one(d.c1_c3["m1_switches"], design="isolated", prior="Pure-CVSS", model="M1_new_0.002"), "20%"),
    ]
    bars(b, labels, [
        ("Seq-Greedy", [residual(r, k, L, "Seq-Greedy") for r, k in src_rows]),
        ("Seq+Pair", [residual(r, k, L, "Seq+Pair") for r, k in src_rows]),
        ("Seq+mWay+Beam", [residual(r, k, L, "Seq+mWay+Beam") for r, k in src_rows]),
    ], [RED, GREEN, BLUE])
    b.set_ylabel("Residual loss")
    b.set_ylim(0, 1.08)
    legend(b, loc="upper right", fontsize=5.3)
    return fig


def render(results, output=None):
    data = Data(results)
    default_paper = next((p / "figures/generated" for p in ROOT.glob("paper_*")
                          if (p / "main.tex").is_file()), ROOT / "results/figures")
    folder = output or default_paper
    folder.mkdir(parents=True, exist_ok=True)
    with plt.rc_context({"font.family": "DejaVu Sans", "font.size": 6.9, "axes.labelsize": 6.9,
                         "axes.spines.right": False, "axes.spines.top": False,
                         "axes.edgecolor": "#879EAA", "axes.linewidth": .6,
                         "axes.labelcolor": INK, "text.color": INK, "legend.fontsize": 6.2,
                         "xtick.color": INK, "ytick.color": INK, "xtick.labelsize": 6.4,
                         "ytick.labelsize": 6.4, "xtick.major.size": 2.3, "ytick.major.size": 2.3,
                         "pdf.fonttype": 42, "figure.constrained_layout.w_pad": .06,
                         "figure.constrained_layout.h_pad": .05}):
        plates = (("architecture", architecture), ("rq1_baselines_factorial", comparison),
                  ("rq2_service_architecture", service), ("rq2_cases_boutique", cases),
                  ("rq3_external_alignment", external), ("rq4_pareto_invariance", pareto),
                  ("rq4_breach_noise", breach), ("rq5_scalability", scaling),
                  ("s_redundancy_cal", supp_redundancy_cal),
                  ("s_fanout_switches", supp_fanout_switches))
        expected = {f"fig_{name}.pdf" for name, _ in plates}
        for stale in folder.glob("fig_*.pdf"):
            if stale.name not in expected:
                stale.unlink()
        res_figs = ROOT / "results/figures"
        if output is None and folder != res_figs:
            res_figs.mkdir(parents=True, exist_ok=True)
            for stale in res_figs.glob("fig_*.pdf"):
                if stale.name not in expected:
                    stale.unlink()
        for name, fn in plates:
            save(fn(data), folder, name)
            if output is None and folder != res_figs:
                (res_figs / f"fig_{name}.pdf").write_bytes((folder / f"fig_{name}.pdf").read_bytes())


if __name__ == "__main__":
    render(ROOT / "results")
