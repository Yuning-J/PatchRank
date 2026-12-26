"""Matplotlib vector figures drawn at the true 7.16-inch IEEE two-column text width.

Every figure is exactly ``FIGURE_WIDTH_INCHES`` wide, so LaTeX includes it with
``width=\\textwidth`` at scale 1 and the font sizes set here are the printed sizes.
Axes rectangles and diagram geometry are given in printer's points (1/72 inch).
"""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
import json
from operator import itemgetter
from pathlib import Path
from typing import NamedTuple

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.legend import Legend
from matplotlib.lines import Line2D
from matplotlib.patches import Circle, FancyArrowPatch, FancyBboxPatch, Patch, Polygon, Rectangle
from matplotlib.ticker import FuncFormatter, MaxNLocator, NullFormatter, NullLocator, PercentFormatter
import numpy as np

POINTS_PER_INCH = 72.0
FIGURE_WIDTH_INCHES = 7.16
FIGURE_WIDTH_POINTS = FIGURE_WIDTH_INCHES * POINTS_PER_INCH

# Native figure heights in inches.
ARCHITECTURE_HEIGHT = 2.32
AURC_HEIGHT = 2.40
NP_HEIGHT = 1.78
ABLATION_HEIGHT = 2.04
SENSITIVITY_HEIGHT = 1.98
SCALABILITY_HEIGHT = 1.78
REGIME_NOISE_HEIGHT = 1.88
E7_HEIGHT = 2.12

# Okabe-Ito colorblind-safe hues.
BLUE = "#0072B2"
SKY = "#56B4E9"
TEAL = "#009E73"
AMBER = "#E69F00"
VERMILION = "#D55E00"
PURPLE = "#CC79A7"
# Neutrals, plus the crimson accent reserved for the patched terminal hop.
INK = "#1F2933"
SLATE = "#5F6B76"
SILVER = "#AEB7C0"
GRID = "#E6E9ED"
CRIMSON = "#B7282E"
# Amber is too light to read as text on white; labels use this darker shade.
AMBER_TEXT = "#A86B00"
# Muted fills paired with the hues above.
BLUE_TINT = "#E6F1F8"
TEAL_TINT = "#E2F4EE"
AMBER_TINT = "#FDF3DA"
CRIMSON_TINT = "#FBE8E7"
SLATE_TINT = "#F2F4F6"
PANEL_FILL = "#FAFBFC"
PANEL_EDGE = "#D5DAE0"
CARD_HEADER = "#33404B"

PANEL_TITLE_SIZE = 7.5
PANEL_TITLE_GAP = 5.0
TICK_LABEL_SIZE = 7.5
# Six budget ticks share a 70 pt panel in the budget-curve grid; at 7.5 pt the
# "80" and "100" labels touch.
DENSE_TICK_LABEL_SIZE = 7.0

# The architecture diagram packs three annotated panels into 7.16 x 2.32 inches, so
# its labels sit below the 7.5 pt floor used by the data figures.
DIAGRAM_HEADING_SIZE = 6.8
DIAGRAM_BODY_SIZE = 6.4
DIAGRAM_SMALL_SIZE = 6.0
DIAGRAM_MARGIN = 1.5
ARROW_HEAD_LENGTH = 4.0
ARROW_HEAD_HALF_WIDTH = 1.7
THIN_ARROW = "\u2009\u2192\u2009"
MINUS = "\u2212"

CARD_ACTION = "dns.bind:CVE-2020-8625"
DOS_ACTION = "dns.os:CVE-2023-44487"
NP_DECOMPOSED_CVES = ("CVE-2019-11510", "CVE-2020-1472", "CVE-2019-19781")

DOTTED = (0, (1.0, 1.7))
DASHED = (0, (3.4, 1.5))
DASH_DOT = (0, (4.2, 1.4, 1.0, 1.4))
LONG_DASH = (0, (5.6, 1.6))
DASH_DOT_DOT = (0, (4.2, 1.2, 1.0, 1.2, 1.0, 1.2))


class CurveStyle(NamedTuple):
    """How one prioritization policy is drawn on the budget curves."""

    color: str
    linestyle: object
    marker: str | None
    marker_face: str | None
    is_emphasized: bool


TOPOLOGY = "EPSS-Topology"
POLICY_STYLES = {
    "CVSS-Base": CurveStyle(SLATE, DOTTED, None, None, False),
    "EPSS": CurveStyle(AMBER, DASHED, None, None, False),
    TOPOLOGY: CurveStyle(PURPLE, DASH_DOT, None, None, False),
    "VulRG-Static": CurveStyle(SKY, LONG_DASH, None, None, False),
    "VulRG-Seq (EPSS)": CurveStyle(TEAL, "-", "s", "white", True),
    "VulRG-Seq": CurveStyle(BLUE, "-", "o", BLUE, True),
    "Oracle-Opt": CurveStyle(INK, DASH_DOT_DOT, None, None, True),
}

SENSITIVITY_PANELS = (
    ("network_mix", r"(a) Network mix $\lambda$", 0.5),
    ("k", r"(b) Number of paths $k$", 5),
    ("scope_bonus", r"(c) Scope multiplier $\kappa$", 0.25),
    ("criticality_weights", r"(d) Centrality weight $w_c$", 0.5),
    ("propagation_weights", r"(e) Propagation weight $\delta$", 0.5),
    ("joint_random", "(f) Joint perturbation draws", None),
)
KENDALL_LIMITS = (0.36, 1.04)
KENDALL_TICKS = (0.4, 0.6, 0.8, 1.0)
LOSS_AURC_LIMITS = (0.08, 0.46)
LOSS_AURC_TICKS = (0.10, 0.20, 0.30, 0.40)


def _read(root, filename):
    return json.loads((root / (filename + ".json")).read_text(encoding="utf-8"))


def _save(fig, root, name, title):
    date = datetime(2024, 8, 8, tzinfo=timezone.utc)
    fig.savefig(root / (name + ".pdf"), format="pdf", metadata={
        "Title": title, "Author": "VulRG benchmark", "CreationDate": date, "ModDate": date})
    plt.close(fig)


def _new_figure(height_inches):
    return plt.figure(figsize=(FIGURE_WIDTH_INCHES, height_inches))


def _figure_height_points(fig):
    return fig.get_size_inches()[1] * POINTS_PER_INCH


def _add_axes(fig, left, bottom, width, height):
    """Add axes whose rectangle is in points from the figure's bottom-left corner."""
    figure_height = _figure_height_points(fig)
    return fig.add_axes([left / FIGURE_WIDTH_POINTS, bottom / figure_height,
                         width / FIGURE_WIDTH_POINTS, height / figure_height])


def _style_axes(ax, grid_axis="y"):
    ax.set_axisbelow(True)
    ax.grid(axis=grid_axis, which="both", color=GRID, linewidth=.6)
    ax.spines[["right", "top"]].set_visible(False)


def _panel_title(fig, ax, title, left, size=PANEL_TITLE_SIZE):
    """Bold panel title above ``ax``, starting ``left`` points from the figure edge.

    Titles start at the panel's outer edge rather than the axes edge because several
    are wider than the axes they describe.
    """
    figure_height = _figure_height_points(fig)
    baseline = ax.get_position().y1 * figure_height + PANEL_TITLE_GAP
    fig.text(left / FIGURE_WIDTH_POINTS, baseline / figure_height, title,
             ha="left", va="bottom", fontsize=size, weight="bold")


def _signed(value, decimals):
    """Format with an explicit sign, using the typographic minus matplotlib ticks use."""
    return f"{value:+.{decimals}f}".replace("-", MINUS)


def _format_compact(value, _position):
    return f"{value:g}"


def _format_thousands(value, _position):
    return f"{int(round(value)):,}"


def _format_power_of_ten(value, _position):
    return f"$10^{{{int(round(np.log10(value)))}}}$"


# --- Fig. 1: architecture diagram -------------------------------------------------

def _diagram_panel(fig, left, width, title):
    """Framed panel whose data units are points measured from its bottom-left corner."""
    height = _figure_height_points(fig) - 2 * DIAGRAM_MARGIN
    panel = _add_axes(fig, left, DIAGRAM_MARGIN, width, height)
    panel.set_xlim(0, width)
    panel.set_ylim(0, height)
    panel.axis("off")
    _box(panel, .4, .4, width - .8, height - .8, PANEL_FILL, PANEL_EDGE, linewidth=.7, radius=3.5)
    panel.text(5.5, height - 4.5, title, ha="left", va="top", fontsize=PANEL_TITLE_SIZE,
               weight="bold", color=INK, linespacing=1.12)
    return panel


def _box(ax, left, bottom, width, height, facecolor, edgecolor, linewidth=.75, radius=2.2):
    patch = FancyBboxPatch((left, bottom), width, height,
                           boxstyle=f"round,pad=0,rounding_size={radius}",
                           facecolor=facecolor, edgecolor=edgecolor, linewidth=linewidth)
    ax.add_patch(patch)
    return patch


def _label(ax, x, y, text, size=DIAGRAM_BODY_SIZE, color=INK, weight="normal", ha="left"):
    ax.text(x, y, text, ha=ha, va="center_baseline", fontsize=size, color=color, weight=weight)


def _node(ax, center_x, center_y, width, height, text, facecolor, edgecolor,
          weight="normal", linewidth=.8):
    _box(ax, center_x - width / 2, center_y - height / 2, width, height, facecolor, edgecolor,
         linewidth=linewidth)
    _label(ax, center_x, center_y, text, weight=weight, ha="center")


def _arrow(ax, start, end, color, linewidth=.95, is_dashed=False):
    """Arrow in panel points; the head is always solid so a dashed shaft ends in a clean tip."""
    start_point = np.array(start, dtype=float)
    end_point = np.array(end, dtype=float)
    direction = (end_point - start_point) / np.linalg.norm(end_point - start_point)
    normal = np.array([-direction[1], direction[0]])
    head_base = end_point - ARROW_HEAD_LENGTH * direction
    ax.plot([start_point[0], head_base[0]], [start_point[1], head_base[1]], color=color,
            linewidth=linewidth, linestyle=(0, (2.0, 1.25)) if is_dashed else "-",
            solid_capstyle="butt", dash_capstyle="butt")
    ax.add_patch(Polygon([end_point, head_base + ARROW_HEAD_HALF_WIDTH * normal,
                          head_base - ARROW_HEAD_HALF_WIDTH * normal],
                         closed=True, facecolor=color, edgecolor=color, linewidth=.3))


def _accent_card(ax, left, bottom, width, height, accent, tint):
    """Tinted card with a solid accent stripe down its left edge."""
    background = _box(ax, left, bottom, width, height, tint, "none", linewidth=0, radius=2.0)
    stripe = Rectangle((left, bottom), 2.4, height, facecolor=accent, edgecolor="none")
    ax.add_patch(stripe)
    stripe.set_clip_path(background)


def _draw_communication_graph(panel):
    _label(panel, 5.5, 145.5, r"Communication graph $G_N$", size=DIAGRAM_HEADING_SIZE,
           color=BLUE, weight="bold")

    # Firewalls sit on the zone boundaries they enforce.
    zone_lanes = (("EXT", 5.0, 53.6, SLATE_TINT, SLATE),
                  ("DMZ", 54.4, 132.1, AMBER_TINT, AMBER_TEXT),
                  ("Internal Core", 132.9, 186.0, BLUE_TINT, BLUE))
    for zone, lane_left, lane_right, tint, header_color in zone_lanes:
        panel.add_patch(Rectangle((lane_left, 93.0), lane_right - lane_left, 47.0,
                                  facecolor=tint, edgecolor="none"))
        panel.text((lane_left + lane_right) / 2, 136.0, zone, ha="center", va="center_baseline",
                   fontsize=DIAGRAM_SMALL_SIZE, color=header_color, weight="bold")

    transit_arcs = (((27.5, 113.25), (38.5, 113.25)),
                    ((106.5, 123.5), (117.0, 116.0)),
                    ((106.5, 103.0), (117.0, 110.5)))
    for start, end in transit_arcs:
        _arrow(panel, start, end, TEAL, linewidth=1.05, is_dashed=True)
    exploit_arcs = (((69.5, 116.0), (80.5, 123.5)),
                    ((148.0, 116.0), (158.5, 123.5)))
    for start, end in exploit_arcs:
        _arrow(panel, start, end, BLUE)
    _arrow(panel, (69.5, 110.5), (80.5, 103.0), CRIMSON, linewidth=1.35)
    _arrow(panel, (171.5, 119.0), (171.5, 107.5), BLUE)

    _node(panel, 17.0, 113.25, 20, 11, "EXT", "white", SLATE, weight="bold")
    _node(panel, 54.0, 113.25, 30, 11, "FW_ext", "white", TEAL)
    _node(panel, 93.5, 124.5, 25, 11, "Web", "white", SLATE)
    _node(panel, 93.5, 102.0, 25, 11, "DNS", CRIMSON_TINT, CRIMSON, weight="bold")
    _node(panel, 132.5, 113.25, 30, 11, "FW_int", "white", TEAL)
    _node(panel, 171.5, 124.5, 25, 11, "App*", BLUE_TINT, BLUE, weight="bold")
    _node(panel, 171.5, 102.0, 25, 11, "DB*", BLUE_TINT, BLUE, weight="bold", linewidth=1.0)

    for x, color, label in ((6.5, TEAL, "Forwarding"), (68., BLUE, "Exploit hop"),
                            (130., CRIMSON, "Patched hop")):
        _arrow(panel, (x, 86.), (x + 12., 86.), color, is_dashed=color == TEAL)
        _label(panel, x + 15., 86., label, size=DIAGRAM_SMALL_SIZE)


def _draw_propagation_graph(panel, ranks, cascade):
    _label(panel, 5.5, 75., "Cross-host propagation", size=DIAGRAM_HEADING_SIZE,
           color=VERMILION, weight="bold")
    _node(panel, 29., 60.5, 46., 13., "dns.bind", CRIMSON_TINT, CRIMSON, weight="bold")
    _arrow(panel, (53., 60.5), (117., 60.5), VERMILION)
    _label(panel, 85., 65., f"DR  {cascade['attenuation']:.2f}", color=VERMILION, ha="center")
    _node(panel, 152., 60.5, 66., 13., "app.weblogic", AMBER_TINT, AMBER, weight="bold")

    bind, dos = ranks[CARD_ACTION], ranks[DOS_ACTION]
    db, admin = ranks["db.os:CVE-2023-36028"], ranks["admin.os:CVE-2023-36028"]
    _box(panel, 5.5, 4., 180., 45., "white", PANEL_EDGE, linewidth=.6)
    _label(panel, 10., 43., "Same asset", color=CRIMSON, weight="bold")
    _label(panel, 56., 43., f"#{bind['rank']} BIND FH=1  vs.  #{dos['rank']} dns.os DoS")
    _label(panel, 10., 33.5, f"{dos['cve']} (DoS)     ΔR net = {dos['delta_network']:g}", color=SLATE)
    panel.plot([10., 181.], [26.5, 26.5], color=PANEL_EDGE, linewidth=.6)
    _label(panel, 10., 21., "Same CVE", color=BLUE, weight="bold")
    _label(panel, 56., 21., f"#{db['rank']}  db.os   vs.   #{admin['rank']}  admin.os")
    _label(panel, 10., 11., f"{db['cve']}     ΔR = {db['delta_system']:.4f} vs. {admin['delta_system']:.4f}",
           color=SLATE)


def _draw_channel_bar(panel, card):
    """Keep labels in fixed columns when two channels have very small shares."""
    left = 5.5
    channels = (("Direct", card["direct"], BLUE, BLUE),
                ("Cascade", card["indirect"], AMBER, AMBER_TEXT),
                ("Network", card["network"], TEAL, TEAL))
    for i, (channel, value, color, ink) in enumerate(channels):
        share = value / card["total"]
        width = 174. * share
        panel.add_patch(Rectangle((left, 104.), width, 6.5, facecolor=color, edgecolor="white", linewidth=.5))
        center = 34.5 + i * 58.
        _label(panel, center, 98.5, channel, color=ink, weight="bold", ha="center")
        _label(panel, center, 89.5, f"{value:.4f} ({share:.1%})", size=DIAGRAM_SMALL_SIZE, ha="center")
        left += width


def _draw_explanation_card(panel, card, card_row, ranked_instances, cascade, audit):
    _box(panel, 5.5, 125.0, 174.0, 23.5, CARD_HEADER, "none", linewidth=0, radius=2.4)
    _label(panel, 10.0, 142.2, f"Action: {card['action']}", size=DIAGRAM_HEADING_SIZE,
           color="white", weight="bold")
    _box(panel, 9.5, 127.6, 109.0, 9.6, AMBER, "none", linewidth=0, radius=4.6)
    _label(panel, 64., 132.3, f"Rank #{card_row['rank']} of {ranked_instances} instances",
           color=INK, weight="bold", ha="center")

    _label(panel, 92.5, 118.0,
           f"$R_{{\\mathrm{{sys}}}}(\\emptyset) = {card['system_before']:.4f} \\to "
           f"R_{{\\mathrm{{sys}}}}(\\mathcal{{P}}) = {card['system_after']:.4f}$"
           f"  ($\\Delta R = {card['total']:.4f}$)", size=DIAGRAM_HEADING_SIZE, ha="center")
    _draw_channel_bar(panel, card)

    cut = next(w for w in card["cut_witnesses"] if tuple(w["path"]) == ("EXT", "fw_ext", "dns"))
    _accent_card(panel, 5.5, 51.0, 174.0, 32.5, TEAL, TEAL_TINT)
    _label(panel, 11.5, 77.3, "Network cut on fw_ext" + THIN_ARROW + "dns",
           size=DIAGRAM_HEADING_SIZE, color=TEAL, weight="bold")
    _label(panel, 11.5, 68.2, "Route  " + THIN_ARROW.join(cut["path"]))
    _label(panel, 11.5, 59.1, f"Path probability  {cut['probability_before']:.4f}"
           f"{THIN_ARROW}{cut['same_path_probability_after']:.4f}")

    _accent_card(panel, 5.5, 16.0, 174.0, 32.5, AMBER, AMBER_TINT)
    _label(panel, 11.5, 42.3, f"Cross-Host Cascade Witness ($Q = {cascade['attenuation']:.3f}$)",
           size=DIAGRAM_HEADING_SIZE, color=AMBER_TEXT, weight="bold")
    _label(panel, 11.5, 33.2, "Path " + THIN_ARROW.join(cascade["path"]))
    _label(panel, 11.5, 24.1, f"{_signed(cascade['contribution'], 4)} scaled reduction")

    _box(panel, 5.5, 3.5, 174.0, 10.0, SLATE_TINT, PANEL_EDGE, linewidth=.6, radius=2.0)
    _label(panel, 92.5, 8.4, f"FH = 0:  #{audit['rank_before']} → #{audit['rank_after']}    "
           f"ΔR = {audit['delta_after']:.4f}    ΔR net = 0", color=CRIMSON, weight="bold",
           size=6.35, ha="center")


def _draw_engine_stages(panel):
    stages = (
        ("Route-Skipping Certificate", BLUE, BLUE_TINT, BLUE,
         (r"Inverted $J^{\mathrm{term}}(e), J^{\mathrm{tran}}(e)$ skips",
          r"$\mathcal{A}_H \setminus \mathcal{T}(S)$ with zero error.")),
        ("Edge-Bundle Synergy", TEAL, TEAL_TINT, TEAL,
         ("Pairs tied remote findings", "sustaining a shared incoming cut.")),
        ("Knapsack-Guarded Beam", AMBER, AMBER_TINT, AMBER_TEXT,
         (r"Competes $\Delta R/c$ against cost-", r"bucketed beam ($c(u)\in\mathbb{Z}_+$).")),
    )
    card_left, card_width, card_height, connector_length = 4.5, 123.5, 37.5, 11.5
    card_top = 139.5
    for stage_number, (name, accent, tint, title_color, body_lines) in enumerate(stages, start=1):
        card_bottom = card_top - card_height
        _accent_card(panel, card_left, card_bottom, card_width, card_height, accent, tint)
        panel.add_patch(Circle((card_left + 9.5, card_top - 8.5), 4.8, facecolor=accent,
                               edgecolor="none"))
        _label(panel, card_left + 9.5, card_top - 8.5, str(stage_number),
               size=DIAGRAM_HEADING_SIZE, color="white", weight="bold", ha="center")
        _label(panel, card_left + 17.0, card_top - 8.5, name, size=DIAGRAM_HEADING_SIZE,
               color=title_color, weight="bold")
        line_baseline = card_top - 19.3
        for body_line in body_lines:
            _label(panel, card_left + 7.0, line_baseline, body_line)
            line_baseline -= 8.6
        if stage_number < len(stages):
            connector_x = card_left + card_width / 2
            _arrow(panel, (connector_x, card_bottom - 1.2),
                   (connector_x, card_bottom - connector_length + 1.2), SLATE, linewidth=1.0)
        card_top = card_bottom - connector_length


def _architecture(walks, advisory, root):
    es = walks["ES"]
    ranked_instances = len(es["instance_ranking"])
    ranking_by_id = {row["id"]: row for row in es["instance_ranking"]}
    card = es["explanation_cards"][CARD_ACTION]
    cascade = next(w for w in card["dependency_witnesses"]
                   if tuple(w["path"]) == ("dns.bind", "app.weblogic"))

    fig = _new_figure(ARCHITECTURE_HEIGHT)
    system_view = _diagram_panel(fig, 1.5, 191.0, "(a) Dual-Graph System View (ES Snapshot)")
    _draw_communication_graph(system_view)
    _draw_propagation_graph(system_view, ranking_by_id, cascade)
    explanation_card = _diagram_panel(fig, 194.5, 185.0, "(b) Counterfactual Explanation Card")
    audit = next(r for r in advisory if r["statistic"] == "single_finding" and r["id"] == CARD_ACTION)
    _draw_explanation_card(explanation_card, card, ranking_by_id[CARD_ACTION], ranked_instances, cascade, audit)
    engine = _diagram_panel(fig, 381.5, 132.5, "(c) Exact Incremental &\nGuarded Engine")
    _draw_engine_stages(engine)
    _save(fig, root, "fig_architecture",
          "VulRG dual-graph architecture, explanation card, and incremental optimizer")


# --- Fig. 3: budget curves --------------------------------------------------------

def _curve_handle(policy, style):
    return Line2D([0], [0], color=style.color, linestyle=style.linestyle,
                  linewidth=1.45 if style.is_emphasized else 1.2, marker=style.marker,
                  markersize=3.0, markerfacecolor=style.marker_face,
                  markeredgecolor=style.color, markeredgewidth=.8, label=policy)


def _plot_budget_curves(ax, curves, scenario, endpoint):
    """Draw every policy's trajectory for one panel and return the highest value drawn."""
    peak = 0.0
    for draw_order, (policy, style) in enumerate(POLICY_STYLES.items()):
        curve = sorted(curves.get((scenario, endpoint, policy), ()),
                       key=itemgetter("budget_fraction"))
        if not curve:
            continue
        budgets, means, lower_bounds, upper_bounds = [], [], [], []
        for point in curve:
            budgets.append(point["budget_fraction"])
            means.append(point["mean"])
            lower_bounds.append(point["lower_95"])
            upper_bounds.append(point["upper_95"])
        peak = max(peak, max(means))
        if style.is_emphasized:
            ax.fill_between(budgets, lower_bounds, upper_bounds, color=style.color, alpha=.14,
                            linewidth=0, zorder=1)
            peak = max(peak, max(upper_bounds))
        ax.plot(budgets, means, color=style.color, linestyle=style.linestyle,
                linewidth=1.45 if style.is_emphasized else 1.2, marker=style.marker,
                markersize=2.9 if style.marker == "s" else 2.3,
                markerfacecolor=style.marker_face, markeredgecolor=style.color,
                markeredgewidth=.75, zorder=2 + draw_order, clip_on=False)
    return peak


def _aurc(curve_rows, root):
    scenarios = ("ES", "OpenPLC", "NP-1", "SCADA", "Enterprise-120")
    seeds = next(row["systems"] for row in curve_rows if row["scenario"] == "Enterprise-120")
    column_titles = ("ES", "OpenPLC", "NP-1", "SCADA", f"Enterprise-120 ({seeds} seeds)")
    endpoints = (("critical_compromise", "Compromise rate"), ("business_loss", "Business loss"))

    curves = defaultdict(list)
    for row in curve_rows:
        if row["mode"] == "instance" and row["scale"] == "raw":
            curves[row["scenario"], row["endpoint"], row["policy"]].append(row)

    fig = _new_figure(AURC_HEIGHT)
    # The right margin leaves room for the last column title, which is wider than its panel.
    grid_left, grid_bottom, panel_width, panel_height = 35.0, 25.0, 64.5, 54.0
    column_gap, row_gap = 29.0, 9.0
    for column, (scenario, column_title) in enumerate(zip(scenarios, column_titles, strict=True)):
        for row_index, (endpoint, axis_label) in enumerate(endpoints):
            is_bottom_row = row_index == len(endpoints) - 1
            ax = _add_axes(fig, grid_left + column * (panel_width + column_gap),
                           grid_bottom + (0 if is_bottom_row else panel_height + row_gap),
                           panel_width, panel_height)
            _style_axes(ax)
            peak = _plot_budget_curves(ax, curves, scenario, endpoint)
            ax.set_xlim(-.03, 1.03)
            ax.set_ylim(-.035 * peak, 1.07 * peak)
            ax.set_xticks([0, .25, .5, .75, 1])
            ax.xaxis.set_major_formatter(PercentFormatter(xmax=1, decimals=0, symbol=""))
            ax.tick_params(axis="x", labelbottom=is_bottom_row, pad=2, labelsize=DENSE_TICK_LABEL_SIZE)
            ax.tick_params(axis="y", pad=1.5)
            ax.yaxis.set_major_locator(MaxNLocator(nbins=4))
            if endpoint == "critical_compromise":
                has_fractional_percent = any(abs(tick * 100 - round(tick * 100)) > 1e-9
                                             for tick in ax.get_yticks())
                ax.yaxis.set_major_formatter(
                    PercentFormatter(xmax=1, decimals=1 if has_fractional_percent else 0))
            if not is_bottom_row:
                ax.set_title(column_title, fontsize=PANEL_TITLE_SIZE, weight="bold", pad=4)
            if column == 0:
                ax.set_ylabel(axis_label, labelpad=2)
                ax.yaxis.set_label_coords(-.40, .59 if not is_bottom_row else .44)

    grid_width = len(scenarios) * panel_width + (len(scenarios) - 1) * column_gap
    fig.text((grid_left + grid_width / 2) / FIGURE_WIDTH_POINTS, 2.5 / _figure_height_points(fig),
             "Instance patch budget (%)", ha="center", va="bottom", fontsize=8)
    handles = []
    for policy, style in POLICY_STYLES.items():
        handles.append(_curve_handle(policy, style))
    fig.legend(handles=handles, loc="upper center", bbox_to_anchor=(.5, .988), ncol=len(handles),
               frameon=False, handlelength=2.05, handletextpad=.45, columnspacing=.95,
               borderaxespad=.15)
    _save(fig, root, "fig_aurc_curves", "Critical compromise and interruption across patch budgets")


# --- Fig. 4: NP factorial effects and patch decompositions -------------------------

def _np(factorial, walks, root):
    fig = _new_figure(NP_HEIGHT)
    effects_ax = _add_axes(fig, 62.0, 27.0, 140.0, 84.0)
    patches_ax = _add_axes(fig, 286.0, 27.0, 221.0, 69.0)
    _style_axes(effects_ax, "x")
    _style_axes(patches_ax, "x")

    system_effects = factorial["system_effects"]
    contrasts = (("VPN\u2013DC cut", "vpn_dc_at_baseline", BLUE),
                 ("EXT\u2013FW2 cut", "ext_fw2_at_baseline", SKY),
                 ("Interaction", "interaction", AMBER),
                 ("Joint change", "total", SLATE))
    contrast_labels = []
    largest_drop = 0.0
    for position, (contrast_label, effect_key, color) in enumerate(contrasts):
        effect = system_effects[effect_key]
        contrast_labels.append(contrast_label)
        largest_drop = min(largest_drop, effect)
        effects_ax.barh(position, effect, color=color, height=.6)
        effects_ax.annotate(_signed(effect, 3), xy=(effect, position), xytext=(-3, 0),
                            textcoords="offset points", ha="right", va="center",
                            fontsize=TICK_LABEL_SIZE)
    # The joint change is the sum of the three contrasts above the rule.
    effects_ax.axhline(len(contrasts) - 1.5, color=SILVER, linewidth=.6, linestyle=DOTTED)
    effects_ax.axvline(0, color=SLATE, linewidth=.7)
    effects_ax.set_xlim(1.36 * largest_drop, -.04 * largest_drop)
    effects_ax.set_yticks(range(len(contrast_labels)), contrast_labels)
    effects_ax.tick_params(axis="y", length=0)
    effects_ax.invert_yaxis()
    effects_ax.xaxis.set_major_locator(MaxNLocator(nbins=4))
    effects_ax.set_xlabel(r"Change in system risk (fixed scale $\Phi$)")
    _panel_title(fig, effects_ax, "(a) NP 2\u00d72 topology factorial effects", 3.0)

    # instance_ranking is ordered by rank, so the bars keep that order.
    decomposed_patches = []
    for patch_row in walks["NP-1"]["instance_ranking"]:
        if patch_row["cve"] in NP_DECOMPOSED_CVES:
            decomposed_patches.append(patch_row)
    channels = (("delta_direct", BLUE, "Direct", None),
                ("delta_indirect", AMBER, "Dependency cascade", "/////"),
                ("delta_network", TEAL, "Attack-path cut", None))
    patch_labels = []
    longest_bar = 0.0
    for position, patch_row in enumerate(decomposed_patches):
        patch_labels.append(patch_row["cve"])
        bar_left = 0.0
        for channel_key, color, _channel_label, hatch in channels:
            patches_ax.barh(position, patch_row[channel_key], left=bar_left, color=color,
                            hatch=hatch, edgecolor="white", linewidth=.5, height=.6)
            bar_left += patch_row[channel_key]
        longest_bar = max(longest_bar, bar_left)
        patches_ax.annotate(f"{bar_left:.3f}", xy=(bar_left, position), xytext=(3, 0),
                            textcoords="offset points", ha="left", va="center",
                            fontsize=TICK_LABEL_SIZE, weight="bold")
    patches_ax.set_xlim(0, 1.13 * longest_bar)
    patches_ax.set_yticks(range(len(patch_labels)), patch_labels)
    patches_ax.tick_params(axis="y", length=0)
    patches_ax.invert_yaxis()
    patches_ax.set_xlabel(r"System risk reduction $\Delta R$")
    channel_handles = []
    for _channel_key, color, channel_label, hatch in channels:
        channel_handles.append(Patch(facecolor=color, hatch=hatch, edgecolor="white",
                                     linewidth=.5, label=channel_label))
    patches_ax.legend(handles=channel_handles, loc="lower center", bbox_to_anchor=(.46, .96),
                      ncol=3, fontsize=6.7, columnspacing=1, frameon=False,
                      handlelength=1.5, handleheight=.85, labelspacing=.3, borderaxespad=.1)
    _panel_title(fig, effects_ax, "(b) NP-1 three-channel patch decompositions", 212.0)
    _save(fig, root, "fig_np_explainability", "NP factorial contrasts and patch risk decomposition")


# --- Fig. 5: ablations and prior pairing --------------------------------------------

def _draw_ablation_forest(ax, ablations):
    """Loss-AURC change of each ablation against the full model, largest first."""
    ablation_labels = {
        "Prior-Only": "Prior only",
        "No-Network-Graph": "No network term",
        "Uniform-BizCrit": "Uniform business weights",
        "No-Mitigation": "No mitigation",
        "Legacy-PL-Cascade": "Scope-gated cascade (v1)",
        "Uniform-Centrality": "Uniform centrality",
        "Same-Host-Cascade": "Same-host cascade",
        "No-Dependency-Graph": "No cascade term",
        "True-No-Dependency-Graph": "No dependency graph",
        "Threshold-055": r"Target cutoff $\eta_{\mathrm{crit}} = 0.55$",
    }
    deltas = []
    for row in ablations:
        if (row["scenario"] == "Enterprise-120" and row["endpoint"] == "business_loss"
                and row.get("prior", "VulRG-EL") == "VulRG-EL"
                and row["statistic"] == "delta_vs_full" and row["ablation"] in ablation_labels):
            deltas.append(row)
    deltas.sort(key=itemgetter("mean"), reverse=True)

    row_labels = []
    widest_upper = 0.0
    for position, delta in enumerate(deltas):
        row_labels.append(ablation_labels[delta["ablation"]])
        mean, lower, upper = delta["mean"] * 100, delta["lower_95"] * 100, delta["upper_95"] * 100
        widest_upper = max(widest_upper, upper)
        degrades_loss = lower > 0
        color = VERMILION if degrades_loss else SLATE
        ax.errorbar(mean, position, xerr=[[max(0, mean - lower)], [max(0, upper - mean)]], fmt="o", color=color,
                    markersize=4.2, markeredgecolor="white", markeredgewidth=.5,
                    elinewidth=1.15, capsize=2.2, capthick=1.0)
        if degrades_loss:
            ax.annotate(_signed(mean, 2), xy=(upper, position), xytext=(5, 0),
                        textcoords="offset points", ha="left", va="center",
                        fontsize=TICK_LABEL_SIZE, weight="bold", color=VERMILION)
    ax.axvline(0, color=SLATE, linewidth=.8, linestyle=DASHED)
    ax.set_xlim(min(-.9, min(d["lower_95"] for d in deltas) * 100 - .3), widest_upper + 2.0)
    ax.set_ylim(len(row_labels) - .4, -.6)
    ax.set_yticks(range(len(row_labels)), row_labels)
    ax.tick_params(axis="y", length=0)
    ax.set_xlabel("Loss AURC change vs. full VulRG (pp)")


def _draw_prior_dumbbells(ax, priors):
    """Business-loss AURC of each node prior alone and with VulRG-Seq layered on top."""
    prior_labels = {"VulRG-EL": "VulRG-EL", "Two-tier": "Two-tier", "Pure-EPSS": "EPSS",
                    "Pure-CVSS": "CVSS"}
    aurc_by_prior = defaultdict(dict)
    for row in priors:
        if row["scenario"] == "Enterprise-120" and row["endpoint"] == "business_loss":
            aurc_by_prior[row["prior"]][row["variant"]] = row["mean"]

    for position, prior in enumerate(prior_labels):
        prior_only = aurc_by_prior[prior]["prior"]
        with_graph = aurc_by_prior[prior]["graph"]
        ax.add_patch(FancyArrowPatch((prior_only, position), (with_graph, position),
                                     arrowstyle="-|>", mutation_scale=7, linewidth=1.3,
                                     color=SILVER, shrinkA=3.2, shrinkB=3.4, zorder=2))
        ax.scatter(prior_only, position, s=30, facecolors="white", edgecolors=SLATE,
                   linewidths=1.1, zorder=3)
        ax.scatter(with_graph, position, s=30, color=BLUE, edgecolors="white", linewidths=.5,
                   zorder=4)
        ax.annotate(_signed((with_graph - prior_only) * 100, 2) + " pp",
                    xy=((prior_only + with_graph) / 2, position), xytext=(0, 4.5),
                    textcoords="offset points", ha="center", va="bottom",
                    fontsize=TICK_LABEL_SIZE, weight="bold", color=BLUE)
    ax.set_yticks(range(len(prior_labels)), prior_labels.values())
    ax.tick_params(axis="y", length=0)
    ax.set_ylim(len(prior_labels) - .45, -.75)
    ax.margins(x=.15)
    ax.set_xlabel("Business loss AURC")
    marker_handles = [
        Line2D([0], [0], marker="o", color="none", markerfacecolor="white",
               markeredgecolor=SLATE, markeredgewidth=1.1, markersize=5, label="Prior only"),
        Line2D([0], [0], marker="o", color="none", markerfacecolor=BLUE,
               markeredgecolor="white", markeredgewidth=.5, markersize=5.4, label="+ VulRG-Seq"),
    ]
    ax.legend(handles=marker_handles, loc="center right", bbox_to_anchor=(1.0, .46),
              frameon=False, handletextpad=.2, labelspacing=.4, borderaxespad=0)


def _ablation(ablations, priors, root):
    fig = _new_figure(ABLATION_HEIGHT)
    height = _figure_height_points(fig) - 44
    forest_ax = _add_axes(fig, 106.0, 27.0, 144.0, height)
    dumbbell_ax = _add_axes(fig, 306.0, 27.0, 201.0, height)
    _style_axes(forest_ax, "x")
    _style_axes(dumbbell_ax, "x")
    _draw_ablation_forest(forest_ax, ablations)
    _draw_prior_dumbbells(dumbbell_ax, priors)
    _panel_title(fig, forest_ax, "(a) Dual-graph mechanism ablations (Enterprise-120)", 3.0)
    _panel_title(fig, dumbbell_ax, "(b) Prior-agnostic dual-graph gain (Enterprise-120)", 262.0)
    _save(fig, root, "fig_ablation_priors", "Dual-graph ablation and node priors on Enterprise-120")


# --- Fig. 6: parameter sensitivity ----------------------------------------------------

def _plot_interval_series(ax, x_values, settings, metric, color, marker, ribbon_alpha=.14):
    means, lower_bounds, upper_bounds = [], [], []
    for setting in settings:
        means.append(setting[metric + "_mean"])
        lower_bounds.append(setting[metric + "_lower_95"])
        upper_bounds.append(setting[metric + "_upper_95"])
    ax.fill_between(x_values, lower_bounds, upper_bounds, color=color, alpha=ribbon_alpha, linewidth=0)
    ax.plot(x_values, means, color=color, marker=marker, markersize=3.0, linewidth=1.2,
            markeredgecolor="white", markeredgewidth=.4)


def _sensitivity(sensitivity_rows, root):
    settings_by_parameter = defaultdict(list)
    for row in sensitivity_rows:
        if row["scenario"] == "Enterprise-120":
            settings_by_parameter[row["parameter"]].append(row)

    fig = _new_figure(SENSITIVITY_HEIGHT)
    columns = 3
    grid_left, grid_bottom, panel_width, panel_height = 40.0, 14.5, 137.0, 35.0
    column_gap, row_gap = 10.0, 24.5
    for panel_index, (parameter, title, default_value) in enumerate(SENSITIVITY_PANELS):
        column = panel_index % columns
        is_top_row = panel_index < columns
        is_first_column = column == 0
        is_last_column = column == columns - 1
        # Kendall's tau and loss AURC live on separate axes: on a shared axis their
        # disjoint ranges flatten both curves.
        kendall_ax = _add_axes(fig, grid_left + column * (panel_width + column_gap),
                               grid_bottom + (panel_height + row_gap if is_top_row else 0),
                               panel_width, panel_height)
        loss_ax = kendall_ax.twinx()
        _style_axes(kendall_ax)

        settings = sorted(settings_by_parameter[parameter], key=itemgetter("value"))
        x_values = []
        for setting in settings:
            # Joint draws are stored zero-based and shown as draw 1..N.
            x_values.append(setting["value"] + (1 if parameter == "joint_random" else 0))
        if default_value is not None:
            kendall_ax.axvline(default_value, color=SILVER, linewidth=.8, linestyle=DOTTED,
                               zorder=1)
        _plot_interval_series(kendall_ax, x_values, settings, "kendall", BLUE, "o", .14)
        _plot_interval_series(loss_ax, x_values, settings, "curve_business_loss", VERMILION, "^", .10)

        kendall_ax.set_xticks([1, 5, 10, 15, 20] if parameter == "joint_random" else x_values)
        kendall_ax.xaxis.set_major_formatter(FuncFormatter(_format_compact))
        kendall_ax.margins(x=.06)
        kendall_ax.tick_params(axis="x", pad=2)
        kendall_ax.set_ylim(*KENDALL_LIMITS)
        kendall_ax.set_yticks(KENDALL_TICKS)
        kendall_ax.tick_params(axis="y", colors=BLUE, labelleft=is_first_column,
                               length=2.6 if is_first_column else 0, pad=1.5)
        loss_ax.set_ylim(*LOSS_AURC_LIMITS)
        loss_ax.set_yticks(LOSS_AURC_TICKS)
        loss_ax.tick_params(axis="y", colors=VERMILION, labelright=is_last_column,
                            length=2.6 if is_last_column else 0, pad=1.5)
        loss_ax.spines[["top", "left", "bottom"]].set_visible(False)
        loss_ax.spines["right"].set_visible(is_last_column)
        loss_ax.spines["right"].set_color(VERMILION)
        if is_first_column:
            kendall_ax.spines["left"].set_color(BLUE)
            kendall_ax.set_ylabel(r"Kendall's $\tau$", color=BLUE, labelpad=2)
        if is_last_column:
            loss_ax.set_ylabel("Loss AURC", color=VERMILION, labelpad=3)
        kendall_ax.set_title(title, loc="left", fontsize=PANEL_TITLE_SIZE, weight="bold", pad=3.0)

    handles = [
        Line2D([0], [0], color=BLUE, marker="o", markersize=3.2, linewidth=1.2,
               label="Ranking Kendall $\\tau$ (left axis)"),
        Line2D([0], [0], color=VERMILION, marker="^", markersize=3.2, linewidth=1.2,
               label="Business loss AURC (right axis)"),
        Line2D([0], [0], color=SILVER, linewidth=.9, linestyle=DOTTED, label="Default setting"),
    ]
    fig.legend(handles=handles, loc="upper center", bbox_to_anchor=(.5, .978), ncol=len(handles),
               frameon=False, handlelength=2.3, columnspacing=1.8, borderaxespad=.15)
    _save(fig, root, "fig_sensitivity", "Parameter sensitivity of rankings and simulated risk")


# --- Fig. 7: scalability ------------------------------------------------------------

def _format_seconds(seconds):
    return f"{seconds:.1f} s" if seconds >= 10 else f"{seconds:.2f} s"


def _scaling(measurements, root):
    asset_counts = []
    for measurement in measurements:
        asset_counts.append(measurement["assets"])

    fig = _new_figure(SCALABILITY_HEIGHT)
    time_ax = _add_axes(fig, 40.0, 28.0, 205.0, 83.0)
    speedup_ax = _add_axes(fig, 305.0, 28.0, 203.0, 83.0)
    for ax in (time_ax, speedup_ax):
        ax.set_xscale("log")
        ax.set_yscale("log")
        _style_axes(ax)
        ax.set_xlim(8.2, 2500)
        ax.set_xticks(asset_counts)
        ax.xaxis.set_major_formatter(FuncFormatter(_format_thousands))
        ax.xaxis.set_minor_locator(NullLocator())
        ax.yaxis.set_minor_formatter(NullFormatter())
        ax.tick_params(axis="y", which="minor", length=0)
        ax.set_xlabel("Assets")

    # Each callout sits where its own curve leaves room: above the endpoint for the two
    # upper series, below it for the local update that runs just under the build curve.
    time_series = (("full_seconds", "Full recomputation", VERMILION, "o", "-", (-5, 3), "bottom"),
                   ("incremental_seconds", "Local update", BLUE, "s", "-", (1, -7), "top"),
                   ("build_seconds", "Snapshot build", SLATE, "^", DASHED, (-5, 3.5), "bottom"))
    for seconds_key, label, color, marker, linestyle, callout_offset, callout_anchor in time_series:
        seconds = []
        for measurement in measurements:
            seconds.append(measurement[seconds_key])
        time_ax.plot(asset_counts, seconds, color=color, marker=marker, linestyle=linestyle,
                     markersize=3.8, linewidth=1.3, markeredgecolor="white", markeredgewidth=.5,
                     label=label)
        time_ax.annotate(_format_seconds(seconds[-1]), xy=(asset_counts[-1], seconds[-1]),
                         xytext=callout_offset, textcoords="offset points", ha="right",
                         va=callout_anchor, fontsize=TICK_LABEL_SIZE, weight="bold", color=color)
    time_ax.set_ylim(3e-4, 2e3)
    time_ax.set_yticks([1e-3, 1e-1, 1e1, 1e3])
    time_ax.set_yticks([1e-2, 1e0, 1e2], minor=True)
    time_ax.yaxis.set_major_formatter(FuncFormatter(_format_power_of_ten))
    time_ax.set_ylabel("Wall-clock time (s)", labelpad=2)
    time_ax.legend(loc="upper left", frameon=False, borderaxespad=.1, labelspacing=.3,
                   handlelength=2.3)
    _panel_title(fig, time_ax, "(a) Construction and first-step ranking time (s)", 3.0)

    speedups = []
    for measurement in measurements:
        speedups.append(measurement["speedup"])
    speedup_ax.plot(asset_counts, speedups, color=TEAL, marker="D", markersize=3.6, linewidth=1.4,
                    markeredgecolor="white", markeredgewidth=.5)
    speedup_ax.annotate(f"{speedups[-1]:,.1f}\u00d7", xy=(asset_counts[-1], speedups[-1]),
                        xytext=(-13, 2), textcoords="offset points", ha="right", va="center",
                        fontsize=TICK_LABEL_SIZE, weight="bold", color=TEAL,
                        bbox={"boxstyle": "round,pad=0.3,rounding_size=0.5",
                              "facecolor": TEAL_TINT, "edgecolor": TEAL, "linewidth": .7},
                        arrowprops={"arrowstyle": "-", "color": TEAL, "linewidth": .7,
                                    "shrinkA": 0, "shrinkB": 3})
    speedup_ax.set_ylim(3, 4000)
    speedup_ax.set_yticks([10, 100, 1000])
    speedup_ax.yaxis.set_major_formatter(FuncFormatter(_format_thousands))
    speedup_ax.yaxis.set_minor_locator(NullLocator())
    speedup_ax.set_ylabel("Speedup (\u00d7)", labelpad=2)
    _panel_title(fig, speedup_ax, "(b) Empirical first-step speedup (Full / Local)", 262.0)
    _save(fig, root, "fig_scalability", "Full and incremental ranking time")


# --- Fig. 8: threat regime and inventory noise ----------------------------------------

def _side_legend(ax, handles, title, top):
    """Titled legend in the column to the right of ``ax``, clear of every curve."""
    labels = []
    for handle in handles:
        labels.append(handle.get_label())
    ax.add_artist(Legend(ax, handles, labels, title=title, loc="upper left",
                         bbox_to_anchor=(1.035, top), frameon=False, alignment="left",
                         borderaxespad=0, labelspacing=.32, handlelength=1.75, handletextpad=.5,
                         title_fontproperties={"weight": "bold", "size": TICK_LABEL_SIZE}))


def _series_handle(label, color, marker, linestyle):
    return Line2D([0], [0], color=color, marker=marker, linestyle=linestyle, markersize=3.8,
                  linewidth=1.3, markeredgecolor="white", markeredgewidth=.5, label=label)


def _draw_threat_regime(ax, regime_rows):
    """ES business loss AURC as the internal assumed-breach foothold rate rises."""
    aurc_by_series = defaultdict(dict)
    for row in regime_rows:
        if (row["scenario"] == "ES" and row["statistic"] == "aurc"
                and row["endpoint"] == "business_loss"):
            aurc_by_series[row["policy"], row["network_mix"]][row["pi"]] = row["mean"]

    foothold_rates = (0.0, 0.25, 0.5, 0.75)
    graph_series = (("VulRG-Seq (EPSS)", 0.25, TEAL, "o", "-", r"$\lambda = 0.25$"),
                    ("VulRG-Seq (EPSS)", 0.5, BLUE, "s", "-", r"$\lambda = 0.50$"),
                    ("VulRG-Seq (EPSS)", 1.0, VERMILION, "^", DASHED, r"Attack-only ($\lambda\!=\!1$)"))
    baseline_series = ((TOPOLOGY, None, PURPLE, "D", DASH_DOT, TOPOLOGY),
                       ("EPSS", None, SLATE, "v", DOTTED, "EPSS (prior only)"))
    legend_groups = (("VulRG-Seq (EPSS)", graph_series, 1.03), ("Baselines", baseline_series, .47))
    for group_title, series_group, legend_top in legend_groups:
        handles = []
        for policy, network_mix, color, marker, linestyle, label in series_group:
            aurc_values = []
            for foothold_rate in foothold_rates:
                aurc_values.append(aurc_by_series[policy, network_mix][foothold_rate])
            ax.plot(foothold_rates, aurc_values, color=color, marker=marker, linestyle=linestyle,
                    markersize=3.8, linewidth=1.3, markeredgecolor="white", markeredgewidth=.5)
            handles.append(_series_handle(label, color, marker, linestyle))
        _side_legend(ax, handles, group_title, legend_top)
    ax.set_xticks(foothold_rates)
    ax.set_xlim(-.05, .80)
    ax.xaxis.set_major_formatter(PercentFormatter(1, decimals=0))
    ax.yaxis.set_major_locator(MaxNLocator(nbins=5))
    ax.set_xlabel(r"Assumed-breach foothold rate $\pi$")
    ax.set_ylabel("Business loss AURC", labelpad=2)


def _draw_noise_robustness(ax, noise_rows):
    """Enterprise-120 business-loss AURC as the observed dual graph is perturbed."""
    aurc_by_series = defaultdict(dict)
    for row in noise_rows:
        if row["statistic"] == "aurc" and row["endpoint"] == "business_loss":
            aurc_by_series[row["noise_kind"], row["policy"]][row["noise_rate"]] = row["mean"]

    noise_rates = (0.0, 0.10, 0.20, 0.30)
    noise_series = (("missing_edges", VERMILION, "^", DASHED, "Missing edges"),
                    ("foothold_flips", CRIMSON, "v", DOTTED, "Foothold flips"),
                    ("combined", PURPLE, "D", "-", "Combined noise"),
                    ("spurious_edges", BLUE, "s", "-", "Spurious edges"),
                    ("mitigation_jitter", TEAL, "o", "-", "Mitigation jitter"))
    noise_handles = []
    for noise_kind, color, marker, linestyle, label in noise_series:
        aurc_values = []
        for noise_rate in noise_rates:
            aurc_values.append(aurc_by_series[noise_kind, "VulRG-Seq (EPSS)"][noise_rate])
        ax.plot(noise_rates, aurc_values, color=color, marker=marker, linestyle=linestyle,
                markersize=3.8, linewidth=1.3, markeredgecolor="white", markeredgewidth=.5,
                zorder=3)
        noise_handles.append(_series_handle(label, color, marker, linestyle))
    _side_legend(ax, noise_handles, "VulRG-Seq (EPSS)", 1.03)

    # Graph-free policies never read the perturbed graph, so each is one flat reference.
    reference_series = (("EPSS", AMBER, DASHED, "EPSS"),
                        ("Two-tier (KEV-first)", SLATE, DOTTED, "Two-tier"))
    reference_handles = []
    for policy, color, linestyle, label in reference_series:
        ax.axhline(aurc_by_series["combined", policy][0.0], color=color, linestyle=linestyle,
                   linewidth=1.15, zorder=2)
        reference_handles.append(Line2D([0], [0], color=color, linestyle=linestyle,
                                        linewidth=1.15, label=label))
    _side_legend(ax, reference_handles, "Graph-free", .235)
    ax.set_xticks(noise_rates)
    ax.set_xlim(-.02, .32)
    ax.margins(y=.12)
    ax.xaxis.set_major_formatter(PercentFormatter(1, decimals=0))
    ax.set_xlabel("Input perturbation rate $p$")
    ax.set_ylabel("Business loss AURC", labelpad=2)


def _regime_and_noise(regime_rows, noise_rows, root):
    fig = _new_figure(REGIME_NOISE_HEIGHT)
    regime_ax = _add_axes(fig, 40.0, 28.0, 114.0, 90.0)
    noise_ax = _add_axes(fig, 286.0, 28.0, 112.0, 90.0)
    _style_axes(regime_ax)
    _style_axes(noise_ax)
    _draw_threat_regime(regime_ax, regime_rows)
    _draw_noise_robustness(noise_ax, noise_rows)
    _panel_title(fig, regime_ax, "(a) Assumed-breach alignment (ES)", 3.0)
    _panel_title(fig, noise_ax, "(b) Link and foothold errors (Enterprise-120)", 248.0)
    _save(fig, root, "fig_regime_noise", "Threat-regime alignment and inventory noise robustness")


# Fig. 2: matched architectures, fan-out and package coverage

def _e7_architecture(arch_rows, fanout_rows, contrasts, root, depth_rows=None):
    fig = _new_figure(E7_HEIGHT)
    design = _add_axes(fig, 25, 60, 114, 67)
    horizon = _add_axes(fig, 169, 60, 86, 67)
    budget = _add_axes(fig, 280, 60, 100, 67)
    sweep = _add_axes(fig, 404, 60, 97, 67)
    for ax, title, subtitle, left in (
            (design, "(a) Matched 24-consumer designs", "Loss AURC · Pure-EPSS", 2),
            (horizon, "(b) Horizon step-down", "Loss AURC · uniform weights", 148),
            (budget, "(c) Budget-conditioned gain", "Full − 1-Hop residual (pp)", 256),
            (sweep, "(d) Fan-out & RCE piggybacking", "Full − No-DepGraph AURC (pp)", 382)):
        _style_axes(ax)
        fig.text(left / FIGURE_WIDTH_POINTS, .985, title, fontsize=6.8, weight="bold", va="top")
        fig.text(left / FIGURE_WIDTH_POINTS, .920, subtitle, fontsize=6.8, color=SLATE, va="top")
        ax.tick_params(labelsize=6.8, pad=1.6)

    def estimates(records, scale=1):
        return tuple(np.array([r[k] * scale for r in records]) for k in ("mean", "lower_95", "upper_95"))

    def points(ax, x, records, color, marker, label, style="none"):
        y, low, high = estimates(records)
        ax.errorbar(x, y, yerr=[y - low, high - y], color=color, fmt=marker, ls=style,
                    capsize=1.4, ms=3, lw=.9, label=label)

    def band(ax, x, records, color, marker, label, style):
        y, low, high = estimates(records, 100)
        ax.fill_between(x, low, high, color=color, alpha=.2, linewidth=0)
        ax.plot(x, y, marker=marker, color=color, ls=style, lw=1, ms=3, label=label)

    def legend(ax, center, columns):
        ax.legend(frameon=False, fontsize=6.8, ncol=columns, columnspacing=.65, handlelength=1.25,
                  labelspacing=.29, handletextpad=.4, loc="lower center", borderpad=0, borderaxespad=0,
                  bbox_to_anchor=(center / FIGURE_WIDTH_POINTS, .015), bbox_transform=fig.transFigure)

    rows = {(r["architecture"], r["policy"]): r for r in arch_rows
            if r["mode"] == "instance" and r["endpoint"] == "business_loss" and r["prior"] == "Pure-EPSS"}
    names = ("isolated", "shared_spof", "shared_transitive", "shared_redundant")
    policies = (("Network+BizCrit (No-DepGraph)", "No-DepGraph", SLATE, "s"),
                ("Direct-Consumer (1-Hop)", "Direct-1Hop", VERMILION, "^"),
                ("Multi-Hop (Uniform-Cent)", "3-Hop (Unif)", "#854E99", "v"),
                ("Full-VulRG", "Full-VulRG", BLUE, "o"), ("Oracle-Index", "Oracle-Index", TEAL, "D"))
    positions = np.array([0, 1, 2, 3.24])
    for i, (key, label, color, marker) in enumerate(policies):
        points(design, positions + (i - 2) * .16, [rows[a, key] for a in names], color, marker, label)
    design.set_xticks(positions, ("Isolated", "1-Hop\nSPOF", "1-Broker", "4-Replica\nHA"))
    design.set_yticks(np.arange(.10, .19, .02))
    design.margins(x=.035)
    legend(design, 73, 2)

    priors = (("Pure-EPSS", BLUE, "o", "-"), ("VulRG-EL", VERMILION, "^", DASHED))
    if depth_rows:
        depth = [r for r in depth_rows if r["mode"] == "instance" and r["endpoint"] == "business_loss"]
        areas = {(r["architecture"], r["prior"], r["policy"]): r for r in depth if r["statistic"] == "aurc"}
        uniform = (policies[1][0], "Two-Hop (Uniform-Cent)", policies[2][0])
        budget.axhline(0, color=SLATE, linestyle=DASHED, lw=.85)
        for i, arch in enumerate(("shared_transitive", "shared_two_brokers")):
            label = f"{i + 1}-Broker"
            for j, (prior, color, _, _) in enumerate(priors):
                points(horizon, np.arange(1, 4) + (2*i + j - 1.5) * .065,
                       [areas[arch, prior, p] for p in uniform], color, "os"[i],
                       label + (" · EPSS", " · EL")[j], ("-", DASHED)[i])
            records = sorted((r for r in depth if r["architecture"] == arch and r["prior"] == "Pure-EPSS"
                              and r["statistic"] == "budget_diff_full_minus_1hop"), key=itemgetter("budget_fraction"))
            x = [r["budget_fraction"] * 100 for r in records]
            color = (BLUE, VERMILION)[i]
            band(budget, x, records, color, "os"[i], label, ("-", DASHED)[i])
            index = x.index(20)
            trough = records[index]["mean"] * 100
            budget.annotate(_signed(trough, 1), (20, trough), xytext=(10, 1 if not i else -2),
                            textcoords="offset points", fontsize=7, weight="bold", color=color)
        horizon.set_xticks([1, 2, 3])
        horizon.set_yticks([.08, .10, .12, .14])
        horizon.set_xlabel("Horizon H (hops)", fontsize=7, labelpad=1)
        budget.set_xticks([0, 20, 40, 60, 80, 100])
        budget.set_xticks([10], minor=True)
        budget.set_xlabel("Patch budget (%)", fontsize=7, labelpad=1)
        budget.set_yticks([-16, -12, -8, -4, 0])
        legend(horizon, 203, 1)
        legend(budget, 326, 1)
        fig.text(326 / FIGURE_WIDTH_POINTS, .16, "Pure-EPSS", fontsize=7, ha="center")
    else:
        for ax in (horizon, budget):
            ax.set_axis_off()
            ax.text(.5, .5, "Depth data unavailable", transform=ax.transAxes, ha="center", fontsize=7)

    pairs = {r["architecture"]: r for r in contrasts if r["mode"] == "bundle" and r["prior"] == "Pure-EPSS"
             and r["statistic"] == "full_minus_no_dep" and r["endpoint"] == "business_loss"}
    for prior, color, marker, style in priors:
        paired = sorted((r for r in fanout_rows if r["mode"] == "instance"
                         and r["endpoint"] == "business_loss" and r["prior"] == prior
                         and r["statistic"] == "full_minus_no_dep"), key=itemgetter("shared_fanout"))
        x = [r["shared_fanout"] for r in paired]
        band(sweep, x, paired, color, marker, prior, style)
    for name, label, marker in (("shared_spof", "Bundle mixed", "D"), ("shared_spof_dos", "Bundle DoS-only", "s")):
        sweep.plot(8, 100 * pairs[name]["mean"], marker=marker, ms=4, mec=INK, mfc="white", ls="none", label=label)
    sweep.set_xticks([0, 2, 4, 8, 11])
    sweep.set_xticks([1], minor=True)
    sweep.set_yticks([-8, -6, -4, -2, 0])
    sweep.set_xlabel("Consumer pods F", fontsize=7, labelpad=1)
    legend(sweep, 450, 1)
    _save(fig, root, "fig_e7_architecture", "Service sharing, dependency depth, budgets and upgrades")


def render_all(results, root):
    root.mkdir(parents=True, exist_ok=True)
    with plt.rc_context({"font.family": "DejaVu Sans", "font.size": 8, "axes.labelsize": 8,
                         "xtick.labelsize": TICK_LABEL_SIZE, "ytick.labelsize": TICK_LABEL_SIZE,
                         "legend.fontsize": TICK_LABEL_SIZE, "pdf.fonttype": 42,
                         "axes.linewidth": .65, "axes.edgecolor": INK,
                         "xtick.major.width": .65, "ytick.major.width": .65,
                         "xtick.minor.width": .5, "ytick.minor.width": .5,
                         "xtick.major.size": 2.6, "ytick.major.size": 2.6,
                         "xtick.color": INK, "ytick.color": INK, "hatch.linewidth": .7,
                         "text.color": INK, "axes.labelcolor": INK}):
        if all((results / f"{name}.json").exists() for name in ("e7_architecture", "e7_fanout")):
            _e7_architecture(_read(results, "e7_architecture"), _read(results, "e7_fanout"),
                             _read(results, "e7_contrasts"), root,
                             _read(results, "e7_depth_budget") if (results / "e7_depth_budget.json").exists() else None)
        walks = _read(results, "walkthrough")
        _architecture(walks, _read(results, "e6_foothold_advisory"), root)
        _aurc(_read(results, "e1_curves"), root)
        _ablation(_read(results, "e3_ablation"), _read(results, "e2_priors"), root)
        _np(_read(results, "np_factorial"), walks, root)
        _sensitivity(_read(results, "e3_sensitivity"), root)
        _scaling(_read(results, "e5_scalability"), root)
        if (results / "e1_threat_regime.json").exists() and (results / "e6_noise.json").exists():
            _regime_and_noise(_read(results, "e1_threat_regime"), _read(results, "e6_noise"), root)


if __name__ == "__main__":
    project = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=project / "results")
    parser.add_argument("--output", type=Path, default=project / "results/figures")
    options = parser.parse_args()
    render_all(options.results, options.output)
