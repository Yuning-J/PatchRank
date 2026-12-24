"""Seeded, segmented enterprise/industrial fixtures with shared software CVEs."""
import argparse
import json
from pathlib import Path
import random

STAMP = "2024-08-08"


def generate(size, seed, kind="enterprise", dense_mesh=False):
    if not 10 <= size <= 2000 or kind not in ("enterprise", "ics"):
        raise ValueError("Choose 10–2,000 assets and enterprise or ics")
    rng = random.Random(seed)
    raw = dict(id=f"{kind}-{size}-{seed}", snapshot_date=STAMP, hosts=[], assets=[],
               components=[], vulnerabilities=[], dependencies=[], network=[], external_entries=[],
               provenance=f"Synthetic {kind}; Python Random seed {seed}; 10-asset subnet template")
    pool = {}
    for family in ("os", "service", "runtime"):
        samples = []
        for index in range(48):
            av = rng.choice(("N", "N", "A", "L")) if family != "os" else rng.choice(("L", "L", "N"))
            epss = rng.betavariate(.55, 3.0)
            exploitability = rng.choice((1.2, 1.8, 2.2, 2.8, 3.9))
            impact = rng.choice((1.4, 2.7, 3.6, 5.2, 5.9, 6.0))
            cvss = min(10., round(exploitability + impact, 1))
            kev = epss > .48 and rng.random() < .6
            samples.append(dict(cve=f"SYN-{family}-{index:02}", av=av, cvss=cvss,
                                exploitability=exploitability, impact=impact, epss=epss,
                                kev=kev, active_exploitation=kev or epss > .73,
                                exploit_exists=kev or rng.random() < .17 + .6 * epss,
                                scope_changed=rng.random() < .26, propagating_malware=rng.random() < .08))
        pool[family] = samples
    # The two shared CVEs have exactly equal target-edge exploit scores under Dated-EL.
    tied = dict(av="N", cvss=9.8, exploitability=3.9, impact=5.9, epss=.68, kev=True,
                active_exploitation=True, exploit_exists=True, scope_changed=True, propagating_malware=False)
    roles = ("public proxy", "VPN gateway", "identity relay", "application", "database",
             "backup", "service workstation", "industrial historian", "HMI", "controller")
    zones = ("DMZ", "DMZ", "Internal", "Internal", "Core", "Core", "Internal",
             "Industrial", "Industrial", "Industrial")
    levels = (3, 3, 4, 5, 6, 3, 2, 5, 4, 4) if kind == "enterprise" else (2, 3, 4, 4, 5, 3, 3, 5, 5, 6)
    width = 10
    for index in range(size):
        asset = f"a{index:04}"
        pod, position = divmod(index, width)
        host = f"h{pod:03}-{(position - 1) // 2:02}" if position in (3, 4) else f"h-{asset}"
        if host not in raw["hosts"]:
            raw["hosts"].append(host)
        raw["assets"].append(dict(id=asset, name=f"{roles[position]} {pod + 1}", host=host,
                                  biz_level=levels[position], zone=zones[position]))
        for family in ("os", "runtime", "service"):
            component = asset + "." + family
            cost = rng.randint(2, 5) + int(position >= 7)
            raw["components"].append(dict(id=component, asset=asset, product=f"Synthetic {family}",
                                               version=f"{1 + (pod % 3)}.0", cost=cost, downtime_hours=cost / 4))
            if family == "runtime":
                continue
            signals = rng.sample(pool[family], 2 if family == "service" and position not in (0, 2) else 1)
            if family == "service" and position == 2:
                signals = [dict(tied, cve="SYN-bottleneck-A"), dict(tied, cve="SYN-bottleneck-B")]
            for signal in signals:
                raw["vulnerabilities"].append(dict(id=component + ":" + signal["cve"], asset=asset,
                                                       component=component, signal_date=STAMP,
                                                       provenance="Synthetic signal draw", **signal))
        for dependent, prerequisite, rule in (("runtime", "os", "ER"), ("service", "runtime", "ER"),
                                               ("service", "os", "SR")):
            raw["dependencies"].append(dict(dependent=asset + "." + dependent,
                                            prerequisite=asset + "." + prerequisite, rules=[rule],
                                            mitigation=round(rng.uniform(.65, .98), 4)))
        if position in (3, 7):
            source = f"a{index - 1:04}.service"
            raw["dependencies"].append(dict(dependent=asset + ".service", prerequisite=source,
                                            rules=["DR"], mitigation=.82))

    def link(source, target, access, mitigation, baseline=.06, forwarding=False):
        raw["network"].append(dict(source=source, target=target, access=access,
                                    mitigation=mitigation, baseline=baseline, forwarding=forwarding))

    for start in range(0, size, width):
        for position in (0, 1):
            if start + position < size:
                target = f"a{start + position:04}"
                raw["external_entries"].append(target)
                link("EXT", target, .91, .92)
        for a, b in ((0, 1), (0, 2), (1, 2), (2, 3), (2, 6), (3, 4),
                     (3, 5), (6, 3), (5, 4), (6, 7), (7, 8), (8, 9), (7, 9)):
            if start + b < size and start + a < size:
                zone_cross = a < 7 <= b
                link(f"a{start + a:04}", f"a{start + b:04}",
                     round(rng.uniform(.75, .96), 4), .38 if zone_cross else .9)
    if dense_mesh:
        # Preserve all standard draws. Prefer forward shortcuts to keep paths
        # local even when hundreds of pods are joined into a ring.
        existing = {(e["source"], e["target"]) for e in raw["network"]}
        pods = range(0, size, width)
        order = (0, 1, 2, 6, 3, 5, 4, 7, 8, 9)
        for pod, start in enumerate(pods):
            def lateral(a, b):
                pair = f"a{a:04}", f"a{b:04}"
                if a >= size or b >= size or pair in existing:
                    return
                link(*pair, round(rng.uniform(.75, .96), 4), .38 if a % width < 7 <= b % width else .9)
                existing.add(pair)

            before = len(existing)
            for offset in range(1, min(4, len(pods))):
                dest = pods[(pod + offset) % len(pods)]
                for a, b in ((1, 2), (2, 3), (6, 3), (3, 4), (2, 6)):
                    lateral(start + a, dest + b)
            shortcuts = [(a, b) for i, a in enumerate(order) for b in order[i + 1:]]
            for a, b in shortcuts + [(b, a) for a, b in reversed(shortcuts)]:
                if len(existing) - before >= 45:
                    break
                lateral(start + a, start + b)
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("size", type=int)
    parser.add_argument("seed", type=int)
    parser.add_argument("--kind", choices=("enterprise", "ics"), default="enterprise")
    parser.add_argument("--dense-mesh", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    payload = json.dumps(generate(args.size, args.seed, args.kind, args.dense_mesh), indent=2) + "\n"
    if args.output:
        args.output.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")


if __name__ == "__main__":
    main()
