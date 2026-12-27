"""Seeded, segmented enterprise/industrial fixtures with shared software CVEs."""
import argparse
import json
from pathlib import Path
import random

STAMP = "2024-08-08"


ARCHITECTURES = ("isolated", "shared_spof", "shared_transitive", "shared_redundant", "shared_spof_dos",
                 "shared_two_brokers")


def _annotate(signal, dos=False):
    av = signal["av"]
    signal["foothold"] = av != "L" and not dos
    if dos or av == "L":
        signal["scope_changed"] = False
    scope = "C" if signal["scope_changed"] else "U"
    privileges = "L" if av == "L" else "N"
    ci = "N" if dos else "H"
    signal["cvss_vector"] = (f"CVSS:3.1/AV:{av}/AC:L/PR:{privileges}/UI:N/S:{scope}"
                             f"/C:{ci}/I:{ci}/A:H")
    return signal


def generate(size, seed, kind="enterprise", dense_mesh=False, architecture="isolated", shared_fanout=8,
             *, allow_large: bool = False):
    if architecture not in ARCHITECTURES or type(shared_fanout) is not int or shared_fanout < 0:
        raise ValueError("Invalid architecture or fan-out")
    limit = 10000 if allow_large else 2000
    if not 10 <= size <= limit or kind not in ("enterprise", "ics"):
        raise ValueError(f"Choose 10 to {limit} assets and enterprise or ics")
    rng = random.Random(seed)
    annotation_rng = random.Random(seed + 900_006)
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
            _annotate(samples[-1], av != "L" and annotation_rng.random() < .2)
        pool[family] = samples
    # The two shared CVEs have exactly equal target-edge exploit scores under Dated-EL.
    tied = dict(av="N", cvss=9.8, exploitability=3.9, impact=5.9, epss=.68, kev=True,
                active_exploitation=True, exploit_exists=True, scope_changed=True, propagating_malware=False)
    _annotate(tied)
    providers = [
        _annotate(dict(tied, cve="SYN-provider-DoS", epss=.82, impact=3.6, cvss=7.5), dos=True),
        _annotate(dict(tied, cve="SYN-provider-service", epss=.36, scope_changed=False,
                       kev=False, active_exploitation=False)),
    ]
    provider_indices = (6, 16)
    if size >= 40:
        provider_indices = (6, 16, 26, 36)
        common = dict(av="N", exploit_exists=True, kev=False, active_exploitation=False,
                      scope_changed=False, propagating_malware=False)
        providers = [
            _annotate(dict(common, cve="SYN-provider-DoS-A", epss=.26, exploitability=3.9,
                           impact=3.6, cvss=7.5), dos=True),
            _annotate(dict(common, cve="SYN-provider-DoS-B", epss=.22, exploitability=2.8,
                           impact=3.6, cvss=7.5), dos=True),
            _annotate(dict(common, cve="SYN-provider-RCE", epss=.18, exploitability=2.2,
                           impact=5.9, cvss=8.1)),
        ]
        if architecture == "shared_spof_dos":
            providers[-1] = _annotate(dict(common, cve="SYN-provider-DoS-C", epss=.18,
                                           exploitability=2.2, impact=3.6, cvss=7.5), dos=True)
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
            # Override only after sampling so the inventory RNG stays aligned.
            if family == "service" and index in provider_indices:
                signals = providers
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

    def link(source, target, access, mitigation, baseline=.06, forwarding=False, service_only=False):
        row = dict(source=source, target=target, access=access, mitigation=mitigation,
                   baseline=baseline, forwarding=forwarding)
        if service_only:
            row["exposed_components"] = [target + ".service"]
        raw["network"].append(row)

    for start in range(0, size, width):
        for position in (0, 1):
            if start + position < size:
                target = f"a{start + position:04}"
                raw["external_entries"].append(target)
                link("EXT", target, .91, .92, forwarding=position == 0)
        for a, b in ((0, 1), (0, 2), (1, 2), (2, 3), (2, 6), (3, 4),
                     (3, 5), (6, 3), (5, 4), (6, 7), (7, 8), (8, 9), (7, 9)):
            if start + b < size and start + a < size:
                zone_cross = a < 7 <= b
                link(f"a{start + a:04}", f"a{start + b:04}",
                     round(rng.uniform(.75, .96), 4), .38 if zone_cross else .9,
                     service_only=(a, b) == (0, 2))
        if start + 6 < size:
            link(f"a{start:04}", f"a{start + 6:04}", .92, .90, .04, service_only=True)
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
    # Fixed role/replica assignments require no random draws. Keep dependency
    # choices independent of the inventory and communication RNG.
    if architecture != "isolated" and shared_fanout:
        redundant = architecture == "shared_redundant"
        brokers = {"shared_transitive": 1, "shared_two_brokers": 2}.get(architecture, 0)
        num_pods = (size + width - 1) // width
        pool = [f"a{p * width + 6:04}.service" for p in range(4) if p * width + 6 < size]
        if len(pool) < brokers + 1:
            return raw
        reserved = 4 if redundant else brokers + 1
        # Match consumers first. Only larger fan-outs use spare provider pods.
        consumer_order = list(range(4, num_pods)) + list(range(reserved, min(4, num_pods)))
        sources = pool if redundant else [pool[reserved - 1]]
        for i in range(1, brokers + 1):
            raw["dependencies"].append(dict(dependent=pool[i], prerequisite=pool[i - 1],
                                            rules=["ER"], mitigation=.95))
        dep_rng = random.Random(seed + 900_007)
        for pod in consumer_order[:shared_fanout]:
            for pos in dep_rng.sample((3, 4, 7), 3):
                index = pod * width + pos
                if index >= size:
                    continue
                target = f"a{index:04}.service"
                for source in sources:
                    dep = dict(dependent=target, prerequisite=source, rules=["SR", "DR"], mitigation=.90)
                    if redundant:
                        dep["redundancy_group"] = f"rg-{target}"
                    raw["dependencies"].append(dep)
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("size", type=int)
    parser.add_argument("seed", type=int)
    parser.add_argument("--kind", choices=("enterprise", "ics"), default="enterprise")
    parser.add_argument("--dense-mesh", action="store_true")
    parser.add_argument("--architecture", choices=ARCHITECTURES, default="isolated")
    parser.add_argument("--shared-fanout", type=int, default=8)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    payload = json.dumps(generate(args.size, args.seed, args.kind, args.dense_mesh,
                                  args.architecture, args.shared_fanout), indent=2) + "\n"
    if args.output:
        args.output.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")


if __name__ == "__main__":
    main()
