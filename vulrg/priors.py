"""Node priors use only signals available in a scenario's dated snapshot."""
import math

PRIORS = ("VulRG-EL", "Two-tier", "Pure-EPSS", "Pure-CVSS")
DEFAULT_WEIGHTS = (.3, .4, .3)


def likelihood(vuln, prior="VulRG-EL", weights=DEFAULT_WEIGHTS):
    if prior == "Pure-EPSS":
        return vuln.epss or 0.0
    if prior == "Pure-CVSS":
        return vuln.cvss / 10
    if prior == "Two-tier":
        if vuln.kev or vuln.active_exploitation:
            return 1.0
        # Separate the CVSS >= 7 tier from lower severity. EPSS orders within tiers.
        epss = vuln.epss or 0.0
        return (.5 if vuln.cvss >= 7 else 0.0) + .49 * epss
    if prior != "VulRG-EL":
        raise ValueError(f"Unknown prior: {prior}")
    signals = (None if vuln.exploitability is None else min(1, vuln.exploitability / 3.9),
               vuln.epss, vuln.exploit_exists)
    available = [(weight, value) for weight, value in zip(weights, signals, strict=True)
                 if value is not None]
    denominator = math.fsum(weight for weight, _ in available)
    return math.fsum(weight * value for weight, value in available) / denominator if denominator else 0.0
