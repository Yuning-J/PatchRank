"""Shared paired bootstrap schedules for Monte Carlo and scenario seed variation."""
import numpy as np

_trapezoid = getattr(np, "trapezoid", None) or getattr(np, "trapz")

FRACTIONS = np.array([0., .1, .2, .4, .6, .8, 1.])
BOOTSTRAP_SEED = 20261223
METRICS = ("critical_compromise", "business_loss")


class TrialBootstrap:
    def __init__(self, trials, draws, seed):
        self.blocks = np.array_split(np.arange(trials), min(100, trials))
        rng = np.random.default_rng(seed)
        self.weights = rng.multinomial(len(self.blocks), np.full(len(self.blocks), 1 / len(self.blocks)),
                                       size=draws) / len(self.blocks)

    def means(self, samples):
        means = np.stack([np.mean(samples[..., block], axis=-1, dtype=float)
                          for block in self.blocks], axis=-1)
        return means @ self.weights.T


def ratio(samples, baseline):
    """A zero baseline has zero absolute loss and an undefined relative reduction."""
    return np.divide(samples, baseline, out=np.full_like(samples, np.nan), where=baseline > 0)


def interval(point, draws):
    valid = np.asarray(draws)[np.isfinite(draws)]
    return dict(mean=float(point) if np.isfinite(point) else None,
                lower_95=float(np.quantile(valid, .025)) if len(valid) else None,
                upper_95=float(np.quantile(valid, .975)) if len(valid) else None,
                valid_draws=int(len(valid)))


def curve_record(trials_by_budget, trial_bootstrap, fractions=FRACTIONS):
    grid = np.asarray(fractions, dtype=float)
    idx20 = 2 if fractions is FRACTIONS else int(np.argmin(np.abs(grid - .2)))
    samples = np.stack(trials_by_budget)  # budget, endpoint, trial
    points = np.mean(samples, axis=-1, dtype=float)
    draws = trial_bootstrap.means(samples)
    normalized = ratio(points, points[0])
    normalized_draws = ratio(draws, draws[0])
    return dict(raw=points, raw_draws=draws, normalized=normalized, normalized_draws=normalized_draws,
                aurc=_trapezoid(normalized, grid, axis=0),
                aurc_draws=_trapezoid(normalized_draws, grid, axis=0),
                reduction20=1 - normalized[idx20], reduction20_draws=1 - normalized_draws[idx20])


def cluster_mean(records, statistic, draws, clusters):
    points = np.stack([record[statistic] for record in records])
    boots = np.stack([record[statistic + "_draws"] for record in records], axis=-1)
    # Each scenario contributes a paired trial resample, combined with seed resampling.
    indices = clusters.reshape((1,) * (boots.ndim - 2) + clusters.shape)
    boot = np.take_along_axis(boots, indices, axis=-1).mean(axis=-1)
    if boot.shape[-1] != draws:
        raise ValueError("Bootstrap draw count mismatch")
    return points.mean(axis=0), boot


def paired_difference(left, right, statistic):
    return {statistic: left[statistic] - right[statistic],
            statistic + "_draws": left[statistic + "_draws"] - right[statistic + "_draws"]}


def cluster_draws(draws, count):
    return np.random.default_rng(BOOTSTRAP_SEED + count).integers(0, count, (draws, count))
