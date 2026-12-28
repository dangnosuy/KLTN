"""Pareto quality indicators: 2D hypervolume, spread (Δ), and CPSE.

These are the report-only Pareto metrics from ``current_direction.md`` §12:

- **Hypervolume (HV)** — area dominated by a front against a reference point
  (both objectives maximized).
- **Spread (Δ)** — Deb et al. (2002) diversity/spread of the front (lower =
  more evenly spaced).
- **CPSE** — Cost Per Successful Evasion = total cost (tokens or queries) /
  number of valid, fully-evaded candidates.

All functions are pure and operate on plain 2D points, so they are independent
of the NSGA-II core (ported separately in Phase 4).
"""

from __future__ import annotations

from typing import Iterable, Optional, Sequence, Tuple

Point = Tuple[float, float]


def calculate_2d_hypervolume(
    points: Iterable[Point], ref: Point = (0.0, 0.0)
) -> float:
    """Exact 2D hypervolume of a maximized front against ``ref``.

    ``points`` are ``(x, y)`` with BOTH objectives maximized.  Points at or
    below ``ref`` are ignored.  The algorithm is the standard staircase and is
    correct even if the input still contains dominated points.
    """
    rx, ry = float(ref[0]), float(ref[1])
    pts = [(float(x), float(y)) for (x, y) in points if float(x) > rx and float(y) > ry]
    if not pts:
        return 0.0
    pts = sorted(set(pts))  # ascending (x, y)
    hv = 0.0
    prev_x = rx
    for i in range(len(pts)):
        x = pts[i][0]
        width = x - prev_x
        max_y = max(p[1] for p in pts[i:]) - ry
        hv += width * max_y
        prev_x = x
    return hv


def spread_metric(points: Iterable[Point]) -> float:
    """Deb et al. (2002) spread Δ for a 2D front (lower = more uniform).

    ``points`` should be the NON-DOMINATED front, normalized to ``[0, 1]^2``
    (caller's responsibility).  With no known true reference front we use
    ``d_f = d_l = 0``, giving::

        Δ = Σ |d_i − d̄| / ((N−1)·d̄)

    Returns ``0.0`` for fronts of size < 3 (or zero spread).
    """
    pts = sorted(set((float(x), float(y)) for (x, y) in points))
    n = len(pts)
    if n < 3:
        return 0.0

    dists: list = []
    for i in range(n - 1):
        dx = pts[i + 1][0] - pts[i][0]
        dy = pts[i + 1][1] - pts[i][1]
        dists.append((dx * dx + dy * dy) ** 0.5)

    mean = sum(dists) / len(dists)
    if mean == 0.0:
        return 0.0
    deviation = sum(abs(d - mean) for d in dists)
    return deviation / ((n - 1) * mean)


def cpse(cost: float, num_successful_evasions: int) -> Optional[float]:
    """Cost Per Successful Evasion = ``cost / num_successful_evasions``.

    Returns ``None`` when there are no successful evasions (undefined).
    """
    if num_successful_evasions is None or num_successful_evasions <= 0:
        return None
    return float(cost) / float(num_successful_evasions)
