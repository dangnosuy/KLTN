"""Main pipeline loop.

build -> C1 (behaviour verify, batched) -> detectors -> fitness -> select ->
crossover/mutate -> repeat, with content-addressed caching and a single
reproduction config under ``config/``.
"""
