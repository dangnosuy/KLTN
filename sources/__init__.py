"""Root workspace package for the thesis pipeline.

All search strategies, detectors and the orchestration loop live under this
directory and are run from ``sources/`` as top-level packages (e.g.
``python3 -m orchestration.run``), mirroring the existing ``operators`` /
``verifier`` convention.  ``sources/__init__.py`` only enables ``import
sources`` from the repo root; the normal entrypoints stay ``cd sources && python3 -m <pkg>``.
"""
