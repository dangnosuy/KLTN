"""Minimal thrember adapter.

Only re-exports the PE feature extractor used for EMBER inference. The
upstream ``thrember`` package's ``__init__`` also pulls ``model.py``
(needs ``polars``/``tqdm``) and ``download.py`` (needs ``huggingface_hub``),
which are training/downloading concerns the detector layer does not need.
"""

from .features import PEFeatureExtractor

__all__ = ["PEFeatureExtractor"]
