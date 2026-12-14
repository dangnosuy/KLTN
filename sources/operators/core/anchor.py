"""Anchors: stable addresses of editable nodes inside a program.

An anchor is ``(function, kind, ordinal, content_hash, shape)``.  Resolution
tries the components in decreasing order of confidence:

1. ``ordinal`` + ``hash`` agree  -> exact hit;
2. only ``hash`` agrees          -> the node moved because another edit was
   applied earlier (insertion/deletion), still unambiguous;
3. only ``ordinal`` agrees, and ``shape`` still matches
                                 -> the node was rewritten by an earlier edit
   in the same canonical pass, so the ordinal is kept but flagged *weak*;
4. ``ordinal`` agrees but ``shape`` does not
                                 -> **rejected**.  The ordinal slid onto a
   different node (an earlier edit inserted or removed nodes of the same kind),
   so honouring it would silently transform the wrong statement;
5. none of the above             -> resolution fails and the edit is dropped.

Dropping is always safe: the genome is re-applied from ``original.c`` on every
render, so a dropped edit simply means "this transformation did not fit".  The
renderer reports it, and callers are expected to treat a genome with dropped
edits as *incomplete* rather than as a smaller successful genome.

What the mechanism does and does not guarantee
---------------------------------------------
* Guaranteed: a node whose **text is unchanged** is found no matter how far it
  moved (case 2).  Over 41,456 measured resolutions after one edit, 96.0% are
  resolved this way.
* Not guaranteed: a node whose text *and* ordinal both moved.  Case 4 is the
  best-effort guard against that; it is a shape test, not an identity proof.
  A genome that needs this guarantee for every edit should have its edits
  applied one at a time, or be rendered with ``strict=True`` (see
  :mod:`operators.core.edit`).
"""

from __future__ import annotations

from dataclasses import dataclass

from .index import Index, Node, node_shape


@dataclass(frozen=True)
class Anchor:
    func: str | None
    kind: str
    ordinal: int
    hash: str
    #: Structural signature (see :func:`operators.core.index.node_shape`).
    #: Empty for anchors written before this field existed; an empty shape
    #: disables case 4 so old genomes keep resolving.
    shape: str = ""

    @property
    def key(self) -> str:
        return f"{self.func or '-'}|{self.kind}|{self.ordinal:04d}|{self.hash}"

    def to_dict(self) -> dict:
        return {"func": self.func, "kind": self.kind, "ordinal": self.ordinal,
                "hash": self.hash, "shape": self.shape}

    @classmethod
    def from_dict(cls, d: dict) -> "Anchor":
        return cls(d["func"], d["kind"], int(d["ordinal"]), d["hash"],
                   d.get("shape", ""))


def anchor_for(node: Node) -> Anchor:
    return Anchor(node.func, node.kind, node.ordinal, node.hash, node_shape(node))


class Resolution:
    __slots__ = ("node", "quality", "reason")

    def __init__(self, node: Node | None, quality: str | None, reason: str = ""):
        self.node = node
        self.quality = quality
        self.reason = reason

    def __bool__(self) -> bool:
        return self.node is not None

    def __repr__(self) -> str:  # pragma: no cover
        return f"Resolution({self.node and self.node.kind}, {self.quality}, {self.reason})"


def resolve(index: Index, anchor: Anchor) -> Resolution:
    by_ordinal = index.node(anchor.kind, anchor.func, anchor.ordinal)
    if by_ordinal is not None and by_ordinal.hash == anchor.hash:
        return Resolution(by_ordinal, "exact")
    by_hash = index.find_by_hash(anchor.kind, anchor.func, anchor.hash)
    if by_hash is not None:
        return Resolution(by_hash, "hash")
    if by_ordinal is not None:
        if anchor.shape and node_shape(by_ordinal) != anchor.shape:
            return Resolution(None, None, "shape")
        return Resolution(by_ordinal, "ordinal")
    return Resolution(None, None, "missing")
