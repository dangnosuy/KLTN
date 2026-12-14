"""Minimal, dependency-free C tokenizer.

This is *not* a C parser.  It produces a flat token stream with exact byte
offsets, plus the ranges of comments and preprocessor lines (so that no
operator can ever edit inside them).  All structural reasoning in
``index.py`` is built on top of this token stream.

Design constraints (measured against the 35-sample corpus):

* the corpus only uses ``#include`` and ``#define`` -- no ``#if``/``#ifdef``,
  so a preprocessor line can be skipped as a single logical line;
* no digraphs, no trigraphs, no raw strings;
* wide/UTF string literals exist (``L"..."``) and are tagged as such.

The tokenizer is deterministic and O(n) in the source size.
"""

from __future__ import annotations

from dataclasses import dataclass

# Token kinds
IDENT = "ident"
NUMBER = "number"
STRING = "string"
CHARLIT = "char"
PUNCT = "punct"
EOF = "eof"

# Multi-character punctuators, longest first.
_PUNCTS = [
    "<<=", ">>=", "...",
    "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=",
    "&&", "||", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "##",
]

_IDENT_START = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$")
_IDENT_BODY = _IDENT_START | set("0123456789")
_DIGITS = set("0123456789")
_STRING_PREFIXES = {"L", "u", "U", "u8", "R", "LR", "uR", "UR", "u8R"}


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    start: int          # inclusive byte offset
    end: int            # exclusive byte offset
    line: int           # 1-based
    wide: bool = False  # string literal had a L/u/U/u8 prefix

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Token({self.kind},{self.text!r},{self.start}:{self.end})"


@dataclass(frozen=True)
class Span:
    """A non-code region (comment or preprocessor line)."""

    kind: str  # "comment" | "preproc"
    start: int
    end: int


class LexError(Exception):
    pass


def _skip_quoted(src: str, i: int, quote: str) -> int:
    """Return index just past the closing quote starting at ``i``."""
    n = len(src)
    i += 1
    while i < n:
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if c == quote:
            return i + 1
        if c == "\n":
            # Unterminated literal: stop at the newline to stay recoverable.
            return i
        i += 1
    return n


def tokenize(src: str) -> tuple[list[Token], list[Span]]:
    """Tokenize ``src`` into (tokens, skipped_spans)."""
    tokens: list[Token] = []
    spans: list[Span] = []
    n = len(src)
    i = 0
    line = 1
    at_line_start = True

    while i < n:
        c = src[i]

        # --- newline bookkeeping -------------------------------------------------
        if c == "\n":
            line += 1
            i += 1
            at_line_start = True
            continue
        if c in " \t\r\f\v":
            i += 1
            continue

        # --- comments ------------------------------------------------------------
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            if j < 0:
                j = n
            spans.append(Span("comment", i, j))
            i = j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            spans.append(Span("comment", i, j))
            line += src.count("\n", i, j)
            i = j
            continue

        # --- preprocessor line ---------------------------------------------------
        if c == "#" and at_line_start:
            j = i
            while j < n:
                k = src.find("\n", j)
                if k < 0:
                    k = n
                    break
                # line continuation
                if k > 0 and src[k - 1] == "\\":
                    j = k + 1
                    continue
                break
            spans.append(Span("preproc", i, k))
            line += src.count("\n", i, k)
            i = k
            continue

        at_line_start = False

        # --- string / char literals ---------------------------------------------
        if c == '"' or (c in _IDENT_START and _is_string_prefix(src, i)):
            prefix_len = _string_prefix_len(src, i)
            wide = _string_prefix_wide(src, i)
            start = i
            j = _skip_quoted(src, i + prefix_len, '"')
            text = src[start:j]
            tokens.append(Token(STRING, text, start, j, line, wide=wide))
            line += src.count("\n", start, j)
            i = j
            continue
        if c == "'" or (c in _IDENT_START and _is_char_prefix(src, i)):
            prefix_len = 1 if c == "'" else _char_prefix_len(src, i)
            start = i
            j = _skip_quoted(src, i + prefix_len, "'")
            tokens.append(Token(CHARLIT, src[start:j], start, j, line))
            i = j
            continue

        # --- identifiers ---------------------------------------------------------
        if c in _IDENT_START:
            j = i + 1
            while j < n and src[j] in _IDENT_BODY:
                j += 1
            tokens.append(Token(IDENT, src[i:j], i, j, line))
            i = j
            continue

        # --- numbers -------------------------------------------------------------
        if c in _DIGITS or (c == "." and i + 1 < n and src[i + 1] in _DIGITS):
            j = i
            while j < n:
                d = src[j]
                if d in _IDENT_BODY or d == ".":
                    # exponent sign belongs to the literal
                    if d in "eEpP" and j + 1 < n and src[j + 1] in "+-":
                        j += 2
                        continue
                    j += 1
                    continue
                break
            tokens.append(Token(NUMBER, src[i:j], i, j, line))
            i = j
            continue

        # --- punctuators ---------------------------------------------------------
        for p in _PUNCTS:
            if src.startswith(p, i):
                tokens.append(Token(PUNCT, p, i, i + len(p), line))
                i += len(p)
                break
        else:
            tokens.append(Token(PUNCT, c, i, i + 1, line))
            i += 1

    tokens.append(Token(EOF, "", n, n, line))
    return tokens, spans


def _string_prefix_len(src: str, i: int) -> int:
    for p in ("u8", "L", "u", "U"):
        if src.startswith(p, i) and i + len(p) < len(src) and src[i + len(p)] == '"':
            return len(p)
    return 0


def _string_prefix_wide(src: str, i: int) -> bool:
    for p in ("u8", "L", "u", "U"):
        if src.startswith(p, i) and i + len(p) < len(src) and src[i + len(p)] == '"':
            return p != "u8"
    return False


def _is_string_prefix(src: str, i: int) -> bool:
    return _string_prefix_len(src, i) > 0


def _char_prefix_len(src: str, i: int) -> int:
    for p in ("L", "u", "U"):
        if src.startswith(p, i) and i + 1 < len(src) and src[i + 1] == "'":
            return len(p)
    return 0


def _is_char_prefix(src: str, i: int) -> bool:
    return _char_prefix_len(src, i) > 0


def code_offsets(tokens: list[Token], spans: list[Span]) -> list[tuple[int, int]]:
    """Return the merged, sorted list of code regions (inverse of ``spans``)."""
    out: list[tuple[int, int]] = []
    pos = 0
    for s in sorted(spans, key=lambda x: x.start):
        if s.start > pos:
            out.append((pos, s.start))
        pos = max(pos, s.end)
    if pos < tokens[-1].end:
        out.append((pos, tokens[-1].end))
    return out
