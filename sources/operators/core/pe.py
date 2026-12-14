"""A tiny, dependency-free PE parser.

Only what the operator pool needs for *proxy metrics*: header fields, section
table, import directory and printable strings.  No disassembly, no relocation
handling, no signature parsing.

This deliberately duplicates a small part of ``pefile`` so that the pool can be
measured without installing anything into the thesis virtualenv.
"""

from __future__ import annotations

import hashlib
import math
import struct
import time
from dataclasses import dataclass, field


@dataclass
class Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_pointer: int
    characteristics: int
    entropy: float = 0.0

    @property
    def is_executable(self) -> bool:
        return bool(self.characteristics & 0x20000000)

    @property
    def is_writable(self) -> bool:
        return bool(self.characteristics & 0x80000000)


@dataclass
class PEInfo:
    size: int
    sha256: str
    machine: int
    timestamp: int
    subsystem: int
    dll_characteristics: int
    checksum: int
    size_of_code: int
    size_of_init_data: int
    size_of_uninit_data: int
    image_base: int
    entry_point: int
    stack_reserve: int
    heap_reserve: int
    section_alignment: int
    file_alignment: int
    number_of_sections: int
    number_of_rva_and_sizes: int
    sections: list[Section] = field(default_factory=list)
    imports: dict[str, list[str]] = field(default_factory=dict)
    export_count: int = 0
    strings: list[str] = field(default_factory=list)
    overlay_size: int = 0

    # ------------------------------------------------------------- derived
    @property
    def section_names(self) -> tuple[str, ...]:
        return tuple(s.name for s in self.sections)

    @property
    def import_names(self) -> set[str]:
        out: set[str] = set()
        for names in self.imports.values():
            out.update(names)
        return out

    @property
    def import_dlls(self) -> set[str]:
        return set(self.imports)

    @property
    def total_imports(self) -> int:
        return sum(len(v) for v in self.imports.values())

    @property
    def text_entropy(self) -> float:
        for s in self.sections:
            if s.name == ".text":
                return s.entropy
        return 0.0

    def strings_containing(self, needle: str) -> list[str]:
        return [s for s in self.strings if needle in s]

    def summary(self) -> dict:
        return {
            "size": self.size,
            "sha256": self.sha256,
            "sections": self.number_of_sections,
            "section_names": list(self.section_names),
            "imports": self.total_imports,
            "import_dlls": sorted(self.import_dlls),
            "exports": self.export_count,
            "strings": len(self.strings),
            "subsystem": self.subsystem,
            "dll_characteristics": self.dll_characteristics,
            "stack_reserve": self.stack_reserve,
            "heap_reserve": self.heap_reserve,
            "size_of_code": self.size_of_code,
            "size_of_init_data": self.size_of_init_data,
            "checksum": self.checksum,
            "entry_point": self.entry_point,
            "image_base": self.image_base,
        }


class PEError(Exception):
    pass


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


_PRINTABLE = set(range(0x20, 0x7F))


def extract_strings(data: bytes, min_len: int = 4) -> list[str]:
    out: list[str] = []
    cur: list[int] = []
    for b in data:
        if b in _PRINTABLE:
            cur.append(b)
        else:
            if len(cur) >= min_len:
                out.append(bytes(cur).decode("ascii"))
            cur = []
    if len(cur) >= min_len:
        out.append(bytes(cur).decode("ascii"))
    return out


def _rva_to_offset(rva: int, sections: list[Section]) -> int | None:
    for s in sections:
        if s.virtual_address <= rva < s.virtual_address + max(s.virtual_size, s.raw_size):
            return s.raw_pointer + (rva - s.virtual_address)
    return None


def _cstr(data: bytes, offset: int, limit: int = 256) -> str:
    end = data.find(b"\x00", offset, offset + limit)
    if end < 0:
        end = offset + limit
    return data[offset:end].decode("ascii", "replace")


def parse_pe(data: bytes) -> PEInfo:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PEError("not a PE file (missing MZ)")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise PEError("not a PE file (missing PE signature)")
    coff = e_lfanew + 4
    machine, nsec, timestamp, _, _, opt_size, characteristics = struct.unpack_from("<HHIIIHH", data, coff)
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    pe32plus = magic == 0x20B

    entry_point = struct.unpack_from("<I", data, opt + 16)[0]
    image_base = struct.unpack_from("<Q" if pe32plus else "<I", data, opt + (24 if pe32plus else 28))[0]
    section_alignment, file_alignment = struct.unpack_from("<II", data, opt + 32)
    size_of_code, size_of_init, size_of_uninit = struct.unpack_from("<III", data, opt + 4)
    checksum = struct.unpack_from("<I", data, opt + 64)[0]
    subsystem, dllchar = struct.unpack_from("<HH", data, opt + 68)
    if pe32plus:
        stack_reserve, heap_reserve = struct.unpack_from("<QQ", data, opt + 72)
        nrva_off = opt + 108
    else:
        stack_reserve, heap_reserve = struct.unpack_from("<II", data, opt + 72)
        nrva_off = opt + 92
    nrva = struct.unpack_from("<I", data, nrva_off)[0]
    dirs_off = nrva_off + 4
    import_rva = struct.unpack_from("<I", data, dirs_off + 8)[0] if nrva >= 2 else 0
    export_rva = struct.unpack_from("<I", data, dirs_off + 0)[0] if nrva >= 1 else 0

    sections: list[Section] = []
    sec_off = opt + opt_size
    for i in range(nsec):
        base = sec_off + i * 40
        raw_name = data[base:base + 8].split(b"\x00")[0]
        name = raw_name.decode("ascii", "replace")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, base + 8)
        chars = struct.unpack_from("<I", data, base + 36)[0]
        sec = Section(name, vsize, vaddr, rawsize, rawptr, chars)
        sec.entropy = _entropy(data[rawptr:rawptr + rawsize])
        sections.append(sec)

    imports: dict[str, list[str]] = {}
    if import_rva:
        off = _rva_to_offset(import_rva, sections)
        if off is not None:
            ptr_size = 8 if pe32plus else 4
            fmt = "<Q" if pe32plus else "<I"
            idx = 0
            while True:
                base = off + idx * 20
                if base + 20 > len(data):
                    break
                ilt, _, _, name_rva, iat = struct.unpack_from("<IIIII", data, base)
                if not (ilt or name_rva or iat):
                    break
                dll_off = _rva_to_offset(name_rva, sections)
                dll = _cstr(data, dll_off) if dll_off is not None else f"dll{idx}"
                names: list[str] = []
                thunk_rva = ilt or iat
                toff = _rva_to_offset(thunk_rva, sections)
                if toff is not None:
                    k = 0
                    while toff + (k + 1) * ptr_size <= len(data):
                        val = struct.unpack_from(fmt, data, toff + k * ptr_size)[0]
                        if val == 0:
                            break
                        if not (val & (1 << (ptr_size * 8 - 1))):
                            noff = _rva_to_offset(val, sections)
                            if noff is not None and noff + 2 <= len(data):
                                names.append(_cstr(data, noff + 2))
                        else:
                            names.append(f"#{val & 0xFFFF}")
                        k += 1
                imports[dll] = names
                idx += 1

    export_count = 0
    if export_rva:
        off = _rva_to_offset(export_rva, sections)
        if off is not None and off + 24 <= len(data):
            export_count = struct.unpack_from("<I", data, off + 20)[0]

    overlay = 0
    if sections:
        end = max((s.raw_pointer + s.raw_size) for s in sections)
        overlay = max(0, len(data) - end)

    return PEInfo(
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        machine=machine,
        timestamp=timestamp,
        subsystem=subsystem,
        dll_characteristics=dllchar,
        checksum=checksum,
        size_of_code=size_of_code,
        size_of_init_data=size_of_init,
        size_of_uninit_data=size_of_uninit,
        image_base=image_base,
        entry_point=entry_point,
        stack_reserve=stack_reserve,
        heap_reserve=heap_reserve,
        section_alignment=section_alignment,
        file_alignment=file_alignment,
        number_of_sections=nsec,
        number_of_rva_and_sizes=nrva,
        sections=sections,
        imports=imports,
        export_count=export_count,
        strings=extract_strings(data),
        overlay_size=overlay,
    )


def read_bytes_retry(path, attempts: int = 6) -> bytes:
    """``Path.read_bytes`` with retries.

    The corpus and build trees live on a Windows mount under WSL, where a read
    that races with the filesystem's write-back can fail with ``EFAULT``
    ("Bad address") even though the file is complete.  A short exponential
    back-off turns that transient into a non-event; a genuine I/O error still
    raises after the last attempt.
    """
    last: OSError | None = None
    for i in range(attempts):
        try:
            with open(path, "rb") as fh:
                return fh.read()
        except OSError as exc:
            last = exc
            time.sleep(0.05 * (2 ** i))
    assert last is not None
    raise last


def parse_file(path) -> PEInfo:
    return parse_pe(read_bytes_retry(path))


def byte_histogram(data: bytes) -> list[int]:
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    return counts


def l1_distance(a: list[int], b: list[int]) -> int:
    return sum(abs(x - y) for x, y in zip(a, b))


def normalized_histogram(data: bytes, scale: float = 1000.0) -> list[float]:
    """Byte distribution as per-mille of mass, so sizes are comparable.

    Raw counts make a size change look like a distribution change: stripping a
    228 KB binary "moves" the histogram by 228419.  The normalised L1 lies in
    ``[0, 2 * scale]`` and is independent of length, which is what an entropy /
    histogram feature actually measures.
    """
    if not data:
        return [0.0] * 256
    counts = byte_histogram(data)
    n = float(len(data))
    return [c * scale / n for c in counts]
