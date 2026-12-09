"""VergeDocs Airgap — Pure-Python OLE2 Compound File Binary Format (CFBF) Parser.

Implements zero-dependency in-memory parsing of Microsoft Compound File Binary
Format ([MS-CFB] / D0 CF 11 E0 A1 B1 1A E1) containers and OLE Property Sets
([MS-OLEPS] SummaryInformation / DocumentSummaryInformation).

Powers native offline extraction for Microsoft Project (.mpp), Microsoft
Publisher (.pub), Outlook (.msg), and legacy OLE2 compound containers with zero
external system binaries required.

Copyright (c) 2026 VergeDocs — https://vergedocs.com
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

MAXREGSECT = 0xFFFFFFFA
DIFSECT = 0xFFFFFFFC
FATSECT = 0xFFFFFFFD
ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
NOSTREAM = 0xFFFFFFFF

OBJ_EMPTY = 0
OBJ_STORAGE = 1
OBJ_STREAM = 2
OBJ_ROOT = 5

_SUMMARY_PID_MAP: dict[int, str] = {
    2: "title",
    3: "subject",
    4: "author",
    5: "keywords",
    6: "comments",
    7: "template",
    8: "last_author",
    9: "revision",
    12: "created",
    13: "modified",
    18: "application",
}

_DOC_SUMMARY_PID_MAP: dict[int, str] = {
    2: "category",
    14: "manager",
    15: "company",
}

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


class OLE2ParseError(ValueError):
    """Raised when binary input is not a valid OLE2 CFBF container."""


@dataclass(frozen=True)
class OLE2Entry:
    """Single 128-byte directory entry inside an OLE2 compound file."""

    sid: int
    name: str
    path: str
    obj_type: int
    start_sector: int
    size: int
    left_sid: int = NOSTREAM
    right_sid: int = NOSTREAM
    child_sid: int = NOSTREAM

    @property
    def type_label(self) -> str:
        if self.obj_type == OBJ_ROOT:
            return "root"
        if self.obj_type == OBJ_STORAGE:
            return "storage"
        if self.obj_type == OBJ_STREAM:
            return "stream"
        return "empty"


@dataclass
class OLE2Document:
    """Parsed OLE2 CFBF container with directory entries, streams, and properties."""

    major_version: int
    minor_version: int
    sector_size: int
    mini_sector_size: int
    mini_stream_cutoff: int
    entries: list[OLE2Entry] = field(default_factory=list)
    streams: dict[str, bytes] = field(default_factory=dict)
    properties: dict[str, Any] = field(default_factory=dict)

    def stream_names(self) -> list[str]:
        return list(self.streams.keys())

    def get_stream_ci(self, suffix_or_name: str) -> bytes | None:
        target = suffix_or_name.lower()
        for path, payload in self.streams.items():
            pl = path.lower()
            if pl == target or pl.endswith("/" + target):
                return payload
        return None


def is_ole2(data: bytes) -> bool:
    """Return True if data begins with the 8-byte OLE2 CFBF magic signature."""
    return len(data) >= 8 and data[:8] == OLE2_MAGIC


def _read_sector(data: bytes, sector_id: int, sector_size: int) -> bytes:
    offset = (sector_id + 1) * sector_size
    if offset < 0 or offset >= len(data):
        return b""
    return data[offset : offset + sector_size]


def _read_chain(
    start_sector: int,
    fat: list[int],
    read_block: Any,
    max_bytes: int | None = None,
    max_steps: int = 131072,
) -> bytes:
    """Follow a FAT or MiniFAT sector chain safely with cycle and size guards."""
    if start_sector > MAXREGSECT:
        return b""

    chunks: list[bytes] = []
    total = 0
    seen: set[int] = set()
    cur = start_sector
    steps = 0

    while cur <= MAXREGSECT and cur not in seen and steps < max_steps:
        seen.add(cur)
        steps += 1
        block = read_block(cur)
        if not block:
            break
        chunks.append(block)
        total += len(block)
        if max_bytes is not None and total >= max_bytes:
            break
        if cur >= len(fat):
            break
        cur = fat[cur]

    raw = b"".join(chunks)
    if max_bytes is not None and max_bytes >= 0:
        return raw[:max_bytes]
    return raw


def _parse_directory_entry(raw: bytes, sid: int, major_version: int) -> OLE2Entry | None:
    if len(raw) < 128:
        return None
    name_len = struct.unpack_from("<H", raw, 64)[0]
    obj_type = raw[66]
    if obj_type == OBJ_EMPTY:
        return None

    clamped_len = max(0, min(name_len, 64))
    name_bytes = raw[:clamped_len]
    if name_bytes.endswith(b"\x00\x00"):
        name_bytes = name_bytes[:-2]
    try:
        name = name_bytes.decode("utf-16-le", errors="ignore").rstrip("\x00")
    except Exception:
        name = ""

    left_sid, right_sid, child_sid = struct.unpack_from("<III", raw, 68)
    start_sector = struct.unpack_from("<I", raw, 116)[0]
    if major_version >= 4:
        size = struct.unpack_from("<Q", raw, 120)[0]
    else:
        size = struct.unpack_from("<I", raw, 120)[0]

    return OLE2Entry(
        sid=sid,
        name=name,
        path=name,
        obj_type=obj_type,
        start_sector=start_sector,
        size=size,
        left_sid=left_sid,
        right_sid=right_sid,
        child_sid=child_sid,
    )


def _decode_filetime(ticks: int) -> str | None:
    if ticks <= 0:
        return None
    try:
        dt = _FILETIME_EPOCH + timedelta(microseconds=ticks // 10)
        if 1970 <= dt.year <= 2100:
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None
    return None


def parse_property_set(stream_data: bytes, pid_map: dict[int, str]) -> dict[str, Any]:
    """Parse an [MS-OLEPS] property set stream (SummaryInformation / DocumentSummaryInformation)."""
    props: dict[str, Any] = {}
    if len(stream_data) < 48:
        return props

    byte_order, _fmt = struct.unpack_from("<HH", stream_data, 0)
    if byte_order != 0xFFFE:
        return props

    section_count = struct.unpack_from("<I", stream_data, 24)[0]
    if section_count == 0 or section_count > 16:
        return props

    sec_offset = struct.unpack_from("<I", stream_data, 44)[0]
    if sec_offset + 8 > len(stream_data):
        return props

    _sec_size, prop_count = struct.unpack_from("<II", stream_data, sec_offset)
    if prop_count > 256:
        prop_count = 256

    codepage = "cp1252"
    entries: list[tuple[int, int]] = []
    for idx in range(prop_count):
        off = sec_offset + 8 + idx * 8
        if off + 8 > len(stream_data):
            break
        pid, rel_offset = struct.unpack_from("<II", stream_data, off)
        entries.append((pid, sec_offset + rel_offset))

    for pid, val_off in entries:
        if pid == 1 and val_off + 6 <= len(stream_data):
            vtype = struct.unpack_from("<I", stream_data, val_off)[0]
            if vtype in (2, 3, 18, 19):
                cp_num = struct.unpack_from("<H", stream_data, val_off + 4)[0]
                if cp_num == 65001:
                    codepage = "utf-8"
                elif cp_num == 1200:
                    codepage = "utf-16-le"
                elif cp_num == 1252:
                    codepage = "cp1252"

    for pid, val_off in entries:
        prop_name = pid_map.get(pid)
        if not prop_name or val_off + 8 > len(stream_data):
            continue
        vtype = struct.unpack_from("<I", stream_data, val_off)[0]
        if vtype == 30:
            byte_len = struct.unpack_from("<I", stream_data, val_off + 4)[0]
            end = min(len(stream_data), val_off + 8 + byte_len)
            raw_str = stream_data[val_off + 8 : end].split(b"\x00", 1)[0]
            val = raw_str.decode(codepage, errors="replace").strip()
            if val:
                props[prop_name] = val
        elif vtype == 31:
            char_len = struct.unpack_from("<I", stream_data, val_off + 4)[0]
            end = min(len(stream_data), val_off + 8 + char_len * 2)
            raw_str = stream_data[val_off + 8 : end]
            val = raw_str.decode("utf-16-le", errors="replace").split("\x00", 1)[0].strip()
            if val:
                props[prop_name] = val
        elif vtype == 3 and val_off + 8 <= len(stream_data):
            props[prop_name] = struct.unpack_from("<i", stream_data, val_off + 4)[0]
        elif vtype == 19 and val_off + 8 <= len(stream_data):
            props[prop_name] = struct.unpack_from("<I", stream_data, val_off + 4)[0]
        elif vtype == 64 and val_off + 12 <= len(stream_data):
            ticks = struct.unpack_from("<Q", stream_data, val_off + 4)[0]
            iso = _decode_filetime(ticks)
            if iso:
                props[prop_name] = iso

    return props


def parse_ole2(data: bytes) -> OLE2Document:
    """Parse an OLE2 Compound File Binary Format container strictly in memory."""
    if len(data) < 512 or data[:8] != OLE2_MAGIC:
        raise OLE2ParseError("Input does not start with valid OLE2 CFBF signature (D0 CF 11 E0 A1 B1 1A E1).")

    minor_ver, major_ver, byte_order, sector_shift, mini_sector_shift = struct.unpack_from("<HHHHH", data, 24)
    if byte_order != 0xFFFE:
        raise OLE2ParseError(f"Unsupported OLE2 byte order marker: 0x{byte_order:04x}.")
    if not (7 <= sector_shift <= 16):
        raise OLE2ParseError(f"Invalid OLE2 sector shift: {sector_shift}.")
    if not (4 <= mini_sector_shift <= sector_shift):
        raise OLE2ParseError(f"Invalid OLE2 mini-sector shift: {mini_sector_shift}.")

    sector_size = 1 << sector_shift
    mini_sector_size = 1 << mini_sector_shift

    (
        _num_dir_sectors,
        num_fat_sectors,
        first_dir_sector,
        _txn_sig,
        mini_stream_cutoff,
        first_minifat_sector,
        num_minifat_sectors,
        first_difat_sector,
        num_difat_sectors,
    ) = struct.unpack_from("<IIIIIIIII", data, 40)

    difat: list[int] = list(struct.unpack_from("<109I", data, 76))
    cur_difat = first_difat_sector
    seen_difat: set[int] = set()
    entries_per_sector = sector_size // 4
    while (
        cur_difat <= MAXREGSECT
        and cur_difat not in seen_difat
        and len(seen_difat) < max(num_difat_sectors, 1024)
    ):
        seen_difat.add(cur_difat)
        sec = _read_sector(data, cur_difat, sector_size)
        if len(sec) < sector_size:
            break
        vals = struct.unpack_from(f"<{entries_per_sector}I", sec, 0)
        difat.extend(vals[:-1])
        cur_difat = vals[-1]

    fat_sector_ids = [s for s in difat if s <= MAXREGSECT]
    if num_fat_sectors > 0:
        fat_sector_ids = fat_sector_ids[:num_fat_sectors]
    fat: list[int] = []
    for fsid in fat_sector_ids:
        sec = _read_sector(data, fsid, sector_size)
        if not sec:
            continue
        count = len(sec) // 4
        fat.extend(struct.unpack_from(f"<{count}I", sec, 0))

    if not fat:
        raise OLE2ParseError("OLE2 container has an empty File Allocation Table (FAT).")

    dir_bytes = _read_chain(
        first_dir_sector,
        fat,
        lambda sid: _read_sector(data, sid, sector_size),
    )
    if len(dir_bytes) < 128:
        raise OLE2ParseError("OLE2 directory stream is empty or truncated.")

    raw_entries: dict[int, OLE2Entry] = {}
    num_dir_entries = len(dir_bytes) // 128
    for sid in range(num_dir_entries):
        entry = _parse_directory_entry(dir_bytes[sid * 128 : (sid + 1) * 128], sid, major_ver)
        if entry is not None:
            raw_entries[sid] = entry

    if not raw_entries:
        raise OLE2ParseError("OLE2 directory contains no valid entries.")

    resolved_paths: dict[int, str] = {}
    visited_sids: set[int] = set()

    def _walk_tree(sid: int, prefix: str) -> None:
        if sid == NOSTREAM or sid not in raw_entries or sid in visited_sids:
            return
        visited_sids.add(sid)
        entry = raw_entries[sid]
        if entry.left_sid != NOSTREAM:
            _walk_tree(entry.left_sid, prefix)
        full_path = f"{prefix}/{entry.name}" if prefix else entry.name
        resolved_paths[sid] = full_path
        if entry.obj_type == OBJ_STORAGE and entry.child_sid != NOSTREAM:
            _walk_tree(entry.child_sid, full_path)
        if entry.right_sid != NOSTREAM:
            _walk_tree(entry.right_sid, prefix)

    root_entry = raw_entries.get(0)
    if root_entry is not None:
        resolved_paths[0] = root_entry.name or "Root Entry"
        if root_entry.child_sid != NOSTREAM:
            _walk_tree(root_entry.child_sid, "")

    entries: list[OLE2Entry] = []
    for sid in sorted(raw_entries.keys()):
        e = raw_entries[sid]
        full_path = resolved_paths.get(sid, e.name or f"entry_{sid}")
        entries.append(
            OLE2Entry(
                sid=e.sid,
                name=e.name,
                path=full_path,
                obj_type=e.obj_type,
                start_sector=e.start_sector,
                size=e.size,
                left_sid=e.left_sid,
                right_sid=e.right_sid,
                child_sid=e.child_sid,
            )
        )

    mini_fat: list[int] = []
    mini_stream = b""
    if first_minifat_sector <= MAXREGSECT and num_minifat_sectors > 0:
        mf_bytes = _read_chain(
            first_minifat_sector,
            fat,
            lambda sid: _read_sector(data, sid, sector_size),
            max_bytes=num_minifat_sectors * sector_size,
        )
        mf_count = len(mf_bytes) // 4
        mini_fat = list(struct.unpack_from(f"<{mf_count}I", mf_bytes, 0))

    if root_entry is not None and root_entry.start_sector <= MAXREGSECT and root_entry.size > 0:
        mini_stream = _read_chain(
            root_entry.start_sector,
            fat,
            lambda sid: _read_sector(data, sid, sector_size),
            max_bytes=root_entry.size,
        )

    def _read_mini_sector(msid: int) -> bytes:
        off = msid * mini_sector_size
        if off < 0 or off >= len(mini_stream):
            return b""
        return mini_stream[off : off + mini_sector_size]

    streams: dict[str, bytes] = {}
    for entry in entries:
        if entry.obj_type != OBJ_STREAM:
            continue
        if entry.size == 0:
            payload = b""
        elif entry.size < mini_stream_cutoff and mini_stream and mini_fat:
            payload = _read_chain(entry.start_sector, mini_fat, _read_mini_sector, max_bytes=entry.size)
        else:
            payload = _read_chain(
                entry.start_sector,
                fat,
                lambda sid: _read_sector(data, sid, sector_size),
                max_bytes=entry.size,
            )
        streams[entry.path] = payload

    properties: dict[str, Any] = {}
    summary_stream = streams.get("\x05SummaryInformation")
    if summary_stream is None:
        for k, v in streams.items():
            if k.endswith("SummaryInformation") and not k.endswith("DocumentSummaryInformation"):
                summary_stream = v
                break
    if summary_stream:
        properties.update(parse_property_set(summary_stream, _SUMMARY_PID_MAP))

    doc_summary_stream = streams.get("\x05DocumentSummaryInformation")
    if doc_summary_stream is None:
        for k, v in streams.items():
            if k.endswith("DocumentSummaryInformation"):
                doc_summary_stream = v
                break
    if doc_summary_stream:
        properties.update(parse_property_set(doc_summary_stream, _DOC_SUMMARY_PID_MAP))

    return OLE2Document(
        major_version=major_ver,
        minor_version=minor_ver,
        sector_size=sector_size,
        mini_sector_size=mini_sector_size,
        mini_stream_cutoff=mini_stream_cutoff,
        entries=entries,
        streams=streams,
        properties=properties,
    )


_UTF16LE_RUN_RE = re.compile(rb"(?:[\x20-\x7e\x09\x0a\x0d]\x00){4,}")
_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{5,}")

_NOISE_PATTERNS = re.compile(
    r"^(?:"
    r"Root Entry|SummaryInformation|DocumentSummaryInformation|CompObj|"
    r"MSProject|Microsoft\.Project|Props\d+|TBknd\w+|VarData|FixedData|"
    r"QuillSub|CONTENTS|Escher|Objects|Envelope|FDPC|FDPP|"
    r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}|"
    r"[\W_]+|"
    r"(.)\1{4,}"
    r")$"
)


def extract_utf16le_runs(data: bytes, *, min_chars: int = 4, max_runs: int = 2000) -> list[str]:
    """Extract clean, deduplicated UTF-16LE text runs from binary stream bytes."""
    results: list[str] = []
    seen: set[str] = set()
    for match in _UTF16LE_RUN_RE.finditer(data):
        raw = match.group(0)
        text = raw.decode("utf-16-le", errors="ignore")
        for segment in re.split(r"[\r\n\x0b\x0c]+", text):
            cleaned = re.sub(r"[ \t]+", " ", segment).strip()
            if len(cleaned) < min_chars:
                continue
            if not any(ch.isalnum() for ch in cleaned):
                continue
            if _NOISE_PATTERNS.match(cleaned):
                continue
            if cleaned not in seen:
                seen.add(cleaned)
                results.append(cleaned)
                if len(results) >= max_runs:
                    return results
    return results


def extract_ascii_runs(data: bytes, *, min_chars: int = 5, max_runs: int = 2000) -> list[str]:
    """Extract clean, deduplicated printable ASCII runs from binary stream bytes."""
    results: list[str] = []
    seen: set[str] = set()
    for match in _ASCII_RUN_RE.finditer(data):
        cleaned = re.sub(r"[ \t]+", " ", match.group(0).decode("ascii", errors="ignore")).strip()
        if len(cleaned) < min_chars:
            continue
        if not any(ch.isalpha() for ch in cleaned):
            continue
        if _NOISE_PATTERNS.match(cleaned):
            continue
        if cleaned not in seen:
            seen.add(cleaned)
            results.append(cleaned)
            if len(results) >= max_runs:
                return results
    return results
