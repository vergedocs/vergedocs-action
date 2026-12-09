"""VergeDocs Airgap — Deterministic Multi-Format Document Extraction Engine.

Zero-retention, zero-egress, pure-Python stdlib extraction core producing
structured Markdown, tables, and metadata across 20+ legacy and office formats.

Security & Privacy guarantees:
- All native parsers execute strictly in memory (io.BytesIO).
- Zero external binaries, zero network calls, zero pip dependencies.
- Protects against corrupt containers, zip bombs, and archive path traversal.

Copyright (c) 2026 VergeDocs — https://vergedocs.com
"""

from __future__ import annotations

import csv
import email
import email.policy
import hashlib
import html
import io
import json
import re
import struct
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from .ole2_parser import (
    OLE2ParseError,
    extract_ascii_runs,
    extract_utf16le_runs,
    is_ole2,
    parse_ole2,
)
from .redactor import redact_extraction_payload, validate_profile

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class ExtractionError(Exception):
    """Base error for extraction failures."""

    def __init__(self, code: str, message: str, status_code: int = 422, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.details = details or {}


class UnsupportedFormatError(ExtractionError):
    """Raised when an input format is not recognized or unsupported."""

    def __init__(self, format_hint: str) -> None:
        super().__init__(
            code="unsupported_format",
            message=f"Unsupported document format: '{format_hint}'.",
            status_code=415,
            details={"format": format_hint},
        )


# ---------------------------------------------------------------------------
# Shared Utilities
# ---------------------------------------------------------------------------


def _decode_text(data: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _md_escape_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    text = re.sub(r"\s+", " ", text).strip()
    return text.replace("|", "\\|")


def _render_markdown_table(columns: list[str], rows: list[list[Any]], max_rows: int | None = None) -> str:
    if not columns:
        return ""
    header = "| " + " | ".join(_md_escape_cell(c) for c in columns) + " |"
    sep = "| " + " | ".join("---" for _ in columns) + " |"
    lines = [header, sep]
    display_rows = rows if max_rows is None else rows[:max_rows]
    col_count = len(columns)
    for row in display_rows:
        padded = list(row[:col_count]) + [""] * max(0, col_count - len(row))
        lines.append("| " + " | ".join(_md_escape_cell(v) for v in padded) + " |")
    if max_rows is not None and len(rows) > max_rows:
        lines.append(f"\n*({len(rows) - max_rows} additional rows omitted from Markdown preview.)*")
    return "\n".join(lines)


def _strip_html(raw_html: str) -> str:
    cleaned = re.sub(r"(?is)<(script|style).*?>.*?</\1>", "", raw_html)
    cleaned = re.sub(r"(?i)<br\s*/?>", "\n", cleaned)
    cleaned = re.sub(r"(?i)</(p|div|li|tr|h[1-6])>", "\n", cleaned)
    cleaned = re.sub(r"<[^>]+>", "", cleaned)
    cleaned = html.unescape(cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def _is_unsafe_zip_entry(filename: str) -> bool:
    if "\x00" in filename:
        return True
    norm = filename.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        return True
    parts = PurePosixPath(norm).parts
    return ".." in parts


def _open_zip(data: bytes, fmt: str) -> zipfile.ZipFile:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile as exc:
        raise ExtractionError("invalid_archive", f"Invalid {fmt.upper()} container archive.") from exc

    infos = zf.infolist()
    if len(infos) > 2000:
        zf.close()
        raise ExtractionError("zip_too_many_entries", f"{fmt.upper()} archive exceeds maximum entry count.", status_code=422)

    total_uncompressed = 0
    for info in infos:
        if _is_unsafe_zip_entry(info.filename):
            zf.close()
            raise ExtractionError(
                "path_traversal_detected",
                f"{fmt.upper()} archive contains unsafe path traversal entry.",
                status_code=422,
            )
        total_uncompressed += max(0, info.file_size)
        if info.file_size > 0 and info.compress_size == 0:
            zf.close()
            raise ExtractionError("zip_bomb_detected", f"{fmt.upper()} entry has zero compressed size.", status_code=422)
        if info.file_size > 65536 and info.compress_size > 0 and (info.file_size / info.compress_size) > 150.0:
            zf.close()
            raise ExtractionError("zip_bomb_detected", f"{fmt.upper()} entry exceeds safe compression ratio.", status_code=422)
        if total_uncompressed > 100 * 1024 * 1024:
            zf.close()
            raise ExtractionError("zip_bomb_detected", f"{fmt.upper()} archive exceeds maximum uncompressed size.", status_code=413)
    return zf


# ---------------------------------------------------------------------------
# 1. Primavera P6 .xer Extractor
# ---------------------------------------------------------------------------


def extract_xer(data: bytes, **_: Any) -> dict[str, Any]:
    """Parse Primavera P6 .xer (%T/%F/%R) schedules into structured tables & Markdown."""
    text = _decode_text(data)
    lines = text.splitlines()

    header_info: dict[str, Any] = {}
    tables_raw: dict[str, tuple[list[str], list[dict[str, str]]]] = {}
    current_table: str | None = None
    current_fields: list[str] = []

    for raw_line in lines:
        if not raw_line:
            continue
        if raw_line.startswith("ERMHDR"):
            parts = raw_line.split("\t")
            header_info = {
                "version": parts[1] if len(parts) > 1 else "",
                "export_date": parts[2] if len(parts) > 2 else "",
                "currency": parts[7] if len(parts) > 7 else "",
            }
        elif raw_line.startswith("%T\t"):
            current_table = raw_line.split("\t", 1)[1].strip()
            current_fields = []
            tables_raw.setdefault(current_table, ([], []))
        elif raw_line.startswith("%F\t") and current_table:
            current_fields = [f.strip() for f in raw_line.split("\t")[1:]]
            tables_raw[current_table] = (current_fields, tables_raw[current_table][1])
        elif raw_line.startswith("%R\t") and current_table and current_fields:
            vals = raw_line.split("\t")[1:]
            padded = vals + [""] * max(0, len(current_fields) - len(vals))
            row_dict = {current_fields[i]: padded[i] for i in range(len(current_fields))}
            tables_raw[current_table][1].append(row_dict)
        elif raw_line.startswith("%E"):
            break

    if not tables_raw:
        raise ExtractionError("parse_error", "No valid Primavera P6 %T/%F/%R tables found in XER input.")

    projects = tables_raw.get("PROJECT", ([], []))[1]
    wbs_rows = tables_raw.get("PROJWBS", ([], []))[1]
    tasks = tables_raw.get("TASK", ([], []))[1]
    preds = tables_raw.get("TASKPRED", ([], []))[1]

    wbs_by_id = {r.get("wbs_id", ""): r for r in wbs_rows if r.get("wbs_id")}

    def _wbs_path(wbs_id: str) -> str:
        chain: list[str] = []
        seen: set[str] = set()
        curr = wbs_id
        while curr and curr in wbs_by_id and curr not in seen:
            seen.add(curr)
            node = wbs_by_id[curr]
            label = node.get("wbs_short_name") or node.get("wbs_name") or curr
            chain.append(label)
            curr = node.get("parent_wbs_id", "")
        return " / ".join(reversed(chain))

    task_by_id = {t.get("task_id", ""): t for t in tasks if t.get("task_id")}

    structured_tables: list[dict[str, Any]] = []
    md_parts: list[str] = ["# Primavera P6 Schedule (XER)"]

    if header_info:
        meta_line = ", ".join(f"**{k}**: {v}" for k, v in header_info.items() if v)
        if meta_line:
            md_parts.append(meta_line)

    if projects:
        proj_cols = ["proj_id", "proj_short_name", "plan_start_date", "plan_end_date", "last_recalc_date"]
        proj_rows = [[p.get(c, "") for c in proj_cols] for p in projects]
        structured_tables.append({"name": "PROJECT", "columns": proj_cols, "rows": proj_rows})
        md_parts.append("## Projects\n\n" + _render_markdown_table(proj_cols, proj_rows))

    if wbs_rows:
        wbs_cols = ["wbs_id", "wbs_short_name", "wbs_name", "parent_wbs_id", "wbs_path"]
        wbs_table_rows = [
            [
                w.get("wbs_id", ""),
                w.get("wbs_short_name", ""),
                w.get("wbs_name", ""),
                w.get("parent_wbs_id", ""),
                _wbs_path(w.get("wbs_id", "")),
            ]
            for w in wbs_rows
        ]
        structured_tables.append({"name": "PROJWBS", "columns": wbs_cols, "rows": wbs_table_rows})
        md_parts.append("## Work Breakdown Structure (PROJWBS)\n\n" + _render_markdown_table(wbs_cols, wbs_table_rows))

    if tasks:
        task_cols = [
            "task_code",
            "task_name",
            "wbs_path",
            "status_code",
            "target_drtn_hr_cnt",
            "early_start_date",
            "early_end_date",
            "total_float_hr_cnt",
        ]
        task_table_rows = [
            [
                t.get("task_code", t.get("task_id", "")),
                t.get("task_name", ""),
                _wbs_path(t.get("wbs_id", "")),
                t.get("status_code", ""),
                t.get("target_drtn_hr_cnt", ""),
                t.get("early_start_date", t.get("target_start_date", "")),
                t.get("early_end_date", t.get("target_end_date", "")),
                t.get("total_float_hr_cnt", ""),
            ]
            for t in tasks
        ]
        structured_tables.append({"name": "TASK", "columns": task_cols, "rows": task_table_rows})
        md_parts.append("## Activities (TASK)\n\n" + _render_markdown_table(task_cols, task_table_rows))

    if preds:
        pred_cols = ["pred_task_code", "task_code", "pred_type", "lag_hr_cnt"]
        pred_table_rows = [
            [
                task_by_id.get(p.get("pred_task_id", ""), {}).get("task_code", p.get("pred_task_id", "")),
                task_by_id.get(p.get("task_id", ""), {}).get("task_code", p.get("task_id", "")),
                p.get("pred_type", ""),
                p.get("lag_hr_cnt", "0"),
            ]
            for p in preds
        ]
        structured_tables.append({"name": "TASKPRED", "columns": pred_cols, "rows": pred_table_rows})
        md_parts.append("## Predecessor Relationships (TASKPRED)\n\n" + _render_markdown_table(pred_cols, pred_table_rows))

    # Include any extra XER tables (e.g., RSRC, TASKRSRC, etc.) so no PII in auxiliary tables is missed
    handled = {"PROJECT", "PROJWBS", "TASK", "TASKPRED"}
    for tname, (tcols, trows) in tables_raw.items():
        if tname in handled or not tcols or not trows:
            continue
        rows_list = [[r.get(c, "") for c in tcols] for r in trows]
        structured_tables.append({"name": tname, "columns": tcols, "rows": rows_list})
        md_parts.append(f"## Table ({tname})\n\n" + _render_markdown_table(tcols, rows_list))

    return {
        "metadata": {
            "header": header_info,
            "tables_discovered": {name: len(rows) for name, (_, rows) in tables_raw.items()},
            "project_count": len(projects),
            "wbs_count": len(wbs_rows),
            "task_count": len(tasks),
            "predecessor_count": len(preds),
        },
        "tables": structured_tables,
        "markdown": "\n\n".join(md_parts),
    }


# ---------------------------------------------------------------------------
# 2. Microsoft Visio .vsdx Extractor
# ---------------------------------------------------------------------------


def extract_vsdx(data: bytes, **_: Any) -> dict[str, Any]:
    """Parse Microsoft Visio .vsdx OPC XML packages into pages, shapes, connectors, and Markdown."""
    with _open_zip(data, "vsdx") as zf:
        names = set(zf.namelist())

        page_entries: list[tuple[str, str, str]] = []
        rels_map: dict[str, str] = {}
        rels_path = "visio/pages/_rels/pages.xml.rels"
        if rels_path in names:
            rels_root = ET.fromstring(zf.read(rels_path))
            for rel in rels_root:
                if _local_name(rel.tag) == "Relationship":
                    rid = rel.attrib.get("Id", "")
                    target = rel.attrib.get("Target", "").lstrip("/")
                    if not target.startswith("visio/"):
                        target = f"visio/pages/{target}"
                    rels_map[rid] = target

        if "visio/pages/pages.xml" in names:
            pages_root = ET.fromstring(zf.read("visio/pages/pages.xml"))
            for elem in pages_root.iter():
                if _local_name(elem.tag) == "Page":
                    pid = elem.attrib.get("ID", "")
                    pname = elem.attrib.get("Name", "") or elem.attrib.get("NameU", "") or f"Page-{pid}"
                    target = ""
                    for child in elem:
                        if _local_name(child.tag) == "Rel":
                            for k, v in child.attrib.items():
                                if k.endswith("id") and v in rels_map:
                                    target = rels_map[v]
                    if target and target in names:
                        page_entries.append((pid, pname, target))

        if not page_entries:
            page_files = sorted(
                (n for n in names if re.match(r"^visio/pages/page\d+\.xml$", n, re.I)),
                key=lambda s: int(re.search(r"(\d+)", Path(s).stem).group(1)),  # type: ignore[union-attr]
            )
            for idx, pf in enumerate(page_files, start=1):
                page_entries.append((str(idx), f"Page-{idx}", pf))

        if not page_entries:
            raise ExtractionError("parse_error", "No Visio pages (visio/pages/page*.xml) found in VSDX archive.")

        page_rows: list[list[str]] = []
        shape_rows: list[list[str]] = []
        connector_rows: list[list[str]] = []
        md_parts: list[str] = ["# Visio Diagram (VSDX)"]

        for pid, pname, target in page_entries:
            page_root = ET.fromstring(zf.read(target))
            shapes_by_id: dict[str, dict[str, Any]] = {}

            def _walk_shapes(container: ET.Element, parent_id: str = "") -> None:
                for child in container:
                    if _local_name(child.tag) == "Shapes":
                        _walk_shapes(child, parent_id)
                    elif _local_name(child.tag) == "Shape":
                        sid = child.attrib.get("ID", "")
                        sname = child.attrib.get("NameU") or child.attrib.get("Name") or f"Shape-{sid}"
                        text_chunks: list[str] = []
                        obj_type = ""
                        for sub in child:
                            lname = _local_name(sub.tag)
                            if lname == "Text":
                                txt = "".join(sub.itertext()).strip()
                                if txt:
                                    text_chunks.append(re.sub(r"\s+", " ", txt))
                            elif lname == "Cell":
                                if sub.attrib.get("N", "") == "ObjType":
                                    obj_type = sub.attrib.get("V", "")
                            elif lname == "Shapes":
                                _walk_shapes(sub, sid)
                        label = " ".join(text_chunks).strip()
                        shapes_by_id[sid] = {
                            "id": sid,
                            "name": sname,
                            "label": label,
                            "parent_id": parent_id,
                            "is_connector": obj_type == "2" or "connector" in sname.lower(),
                        }

            _walk_shapes(page_root)

            conn_endpoints: dict[str, dict[str, str]] = {}
            for elem in page_root.iter():
                if _local_name(elem.tag) == "Connect":
                    from_sheet = elem.attrib.get("FromSheet", "")
                    to_sheet = elem.attrib.get("ToSheet", "")
                    from_cell = elem.attrib.get("FromCell", "")
                    if from_sheet and to_sheet:
                        entry = conn_endpoints.setdefault(from_sheet, {})
                        if "Begin" in from_cell:
                            entry["source"] = to_sheet
                        elif "End" in from_cell:
                            entry["target"] = to_sheet
                        elif "source" not in entry:
                            entry["source"] = to_sheet
                        else:
                            entry["target"] = to_sheet

            page_connectors: list[list[str]] = []
            for conn_id, ep in conn_endpoints.items():
                src_id = ep.get("source", "")
                dst_id = ep.get("target", "")
                src_label = (
                    shapes_by_id.get(src_id, {}).get("label")
                    or shapes_by_id.get(src_id, {}).get("name")
                    or src_id
                )
                dst_label = (
                    shapes_by_id.get(dst_id, {}).get("label")
                    or shapes_by_id.get(dst_id, {}).get("name")
                    or dst_id
                )
                edge_label = shapes_by_id.get(conn_id, {}).get("label", "")
                row = [pname, conn_id, src_label, edge_label, dst_label]
                page_connectors.append(row)
                connector_rows.append(row)

            page_shapes: list[list[str]] = []
            for sid, info in shapes_by_id.items():
                row = [pname, sid, info["name"], info["label"], info["parent_id"]]
                page_shapes.append(row)
                shape_rows.append(row)

            page_rows.append([pid, pname, str(len(page_shapes)), str(len(page_connectors))])

            md_parts.append(f"## Page: {pname}")
            if page_shapes:
                md_parts.append(
                    "### Shapes\n\n"
                    + _render_markdown_table(["Page", "Shape ID", "Name", "Text", "Parent ID"], page_shapes)
                )
            if page_connectors:
                edge_lines = [f"- **{r[2]}** --({r[3] or 'connects'})--> **{r[4]}**" for r in page_connectors]
                md_parts.append("### Connections\n\n" + "\n".join(edge_lines))

        tables = [
            {"name": "pages", "columns": ["page_id", "page_name", "shape_count", "connector_count"], "rows": page_rows},
            {"name": "shapes", "columns": ["page_name", "shape_id", "name", "text", "parent_id"], "rows": shape_rows},
            {
                "name": "connectors",
                "columns": ["page_name", "connector_id", "source", "label", "target"],
                "rows": connector_rows,
            },
        ]
        return {
            "metadata": {
                "page_count": len(page_rows),
                "shape_count": len(shape_rows),
                "connector_count": len(connector_rows),
            },
            "tables": tables,
            "markdown": "\n\n".join(md_parts),
        }


# ---------------------------------------------------------------------------
# 3. OpenDocument (.ods, .odt, .odp) Extractors
# ---------------------------------------------------------------------------


def _odf_extract_meta(zf: zipfile.ZipFile) -> dict[str, str]:
    meta: dict[str, str] = {}
    if "meta.xml" not in zf.namelist():
        return meta
    try:
        root = ET.fromstring(zf.read("meta.xml"))
        for elem in root.iter():
            lname = _local_name(elem.tag)
            if lname in {"title", "subject", "creator", "initial-creator", "creation-date", "date"}:
                val = "".join(elem.itertext()).strip()
                if val:
                    meta[lname] = val
    except ET.ParseError:
        pass
    return meta


def _odf_cell_text(cell: ET.Element) -> str:
    paragraphs: list[str] = []
    for child in cell:
        if _local_name(child.tag) in {"p", "h"}:
            txt = "".join(child.itertext()).strip()
            if txt:
                paragraphs.append(txt)
    if paragraphs:
        return " ".join(paragraphs)
    return "".join(cell.itertext()).strip()


def _odf_parse_table(table_elem: ET.Element, max_repeat_cap: int = 256) -> tuple[str, list[list[str]]]:
    table_name = ""
    for k, v in table_elem.attrib.items():
        if _local_name(k) == "name":
            table_name = v
            break

    raw_rows: list[list[str]] = []
    for row_elem in table_elem:
        if _local_name(row_elem.tag) != "table-row":
            continue
        row_repeat = 1
        for k, v in row_elem.attrib.items():
            if _local_name(k) == "number-rows-repeated":
                try:
                    row_repeat = max(1, min(int(v), max_repeat_cap))
                except ValueError:
                    row_repeat = 1

        cells: list[str] = []
        for cell_elem in row_elem:
            lname = _local_name(cell_elem.tag)
            if lname not in {"table-cell", "covered-table-cell"}:
                continue
            col_repeat = 1
            for k, v in cell_elem.attrib.items():
                if _local_name(k) == "number-columns-repeated":
                    try:
                        col_repeat = max(1, min(int(v), max_repeat_cap))
                    except ValueError:
                        col_repeat = 1
            val = "" if lname == "covered-table-cell" else _odf_cell_text(cell_elem)
            if not val and col_repeat > 32:
                continue
            cells.extend([val] * col_repeat)

        while cells and not cells[-1]:
            cells.pop()
        if not cells:
            continue
        for _ in range(row_repeat):
            raw_rows.append(list(cells))

    if not raw_rows:
        return table_name, []

    max_cols = max(len(r) for r in raw_rows)
    normalized = [r + [""] * (max_cols - len(r)) for r in raw_rows]
    return table_name, normalized


def extract_ods(data: bytes, **_: Any) -> dict[str, Any]:
    """Parse OpenDocument Spreadsheet (.ods) content.xml into sheets & Markdown tables."""
    with _open_zip(data, "ods") as zf:
        if "content.xml" not in zf.namelist():
            raise ExtractionError("parse_error", "ODS archive missing content.xml.")
        meta = _odf_extract_meta(zf)
        root = ET.fromstring(zf.read("content.xml"))

    tables: list[dict[str, Any]] = []
    md_parts: list[str] = ["# OpenDocument Spreadsheet (ODS)"]
    sheet_idx = 0

    for elem in root.iter():
        if _local_name(elem.tag) == "table":
            sheet_idx += 1
            tname, rows = _odf_parse_table(elem)
            sheet_name = tname or f"Sheet{sheet_idx}"
            if not rows:
                continue
            columns = rows[0]
            data_rows = rows[1:]
            tables.append({"name": sheet_name, "columns": columns, "rows": data_rows})
            md_parts.append(f"## Sheet: {sheet_name}\n\n" + _render_markdown_table(columns, data_rows))

    return {
        "metadata": {**meta, "sheet_count": len(tables)},
        "tables": tables,
        "markdown": "\n\n".join(md_parts),
    }


def extract_odt(data: bytes, **_: Any) -> dict[str, Any]:
    """Parse OpenDocument Text (.odt) content.xml preserving headings, paragraphs, lists, and tables."""
    with _open_zip(data, "odt") as zf:
        if "content.xml" not in zf.namelist():
            raise ExtractionError("parse_error", "ODT archive missing content.xml.")
        meta = _odf_extract_meta(zf)
        root = ET.fromstring(zf.read("content.xml"))

    office_text = None
    for elem in root.iter():
        if _local_name(elem.tag) == "text":
            office_text = elem
            break
    if office_text is None:
        raise ExtractionError("parse_error", "ODT content.xml missing office:text body.")

    md_blocks: list[str] = []
    tables: list[dict[str, Any]] = []
    tbl_idx = 0

    for child in office_text:
        lname = _local_name(child.tag)
        if lname == "h":
            level = 1
            for k, v in child.attrib.items():
                if _local_name(k) == "outline-level":
                    try:
                        level = max(1, min(6, int(v)))
                    except ValueError:
                        level = 1
            txt = "".join(child.itertext()).strip()
            if txt:
                md_blocks.append(f"{'#' * level} {txt}")
        elif lname == "p":
            txt = "".join(child.itertext()).strip()
            if txt:
                md_blocks.append(txt)
        elif lname == "list":
            items: list[str] = []
            for item in child.iter():
                if _local_name(item.tag) == "list-item":
                    txt = " ".join("".join(p.itertext()).strip() for p in item if _local_name(p.tag) == "p").strip()
                    if txt:
                        items.append(f"- {txt}")
            if items:
                md_blocks.append("\n".join(items))
        elif lname == "table":
            tbl_idx += 1
            tname, rows = _odf_parse_table(child)
            if rows:
                cols = rows[0]
                body = rows[1:]
                tables.append({"name": tname or f"Table{tbl_idx}", "columns": cols, "rows": body})
                md_blocks.append(_render_markdown_table(cols, body))

    return {
        "metadata": {**meta, "table_count": len(tables)},
        "tables": tables,
        "markdown": "\n\n".join(md_blocks),
    }


def extract_odp(data: bytes, **_: Any) -> dict[str, Any]:
    """Parse OpenDocument Presentation (.odp) content.xml slides, frames, speaker notes, and tables."""
    with _open_zip(data, "odp") as zf:
        if "content.xml" not in zf.namelist():
            raise ExtractionError("parse_error", "ODP archive missing content.xml.")
        meta = _odf_extract_meta(zf)
        root = ET.fromstring(zf.read("content.xml"))

    md_parts: list[str] = ["# OpenDocument Presentation (ODP)"]
    tables: list[dict[str, Any]] = []
    slide_count = 0

    for elem in root.iter():
        if _local_name(elem.tag) != "page":
            continue
        slide_count += 1
        slide_name = ""
        for k, v in elem.attrib.items():
            if _local_name(k) == "name":
                slide_name = v
                break
        slide_label = slide_name or f"Slide {slide_count}"
        slide_lines: list[str] = [f"## {slide_label}"]
        notes_lines: list[str] = []

        for child in elem:
            clname = _local_name(child.tag)
            if clname == "notes":
                for p in child.iter():
                    if _local_name(p.tag) == "p":
                        txt = "".join(p.itertext()).strip()
                        if txt:
                            notes_lines.append(txt)
            elif clname == "frame":
                for sub in child.iter():
                    slname = _local_name(sub.tag)
                    if slname == "table":
                        tname, rows = _odf_parse_table(sub)
                        if rows:
                            cols, body = rows[0], rows[1:]
                            tables.append({"name": tname or f"{slide_label}_table", "columns": cols, "rows": body})
                            slide_lines.append(_render_markdown_table(cols, body))
                    elif slname == "p":
                        txt = "".join(sub.itertext()).strip()
                        if txt:
                            slide_lines.append(txt)

        if notes_lines:
            slide_lines.append("> **Speaker Notes:** " + " ".join(notes_lines))
        md_parts.append("\n\n".join(slide_lines))

    return {
        "metadata": {**meta, "slide_count": slide_count, "table_count": len(tables)},
        "tables": tables,
        "markdown": "\n\n".join(md_parts),
    }


# ---------------------------------------------------------------------------
# 4. Rich Text Format (.rtf) Extractor (State-Machine Parser)
# ---------------------------------------------------------------------------

_RTF_SKIP_DESTINATIONS = frozenset(
    {
        "fonttbl",
        "colortbl",
        "stylesheet",
        "info",
        "pict",
        "object",
        "header",
        "footer",
        "headerl",
        "headerr",
        "headerf",
        "footerl",
        "footerr",
        "footerf",
        "listtable",
        "listoverridetable",
        "revtbl",
        "rsidtbl",
        "datastore",
        "themedata",
        "colorschememapping",
        "latentstyles",
        "xmlnstbl",
        "mmathPr",
        "fldinst",
    }
)


def extract_rtf(data: bytes, **_: Any) -> dict[str, Any]:
    """Deterministic RTF state-machine parser preserving headings, paragraphs, and tables."""
    text = _decode_text(data)
    if not text.lstrip().startswith("{\\rtf"):
        raise ExtractionError("parse_error", "Input does not start with a valid {\\rtf header.")

    @dataclass
    class _RtfState:
        uc: int = 1
        skip: bool = False
        bold: bool = False
        fs: int = 24
        heading_level: int = 0

    stack: list[_RtfState] = [_RtfState()]
    out_events: list[tuple[str, Any]] = []

    i = 0
    n = len(text)
    pending_hex = bytearray()

    def _flush_hex() -> None:
        if pending_hex:
            if not stack[-1].skip:
                decoded = pending_hex.decode("cp1252", errors="replace")
                st = stack[-1]
                out_events.append(("text", (decoded, st.fs, st.bold, st.heading_level)))
            pending_hex.clear()

    while i < n:
        ch = text[i]
        st = stack[-1]

        if ch == "{":
            _flush_hex()
            stack.append(
                _RtfState(
                    uc=st.uc,
                    skip=st.skip,
                    bold=st.bold,
                    fs=st.fs,
                    heading_level=st.heading_level,
                )
            )
            i += 1
        elif ch == "}":
            _flush_hex()
            if len(stack) > 1:
                stack.pop()
            i += 1
        elif ch == "\\":
            i += 1
            if i >= n:
                break
            nxt = text[i]
            if nxt in ("\\", "{", "}"):
                _flush_hex()
                if not st.skip:
                    out_events.append(("text", (nxt, st.fs, st.bold, st.heading_level)))
                i += 1
            elif nxt == "*":
                _flush_hex()
                st.skip = True
                i += 1
            elif nxt == "'":
                if i + 2 < n:
                    hex_str = text[i + 1 : i + 3]
                    try:
                        pending_hex.append(int(hex_str, 16))
                    except ValueError:
                        pass
                    i += 3
                else:
                    i += 1
            elif nxt == "~":
                _flush_hex()
                if not st.skip:
                    out_events.append(("text", (" ", st.fs, st.bold, st.heading_level)))
                i += 1
            elif nxt in ("_", "-"):
                _flush_hex()
                if not st.skip:
                    out_events.append(("text", ("-", st.fs, st.bold, st.heading_level)))
                i += 1
            elif nxt in ("\r", "\n"):
                _flush_hex()
                if not st.skip:
                    out_events.append(("par", None))
                i += 1
            elif nxt.isalpha():
                _flush_hex()
                j = i
                while j < n and text[j].isalpha():
                    j += 1
                word = text[i:j]
                k = j
                if k < n and text[k] == "-":
                    k += 1
                while k < n and text[k].isdigit():
                    k += 1
                param_str = text[j:k]
                param = int(param_str) if param_str and param_str != "-" else None
                if k < n and text[k] == " ":
                    k += 1
                i = k

                if word in _RTF_SKIP_DESTINATIONS:
                    st.skip = True
                elif word == "uc" and param is not None:
                    st.uc = max(0, param)
                elif word == "u" and param is not None:
                    if not st.skip:
                        codepoint = param if param >= 0 else param + 65536
                        try:
                            out_events.append(("text", (chr(codepoint), st.fs, st.bold, st.heading_level)))
                        except ValueError:
                            pass
                    skipped = 0
                    while skipped < st.uc and i < n:
                        if text[i] == "\\" and i + 3 < n and text[i + 1] == "'":
                            i += 4
                        elif text[i] in ("{", "}"):
                            break
                        else:
                            i += 1
                        skipped += 1
                elif not st.skip:
                    if word == "b":
                        st.bold = param != 0
                    elif word == "fs" and param is not None:
                        st.fs = param
                    elif word == "s" and param is not None and 1 <= param <= 6:
                        st.heading_level = param
                    elif word in ("pard", "plain"):
                        st.bold = False
                        st.fs = 24
                        st.heading_level = 0
                    elif word in ("par", "line"):
                        out_events.append(("par", None))
                    elif word == "tab":
                        out_events.append(("text", ("\t", st.fs, st.bold, st.heading_level)))
                    elif word == "cell":
                        out_events.append(("cell", None))
                    elif word == "row":
                        out_events.append(("row", None))
                    elif word == "emdash":
                        out_events.append(("text", ("—", st.fs, st.bold, st.heading_level)))
                    elif word == "endash":
                        out_events.append(("text", ("–", st.fs, st.bold, st.heading_level)))
                    elif word in ("lquote", "rquote"):
                        out_events.append(("text", ("'", st.fs, st.bold, st.heading_level)))
                    elif word in ("ldblquote", "rdblquote"):
                        out_events.append(("text", ('"', st.fs, st.bold, st.heading_level)))
            else:
                _flush_hex()
                i += 1
        elif ch in ("\r", "\n"):
            i += 1
        else:
            _flush_hex()
            if not st.skip:
                out_events.append(("text", (ch, st.fs, st.bold, st.heading_level)))
            i += 1

    _flush_hex()

    md_blocks: list[str] = []
    tables: list[dict[str, Any]] = []
    cur_text: list[str] = []
    cur_max_fs = 24
    cur_all_bold = True
    cur_heading = 0

    current_row: list[str] = []
    current_table_rows: list[list[str]] = []

    def _flush_table() -> None:
        nonlocal current_table_rows
        if current_table_rows:
            max_cols = max(len(r) for r in current_table_rows)
            norm = [r + [""] * (max_cols - len(r)) for r in current_table_rows]
            cols = norm[0]
            body = norm[1:]
            tables.append({"name": f"Table{len(tables) + 1}", "columns": cols, "rows": body})
            md_blocks.append(_render_markdown_table(cols, body))
            current_table_rows = []

    def _flush_paragraph() -> None:
        nonlocal cur_text, cur_max_fs, cur_all_bold, cur_heading
        raw = "".join(cur_text).strip()
        if raw:
            _flush_table()
            if cur_heading > 0:
                md_blocks.append(f"{'#' * cur_heading} {raw}")
            elif cur_max_fs >= 36:
                md_blocks.append(f"# {raw}")
            elif cur_max_fs >= 28 or (cur_all_bold and len(raw) <= 80 and not raw.endswith(".")):
                md_blocks.append(f"## {raw}")
            else:
                md_blocks.append(raw)
        cur_text = []
        cur_max_fs = 24
        cur_all_bold = True
        cur_heading = 0

    for ev_type, payload in out_events:
        if ev_type == "text":
            piece, fs, bold, hlevel = payload
            cur_text.append(piece)
            if piece.strip():
                cur_max_fs = max(cur_max_fs, fs)
                if not bold:
                    cur_all_bold = False
                if hlevel > 0:
                    cur_heading = hlevel
        elif ev_type == "cell":
            current_row.append("".join(cur_text).strip())
            cur_text = []
            cur_max_fs = 24
            cur_all_bold = True
            cur_heading = 0
        elif ev_type == "row":
            if cur_text and "".join(cur_text).strip():
                current_row.append("".join(cur_text).strip())
                cur_text = []
            if current_row:
                current_table_rows.append(current_row)
                current_row = []
        elif ev_type == "par":
            _flush_paragraph()

    _flush_paragraph()
    _flush_table()

    return {
        "metadata": {
            "paragraph_count": len(md_blocks),
            "table_count": len(tables),
        },
        "tables": tables,
        "markdown": "\n\n".join(md_blocks),
    }


# ---------------------------------------------------------------------------
# 5. IRS FIRE Fixed-Width 1099 (.fire / .txt) Extractor
# ---------------------------------------------------------------------------

_IRS_RETURN_TYPES: dict[str, str] = {
    "A": "1099-MISC",
    "NE": "1099-NEC",
    "6": "1099-INT",
    "1": "1099-DIV",
    "B": "1099-B",
    "9": "1099-R",
    "MC": "1099-K",
    "3": "1099-G",
    "5": "1099-C",
    "S": "1099-S",
    "7": "1099-PATR",
    "2": "1098",
}


def _mask_tin(tin: str, tin_type: str = "") -> str:
    digits = re.sub(r"\D", "", tin)
    if len(digits) != 9:
        return "***" if digits else ""
    if tin_type == "1":
        return f"**-***{digits[5:]}"
    return f"***-**-{digits[5:]}"


def _format_tin(tin: str, tin_type: str, unmask: bool) -> str:
    digits = re.sub(r"\D", "", tin)
    if not digits:
        return ""
    if not unmask:
        return _mask_tin(digits, tin_type)
    if len(digits) == 9:
        if tin_type == "1":
            return f"{digits[:2]}-{digits[2:]}"
        return f"{digits[:3]}-{digits[3:5]}-{digits[5:]}"
    return digits


def _parse_cents(raw: str) -> Decimal:
    digits = raw.strip()
    if not digits or not digits.isdigit():
        return Decimal("0.00")
    return (Decimal(int(digits)) / Decimal(100)).quantize(Decimal("0.01"))


def _looks_like_irs_fire(data: bytes) -> bool:
    text = _decode_text(data[:4096])
    lines = [ln for ln in text.splitlines() if ln]
    if not lines:
        return False
    first = lines[0]
    return len(first) >= 748 and first[0] in {"T", "A", "B"} and first[1:5].isdigit()


def extract_fire(data: bytes, *, unmask_tin: bool = False, **_: Any) -> dict[str, Any]:
    """Parse IRS Pub. 1220 FIRE 750-byte fixed-width 1099 records (T/A/B/C/K/F)."""
    text = _decode_text(data)
    raw_lines = [ln.rstrip("\r\n") for ln in text.splitlines() if ln.strip()]
    if not raw_lines:
        raise ExtractionError("parse_error", "Empty IRS FIRE input.")

    transmitter: dict[str, Any] = {}
    payers: list[dict[str, Any]] = []
    payees: list[dict[str, Any]] = []
    c_records: list[dict[str, Any]] = []
    k_records: list[dict[str, Any]] = []
    f_record: dict[str, Any] = {}
    length_warnings: list[str] = []

    current_payer: dict[str, Any] | None = None

    for line_no, line in enumerate(raw_lines, start=1):
        rec_type = line[0:1]
        if len(line) not in (748, 750):
            length_warnings.append(f"Line {line_no} ({rec_type}): length {len(line)} (expected 750)")
        rec = line.ljust(750)

        if rec_type == "T":
            transmitter = {
                "payment_year": rec[1:5].strip(),
                "prior_year_indicator": rec[5:6].strip(),
                "transmitter_tin": _format_tin(rec[6:15], "1", unmask_tin),
                "tcc": rec[15:20].strip(),
                "test_indicator": rec[27:28].strip(),
                "transmitter_name": (rec[29:69].strip() + " " + rec[69:109].strip()).strip(),
                "company_name": rec[109:149].strip(),
                "city": rec[229:269].strip(),
                "state": rec[269:271].strip(),
                "zip": rec[271:280].strip(),
                "declared_payee_count": int(rec[295:303].strip() or 0) if rec[295:303].strip().isdigit() else 0,
                "contact_name": rec[303:343].strip(),
                "contact_email": rec[358:408].strip(),
            }
        elif rec_type == "A":
            ret_code = rec[25:27].strip()
            current_payer = {
                "payer_index": len(payers) + 1,
                "payment_year": rec[1:5].strip(),
                "cfsf_indicator": rec[5:6].strip(),
                "payer_tin": _format_tin(rec[11:20], "1", unmask_tin),
                "payer_name_control": rec[20:24].strip(),
                "return_type_code": ret_code,
                "form_type": _IRS_RETURN_TYPES.get(ret_code, f"1099-{ret_code}"),
                "amount_codes": rec[27:45].strip(),
                "payer_name": (rec[52:92].strip() + " " + rec[92:132].strip()).strip(),
                "address": rec[133:173].strip(),
                "city": rec[173:213].strip(),
                "state": rec[213:215].strip(),
                "zip": rec[215:224].strip(),
            }
            payers.append(current_payer)
        elif rec_type == "B":
            tin_type = rec[10:11].strip()
            amounts: dict[str, str] = {}
            total = Decimal("0.00")
            for idx in range(18):
                start = 54 + idx * 12
                val = _parse_cents(rec[start : start + 12])
                if val != Decimal("0.00"):
                    amounts[f"amount_{idx + 1}"] = f"{val:.2f}"
                    total += val
            state_tax = _parse_cents(rec[722:734])
            local_tax = _parse_cents(rec[734:746])
            payee = {
                "payment_year": rec[1:5].strip(),
                "corrected": rec[5:6].strip(),
                "form_type": current_payer["form_type"] if current_payer else "1099",
                "payer_tin": current_payer["payer_tin"] if current_payer else "",
                "payer_name": current_payer["payer_name"] if current_payer else "",
                "tin_type": "EIN" if tin_type == "1" else "SSN/ITIN",
                "payee_tin": _format_tin(rec[11:20], tin_type, unmask_tin),
                "account_number": rec[20:40].strip(),
                "payee_name": (rec[286:326].strip() + " " + rec[326:366].strip()).strip(),
                "address": rec[367:407].strip(),
                "city": rec[447:487].strip(),
                "state": rec[487:489].strip(),
                "zip": rec[489:498].strip(),
                "amounts": amounts,
                "total_amount": f"{total:.2f}",
                "state_tax_withheld": f"{state_tax:.2f}",
                "local_tax_withheld": f"{local_tax:.2f}",
                "cfsf_state_code": rec[746:748].strip(),
            }
            payees.append(payee)
        elif rec_type == "C":
            cnt_raw = rec[1:9].strip()
            ctrl_total = Decimal("0.00")
            for idx in range(18):
                start = 15 + idx * 18
                ctrl_total += _parse_cents(rec[start : start + 18])
            c_records.append(
                {
                    "payer_name": current_payer["payer_name"] if current_payer else "",
                    "declared_payees": int(cnt_raw) if cnt_raw.isdigit() else 0,
                    "control_total": f"{ctrl_total:.2f}",
                }
            )
        elif rec_type == "K":
            cnt_raw = rec[1:9].strip()
            ctrl_total = Decimal("0.00")
            for idx in range(18):
                start = 15 + idx * 18
                ctrl_total += _parse_cents(rec[start : start + 18])
            k_records.append(
                {
                    "cfsf_state_code": rec[746:748].strip(),
                    "declared_payees": int(cnt_raw) if cnt_raw.isdigit() else 0,
                    "control_total": f"{ctrl_total:.2f}",
                }
            )
        elif rec_type == "F":
            a_cnt = rec[1:9].strip()
            b_cnt = rec[49:57].strip()
            f_record = {
                "declared_payers": int(a_cnt) if a_cnt.isdigit() else 0,
                "declared_payees": int(b_cnt) if b_cnt.isdigit() else 0,
            }

    if not (transmitter or payers or payees):
        raise ExtractionError("parse_error", "No valid IRS FIRE T/A/B records found.")

    validation = {
        "tin_masked": not unmask_tin,
        "actual_payers": len(payers),
        "actual_payees": len(payees),
        "f_record_payer_match": (f_record.get("declared_payers") == len(payers)) if f_record else None,
        "f_record_payee_match": (f_record.get("declared_payees") in (0, len(payees))) if f_record else None,
        "length_warnings": length_warnings,
    }

    iris_columns = [
        "Tax Year",
        "Form Type",
        "Payer TIN",
        "Payer Name",
        "Payee TIN",
        "Payee Name",
        "Account Number",
        "Address",
        "City",
        "State",
        "ZIP",
        "Amount 1",
        "Total Payments",
        "State Tax Withheld",
    ]
    iris_rows = [
        [
            p["payment_year"],
            p["form_type"],
            p["payer_tin"],
            p["payer_name"],
            p["payee_tin"],
            p["payee_name"],
            p["account_number"],
            p["address"],
            p["city"],
            p["state"],
            p["zip"],
            p["amounts"].get("amount_1", "0.00"),
            p["total_amount"],
            p["state_tax_withheld"],
        ]
        for p in payees
    ]

    md_parts = ["# IRS FIRE 1099 Filing Extract"]
    if transmitter:
        md_parts.append(
            f"## Transmitter (T Record)\n\n"
            f"- **Payment Year:** {transmitter.get('payment_year', '')}\n"
            f"- **Transmitter:** {transmitter.get('transmitter_name', '')}\n"
            f"- **TCC:** {transmitter.get('tcc', '')}\n"
            f"- **TIN ({'Unmasked' if unmask_tin else 'Masked'}):** {transmitter.get('transmitter_tin', '')}\n"
            f"- **Contact Email:** {transmitter.get('contact_email', '')}"
        )
    if payers:
        p_cols = ["Form Type", "Payer TIN", "Payer Name", "City", "State", "ZIP"]
        p_rows = [[p["form_type"], p["payer_tin"], p["payer_name"], p["city"], p["state"], p["zip"]] for p in payers]
        md_parts.append("## Payers (A Records)\n\n" + _render_markdown_table(p_cols, p_rows))
    if iris_rows:
        md_parts.append("## Payees — IRIS-Ready Schedule (B Records)\n\n" + _render_markdown_table(iris_columns, iris_rows))

    tables = [
        {"name": "iris_1099_payees", "columns": iris_columns, "rows": iris_rows},
        {
            "name": "payers",
            "columns": ["payment_year", "form_type", "payer_tin", "payer_name", "city", "state", "zip"],
            "rows": [
                [p["payment_year"], p["form_type"], p["payer_tin"], p["payer_name"], p["city"], p["state"], p["zip"]]
                for p in payers
            ],
        },
    ]

    return {
        "metadata": {
            "transmitter": transmitter,
            "payer_count": len(payers),
            "payee_count": len(payees),
            "c_records": c_records,
            "k_records": k_records,
            "f_record": f_record,
            "validation": validation,
            "iris_csv_ready": True,
        },
        "tables": tables,
        "markdown": "\n\n".join(md_parts),
    }


# ---------------------------------------------------------------------------
# 6. Email (.eml, .mbox) Extractors
# ---------------------------------------------------------------------------


def _normalize_email_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        "subject": str(headers.get("subject", "") or "").strip(),
        "from": str(headers.get("from", "") or "").strip(),
        "to": str(headers.get("to", "") or "").strip(),
        "cc": str(headers.get("cc", "") or "").strip(),
        "date": str(headers.get("date", "") or "").strip(),
        "message_id": str(headers.get("message_id", "") or "").strip(),
    }


def _parse_single_email(raw_bytes: bytes) -> dict[str, Any]:
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    headers = _normalize_email_headers(
        {
            "subject": str(msg.get("Subject", "") or ""),
            "from": str(msg.get("From", "") or ""),
            "to": str(msg.get("To", "") or ""),
            "cc": str(msg.get("Cc", "") or ""),
            "date": str(msg.get("Date", "") or ""),
            "message_id": str(msg.get("Message-ID", "") or ""),
        }
    )

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = (part.get_content_disposition() or "").lower()
            fname = part.get_filename()
            ctype = part.get_content_type()
            payload = part.get_payload(decode=True) or b""
            if disp == "attachment" or fname:
                attachments.append(
                    {
                        "filename": fname or "unnamed_attachment",
                        "content_type": ctype,
                        "size_bytes": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(),
                        "disposition": disp or "attachment",
                    }
                )
            elif ctype == "text/plain":
                plain_parts.append(_decode_text(payload).strip())
            elif ctype == "text/html":
                html_parts.append(_strip_html(_decode_text(payload)))
    else:
        payload = msg.get_payload(decode=True) or b""
        if msg.get_content_type() == "text/html":
            html_parts.append(_strip_html(_decode_text(payload)))
        else:
            plain_parts.append(_decode_text(payload).strip())

    body = "\n\n".join(p for p in plain_parts if p) or "\n\n".join(p for p in html_parts if p)
    return {"headers": headers, "body": body, "attachments": attachments}


def extract_eml(data: bytes, **_: Any) -> dict[str, Any]:
    """Parse RFC 5322 .eml message with headers, body, and SHA-256 attachment manifest."""
    parsed = _parse_single_email(data)
    h = parsed["headers"]
    attachments = parsed["attachments"]

    md_parts = [
        f"# Email: {h['subject'] or '(No Subject)'}",
        "\n".join(
            [
                f"- **From:** {h['from']}",
                f"- **To:** {h['to']}",
                *([] if not h["cc"] else [f"- **Cc:** {h['cc']}"]),
                f"- **Date:** {h['date']}",
                *([] if not h["message_id"] else [f"- **Message-ID:** `{h['message_id']}`"]),
            ]
        ),
        "## Body\n\n" + (parsed["body"] or "_(Empty message body)_"),
    ]

    tables: list[dict[str, Any]] = []
    if attachments:
        cols = ["filename", "content_type", "size_bytes", "sha256", "disposition"]
        rows = [[a[c] for c in cols] for a in attachments]
        tables.append({"name": "attachments", "columns": cols, "rows": rows})
        md_parts.append("## Attachment Manifest\n\n" + _render_markdown_table(cols, rows))

    return {
        "metadata": {
            "headers": h,
            "attachment_count": len(attachments),
            "attachments": attachments,
        },
        "tables": tables,
        "markdown": "\n\n".join(md_parts),
    }


def extract_mbox(data: bytes, **_: Any) -> dict[str, Any]:
    """Parse RFC 4155 .mbox mailbox strictly in memory into messages & attachment manifests."""
    raw_messages = re.split(rb"(?m)^From [^\r\n]*\r?\n", data)
    raw_messages = [m for m in raw_messages if m.strip()]
    if not raw_messages:
        raise ExtractionError("parse_error", "No messages found in MBOX archive.")

    msg_rows: list[list[Any]] = []
    att_rows: list[list[Any]] = []
    md_parts: list[str] = [f"# Mailbox Archive (MBOX — {len(raw_messages)} messages)"]

    for idx, raw_msg in enumerate(raw_messages, start=1):
        parsed = _parse_single_email(raw_msg)
        h = parsed["headers"]
        atts = parsed["attachments"]
        msg_rows.append([str(idx), h["date"], h["from"], h["to"], h["subject"], str(len(atts))])
        for a in atts:
            att_rows.append([str(idx), a["filename"], a["content_type"], str(a["size_bytes"]), a["sha256"]])

        md_parts.append(
            f"## Message {idx}: {h['subject'] or '(No Subject)'}\n\n"
            f"- **From:** {h['from']}\n"
            f"- **To:** {h['to']}\n"
            f"- **Date:** {h['date']}\n\n"
            f"{parsed['body'] or '_(Empty body)_'}"
        )

    tables: list[dict[str, Any]] = [
        {"name": "messages", "columns": ["index", "date", "from", "to", "subject", "attachment_count"], "rows": msg_rows}
    ]
    if att_rows:
        tables.append(
            {
                "name": "attachments",
                "columns": ["message_index", "filename", "content_type", "size_bytes", "sha256"],
                "rows": att_rows,
            }
        )

    return {
        "metadata": {
            "message_count": len(raw_messages),
            "attachment_count": len(att_rows),
        },
        "tables": tables,
        "markdown": "\n\n".join(md_parts),
    }


# ---------------------------------------------------------------------------
# 7. Office & Plaintext (.docx, .xlsx, .csv, .xps, .txt, .md, .json)
# ---------------------------------------------------------------------------


def extract_docx(data: bytes, **_: Any) -> dict[str, Any]:
    """Parse OOXML .docx word/document.xml preserving headings, paragraphs, and tables."""
    with _open_zip(data, "docx") as zf:
        if "word/document.xml" not in zf.namelist():
            raise ExtractionError("parse_error", "DOCX archive missing word/document.xml.")
        root = ET.fromstring(zf.read("word/document.xml"))
        core_meta: dict[str, str] = {}
        if "docProps/core.xml" in zf.namelist():
            try:
                core_root = ET.fromstring(zf.read("docProps/core.xml"))
                for el in core_root.iter():
                    ln = _local_name(el.tag)
                    if ln in {"title", "subject", "creator", "created", "modified"}:
                        val = "".join(el.itertext()).strip()
                        if val:
                            core_meta[ln] = val
            except ET.ParseError:
                pass

    body = None
    for elem in root.iter():
        if _local_name(elem.tag) == "body":
            body = elem
            break
    if body is None:
        raise ExtractionError("parse_error", "DOCX document.xml missing w:body.")

    md_blocks: list[str] = []
    tables: list[dict[str, Any]] = []

    def _para_text(p_elem: ET.Element) -> str:
        parts: list[str] = []
        for sub in p_elem.iter():
            ln = _local_name(sub.tag)
            if ln == "t" and sub.text:
                parts.append(sub.text)
            elif ln == "tab":
                parts.append("\t")
            elif ln == "br":
                parts.append("\n")
        return "".join(parts).strip()

    def _para_heading_level(p_elem: ET.Element) -> int:
        for sub in p_elem:
            if _local_name(sub.tag) == "pPr":
                for prop in sub:
                    if _local_name(prop.tag) == "pStyle":
                        for k, v in prop.attrib.items():
                            if _local_name(k) == "val":
                                m = re.match(r"(?i)^Heading(\d)$", v)
                                if m:
                                    return int(m.group(1))
                                if v.lower() == "title":
                                    return 1
        return 0

    for child in body:
        lname = _local_name(child.tag)
        if lname == "p":
            txt = _para_text(child)
            if not txt:
                continue
            level = _para_heading_level(child)
            if level > 0:
                md_blocks.append(f"{'#' * level} {txt}")
            else:
                md_blocks.append(txt)
        elif lname == "tbl":
            rows: list[list[str]] = []
            for tr in child:
                if _local_name(tr.tag) != "tr":
                    continue
                row: list[str] = []
                for tc in tr:
                    if _local_name(tc.tag) == "tc":
                        cell_txt = " ".join(_para_text(p) for p in tc if _local_name(p.tag) == "p").strip()
                        row.append(cell_txt)
                if row:
                    rows.append(row)
            if rows:
                max_cols = max(len(r) for r in rows)
                norm = [r + [""] * (max_cols - len(r)) for r in rows]
                cols, t_rows = norm[0], norm[1:]
                tables.append({"name": f"Table{len(tables) + 1}", "columns": cols, "rows": t_rows})
                md_blocks.append(_render_markdown_table(cols, t_rows))

    return {
        "metadata": {**core_meta, "table_count": len(tables)},
        "tables": tables,
        "markdown": "\n\n".join(md_blocks),
    }


def _col_letters_to_index(ref: str) -> int:
    letters = "".join(ch for ch in ref if ch.isalpha()).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(0, idx - 1)


def extract_xlsx(data: bytes, **_: Any) -> dict[str, Any]:
    """Pure-ZIP OOXML .xlsx extractor handling sharedStrings, inlineStr, numbers, and sparse cells."""
    with _open_zip(data, "xlsx") as zf:
        names = set(zf.namelist())
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in ss_root:
                if _local_name(si.tag) == "si":
                    shared_strings.append("".join(si.itertext()))

        rels_map: dict[str, str] = {}
        if "xl/_rels/workbook.xml.rels" in names:
            rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
            for rel in rels_root:
                if _local_name(rel.tag) == "Relationship":
                    target = rel.attrib.get("Target", "").lstrip("/")
                    if not target.startswith("xl/"):
                        target = f"xl/{target}"
                    rels_map[rel.attrib.get("Id", "")] = target

        sheets: list[tuple[str, str]] = []
        if "xl/workbook.xml" in names:
            wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
            for elem in wb_root.iter():
                if _local_name(elem.tag) == "sheet":
                    sname = elem.attrib.get("name", "Sheet")
                    rid = ""
                    for k, v in elem.attrib.items():
                        if k.endswith("id"):
                            rid = v
                    target = rels_map.get(rid, "")
                    if target in names:
                        sheets.append((sname, target))

        if not sheets:
            sheet_files = sorted(n for n in names if re.match(r"^xl/worksheets/sheet\d+\.xml$", n, re.I))
            sheets = [(f"Sheet{i + 1}", p) for i, p in enumerate(sheet_files)]

        if not sheets:
            raise ExtractionError("parse_error", "XLSX archive contains no readable worksheets.")

        tables: list[dict[str, Any]] = []
        md_parts: list[str] = ["# Excel Workbook (XLSX)"]

        for sheet_name, sheet_path in sheets:
            s_root = ET.fromstring(zf.read(sheet_path))
            parsed_rows: list[list[str]] = []
            max_cols = 0

            for elem in s_root.iter():
                if _local_name(elem.tag) != "row":
                    continue
                row_map: dict[int, str] = {}
                col_cursor = 0
                for c_elem in elem:
                    if _local_name(c_elem.tag) != "c":
                        continue
                    ref = c_elem.attrib.get("r", "")
                    col_idx = _col_letters_to_index(ref) if ref else col_cursor
                    col_cursor = col_idx + 1
                    ctype = c_elem.attrib.get("t", "")
                    val = ""
                    if ctype == "inlineStr":
                        val = "".join(c_elem.itertext()).strip()
                    else:
                        v_el = next((ch for ch in c_elem if _local_name(ch.tag) == "v"), None)
                        raw_v = (v_el.text or "") if v_el is not None else ""
                        if ctype == "s" and raw_v.isdigit():
                            sidx = int(raw_v)
                            val = shared_strings[sidx] if 0 <= sidx < len(shared_strings) else raw_v
                        elif ctype == "b":
                            val = "TRUE" if raw_v == "1" else "FALSE"
                        else:
                            val = raw_v
                    row_map[col_idx] = val

                if row_map:
                    width = max(row_map.keys()) + 1
                    max_cols = max(max_cols, width)
                    parsed_rows.append([row_map.get(i, "") for i in range(width)])

            if not parsed_rows:
                continue
            normalized = [r + [""] * (max_cols - len(r)) for r in parsed_rows]
            cols, body = normalized[0], normalized[1:]
            tables.append({"name": sheet_name, "columns": cols, "rows": body})
            md_parts.append(f"## Sheet: {sheet_name}\n\n" + _render_markdown_table(cols, body))

    return {
        "metadata": {"sheet_count": len(tables)},
        "tables": tables,
        "markdown": "\n\n".join(md_parts),
    }


def extract_csv(data: bytes, **_: Any) -> dict[str, Any]:
    """Parse delimited CSV/TSV files deterministically into structured tables & Markdown."""
    text = _decode_text(data)
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel

    reader = csv.reader(io.StringIO(text), dialect)
    rows = [r for r in reader if any(cell.strip() for cell in r)]
    if not rows:
        return {"metadata": {"row_count": 0, "column_count": 0, "delimiter": dialect.delimiter}, "tables": [], "markdown": ""}

    max_cols = max(len(r) for r in rows)
    norm = [r + [""] * (max_cols - len(r)) for r in rows]
    cols, body = norm[0], norm[1:]
    tables = [{"name": "csv_data", "columns": cols, "rows": body}]
    md = "# Delimited Table (CSV)\n\n" + _render_markdown_table(cols, body)
    return {
        "metadata": {"row_count": len(body), "column_count": len(cols), "delimiter": dialect.delimiter},
        "tables": tables,
        "markdown": md,
    }


def extract_xps(data: bytes, **_: Any) -> dict[str, Any]:
    """Parse MS-XPS / OpenXPS ZIP packages extracting FixedPage Glyphs sorted by reading order."""
    with _open_zip(data, "xps") as zf:
        names = zf.namelist()
        fpage_files = sorted(
            (n for n in names if n.lower().endswith(".fpage")),
            key=lambda s: [int(p) if p.isdigit() else p.lower() for p in re.split(r"(\d+)", s)],
        )
        if not fpage_files:
            raise ExtractionError("parse_error", "XPS archive contains no .fpage FixedPage XML entries.")

        md_parts: list[str] = ["# XPS Fixed Document"]
        page_summaries: list[list[str]] = []

        for page_num, fpage in enumerate(fpage_files, start=1):
            root = ET.fromstring(zf.read(fpage))
            glyph_items: list[tuple[float, float, str]] = []
            for elem in root.iter():
                if _local_name(elem.tag) == "Glyphs":
                    ustr = elem.attrib.get("UnicodeString", "")
                    if not ustr:
                        continue
                    try:
                        oy = float(elem.attrib.get("OriginY", "0"))
                        ox = float(elem.attrib.get("OriginX", "0"))
                    except ValueError:
                        oy, ox = 0.0, 0.0
                    glyph_items.append((oy, ox, ustr))

            glyph_items.sort(key=lambda t: (round(t[0] / 4.0), t[1]))
            lines: list[str] = []
            last_band: int | None = None
            buf: list[str] = []
            for oy, _ox, ustr in glyph_items:
                band = round(oy / 4.0)
                if last_band is not None and band != last_band:
                    lines.append(" ".join(buf).strip())
                    buf = []
                buf.append(ustr)
                last_band = band
            if buf:
                lines.append(" ".join(buf).strip())

            page_text = "\n".join(ln for ln in lines if ln)
            page_summaries.append([str(page_num), str(len(glyph_items)), str(len(page_text))])
            md_parts.append(f"## Page {page_num}\n\n{page_text or '_(No extractable glyphs)_'}")

    return {
        "metadata": {"page_count": len(fpage_files)},
        "tables": [{"name": "pages", "columns": ["page", "glyph_runs", "char_count"], "rows": page_summaries}],
        "markdown": "\n\n".join(md_parts),
    }


def extract_txt(data: bytes, **_: Any) -> dict[str, Any]:
    """Decode plain text (.txt) document."""
    text = _decode_text(data)
    return {"metadata": {"char_count": len(text)}, "tables": [], "markdown": text}


def extract_md(data: bytes, **_: Any) -> dict[str, Any]:
    """Decode Markdown (.md) document."""
    text = _decode_text(data)
    return {"metadata": {"char_count": len(text)}, "tables": [], "markdown": text}


def extract_json(data: bytes, **_: Any) -> dict[str, Any]:
    """Parse JSON (.json) document into deterministic key-path lines for scanning."""
    text = _decode_text(data)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ExtractionError("parse_error", f"Malformed JSON document: {exc.msg}.") from exc

    lines: list[str] = []

    def _walk(node: Any, prefix: str = "") -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                key_label = f"{prefix}.{k}" if prefix else str(k)
                if isinstance(v, (dict, list)):
                    _walk(v, key_label)
                else:
                    lines.append(f"{k}: {v}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{prefix}[{idx}]")
        else:
            lines.append(f"{prefix}: {node}" if prefix else str(node))

    _walk(parsed)
    return {
        "metadata": {"line_count": len(lines)},
        "tables": [],
        "markdown": "\n".join(lines),
    }


# ---------------------------------------------------------------------------
# 8. Pure-Python Legacy Binary Parsers (.mpp, .pub, .wpd, .mdb/.accdb, .pst, .msg)
# ---------------------------------------------------------------------------

_WBS_CODE_RE = re.compile(r"^(?:WBS[-_\s]*)?\d+(?:\.\d+){1,6}\b")

_ACCESS_PAGE_TYPES: dict[int, str] = {
    0x00: "db_header",
    0x01: "data",
    0x02: "tdef",
    0x03: "index_intermediate",
    0x04: "index_leaf",
    0x05: "usage_map",
}

_ACCESS_VERSIONS: dict[int, tuple[str, int]] = {
    0x00: ("Jet 3 (Access 97)", 2048),
    0x01: ("Jet 4 (Access 2000-2003)", 4096),
    0x02: ("ACE 12 (Access 2007)", 4096),
    0x03: ("ACE 14 (Access 2010)", 4096),
    0x04: ("ACE 15 (Access 2013)", 4096),
    0x05: ("ACE 16 (Access 2016+)", 4096),
}

_ACCESS_TABLE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_ ]{1,62}$")

_PST_COMPRESSIBLE_DECODE = bytes(
    [
        0x47, 0xF1, 0xB4, 0xE6, 0x0B, 0x6A, 0x72, 0x48, 0x85, 0x4E, 0x9E, 0xEB, 0xE2, 0xF8, 0x94, 0x53,
        0xE0, 0xBB, 0xA0, 0x02, 0xE8, 0x5A, 0x09, 0xAB, 0xDB, 0xE3, 0xBA, 0xC6, 0x7C, 0xC3, 0x10, 0xDD,
        0x39, 0x05, 0x96, 0x30, 0xF5, 0x37, 0x60, 0x82, 0x8C, 0xC9, 0x13, 0x4A, 0x6B, 0x1D, 0xF3, 0xFB,
        0x8F, 0x26, 0x97, 0xCA, 0x91, 0x17, 0x01, 0xC4, 0x32, 0x2D, 0x6E, 0x31, 0x95, 0xFF, 0xD9, 0x23,
        0xD1, 0x00, 0x5E, 0x79, 0xDC, 0x44, 0x3B, 0x1A, 0x28, 0xC5, 0x61, 0x57, 0x20, 0x90, 0x3D, 0x83,
        0xB9, 0x43, 0xBE, 0x67, 0xD2, 0x46, 0x42, 0x76, 0xC0, 0x6D, 0x5B, 0x7E, 0xB2, 0x0F, 0x16, 0x29,
        0x3C, 0xA9, 0x03, 0x54, 0x0D, 0xDA, 0x5D, 0xDF, 0xF6, 0xB7, 0xC7, 0x62, 0xCD, 0x8D, 0x06, 0xD3,
        0x69, 0x5C, 0x86, 0xD6, 0x14, 0xF7, 0xA5, 0x66, 0x75, 0xAC, 0xB1, 0xE9, 0x45, 0x21, 0x70, 0x0C,
        0x87, 0x9F, 0x74, 0xA4, 0x22, 0x4C, 0x6F, 0xBF, 0x1F, 0x56, 0xAA, 0x2E, 0xB3, 0x78, 0x33, 0x50,
        0xB0, 0xA3, 0x92, 0xBC, 0xCF, 0x19, 0x1C, 0xA7, 0x63, 0xCB, 0x1E, 0x4D, 0x3E, 0x4B, 0x1B, 0x9B,
        0x4F, 0xE7, 0xF0, 0xEE, 0xAD, 0x3A, 0xB5, 0x59, 0x04, 0xEA, 0x40, 0x55, 0x25, 0x51, 0xE5, 0x7A,
        0x89, 0x38, 0x68, 0x52, 0x7B, 0xFC, 0x27, 0xAE, 0xD7, 0xBD, 0xFA, 0x07, 0xF4, 0xCC, 0x8E, 0x5F,
        0xEF, 0x35, 0x9C, 0x84, 0x2B, 0x15, 0xD5, 0x77, 0x34, 0x49, 0xB6, 0x12, 0x0A, 0x7F, 0x71, 0x88,
        0xFD, 0x9D, 0x18, 0x41, 0x7D, 0x93, 0xD8, 0x58, 0x2C, 0xCE, 0xFE, 0x24, 0xAF, 0xDE, 0xB8, 0x36,
        0xC8, 0xA1, 0x80, 0xA6, 0x99, 0x98, 0xA8, 0x2F, 0x0E, 0x81, 0x65, 0x73, 0xE4, 0xC2, 0xA2, 0x8A,
        0xD4, 0xE1, 0x11, 0xD0, 0x08, 0x8B, 0x2A, 0xF2, 0xED, 0x9A, 0x64, 0x3F, 0xC1, 0x6C, 0xF9, 0xEC,
    ]
)

_PST_KNOWN_FOLDERS = (
    "Top of Personal Folders",
    "Top of Outlook data file",
    "Inbox",
    "Sent Items",
    "Deleted Items",
    "Drafts",
    "Outbox",
    "Calendar",
    "Contacts",
    "Journal",
    "Notes",
    "Tasks",
    "Junk E-mail",
)

_WP6_TYPO_CHARSET4: dict[int, str] = {
    0: "•",
    1: "◦",
    2: "▪",
    28: "‘",
    29: "’",
    30: "‚",
    31: "“",
    32: "”",
    33: "–",
    34: "—",
    36: "™",
    37: "®",
    38: "©",
    41: "…",
}

_MPP_TASK_ID_RE = re.compile(
    r"(?:\[(T-\d+|\d{1,6})\]|(?:^|\b)(?:Task\s*#?\s*|ID\s*[:#]\s*)(T-\d+|\d{1,6})\b)",
    re.IGNORECASE,
)
_MPP_DURATION_RE = re.compile(r"\b(\d+(?:\.\d+)?\s*(?:days?|hrs?|hours?|wks?|weeks?|d|h|w))\b", re.IGNORECASE)
_MPP_PRED_RE = re.compile(r"(?i)\b(?:pred(?:ecessors?)?|depends\s+on)\s*[:=]\s*([A-Za-z0-9_.,+\-\s]+)")
_MPP_LINK_TOKEN_RE = re.compile(
    r"\b(T-\d+|\d+(?:\.\d+){1,6}|\d+)\s*(FS|SS|FF|SF)?(?:\s*([+-]\s*\d+[dhw]?))?\b",
    re.IGNORECASE,
)


def extract_mpp_native(data: bytes, **_: Any) -> dict[str, Any]:
    """Pure-Python OLE2 CFBF extractor for Microsoft Project (.mpp) schedules."""
    try:
        ole = parse_ole2(data)
    except OLE2ParseError as exc:
        raise ExtractionError("parse_error", f"Invalid Microsoft Project OLE2 container: {exc}") from exc

    stream_paths = list(ole.streams.keys())
    lower_paths = {p.lower() for p in stream_paths}
    lower_names = {p.rsplit("/", 1)[-1].lower() for p in stream_paths}

    if any("props14" in n or ("14" in n and "props" in n) for n in lower_names):
        project_format = "Microsoft Project 2010-2024 (MPP14)"
    elif any("props12" in n for n in lower_names):
        project_format = "Microsoft Project 2007 (MPP12)"
    elif any("props11" in n for n in lower_names):
        project_format = "Microsoft Project 2003 (MPP11)"
    elif any("props9" in n for n in lower_names):
        project_format = "Microsoft Project 2000 (MPP9)"
    elif any("props8" in n for n in lower_names):
        project_format = "Microsoft Project 98 (MPP8)"
    else:
        project_format = "Microsoft Project OLE2 Container"

    def _stream_priority(path: str) -> tuple[int, str]:
        low = path.lower()
        if "summaryinformation" in low:
            return (9, low)
        if "tbkndtask" in low or "task" in low:
            return (0, low)
        if "tbkndcons" in low or "cons" in low:
            return (1, low)
        if "vardata" in low or "fixeddata" in low:
            return (2, low)
        if "props" in low or "project" in low:
            return (3, low)
        return (5, low)

    extracted_items: list[list[str]] = []
    wbs_hierarchy_rows: list[list[str]] = []
    seen_wbs: set[str] = set()
    predecessor_rows: list[list[str]] = []
    seen_preds: set[tuple[str, str, str, str]] = set()
    seen_texts: set[str] = set()

    for spath in sorted(stream_paths, key=_stream_priority):
        if "summaryinformation" in spath.lower():
            continue
        payload = ole.streams[spath]
        if not payload:
            continue
        runs = extract_utf16le_runs(payload, min_chars=3, max_runs=500)
        if not runs:
            runs = extract_ascii_runs(payload, min_chars=4, max_runs=500)
        for text in runs:
            if text in seen_texts:
                continue
            seen_texts.add(text)

            cons_m = re.match(
                r"^\s*([A-Za-z0-9_.-]+)\s*(<-|->)\s*([A-Za-z0-9_.-]+)(?:\s*\(\s*(FS|SS|FF|SF)\s*([^)]*)\))?",
                text,
                re.IGNORECASE,
            )
            if cons_m and ("cons" in spath.lower() or "pred" in spath.lower() or "task" in spath.lower()):
                left, arrow, right, ltype, lag = cons_m.groups()
                t_ref, p_ref = (left, right) if arrow == "<-" else (right, left)
                lt = (ltype or "FS").upper()
                lg = (lag or "0").strip() or "0"
                pkey = (t_ref, p_ref, lt, lg)
                if pkey not in seen_preds:
                    seen_preds.add(pkey)
                    predecessor_rows.append([t_ref, p_ref, lt, lg])

            wbs_match = _WBS_CODE_RE.match(text)
            wbs_hint = wbs_match.group(0).strip() if wbs_match else ""
            if wbs_hint and wbs_hint not in seen_wbs:
                seen_wbs.add(wbs_hint)
                parent_wbs = wbs_hint.rsplit(".", 1)[0] if "." in wbs_hint else ""
                level = str(wbs_hint.count(".") + 1)
                title_part = text[len(wbs_hint) :].strip(" -:|") or text
                wbs_hierarchy_rows.append([wbs_hint, parent_wbs, level, title_part])

            tid_m = _MPP_TASK_ID_RE.search(text)
            task_id = (tid_m.group(1) or tid_m.group(2)) if tid_m else str(len(extracted_items) + 1)
            dur_m = _MPP_DURATION_RE.search(text)
            duration = dur_m.group(1) if dur_m else ""

            pred_summary = ""
            pred_m = _MPP_PRED_RE.search(text)
            if pred_m:
                pred_raw = pred_m.group(1).strip()
                pred_summary = pred_raw
                for lm in _MPP_LINK_TOKEN_RE.finditer(pred_raw):
                    p_ref = lm.group(1)
                    lt = (lm.group(2) or "FS").upper()
                    lg = re.sub(r"\s+", "", lm.group(3) or "0") or "0"
                    t_ref = wbs_hint or task_id
                    pkey = (t_ref, p_ref, lt, lg)
                    if pkey not in seen_preds:
                        seen_preds.add(pkey)
                        predecessor_rows.append([t_ref, p_ref, lt, lg])

            wbs_level = str(wbs_hint.count(".") + 1) if wbs_hint else ""
            extracted_items.append(
                [
                    str(len(extracted_items) + 1),
                    task_id,
                    wbs_hint,
                    wbs_level,
                    text,
                    duration,
                    pred_summary,
                    spath,
                    wbs_hint,
                ]
            )

    stream_rows = [[e.path, e.type_label, str(e.size)] for e in ole.entries if e.obj_type != 0]
    props = dict(ole.properties)
    md_parts: list[str] = ["# Microsoft Project Schedule (MPP)"]
    meta_bullets = [
        f"- **Project Format:** {project_format}",
        f"- **OLE2 CFBF Version:** {ole.major_version}.{ole.minor_version} (sector size {ole.sector_size} bytes)",
        f"- **Streams Discovered:** {len(ole.streams)}",
    ]
    for k, v in props.items():
        meta_bullets.append(f"- **{k.replace('_', ' ').title()}:** {v}")
    md_parts.append("## Project Properties\n\n" + "\n".join(meta_bullets))

    tables: list[dict[str, Any]] = []
    if props:
        tables.append({"name": "properties", "columns": ["property", "value"], "rows": [[k, str(v)] for k, v in props.items()]})

    if wbs_hierarchy_rows:
        wbs_cols = ["wbs_code", "parent_wbs", "level", "title"]
        tables.append({"name": "wbs_hierarchy", "columns": wbs_cols, "rows": wbs_hierarchy_rows})
        md_parts.append("## WBS Hierarchy\n\n" + _render_markdown_table(wbs_cols, wbs_hierarchy_rows))

    if extracted_items:
        task_cols = ["index", "task_id", "wbs_code", "wbs_level", "text", "duration", "predecessors", "stream", "wbs_hint"]
        tables.append({"name": "tasks", "columns": task_cols, "rows": extracted_items})
        md_parts.append("## Extracted Tasks & WBS\n\n" + _render_markdown_table(task_cols, extracted_items))

    if predecessor_rows:
        pred_cols = ["task_ref", "predecessor_ref", "link_type", "lag"]
        tables.append({"name": "predecessors", "columns": pred_cols, "rows": predecessor_rows})
        md_parts.append("## Predecessor Links\n\n" + _render_markdown_table(pred_cols, predecessor_rows))

    stream_cols = ["path", "type", "size_bytes"]
    tables.append({"name": "streams", "columns": stream_cols, "rows": stream_rows})

    return {
        "metadata": {
            "parser_tier": "native-ole2",
            "ole2_version": f"{ole.major_version}.{ole.minor_version}",
            "project_format": project_format,
            "properties": props,
            "stream_count": len(ole.streams),
            "has_props_stream": any("props" in p for p in lower_paths),
        },
        "tables": tables,
        "markdown": "\n\n".join(md_parts),
    }


def extract_pub_native(data: bytes, **_: Any) -> dict[str, Any]:
    """Pure-Python OLE2 CFBF extractor for Microsoft Publisher (.pub) Quill/CONTENTS stories."""
    try:
        ole = parse_ole2(data)
    except OLE2ParseError as exc:
        raise ExtractionError("parse_error", f"Invalid Microsoft Publisher OLE2 container: {exc}") from exc

    stream_paths = list(ole.streams.keys())
    quill_paths = [
        p
        for p in stream_paths
        if ("quill" in p.lower() or p.rsplit("/", 1)[-1].lower() == "contents")
        and "summaryinformation" not in p.lower()
    ]
    other_paths = [p for p in stream_paths if p not in quill_paths and "summaryinformation" not in p.lower()]

    story_rows: list[list[str]] = []
    paragraphs: list[str] = []
    seen: set[str] = set()

    for spath in quill_paths + other_paths:
        payload = ole.streams[spath]
        if not payload:
            continue
        runs = extract_utf16le_runs(payload, min_chars=3, max_runs=800)
        if not runs:
            runs = extract_ascii_runs(payload, min_chars=5, max_runs=800)
        for para in runs:
            if para in seen:
                continue
            seen.add(para)
            paragraphs.append(para)
            story_rows.append([str(len(story_rows) + 1), spath, para])

    props = dict(ole.properties)
    md_parts: list[str] = ["# Microsoft Publisher Document (PUB)"]
    if props:
        md_parts.append("## Document Metadata\n\n" + "\n".join(f"- **{k}:** {v}" for k, v in props.items()))
    if paragraphs:
        md_parts.append("## Extracted Story Text\n\n" + "\n\n".join(paragraphs))

    tables: list[dict[str, Any]] = []
    if story_rows:
        tables.append({"name": "stories", "columns": ["index", "stream", "paragraph"], "rows": story_rows})

    return {
        "metadata": {
            "parser_tier": "native-ole2",
            "ole2_version": f"{ole.major_version}.{ole.minor_version}",
            "properties": props,
            "stream_count": len(ole.streams),
            "paragraph_count": len(paragraphs),
        },
        "tables": tables,
        "markdown": "\n\n".join(md_parts),
    }


def extract_wpd_native(data: bytes, **_: Any) -> dict[str, Any]:
    """Pure-Python WordPerfect (.wpd) binary header + prefix/document area text extractor."""
    if len(data) < 16 or data[:4] != b"\xffWPC":
        raise ExtractionError("parse_error", "Input does not start with valid WordPerfect (\\xFFWPC) magic signature.")

    doc_area_ptr = struct.unpack_from("<I", data, 4)[0]
    product_type = data[8]
    file_type = data[9]
    major_version = data[10]
    minor_version = data[11]
    encryption_key = struct.unpack_from("<H", data, 12)[0]

    if major_version == 0:
        wp_version = f"WordPerfect 5.{minor_version}"
    elif major_version == 2:
        wp_version = f"WordPerfect 6.x/10+ (2.{minor_version})"
    else:
        wp_version = f"WordPerfect {major_version}.{minor_version}"

    if encryption_key != 0:
        raise ExtractionError("encrypted_document", "WordPerfect document is password-encrypted.", status_code=422)

    prefix_end = min(len(data), max(16, doc_area_ptr))
    prefix_bytes = data[16:prefix_end]
    prefix_strings = extract_utf16le_runs(prefix_bytes, min_chars=4, max_runs=50)
    if not prefix_strings:
        prefix_strings = extract_ascii_runs(prefix_bytes, min_chars=5, max_runs=50)

    pos = doc_area_ptr if 16 <= doc_area_ptr < len(data) else 16
    n = len(data)
    out_chars: list[str] = []

    while pos < n:
        b = data[pos]
        if 0x20 <= b <= 0x7E:
            out_chars.append(chr(b))
            pos += 1
        elif b == 0x09:
            out_chars.append("\t")
            pos += 1
        elif b in (0x0A, 0x0D, 0x85, 0x86, 0x87, 0xCC, 0xCD):
            out_chars.append("\n")
            pos += 1
        elif b in (0x80, 0x81):
            out_chars.append(" ")
            pos += 1
        elif b in (0x82, 0x83, 0x84):
            out_chars.append("-")
            pos += 1
        elif b == 0xC0 and pos + 3 < n and data[pos + 3] == 0xC0:
            char_code = data[pos + 1]
            charset = data[pos + 2]
            if charset == 0 and 0x20 <= char_code <= 0x7E:
                out_chars.append(chr(char_code))
            elif charset == 1:
                out_chars.append(bytes([char_code]).decode("cp1252", errors="ignore"))
            elif charset == 4 and char_code in _WP6_TYPO_CHARSET4:
                out_chars.append(_WP6_TYPO_CHARSET4[char_code])
            pos += 4
        elif 0xC1 <= b <= 0xCF:
            end_idx = data.find(bytes([b]), pos + 1, min(n, pos + 32))
            pos = (end_idx + 1) if end_idx != -1 else (pos + 1)
        elif b >= 0xD0:
            if pos + 4 <= n:
                pkt_size = struct.unpack_from("<H", data, pos + 2)[0]
                if major_version == 0:
                    step = pkt_size + 4 if pos + pkt_size + 4 <= n and data[pos + pkt_size + 3] == b else pkt_size
                else:
                    step = pkt_size
                if step >= 4 and pos + step <= n:
                    if b == 0xD4:
                        out_chars.append("\n")
                    pos += step
                    continue
            pos += 1
        elif b == 0xA0 and major_version == 0:
            out_chars.append(" ")
            pos += 1
        elif b == 0xA9 and major_version == 0:
            out_chars.append("-")
            pos += 1
        else:
            pos += 1

    paragraphs = [re.sub(r"[ \t]+", " ", ln).strip() for ln in re.split(r"\n+", "".join(out_chars)) if ln.strip()]
    md_parts: list[str] = ["# WordPerfect Document (WPD)"]
    if prefix_strings:
        md_parts.append("## Prefix Metadata\n\n" + "\n".join(f"- {s}" for s in prefix_strings[:20]))
    if paragraphs:
        md_parts.append("## Document Text\n\n" + "\n\n".join(paragraphs))

    tables = [{"name": "paragraphs", "columns": ["index", "text"], "rows": [[str(i + 1), p] for i, p in enumerate(paragraphs)]}] if paragraphs else []
    return {
        "metadata": {
            "parser_tier": "native-wpd",
            "wpd_version": wp_version,
            "product_type": product_type,
            "file_type": file_type,
            "paragraph_count": len(paragraphs),
        },
        "tables": tables,
        "markdown": "\n\n".join(md_parts),
    }


def extract_access_native(data: bytes, ext: str = "mdb", **_: Any) -> dict[str, Any]:
    """Pure-Python Microsoft Access Jet 3/4 (.mdb) & ACE (.accdb) binary header & page scanner."""
    if len(data) < 32:
        raise ExtractionError("parse_error", f"Truncated Microsoft Access .{ext} binary input.")

    magic = data[4:20]
    if magic == b"Standard Jet DB\x00":
        engine_sig = "Standard Jet DB"
    elif magic == b"Standard ACE DB\x00":
        engine_sig = "Standard ACE DB"
    else:
        raise ExtractionError(
            "parse_error",
            "Input does not contain a valid Microsoft Access header ('Standard Jet DB' or 'Standard ACE DB').",
        )

    ver_byte = data[20]
    default_psize = 4096 if (engine_sig == "Standard ACE DB" or ver_byte >= 1) else 2048
    format_version, page_size = _ACCESS_VERSIONS.get(ver_byte, (f"{engine_sig} (rev 0x{ver_byte:02x})", default_psize))
    page_count = max(1, (len(data) + page_size - 1) // page_size)
    max_pages = min(page_count, 4096)

    extracted_records: list[list[str]] = []
    seen_records: set[str] = set()
    catalog_tables: list[list[str]] = []
    seen_tables: set[str] = set()

    for p_idx in range(max_pages):
        page = data[p_idx * page_size : (p_idx + 1) * page_size]
        if not page:
            break
        ptype = _ACCESS_PAGE_TYPES.get(page[0], f"unknown_0x{page[0]:02x}")
        if p_idx == 0:
            continue
        u16_runs = extract_utf16le_runs(page, min_chars=3, max_runs=250)
        ascii_runs = extract_ascii_runs(page, min_chars=4, max_runs=250)
        for token in u16_runs + ascii_runs:
            if ptype == "tdef" and _ACCESS_TABLE_NAME_RE.match(token) and " " not in token and token not in seen_tables:
                seen_tables.add(token)
                catalog_tables.append([token, "tdef_identifier", str(p_idx)])
            if token not in seen_records:
                seen_records.add(token)
                extracted_records.append([str(p_idx), token])

    md_parts: list[str] = [f"# Microsoft Access Database (.{ext.upper()})"]
    if catalog_tables:
        md_parts.append("## Discovered Catalog & Tables\n\n" + _render_markdown_table(["name", "category", "page_index"], catalog_tables))
    if extracted_records:
        md_parts.append("## Extracted Page Strings & Records\n\n" + _render_markdown_table(["page_index", "value"], extracted_records))

    tables: list[dict[str, Any]] = []
    if catalog_tables:
        tables.append({"name": "catalog_tables", "columns": ["name", "category", "page_index"], "rows": catalog_tables})
    if extracted_records:
        tables.append({"name": "extracted_records", "columns": ["page_index", "value"], "rows": extracted_records})

    return {
        "metadata": {
            "parser_tier": "native-jet-ace",
            "engine_signature": engine_sig,
            "format_version": format_version,
            "page_count": page_count,
            "extracted_string_count": len(extracted_records),
        },
        "tables": tables,
        "markdown": "\n\n".join(md_parts),
    }


_PST_RFC822_BLOCK_RE = re.compile(
    rb"(?:From|Date|Subject|Return-Path|Received|Message-ID):\s+[^\r\n]{2,300}\r?\n"
    rb"(?:[A-Za-z][A-Za-z0-9-]{1,40}:\s+[^\r\n]{0,500}\r?\n){1,25}"
    rb"\r?\n"
    rb"[\x20-\x7e\r\n\t]{4,4000}"
)


def _build_bates_custody_chain(
    container_bytes: bytes,
    messages: list[dict[str, Any]],
    *,
    bates_prefix: str = "PST",
) -> dict[str, Any]:
    container_sha256 = hashlib.sha256(container_bytes).hexdigest()
    prev_chain = container_sha256
    records: list[dict[str, Any]] = []

    for idx, msg in enumerate(messages, start=1):
        h = _normalize_email_headers(msg.get("headers", {}))
        msg["headers"] = h
        body = msg.get("body", "")
        bates_id = f"{bates_prefix}-{idx:06d}"
        canonical = "\n".join(
            [
                f"from:{h.get('from', '')}",
                f"to:{h.get('to', '')}",
                f"cc:{h.get('cc', '')}",
                f"date:{h.get('date', '')}",
                f"subject:{h.get('subject', '')}",
                f"message_id:{h.get('message_id', '')}",
                f"body:{body}",
            ]
        ).encode("utf-8")
        message_sha256 = hashlib.sha256(canonical).hexdigest()
        chain_sha256 = hashlib.sha256(f"{prev_chain}:{bates_id}:{message_sha256}".encode("utf-8")).hexdigest()
        msg["bates_id"] = bates_id
        msg["message_sha256"] = message_sha256
        msg["chain_of_custody_sha256"] = chain_sha256
        records.append(
            {
                "bates_id": bates_id,
                "message_sha256": message_sha256,
                "prev_chain_sha256": prev_chain,
                "chain_of_custody_sha256": chain_sha256,
            }
        )
        prev_chain = chain_sha256

    return {
        "bates_prefix": bates_prefix,
        "custody_hash_algorithm": "SHA-256",
        "container_sha256": container_sha256,
        "head_chain_sha256": prev_chain,
        "record_count": len(records),
        "records": records,
    }


def extract_pst_native(data: bytes, **_: Any) -> dict[str, Any]:
    """Pure-Python Outlook Personal Storage (.pst) !BDN binary header & message block extractor."""
    if len(data) < 64 or data[:4] != b"!BDN":
        raise ExtractionError("parse_error", "Input does not start with valid Outlook PST (!BDN) magic signature.")

    w_ver, _w_ver_client = struct.unpack_from("<HH", data, 10)
    is_unicode = w_ver >= 23
    crypt_byte = (data[513] if len(data) >= 514 else 0) if is_unicode else (data[461] if len(data) >= 462 else 0)

    scan_buffers: list[bytes] = [data]
    if crypt_byte == 1 and len(data) > 512:
        scan_buffers.append(bytes(_PST_COMPRESSIBLE_DECODE[b] for b in data[512:]))

    messages: list[dict[str, Any]] = []
    seen_msg_keys: set[tuple[str, str, str]] = set()
    extra_text_runs: list[str] = []
    seen_runs: set[str] = set()

    for buf in scan_buffers:
        for match in _PST_RFC822_BLOCK_RE.finditer(buf):
            parsed = _parse_single_email(match.group(0))
            h = parsed["headers"]
            if not (h["subject"] or h["from"] or h["to"]):
                continue
            key = (h["from"], h["subject"], h["date"])
            if key not in seen_msg_keys:
                seen_msg_keys.add(key)
                messages.append(parsed)

        payload_slice = buf[512:] if len(buf) > 512 else buf[16:]
        for run in extract_utf16le_runs(payload_slice, min_chars=4, max_runs=400) + extract_ascii_runs(payload_slice, min_chars=5, max_runs=400):
            if run not in _PST_KNOWN_FOLDERS and run not in seen_runs and not any(
                run in (m["headers"]["subject"] + " " + m["body"]) for m in messages
            ):
                seen_runs.add(run)
                extra_text_runs.append(run)

    custody = _build_bates_custody_chain(data, messages, bates_prefix="PST")
    md_parts: list[str] = ["# Microsoft Outlook Personal Storage (PST)"]
    for idx, msg in enumerate(messages, start=1):
        h = msg["headers"]
        md_parts.append(
            f"## Message {idx} [{msg['bates_id']}]: {h['subject'] or '(No Subject)'}\n\n"
            f"- **From:** {h['from']}\n"
            f"- **To:** {h['to']}\n"
            f"- **Date:** {h['date']}\n\n"
            f"{msg['body'] or '_(Empty body)_'}"
        )
    if extra_text_runs:
        md_parts.append("## Additional Extracted Text\n\n" + "\n\n".join(extra_text_runs[:100]))

    return {
        "metadata": {
            "parser_tier": "native-pst",
            "pst_format": "Unicode 64-bit" if is_unicode else "ANSI 32-bit",
            "container_sha256": custody["container_sha256"],
            "message_count": len(messages),
        },
        "tables": [],
        "markdown": "\n\n".join(md_parts),
    }


def _decode_mapi_prop_value(prop_type: str, payload: bytes) -> str:
    if prop_type == "001F":
        return payload.decode("utf-16-le", errors="replace").rstrip("\x00").strip()
    if prop_type == "001E":
        return payload.decode("cp1252", errors="replace").rstrip("\x00").strip()
    return ""


def extract_msg_native(data: bytes, **_: Any) -> dict[str, Any]:
    """Pure-Python Outlook Message (.msg) OLE2 MAPI extractor."""
    try:
        ole = parse_ole2(data)
    except OLE2ParseError as exc:
        raise ExtractionError("parse_error", f"Invalid Outlook MSG OLE2 container: {exc}") from exc

    mapi_props: dict[str, str] = {}
    for path, payload in ole.streams.items():
        leaf = path.rsplit("/", 1)[-1]
        if re.search(r"__attach_version1\.0_#[^/]+", path, re.IGNORECASE):
            continue
        m_prop = re.match(r"__substg1\.0_([0-9A-Fa-f]{4})([0-9A-Fa-f]{4})$", leaf)
        if m_prop:
            pid, ptype = m_prop.group(1).upper(), m_prop.group(2).upper()
            if ptype in ("001F", "001E"):
                val = _decode_mapi_prop_value(ptype, payload)
                if val and (pid not in mapi_props or ptype == "001F"):
                    mapi_props[pid] = val

    transport_headers: dict[str, str] = {}
    if "007D" in mapi_props:
        transport_headers = _parse_single_email(mapi_props["007D"].encode("utf-8", errors="replace") + b"\r\n\r\n")["headers"]

    sender_name = mapi_props.get("0C1A", "")
    sender_email = mapi_props.get("0C1F") or mapi_props.get("0065") or ""
    from_val = (
        f"{sender_name} <{sender_email}>".strip()
        if sender_name and sender_email
        else (sender_email or sender_name or transport_headers.get("from", ""))
    )
    body = mapi_props.get("1000") or (_strip_html(mapi_props["1013"]) if "1013" in mapi_props else "")
    if not body:
        fallback_runs: list[str] = []
        for spath, payload in ole.streams.items():
            if "summaryinformation" not in spath.lower():
                fallback_runs.extend(extract_utf16le_runs(payload, min_chars=4, max_runs=200))
        body = "\n\n".join(fallback_runs)

    headers = _normalize_email_headers(
        {
            "subject": mapi_props.get("0037") or transport_headers.get("subject", "") or str(ole.properties.get("title", "")),
            "from": from_val,
            "to": mapi_props.get("0E04") or transport_headers.get("to", ""),
            "cc": mapi_props.get("0E03") or transport_headers.get("cc", ""),
            "date": transport_headers.get("date", "") or str(ole.properties.get("created", "")),
            "message_id": mapi_props.get("1035") or transport_headers.get("message_id", ""),
        }
    )

    md_parts = [
        f"# Outlook Message (MSG): {headers['subject'] or '(No Subject)'}",
        "\n".join(
            [
                f"- **From:** {headers['from']}",
                f"- **To:** {headers['to']}",
                *([] if not headers["cc"] else [f"- **Cc:** {headers['cc']}"]),
                f"- **Date:** {headers['date']}",
            ]
        ),
        "## Body\n\n" + (body or "_(Empty message body)_"),
    ]

    return {
        "metadata": {"parser_tier": "native-msg", "headers": headers, "stream_count": len(ole.streams)},
        "tables": [{"name": "headers", "columns": ["header", "value"], "rows": [[k, v] for k, v in headers.items() if v]}],
        "markdown": "\n\n".join(md_parts),
    }


# ---------------------------------------------------------------------------
# Format Registry & Dispatch
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NativeFormatSpec:
    extension: str
    name: str
    media_type: str
    engine: str
    extractor: Callable[..., dict[str, Any]]


NATIVE_FORMATS: dict[str, NativeFormatSpec] = {
    "xer": NativeFormatSpec("xer", "Primavera P6 Schedule (XER)", "application/x-primavera-xer", "vergedocs-native-xer", extract_xer),
    "vsdx": NativeFormatSpec("vsdx", "Microsoft Visio Drawing (VSDX)", "application/vnd.ms-visio.drawing", "vergedocs-native-vsdx", extract_vsdx),
    "ods": NativeFormatSpec("ods", "OpenDocument Spreadsheet (ODS)", "application/vnd.oasis.opendocument.spreadsheet", "vergedocs-native-odf", extract_ods),
    "odt": NativeFormatSpec("odt", "OpenDocument Text (ODT)", "application/vnd.oasis.opendocument.text", "vergedocs-native-odf", extract_odt),
    "odp": NativeFormatSpec("odp", "OpenDocument Presentation (ODP)", "application/vnd.oasis.opendocument.presentation", "vergedocs-native-odf", extract_odp),
    "rtf": NativeFormatSpec("rtf", "Rich Text Format (RTF)", "application/rtf", "vergedocs-native-rtf", extract_rtf),
    "fire": NativeFormatSpec("fire", "IRS Pub. 1220 FIRE Fixed-Width 1099", "text/x-irs-fire", "vergedocs-native-fire", extract_fire),
    "eml": NativeFormatSpec("eml", "Email Message (RFC 5322 EML)", "message/rfc822", "vergedocs-native-email", extract_eml),
    "mbox": NativeFormatSpec("mbox", "Email Mailbox Archive (MBOX)", "application/mbox", "vergedocs-native-email", extract_mbox),
    "msg": NativeFormatSpec("msg", "Microsoft Outlook Message (MSG)", "application/vnd.ms-outlook", "vergedocs-native-msg", extract_msg_native),
    "docx": NativeFormatSpec("docx", "Microsoft Word Document (DOCX)", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "vergedocs-native-ooxml", extract_docx),
    "xlsx": NativeFormatSpec("xlsx", "Microsoft Excel Workbook (XLSX)", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "vergedocs-native-ooxml", extract_xlsx),
    "csv": NativeFormatSpec("csv", "Comma/Delimited Values (CSV)", "text/csv", "vergedocs-native-csv", extract_csv),
    "xps": NativeFormatSpec("xps", "XML Paper Specification (XPS/OXPS)", "application/vnd.ms-xpsdocument", "vergedocs-native-xps", extract_xps),
    "pub": NativeFormatSpec("pub", "Microsoft Publisher (PUB)", "application/x-mspublisher", "vergedocs-native-ole2-pub", extract_pub_native),
    "wpd": NativeFormatSpec("wpd", "WordPerfect Document (WPD)", "application/vnd.wordperfect", "vergedocs-native-wpd", extract_wpd_native),
    "mpp": NativeFormatSpec("mpp", "Microsoft Project Schedule (MPP)", "application/vnd.ms-project", "vergedocs-native-ole2-mpp", extract_mpp_native),
    "mdb": NativeFormatSpec("mdb", "Microsoft Access Legacy Database (MDB)", "application/x-msaccess", "vergedocs-native-jet-mdb", lambda data, **kw: extract_access_native(data, ext="mdb", **kw)),
    "accdb": NativeFormatSpec("accdb", "Microsoft Access Database (ACCDB)", "application/x-msaccess", "vergedocs-native-ace-accdb", lambda data, **kw: extract_access_native(data, ext="accdb", **kw)),
    "pst": NativeFormatSpec("pst", "Microsoft Outlook Personal Storage (PST)", "application/vnd.ms-outlook", "vergedocs-native-pst", extract_pst_native),
    "txt": NativeFormatSpec("txt", "Plain Text Document (TXT)", "text/plain", "vergedocs-native-text", extract_txt),
    "md": NativeFormatSpec("md", "Markdown Document (MD)", "text/markdown", "vergedocs-native-markdown", extract_md),
    "json": NativeFormatSpec("json", "JSON Document (JSON)", "application/json", "vergedocs-native-json", extract_json),
}

FORMAT_ALIASES: dict[str, str] = {
    "oxps": "xps",
    "tsv": "csv",
}

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    f".{ext}" for ext in (*NATIVE_FORMATS.keys(), *FORMAT_ALIASES.keys())
)


def detect_format(data: bytes, filename: str | None = None, format_hint: str | None = None) -> str:
    """Resolve canonical format identifier from explicit hint, filename extension, or content sniffing."""
    candidate = ""
    if format_hint:
        candidate = format_hint.strip().lower().lstrip(".")
    elif filename:
        candidate = Path(filename).suffix.lower().lstrip(".")

    candidate = FORMAT_ALIASES.get(candidate, candidate)

    if candidate in ("", "txt") and _looks_like_irs_fire(data):
        return "fire"

    if candidate in NATIVE_FORMATS:
        return candidate

    head = data[:512]
    if head.lstrip().startswith(b"{\\rtf"):
        return "rtf"
    if head.startswith(b"ERMHDR\t") or b"\n%T\t" in data[:2048]:
        return "xer"
    if head.startswith(b"From "):
        return "mbox"
    if head.startswith(b"!BDN"):
        return "pst"
    if head.startswith(b"\xffWPC"):
        return "wpd"
    if len(head) >= 20 and head[4:20] == b"Standard Jet DB\x00":
        return "mdb"
    if len(head) >= 20 and head[4:20] == b"Standard ACE DB\x00":
        return "accdb"
    if is_ole2(data):
        try:
            ole = parse_ole2(data)
            lower_paths = {p.lower() for p in ole.streams.keys()}
            if any("__substg1.0" in p or "__properties_version1.0" in p for p in lower_paths):
                return "msg"
            if any("quill" in p or p.rsplit("/", 1)[-1] == "contents" for p in lower_paths):
                return "pub"
            if any("props" in p or "tbknd" in p or "project" in p for p in lower_paths):
                return "mpp"
        except OLE2ParseError:
            pass
    if head.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                names = set(zf.namelist())
                if "word/document.xml" in names:
                    return "docx"
                if "xl/workbook.xml" in names:
                    return "xlsx"
                if any(n.startswith("visio/pages/") for n in names):
                    return "vsdx"
                if any(n.lower().endswith(".fpage") for n in names):
                    return "xps"
                if "mimetype" in names:
                    mt = zf.read("mimetype").decode("ascii", errors="ignore").strip()
                    if "spreadsheet" in mt:
                        return "ods"
                    if "presentation" in mt:
                        return "odp"
                    if "text" in mt:
                        return "odt"
        except zipfile.BadZipFile:
            pass

    raise UnsupportedFormatError(candidate or "unknown")


def extract_document(
    data: bytes,
    *,
    filename: str | None = None,
    format_hint: str | None = None,
    redact: str = "off",
    unmask_tin: bool = False,
) -> dict[str, Any]:
    """Extract a document strictly in memory with zero external binaries or network calls."""
    ext_hint = Path(filename).suffix.lower().lstrip(".") if filename else ""
    if not data:
        if ext_hint in ("txt", "md"):
            return {
                "format": ext_hint,
                "media_type": NATIVE_FORMATS[ext_hint].media_type,
                "engine": NATIVE_FORMATS[ext_hint].engine,
                "elapsed_ms": 0.0,
                "metadata": {"char_count": 0},
                "tables": [],
                "markdown": "",
                "redaction": {"profile": validate_profile(redact), "total_redactions": 0, "by_type": {}},
            }
        raise ExtractionError("empty_payload", "Document payload is empty.", status_code=400)

    try:
        redact_profile = validate_profile(redact)
    except ValueError as exc:
        raise ExtractionError("invalid_redact_profile", str(exc), status_code=400) from exc

    start = time.perf_counter()
    fmt = detect_format(data, filename=filename, format_hint=format_hint)
    opts = {"unmask_tin": unmask_tin}

    try:
        spec = NATIVE_FORMATS[fmt]
        raw_res = spec.extractor(data, **opts)
    except ExtractionError:
        raise
    except (ET.ParseError, zipfile.BadZipFile, zlib.error, struct.error, KeyError, ValueError, EOFError, OLE2ParseError) as exc:
        raise ExtractionError(
            "parse_error",
            f"Malformed or corrupted .{fmt} document container: {type(exc).__name__}.",
            status_code=422,
        ) from exc

    markdown = raw_res.get("markdown", "")
    metadata = dict(raw_res.get("metadata", {}))
    tables = list(raw_res.get("tables", []))

    markdown, tables, metadata, redaction_audit = redact_extraction_payload(
        markdown,
        tables,
        metadata,
        profile=redact_profile,
    )
    if redact_profile != "off":
        metadata["redaction"] = redaction_audit

    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)

    return {
        "format": fmt,
        "media_type": spec.media_type,
        "engine": spec.engine,
        "elapsed_ms": elapsed_ms,
        "metadata": metadata,
        "tables": tables,
        "markdown": markdown,
        "redaction": redaction_audit,
    }
