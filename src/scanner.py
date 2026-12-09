"""VergeDocs PII & Legacy Document Compliance Gate — CLI & Scanner.

Zero-dependency offline compliance gate for GitHub Actions & local CI.
Extracts 20+ legacy and office formats in memory, detects unmasked PII/HIPAA/Tax
identifiers and archive safety hazards, emits SARIF 2.1.0, and writes GitHub
Actions step summaries and outputs.

Copyright (c) 2026 VergeDocs — https://vergedocs.com
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path, PurePosixPath
from typing import Any

# Support running directly as `python src/scanner.py` or as `python -m src.scanner`
if __package__ in (None, ""):
    _REPO_ROOT = str(Path(__file__).resolve().parent.parent)
    if _REPO_ROOT not in sys.path:
        sys.path.insert(0, _REPO_ROOT)

from src.extractors import ExtractionError, SUPPORTED_EXTENSIONS, extract_document
from src.redactor import scan_text_findings, validate_profile
from src.sarif import RULE_CATALOG, build_sarif_report

_ERROR_CODE_TO_RULE: dict[str, str] = {
    "path_traversal_detected": "VD-SEC-PATH-TRAVERSAL",
    "zip_bomb_detected": "VD-SEC-ZIP-BOMB",
    "zip_too_many_entries": "VD-SEC-ZIP-BOMB",
    "encrypted_document": "VD-SEC-ENCRYPTED-DOC",
    "invalid_archive": "VD-SEC-CORRUPT-DOC",
    "parse_error": "VD-SEC-CORRUPT-DOC",
    "empty_payload": "VD-SEC-CORRUPT-DOC",
}


def _parse_bool(raw: str | bool) -> bool:
    if isinstance(raw, bool):
        return raw
    val = str(raw).strip().lower()
    if val in ("true", "1", "yes", "y", "on"):
        return True
    if val in ("false", "0", "no", "n", "off", ""):
        return False
    raise ValueError(f"Invalid boolean value: '{raw}'")


def _parse_list_input(raw: str) -> list[str]:
    items: list[str] = []
    for part in raw.replace("\n", ",").split(","):
        cleaned = part.strip()
        if cleaned:
            items.append(cleaned)
    return items


def _is_excluded(rel_posix: str, exclude_patterns: list[str]) -> bool:
    if not exclude_patterns:
        return False
    parts = PurePosixPath(rel_posix).parts
    for pat in exclude_patterns:
        norm = pat.strip().replace("\\", "/").strip("/")
        if not norm:
            continue
        if norm in parts:
            return True
        if rel_posix == norm or rel_posix.startswith(norm + "/"):
            return True
    return False


def collect_target_files(
    paths_input: str | list[str],
    *,
    exclude_paths: str | list[str] = ".git,.venv,node_modules",
    max_files: int = 500,
    base_dir: Path | None = None,
    sarif_output_path: Path | None = None,
) -> tuple[list[tuple[Path, str]], bool]:
    """Discover supported files deterministically while honoring exclusions and max_files."""
    root = (base_dir or Path.cwd()).resolve()
    raw_paths = _parse_list_input(paths_input) if isinstance(paths_input, str) else list(paths_input)
    if not raw_paths:
        raw_paths = ["."]
    excludes = _parse_list_input(exclude_paths) if isinstance(exclude_paths, str) else list(exclude_paths)

    resolved_sarif = sarif_output_path.resolve() if sarif_output_path else None
    discovered: dict[str, Path] = {}

    for entry in raw_paths:
        candidate = Path(entry)
        if not candidate.is_absolute():
            candidate = (root / candidate).resolve()
        else:
            candidate = candidate.resolve()

        if not candidate.exists():
            continue

        if candidate.is_file():
            if resolved_sarif and candidate == resolved_sarif:
                continue
            if candidate.suffix.lower() not in SUPPORTED_EXTENSIONS:
                continue
            try:
                rel = candidate.relative_to(root).as_posix()
            except ValueError:
                rel = candidate.name
            if not _is_excluded(rel, excludes):
                discovered[rel] = candidate
            continue

        for dirpath, dirnames, filenames in os.walk(candidate):
            cur_dir = Path(dirpath)
            try:
                dir_rel = cur_dir.relative_to(root).as_posix()
            except ValueError:
                dir_rel = ""

            kept_dirs: list[str] = []
            for d in sorted(dirnames):
                sub_rel = f"{dir_rel}/{d}" if dir_rel and dir_rel != "." else d
                if not _is_excluded(sub_rel, excludes):
                    kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fn in sorted(filenames):
                fpath = cur_dir / fn
                if resolved_sarif and fpath.resolve() == resolved_sarif:
                    continue
                if fpath.suffix.lower() not in SUPPORTED_EXTENSIONS:
                    continue
                try:
                    rel = fpath.relative_to(root).as_posix()
                except ValueError:
                    rel = fn
                if _is_excluded(rel, excludes):
                    continue
                discovered[rel] = fpath

    sorted_items = [(discovered[k], k) for k in sorted(discovered.keys())]
    if max_files > 0 and len(sorted_items) > max_files:
        return sorted_items[:max_files], True
    return sorted_items, False


def render_step_summary(
    *,
    profile: str,
    files_scanned: int,
    findings: list[dict[str, Any]],
    sarif_file: str,
    truncated: bool = False,
) -> str:
    """Render a crisp PR Markdown summary table containing zero raw PII."""
    status_badge = "✅ Passed" if not findings else "❌ Failed"
    lines: list[str] = [
        "### VergeDocs PII & Legacy Document Compliance Gate",
        "",
        f"**Status:** {status_badge} — **{len(findings)}** finding(s) across **{files_scanned}** file(s) (profile: `{profile}`)",
        "",
    ]
    if truncated:
        lines.append("> Note: File discovery reached `max-files` limit; increase `max-files` to scan additional documents.")
        lines.append("")

    if findings:
        counts_by_rule: dict[str, int] = {}
        for f in findings:
            rid = str(f["rule_id"])
            counts_by_rule[rid] = counts_by_rule.get(rid, 0) + 1

        lines.extend(
            [
                "| Rule ID | Category | Findings | Redacted Preview |",
                "| --- | --- | ---: | --- |",
            ]
        )
        for rid, count in sorted(counts_by_rule.items()):
            meta = RULE_CATALOG.get(rid, {})
            cat = meta.get("name", rid)
            preview = meta.get("preview", "[REDACTED]")
            lines.append(f"| `{rid}` | {cat} | {count} | `{preview}` |")

        file_counts: dict[str, int] = {}
        for f in findings:
            fp = str(f["file"])
            file_counts[fp] = file_counts.get(fp, 0) + 1

        lines.extend(["", "| File | Findings |", "| --- | ---: |"])
        for fp, cnt in sorted(file_counts.items())[:25]:
            lines.append(f"| `{fp}` | {cnt} |")
        if len(file_counts) > 25:
            lines.append(f"| _({len(file_counts) - 25} more files)_ | — |")
    else:
        lines.extend(
            [
                "| Metric | Value |",
                "| --- | --- |",
                f"| Files Scanned | {files_scanned} |",
                f"| Compliance Profile | `{profile}` |",
                "| Findings | 0 |",
                f"| SARIF Report | `{sarif_file}` |",
            ]
        )

    lines.extend(
        [
            "",
            "---",
            "Zero-egress offline scan powered by [VergeDocs Airgap](https://vergedocs.com/airgap/).",
        ]
    )
    return "\n".join(lines) + "\n"


def scan_paths(
    *,
    paths: str | list[str] = ".",
    profile: str = "strict",
    fail_on_findings: bool = True,
    sarif_output: str = "vergedocs-compliance.sarif",
    max_files: int = 500,
    exclude_paths: str | list[str] = ".git,.venv,node_modules",
    base_dir: Path | None = None,
) -> dict[str, Any]:
    """Run an offline compliance scan across target paths and emit SARIF 2.1.0."""
    norm_profile = validate_profile(profile)
    root = (base_dir or Path.cwd()).resolve()

    sarif_path: Path | None = None
    if sarif_output and sarif_output.strip():
        cand = Path(sarif_output.strip())
        sarif_path = cand if cand.is_absolute() else (root / cand)

    targets, truncated = collect_target_files(
        paths,
        exclude_paths=exclude_paths,
        max_files=max_files,
        base_dir=root,
        sarif_output_path=sarif_path,
    )

    all_findings: list[dict[str, Any]] = []
    files_scanned = 0

    for fpath, rel_posix in targets:
        files_scanned += 1
        if norm_profile == "off":
            continue
        try:
            raw_bytes = fpath.read_bytes()
        except OSError as exc:
            all_findings.append(
                {
                    "file": rel_posix,
                    "rule_id": "VD-SEC-CORRUPT-DOC",
                    "entity_type": "SECURITY",
                    "level": "error",
                    "line": 1,
                    "start_col": 1,
                    "end_col": 1,
                    "masked_snippet": "[CORRUPT_DOCUMENT]",
                    "message": f"Unable to read document ({type(exc).__name__}).",
                }
            )
            continue

        try:
            extracted = extract_document(
                raw_bytes,
                filename=fpath.name,
                redact="off",
                unmask_tin=True,
            )
        except ExtractionError as exc:
            rule_id = _ERROR_CODE_TO_RULE.get(exc.code, "VD-SEC-CORRUPT-DOC")
            rule_meta = RULE_CATALOG.get(rule_id, {})
            all_findings.append(
                {
                    "file": rel_posix,
                    "rule_id": rule_id,
                    "entity_type": "SECURITY",
                    "level": rule_meta.get("level", "error"),
                    "line": 1,
                    "start_col": 1,
                    "end_col": 1,
                    "masked_snippet": rule_meta.get("preview", "[CORRUPT_DOCUMENT]"),
                    "message": exc.message,
                }
            )
            continue

        markdown_text = extracted.get("markdown", "")
        text_findings = scan_text_findings(markdown_text, profile=norm_profile)
        for item in text_findings:
            all_findings.append(
                {
                    "file": rel_posix,
                    **item,
                }
            )

    sarif_doc = build_sarif_report(
        all_findings,
        profile=norm_profile,
        files_scanned=files_scanned,
    )

    written_sarif = ""
    if sarif_path is not None:
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")
        try:
            written_sarif = sarif_path.resolve().relative_to(root).as_posix()
        except ValueError:
            written_sarif = str(sarif_path)

    summary_md = render_step_summary(
        profile=norm_profile,
        files_scanned=files_scanned,
        findings=all_findings,
        sarif_file=written_sarif or sarif_output,
        truncated=truncated,
    )

    findings_count = len(all_findings)
    exit_code = 1 if (fail_on_findings and findings_count > 0) else 0

    return {
        "profile": norm_profile,
        "files_scanned": files_scanned,
        "findings_count": findings_count,
        "findings": all_findings,
        "sarif_file": written_sarif or sarif_output,
        "sarif": sarif_doc,
        "summary_markdown": summary_md,
        "truncated": truncated,
        "exit_code": exit_code,
    }


def _write_github_env_outputs(result: dict[str, Any]) -> None:
    gh_output = os.environ.get("GITHUB_OUTPUT", "").strip()
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as fh:
            fh.write(f"findings-count={result['findings_count']}\n")
            fh.write(f"files-scanned={result['files_scanned']}\n")
            fh.write(f"sarif-file={result['sarif_file']}\n")

    gh_summary = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if gh_summary:
        with open(gh_summary, "a", encoding="utf-8") as fh:
            fh.write(result["summary_markdown"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="VergeDocs PII & Legacy Document Compliance Gate (Zero-Egress Offline Scanner)"
    )
    parser.add_argument("--paths", default=".", help="Comma-separated paths or files to scan")
    parser.add_argument(
        "--profile",
        default="strict",
        choices=["strict", "hipaa", "tax_1099", "off"],
        help="Compliance detection profile",
    )
    parser.add_argument(
        "--fail-on-findings",
        default="true",
        help="Exit non-zero when compliance findings are detected (true/false)",
    )
    parser.add_argument(
        "--sarif-output",
        default="vergedocs-compliance.sarif",
        help="Output path for SARIF 2.1.0 report",
    )
    parser.add_argument("--max-files", type=int, default=500, help="Maximum number of files to scan")
    parser.add_argument(
        "--exclude-paths",
        default=".git,.venv,node_modules",
        help="Comma-separated path segments or prefixes to exclude",
    )

    args = parser.parse_args(argv)
    fail_flag = _parse_bool(args.fail_on_findings)

    result = scan_paths(
        paths=args.paths,
        profile=args.profile,
        fail_on_findings=fail_flag,
        sarif_output=args.sarif_output,
        max_files=args.max_files,
        exclude_paths=args.exclude_paths,
    )

    _write_github_env_outputs(result)

    print(
        f"VergeDocs Compliance Gate: profile={result['profile']} "
        f"files_scanned={result['files_scanned']} findings_count={result['findings_count']} "
        f"sarif={result['sarif_file']}"
    )
    return int(result["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
