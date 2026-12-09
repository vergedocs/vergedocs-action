"""Comprehensive test suite for VergeDocs PII & Legacy Document Compliance Gate."""

from __future__ import annotations

import ast
import io
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.scanner import main as scanner_main, scan_paths

TEST_SSN = "123-45-6789"
TEST_ITIN = "912-75-4321"
TEST_EIN = "12-3456789"
TEST_CC = "4111-1111-1111-1111"
TEST_EMAIL = "compliance.audit@example.org"
TEST_PHONE = "(415) 555-0199"
TEST_DOB = "DOB: 1984-07-19"
TEST_MRN = "MRN: PAT-998812"


# ---------------------------------------------------------------------------
# Helpers to build authentic binary / archive fixtures in memory
# ---------------------------------------------------------------------------


def _make_ods_bytes(rows: list[list[str]]) -> bytes:
    row_xml_parts = []
    for row in rows:
        cells = "".join(
            f'<table:table-cell office:value-type="string"><text:p>{cell}</text:p></table:table-cell>'
            for cell in row
        )
        row_xml_parts.append(f"<table:table-row>{cells}</table:table-row>")
    content_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<office:document-content '
        'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        "<office:body><office:spreadsheet>"
        f'<table:table table:name="AuditSheet">{"".join(row_xml_parts)}</table:table>'
        "</office:spreadsheet></office:body></office:document-content>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("mimetype", "application/vnd.oasis.opendocument.spreadsheet")
        zf.writestr("content.xml", content_xml.encode("utf-8"))
    return buf.getvalue()


def _make_vsdx_bytes(shape_texts: list[str]) -> bytes:
    shapes_xml = "".join(
        f'<Shape ID="{idx}" NameU="Process{idx}"><Text>{txt}</Text></Shape>'
        for idx, txt in enumerate(shape_texts, start=1)
    )
    page_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<PageContents xmlns="http://schemas.microsoft.com/office/visio/2012/main">'
        f"<Shapes>{shapes_xml}</Shapes>"
        "</PageContents>"
    )
    pages_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Pages xmlns="http://schemas.microsoft.com/office/visio/2012/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<Page ID="0" Name="Architecture"><Rel r:id="rId1"/></Page>'
        "</Pages>"
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Target="page1.xml" '
        'Type="http://schemas.microsoft.com/visio/2010/relationships/page"/>'
        "</Relationships>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("visio/pages/pages.xml", pages_xml)
        zf.writestr("visio/pages/_rels/pages.xml.rels", rels_xml)
        zf.writestr("visio/pages/page1.xml", page_xml)
    return buf.getvalue()


def _make_docx_bytes(paragraphs: list[str]) -> bytes:
    p_xml = "".join(f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paragraphs)
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{p_xml}</w:body></w:document>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", doc_xml)
    return buf.getvalue()


def _make_fire_record(rec_type: str, fields: dict[tuple[int, int], str]) -> str:
    buf = [" "] * 750
    buf[0] = rec_type
    for (start, end), val in fields.items():
        width = end - start
        padded = val[:width].ljust(width)
        buf[start:end] = list(padded)
    return "".join(buf)


def _make_fire_bytes(payee_tin: str = "123456789", payer_tin: str = "123456789") -> bytes:
    t_rec = _make_fire_record("T", {(1, 5): "2025", (6, 15): payer_tin, (29, 69): "ACME FILING CORP"})
    a_rec = _make_fire_record("A", {(1, 5): "2025", (11, 20): payer_tin, (25, 27): "NE", (52, 92): "ACME PAYER LLC"})
    b_rec = _make_fire_record(
        "B",
        {
            (1, 5): "2025",
            (10, 11): "2",
            (11, 20): payee_tin,
            (54, 66): "000000150000",
            (286, 326): "JANE DOE",
        },
    )
    f_rec = _make_fire_record("F", {(1, 9): "00000001", (49, 57): "00000001"})
    return ("\n".join([t_rec, a_rec, b_rec, f_rec]) + "\n").encode("utf-8")


# ---------------------------------------------------------------------------
# Tests (>= 16 required)
# ---------------------------------------------------------------------------


def test_01_clean_scan_passes(tmp_path: Path) -> None:
    clean_dir = REPO_ROOT / "tests" / "fixtures" / "clean"
    sarif_out = tmp_path / "clean.sarif"
    res = scan_paths(paths=str(clean_dir), profile="strict", fail_on_findings=True, sarif_output=str(sarif_out))
    assert res["exit_code"] == 0
    assert res["findings_count"] == 0
    assert res["files_scanned"] >= 2
    assert sarif_out.is_file()


def test_02_pii_triggers_fail_exit_1(tmp_path: Path) -> None:
    doc = tmp_path / "notes.txt"
    doc.write_text(f"Employee SSN is {TEST_SSN}\n", encoding="utf-8")
    res = scan_paths(paths=str(tmp_path), profile="strict", fail_on_findings=True, sarif_output=str(tmp_path / "out.sarif"))
    assert res["findings_count"] == 1
    assert res["findings"][0]["rule_id"] == "VD-PII-SSN"
    assert res["exit_code"] == 1


def test_03_fail_on_findings_false_returns_exit_0(tmp_path: Path) -> None:
    doc = tmp_path / "card.md"
    doc.write_text(f"# Payment\nCard: {TEST_CC}\n", encoding="utf-8")
    res = scan_paths(paths=str(tmp_path), profile="strict", fail_on_findings=False, sarif_output=str(tmp_path / "out.sarif"))
    assert res["findings_count"] == 1
    assert res["findings"][0]["rule_id"] == "VD-PII-CC"
    assert res["exit_code"] == 0


def test_04_hipaa_profile_scope(tmp_path: Path) -> None:
    doc = tmp_path / "patient.txt"
    doc.write_text(f"{TEST_DOB}\n{TEST_MRN}\nEIN: {TEST_EIN}\n", encoding="utf-8")
    res = scan_paths(paths=str(tmp_path), profile="hipaa", fail_on_findings=True, sarif_output=str(tmp_path / "hipaa.sarif"))
    rules = {f["rule_id"] for f in res["findings"]}
    assert "VD-HIPAA-DOB" in rules
    assert "VD-HIPAA-MRN" in rules
    assert "VD-PII-EIN" not in rules
    assert res["exit_code"] == 1


def test_05_tax_1099_profile_scope(tmp_path: Path) -> None:
    doc = tmp_path / "vendor.txt"
    doc.write_text(
        f"Payer EIN: {TEST_EIN}\nContractor ITIN: {TEST_ITIN}\nSecondary: 945-81-2233\n{TEST_DOB}\n{TEST_MRN}\n",
        encoding="utf-8",
    )
    res = scan_paths(paths=str(tmp_path), profile="tax_1099", fail_on_findings=True, sarif_output=str(tmp_path / "tax.sarif"))
    rules = {f["rule_id"] for f in res["findings"]}
    assert "VD-PII-EIN" in rules
    assert "VD-PII-TIN" in rules
    assert "VD-PII-ITIN" in rules
    assert "VD-HIPAA-DOB" not in rules
    assert "VD-HIPAA-MRN" not in rules


def test_06_off_profile_skips_scanning(tmp_path: Path) -> None:
    doc = tmp_path / "secret.txt"
    doc.write_text(f"SSN {TEST_SSN} CC {TEST_CC}", encoding="utf-8")
    res = scan_paths(paths=str(tmp_path), profile="off", fail_on_findings=True, sarif_output=str(tmp_path / "off.sarif"))
    assert res["findings_count"] == 0
    assert res["exit_code"] == 0


def test_07_sarif_210_schema_and_zero_raw_pii_leak(tmp_path: Path) -> None:
    doc = tmp_path / "sensitive.txt"
    doc.write_text(
        f"Holder SSN {TEST_SSN} paid with {TEST_CC} email {TEST_EMAIL} phone {TEST_PHONE}",
        encoding="utf-8",
    )
    sarif_path = tmp_path / "compliance.sarif"
    res = scan_paths(paths=str(tmp_path), profile="strict", fail_on_findings=True, sarif_output=str(sarif_path))
    assert res["findings_count"] >= 4

    raw_sarif_text = sarif_path.read_text(encoding="utf-8")
    # Critical security invariant: NO raw PII digits/values anywhere in SARIF JSON
    for secret in (TEST_SSN, TEST_CC, TEST_EMAIL, TEST_PHONE):
        assert secret not in raw_sarif_text

    assert "[SSN_REDACTED]" in raw_sarif_text
    assert "[CC_REDACTED]" in raw_sarif_text

    sarif = json.loads(raw_sarif_text)
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-schema-2.1.0.json")
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "VergeDocs Compliance Gate"
    assert run["tool"]["driver"]["informationUri"] == "https://vergedocs.com/airgap/"
    assert len(run["tool"]["driver"]["rules"]) >= 4
    assert len(run["results"]) == res["findings_count"]
    for item in run["results"]:
        loc = item["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "sensitive.txt"
        assert loc["region"]["startLine"] >= 1
        assert loc["region"]["startColumn"] >= 1
        assert loc["region"]["snippet"]["text"]


def test_08_extract_xer_detects_pii(tmp_path: Path) -> None:
    xer_content = (
        "ERMHDR\t20.12\t2026-01-15\tProject\tvergedocs\tDemo\tUSD\n"
        "%T\tPROJECT\n%F\tproj_id\tproj_short_name\n%R\t1\tPRJ-1\n"
        "%T\tTASK\n%F\ttask_id\ttask_code\ttask_name\twbs_id\n"
        f"%R\t10\tA10\tVerify contractor {TEST_SSN}\t1\n%E\n"
    )
    (tmp_path / "schedule.xer").write_text(xer_content, encoding="utf-8")
    res = scan_paths(paths=str(tmp_path), profile="strict", sarif_output=str(tmp_path / "xer.sarif"))
    assert res["findings_count"] == 1
    assert res["findings"][0]["rule_id"] == "VD-PII-SSN"


def test_09_extract_ods_detects_pii(tmp_path: Path) -> None:
    ods_bytes = _make_ods_bytes([["Name", "Card"], ["Vendor A", TEST_CC]])
    (tmp_path / "ledger.ods").write_bytes(ods_bytes)
    res = scan_paths(paths=str(tmp_path), profile="strict", sarif_output=str(tmp_path / "ods.sarif"))
    assert res["findings_count"] == 1
    assert res["findings"][0]["rule_id"] == "VD-PII-CC"


def test_10_extract_rtf_detects_pii(tmp_path: Path) -> None:
    rtf = (
        "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Arial;}}"
        f"\\pard Patient {TEST_MRN} and {TEST_SSN}\\par}}"
    )
    (tmp_path / "memo.rtf").write_text(rtf, encoding="utf-8")
    res = scan_paths(paths=str(tmp_path), profile="hipaa", sarif_output=str(tmp_path / "rtf.sarif"))
    rules = {f["rule_id"] for f in res["findings"]}
    assert "VD-HIPAA-MRN" in rules
    assert "VD-PII-SSN" in rules


def test_11_extract_vsdx_detects_pii(tmp_path: Path) -> None:
    vsdx_bytes = _make_vsdx_bytes([f"Billing Node ({TEST_EMAIL})", "Gateway"])
    (tmp_path / "diagram.vsdx").write_bytes(vsdx_bytes)
    res = scan_paths(paths=str(tmp_path), profile="strict", sarif_output=str(tmp_path / "vsdx.sarif"))
    assert res["findings_count"] == 1
    assert res["findings"][0]["rule_id"] == "VD-PII-EMAIL"


def test_12_extract_fire_1099_detects_unmasked_tins(tmp_path: Path) -> None:
    fire_bytes = _make_fire_bytes(payee_tin="123456789", payer_tin="123456789")
    (tmp_path / "filing_2025.fire").write_bytes(fire_bytes)
    sarif_path = tmp_path / "fire.sarif"
    res = scan_paths(paths=str(tmp_path), profile="tax_1099", sarif_output=str(sarif_path))
    rules = {f["rule_id"] for f in res["findings"]}
    assert "VD-PII-SSN" in rules
    assert "VD-PII-EIN" in rules
    sarif_raw = sarif_path.read_text(encoding="utf-8")
    assert TEST_SSN not in sarif_raw
    assert TEST_EIN not in sarif_raw


def test_13_corrupt_archive_flagged_cleanly_without_crash(tmp_path: Path) -> None:
    (tmp_path / "broken.docx").write_bytes(b"NOT_A_VALID_ZIP_OR_DOCX_PAYLOAD")
    res = scan_paths(paths=str(tmp_path), profile="strict", sarif_output=str(tmp_path / "corrupt.sarif"))
    assert res["exit_code"] == 1
    assert res["findings_count"] == 1
    assert res["findings"][0]["rule_id"] == "VD-SEC-CORRUPT-DOC"


def test_14_zip_bomb_flagged_cleanly(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr("word/document.xml", b"0" * (2 * 1024 * 1024))
    (tmp_path / "bomb.docx").write_bytes(buf.getvalue())
    res = scan_paths(paths=str(tmp_path), profile="strict", sarif_output=str(tmp_path / "bomb.sarif"))
    assert res["exit_code"] == 1
    assert res["findings"][0]["rule_id"] == "VD-SEC-ZIP-BOMB"


def test_15_path_traversal_archive_flagged_cleanly(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../etc/passwd", "root:x:0:0:")
        zf.writestr("content.xml", "<office:document-content/>")
    (tmp_path / "traversal.ods").write_bytes(buf.getvalue())
    res = scan_paths(paths=str(tmp_path), profile="strict", sarif_output=str(tmp_path / "trav.sarif"))
    assert res["exit_code"] == 1
    assert res["findings"][0]["rule_id"] == "VD-SEC-PATH-TRAVERSAL"


def test_16_github_step_summary_and_output_emission(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target_dir = tmp_path / "docs"
    target_dir.mkdir()
    (target_dir / "hr.docx").write_bytes(_make_docx_bytes([f"SSN on file: {TEST_SSN}"]))

    gh_out = tmp_path / "github_output.txt"
    gh_sum = tmp_path / "github_summary.md"
    sarif_out = tmp_path / "report.sarif"

    monkeypatch.setenv("GITHUB_OUTPUT", str(gh_out))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(gh_sum))

    rc = scanner_main(
        [
            "--paths",
            str(target_dir),
            "--profile",
            "strict",
            "--fail-on-findings",
            "true",
            "--sarif-output",
            str(sarif_out),
        ]
    )
    assert rc == 1

    out_text = gh_out.read_text(encoding="utf-8")
    assert "findings-count=1" in out_text
    assert "files-scanned=1" in out_text
    assert "sarif-file=" in out_text

    sum_text = gh_sum.read_text(encoding="utf-8")
    assert "VD-PII-SSN" in sum_text
    assert "[SSN_REDACTED]" in sum_text
    assert "https://vergedocs.com/airgap/" in sum_text
    assert TEST_SSN not in sum_text


def test_17_exclude_paths_and_max_files(tmp_path: Path) -> None:
    ignored = tmp_path / "node_modules"
    ignored.mkdir()
    (ignored / "leak.txt").write_text(f"SSN {TEST_SSN}", encoding="utf-8")

    for idx in range(5):
        (tmp_path / f"clean_{idx}.txt").write_text(f"Record {idx} clean.", encoding="utf-8")

    res = scan_paths(
        paths=str(tmp_path),
        profile="strict",
        exclude_paths=".git,.venv,node_modules",
        max_files=3,
        sarif_output=str(tmp_path / "limit.sarif"),
    )
    assert res["files_scanned"] == 3
    assert res["truncated"] is True
    assert res["findings_count"] == 0
    assert res["exit_code"] == 0


def test_18_action_yml_valid_and_complete() -> None:
    action_file = REPO_ROOT / "action.yml"
    data = yaml.safe_load(action_file.read_text(encoding="utf-8"))
    assert data["name"] == "VergeDocs PII & Legacy Document Compliance Gate"
    assert data["branding"] == {"icon": "shield", "color": "green"}
    assert data["runs"]["using"] == "composite"

    expected_inputs = {"paths", "profile", "fail-on-findings", "sarif-output", "max-files", "exclude-paths"}
    assert set(data["inputs"].keys()) == expected_inputs
    assert data["inputs"]["profile"]["default"] == "strict"
    assert data["inputs"]["max-files"]["default"] == "500"

    expected_outputs = {"findings-count", "files-scanned", "sarif-file"}
    assert set(data["outputs"].keys()) == expected_outputs


def test_19_engine_has_zero_network_or_pip_imports() -> None:
    forbidden_modules = {"urllib", "http", "requests", "httpx", "aiohttp", "socket", "subprocess", "yaml", "pytest"}
    for py_file in (REPO_ROOT / "src").glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top not in forbidden_modules, f"{py_file.name} imports forbidden module {top}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top not in forbidden_modules, f"{py_file.name} imports forbidden module {top}"


def test_20_cli_subprocess_json_and_docx_scan(tmp_path: Path) -> None:
    (tmp_path / "payload.json").write_text(
        json.dumps({"contractor": {"name": "Vendor", "ssn": TEST_SSN}}),
        encoding="utf-8",
    )
    sarif_out = tmp_path / "sub.sarif"
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "src" / "scanner.py"),
            "--paths",
            str(tmp_path),
            "--profile",
            "strict",
            "--fail-on-findings",
            "false",
            "--sarif-output",
            str(sarif_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "findings_count=1" in proc.stdout
    assert TEST_SSN not in sarif_out.read_text(encoding="utf-8")
