"""VergeDocs Compliance Gate — SARIF 2.1.0 Generator.

Emits valid SARIF 2.1.0 JSON reports with defense-in-depth PII masking so raw
SSN, EIN, ITIN, credit card, or PHI values are never written to SARIF snippets.

Copyright (c) 2026 VergeDocs — https://vergedocs.com
"""

from __future__ import annotations

import hashlib
from typing import Any

from .redactor import mask_line_for_sarif

SARIF_SCHEMA_URI = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "VergeDocs Compliance Gate"
TOOL_VERSION = "1.0.0"
TOOL_INFO_URI = "https://vergedocs.com/airgap/"

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "VD-PII-SSN": {
        "id": "VD-PII-SSN",
        "name": "UnmaskedSSN",
        "short": "Unmasked Social Security Number (SSN) detected.",
        "full": "Unmasked US Social Security Number pattern detected in extracted document content.",
        "level": "error",
        "preview": "[SSN_REDACTED]",
        "tags": ["privacy", "pii", "compliance", "ssn"],
    },
    "VD-PII-EIN": {
        "id": "VD-PII-EIN",
        "name": "UnmaskedEIN",
        "short": "Unmasked Employer Identification Number (EIN) detected.",
        "full": "Unmasked IRS Employer Identification Number detected in extracted document content.",
        "level": "error",
        "preview": "[EIN_REDACTED]",
        "tags": ["privacy", "pii", "tax", "ein"],
    },
    "VD-PII-TIN": {
        "id": "VD-PII-TIN",
        "name": "TaxpayerIdentificationNumber",
        "short": "Taxpayer Identification Number (TIN/PTIN) detected.",
        "full": "Taxpayer Identification Number detected in extracted tax or financial document content.",
        "level": "error",
        "preview": "[TIN_REDACTED]",
        "tags": ["privacy", "pii", "tax", "tin"],
    },
    "VD-PII-ITIN": {
        "id": "VD-PII-ITIN",
        "name": "UnmaskedITIN",
        "short": "Unmasked Individual Taxpayer Identification Number (ITIN) detected.",
        "full": "Unmasked IRS Individual Taxpayer Identification Number detected in extracted document content.",
        "level": "error",
        "preview": "[ITIN_REDACTED]",
        "tags": ["privacy", "pii", "tax", "itin"],
    },
    "VD-PII-CC": {
        "id": "VD-PII-CC",
        "name": "UnmaskedPaymentCard",
        "short": "Unmasked Luhn-valid payment card number detected.",
        "full": "Unmasked Luhn-valid credit or debit card number detected in extracted document content.",
        "level": "error",
        "preview": "[CC_REDACTED]",
        "tags": ["privacy", "pci", "pii", "payment-card"],
    },
    "VD-PII-EMAIL": {
        "id": "VD-PII-EMAIL",
        "name": "ExposedEmailAddress",
        "short": "Email address detected in regulated document payload.",
        "full": "Unredacted email address detected in extracted document content.",
        "level": "warning",
        "preview": "[EMAIL_REDACTED]",
        "tags": ["privacy", "pii", "email"],
    },
    "VD-PII-PHONE": {
        "id": "VD-PII-PHONE",
        "name": "ExposedPhoneNumber",
        "short": "Phone number detected in regulated document payload.",
        "full": "Unredacted telephone number detected in extracted document content.",
        "level": "warning",
        "preview": "[PHONE_REDACTED]",
        "tags": ["privacy", "pii", "phone"],
    },
    "VD-HIPAA-DOB": {
        "id": "VD-HIPAA-DOB",
        "name": "ExposedDateOfBirth",
        "short": "Date of birth (PHI) detected.",
        "full": "Labeled date of birth detected in extracted document content under HIPAA/strict profile.",
        "level": "error",
        "preview": "[DOB_REDACTED]",
        "tags": ["privacy", "hipaa", "phi", "dob"],
    },
    "VD-HIPAA-MRN": {
        "id": "VD-HIPAA-MRN",
        "name": "ExposedMedicalRecordNumber",
        "short": "Medical Record Number (MRN) detected.",
        "full": "Medical Record Number or Patient ID detected in extracted document content.",
        "level": "error",
        "preview": "[MRN_REDACTED]",
        "tags": ["privacy", "hipaa", "phi", "mrn"],
    },
    "VD-PII-IP": {
        "id": "VD-PII-IP",
        "name": "ExposedIPAddress",
        "short": "IPv4 address detected in regulated document payload.",
        "full": "Unredacted IPv4 address detected in extracted document content.",
        "level": "warning",
        "preview": "[IP_REDACTED]",
        "tags": ["privacy", "pii", "network"],
    },
    "VD-SEC-PATH-TRAVERSAL": {
        "id": "VD-SEC-PATH-TRAVERSAL",
        "name": "ArchivePathTraversal",
        "short": "Unsafe path traversal entry detected inside document archive.",
        "full": "Document container archive contains an entry with parent directory traversal or absolute path.",
        "level": "error",
        "preview": "[ARCHIVE_BLOCKED]",
        "tags": ["security", "path-traversal", "archive"],
    },
    "VD-SEC-ZIP-BOMB": {
        "id": "VD-SEC-ZIP-BOMB",
        "name": "ZipBombDetected",
        "short": "Suspicious compression ratio or oversized archive container detected.",
        "full": "Document container exceeds safe compression ratio, entry count, or uncompressed size limits.",
        "level": "error",
        "preview": "[ARCHIVE_BLOCKED]",
        "tags": ["security", "zip-bomb", "dos"],
    },
    "VD-SEC-CORRUPT-DOC": {
        "id": "VD-SEC-CORRUPT-DOC",
        "name": "CorruptDocumentContainer",
        "short": "Malformed or corrupted document container could not be parsed.",
        "full": "Document container failed structural integrity checks during offline parsing.",
        "level": "error",
        "preview": "[CORRUPT_DOCUMENT]",
        "tags": ["security", "integrity", "corrupt"],
    },
    "VD-SEC-ENCRYPTED-DOC": {
        "id": "VD-SEC-ENCRYPTED-DOC",
        "name": "EncryptedDocumentContainer",
        "short": "Password-encrypted legacy document cannot be audited offline.",
        "full": "Encrypted document container prevents automated PII compliance inspection.",
        "level": "warning",
        "preview": "[ENCRYPTED_DOCUMENT]",
        "tags": ["security", "encryption", "audit"],
    },
}


def _rule_descriptor(rule_id: str) -> dict[str, Any]:
    meta = RULE_CATALOG.get(
        rule_id,
        {
            "id": rule_id,
            "name": rule_id.replace("-", ""),
            "short": f"Compliance finding for rule {rule_id}.",
            "full": f"Compliance finding detected under rule {rule_id}.",
            "level": "warning",
            "preview": "[REDACTED]",
            "tags": ["compliance"],
        },
    )
    return {
        "id": meta["id"],
        "name": meta["name"],
        "shortDescription": {"text": meta["short"]},
        "fullDescription": {"text": meta["full"]},
        "helpUri": TOOL_INFO_URI,
        "defaultConfiguration": {"level": meta["level"]},
        "properties": {"tags": meta["tags"]},
    }


def build_sarif_report(
    findings: list[dict[str, Any]],
    *,
    profile: str,
    files_scanned: int,
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 document from scanner findings with zero raw PII."""
    rule_ids_seen: list[str] = []
    rule_index_map: dict[str, int] = {}

    for finding in findings:
        rid = str(finding["rule_id"])
        if rid not in rule_index_map:
            rule_index_map[rid] = len(rule_ids_seen)
            rule_ids_seen.append(rid)

    rules = [_rule_descriptor(rid) for rid in rule_ids_seen]
    results: list[dict[str, Any]] = []

    for finding in findings:
        rid = str(finding["rule_id"])
        rule_meta = RULE_CATALOG.get(rid, {})
        level = str(finding.get("level") or rule_meta.get("level") or "warning")
        uri = str(finding["file"]).replace("\\", "/").lstrip("/") or "document"
        line = max(1, int(finding.get("line", 1)))
        start_col = max(1, int(finding.get("start_col", 1)))
        end_col = max(start_col, int(finding.get("end_col", start_col)))

        raw_snippet = str(finding.get("masked_snippet", "") or rule_meta.get("preview", "[REDACTED]"))
        safe_snippet = mask_line_for_sarif(raw_snippet) or str(rule_meta.get("preview", "[REDACTED]"))

        raw_message = str(
            finding.get("message")
            or f"{rule_meta.get('short', rid)} ({rule_meta.get('preview', '[REDACTED]')})"
        )
        safe_message = mask_line_for_sarif(raw_message, max_len=240)

        fp_src = f"{uri}|{rid}|{line}|{safe_snippet}".encode("utf-8")
        fp_hash = hashlib.sha256(fp_src).hexdigest()[:32]

        results.append(
            {
                "ruleId": rid,
                "ruleIndex": rule_index_map[rid],
                "level": level,
                "message": {"text": safe_message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": uri,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {
                                "startLine": line,
                                "startColumn": start_col,
                                "endColumn": end_col,
                                "snippet": {"text": safe_snippet},
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": fp_hash,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": TOOL_INFO_URI,
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "profile": profile,
                            "filesScanned": files_scanned,
                            "findingsCount": len(results),
                        },
                    }
                ],
                "results": results,
            }
        ],
    }
