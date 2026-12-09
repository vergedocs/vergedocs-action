"""VergeDocs Airgap — Deterministic In-Memory PII / HIPAA / Tax Redaction Engine.

Zero-egress, zero-retention redaction and compliance detection engine supporting
configurable compliance profiles (``off``, ``strict``, ``hipaa``, ``tax_1099``),
deterministic placeholders, and structured audit counts.

Copyright (c) 2026 VergeDocs — https://vergedocs.com
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

VALID_PROFILES = ("off", "strict", "hipaa", "tax_1099")

_PROFILE_ENTITY_TYPES: dict[str, frozenset[str]] = {
    "off": frozenset(),
    "strict": frozenset({"SSN", "EIN", "TIN", "ITIN", "EMAIL", "PHONE", "CC", "DOB", "MRN", "IP"}),
    "hipaa": frozenset({"SSN", "EMAIL", "PHONE", "CC", "DOB", "MRN", "IP"}),
    "tax_1099": frozenset({"SSN", "EIN", "TIN", "ITIN", "EMAIL", "PHONE", "CC"}),
}

RULE_ID_MAP: dict[str, str] = {
    "SSN": "VD-PII-SSN",
    "EIN": "VD-PII-EIN",
    "TIN": "VD-PII-TIN",
    "ITIN": "VD-PII-ITIN",
    "CC": "VD-PII-CC",
    "EMAIL": "VD-PII-EMAIL",
    "PHONE": "VD-PII-PHONE",
    "DOB": "VD-HIPAA-DOB",
    "MRN": "VD-HIPAA-MRN",
    "IP": "VD-PII-IP",
}

# Pre-compiled entity detectors (overlap resolution picks earliest/longest).
_SSN_RE = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_ITIN_RE = re.compile(r"\b9\d{2}-(?:7[0-9]|8[0-8]|9[0-24-9])-(?!0000)\d{4}\b")
_EIN_RE = re.compile(r"\b(?!00)\d{2}-(?!0000000)\d{7}\b")
_TIN_LABELED_RE = re.compile(
    r"(?i)\b(?:tin|itin|ptin|payer[_\s]*tin|payee[_\s]*tin|transmitter[_\s]*tin)\s*[:=#]?\s*"
    r"(\*{2,3}-?\*{2,3}-?\d{4}|\d{3}-\d{2}-\d{4}|\d{2}-\d{7}|\d{9})\b"
)
_TIN_MASKED_RE = re.compile(r"(?<!\w)(?:\*{3}-\*{2}-\d{4}|\*{2}-\*{3}\d{4})(?!\w)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b"
)
_CC_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_DOB_RE = re.compile(
    r"(?i)\b(?:dob|date\s+of\s+birth|birth\s*date)\s*[:=#]?\s*"
    r"(?:\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{2,4})\b"
)
_MRN_RE = re.compile(
    r"(?i)\b(?:mrn|medical\s+record(?:\s+number|#)?|patient[_\s]*id)\s*[:=#]?\s*"
    r"[A-Z0-9][A-Z0-9-]{3,15}\b"
)
_IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)


class RedactionError(ValueError):
    """Raised when an invalid redaction profile or configuration is supplied."""


def validate_profile(profile: str | None) -> str:
    """Normalize and validate a redaction profile string."""
    if profile is None or not str(profile).strip():
        return "off"
    norm = str(profile).strip().lower()
    if norm not in VALID_PROFILES:
        raise RedactionError(
            f"Unsupported redaction profile '{profile}'. Expected one of: {', '.join(VALID_PROFILES)}."
        )
    return norm


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1 and digits[0] == "0":
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


@dataclass
class RedactionAudit:
    """Structured audit counts for a redaction pass (contains zero PII values)."""

    profile: str
    total_redactions: int = 0
    by_type: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "total_redactions": self.total_redactions,
            "by_type": dict(sorted(self.by_type.items())),
        }


class Redactor:
    """Deterministic indexed-placeholder PII/HIPAA/Tax redactor."""

    def __init__(self, profile: str = "off", *, static_redacted_labels: bool = False) -> None:
        self.profile = validate_profile(profile)
        self.static_redacted_labels = static_redacted_labels
        self._enabled_types = _PROFILE_ENTITY_TYPES[self.profile]
        self._counters: dict[str, int] = {}
        self._value_map: dict[tuple[str, str], str] = {}
        self._counts: dict[str, int] = {}
        self._total = 0

    def _placeholder_for(self, entity_type: str, raw_value: str) -> str:
        if self.static_redacted_labels:
            self._counts[entity_type] = self._counts.get(entity_type, 0) + 1
            self._total += 1
            return f"[{entity_type}_REDACTED]"

        norm_val = raw_value.strip()
        if entity_type in ("CC", "PHONE", "SSN", "EIN", "ITIN"):
            key_val = re.sub(r"\s+", " ", norm_val)
        elif entity_type == "EMAIL":
            key_val = norm_val.lower()
        else:
            key_val = norm_val

        key = (entity_type, key_val)
        placeholder = self._value_map.get(key)
        if placeholder is None:
            idx = self._counters.get(entity_type, 0) + 1
            self._counters[entity_type] = idx
            placeholder = f"[{entity_type}_{idx}]"
            self._value_map[key] = placeholder

        self._counts[entity_type] = self._counts.get(entity_type, 0) + 1
        self._total += 1
        return placeholder

    def _collect_matches(self, text: str) -> list[tuple[int, int, str, str]]:
        candidates: list[tuple[int, int, str, str]] = []
        enabled = self._enabled_types

        if "EMAIL" in enabled:
            for m in _EMAIL_RE.finditer(text):
                candidates.append((m.start(), m.end(), "EMAIL", m.group(0)))

        if "TIN" in enabled:
            for m in _TIN_LABELED_RE.finditer(text):
                candidates.append((m.start(1), m.end(1), "TIN", m.group(1)))
            for m in _TIN_MASKED_RE.finditer(text):
                candidates.append((m.start(), m.end(), "TIN", m.group(0)))

        if "SSN" in enabled:
            for m in _SSN_RE.finditer(text):
                candidates.append((m.start(), m.end(), "SSN", m.group(0)))

        if "ITIN" in enabled:
            for m in _ITIN_RE.finditer(text):
                candidates.append((m.start(), m.end(), "ITIN", m.group(0)))

        if "EIN" in enabled:
            for m in _EIN_RE.finditer(text):
                candidates.append((m.start(), m.end(), "EIN", m.group(0)))

        if "CC" in enabled:
            for m in _CC_CANDIDATE_RE.finditer(text):
                raw = m.group(0).strip()
                digits = re.sub(r"\D", "", raw)
                start = m.start() + (len(m.group(0)) - len(m.group(0).lstrip()))
                end = m.end() - (len(m.group(0)) - len(m.group(0).rstrip()))
                if _luhn_valid(digits):
                    candidates.append((start, end, "CC", raw))

        if "PHONE" in enabled:
            for m in _PHONE_RE.finditer(text):
                candidates.append((m.start(), m.end(), "PHONE", m.group(0)))

        if "DOB" in enabled:
            for m in _DOB_RE.finditer(text):
                candidates.append((m.start(), m.end(), "DOB", m.group(0)))

        if "MRN" in enabled:
            for m in _MRN_RE.finditer(text):
                candidates.append((m.start(), m.end(), "MRN", m.group(0)))

        if "IP" in enabled:
            for m in _IP_RE.finditer(text):
                candidates.append((m.start(), m.end(), "IP", m.group(0)))

        if not candidates:
            return []

        priority = {
            "EMAIL": 0,
            "TIN": 1,
            "SSN": 2,
            "ITIN": 3,
            "EIN": 4,
            "CC": 5,
            "DOB": 6,
            "MRN": 7,
            "PHONE": 8,
            "IP": 9,
        }
        candidates.sort(key=lambda c: (c[0], -(c[1] - c[0]), priority.get(c[2], 99)))

        selected: list[tuple[int, int, str, str]] = []
        last_end = -1
        for start, end, etype, val in candidates:
            if start < last_end:
                continue
            selected.append((start, end, etype, val))
            last_end = end
        return selected

    def redact_text(self, text: str) -> str:
        """Redact a single string in place using accumulated deterministic placeholders."""
        if self.profile == "off" or not text:
            return text
        matches = self._collect_matches(text)
        if not matches:
            return text

        out: list[str] = []
        cursor = 0
        for start, end, etype, val in matches:
            if start > cursor:
                out.append(text[cursor:start])
            out.append(self._placeholder_for(etype, val))
            cursor = end
        if cursor < len(text):
            out.append(text[cursor:])
        return "".join(out)

    def redact_value(self, value: Any, *, _skip_keys: frozenset[str] = frozenset()) -> Any:
        """Recursively redact strings inside dicts/lists while preserving structural keys."""
        if self.profile == "off":
            return value
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, list):
            return [self.redact_value(item, _skip_keys=_skip_keys) for item in value]
        if isinstance(value, dict):
            return {
                k: (v if k in _skip_keys else self.redact_value(v, _skip_keys=_skip_keys))
                for k, v in value.items()
            }
        return value

    def audit(self) -> RedactionAudit:
        return RedactionAudit(
            profile=self.profile,
            total_redactions=self._total,
            by_type=dict(self._counts),
        )


_METADATA_SAFE_KEYS = frozenset(
    {
        "format",
        "media_type",
        "engine",
        "parser_tier",
        "ole2_version",
        "project_format",
        "pst_format",
        "wpd_version",
        "engine_signature",
        "format_version",
        "encryption_method",
        "evaluation_watermark",
        "iris_csv_ready",
        "mermaid_diagram",
        "bates_prefix",
        "container_sha256",
        "custody_hash_algorithm",
    }
)


def redact_text(text: str, profile: str = "strict") -> tuple[str, dict[str, Any]]:
    """Redact a text string and return ``(redacted_text, audit_dict)``."""
    redactor = Redactor(profile=profile)
    cleaned = redactor.redact_text(text)
    return cleaned, redactor.audit().to_dict()


def redact_extraction_payload(
    markdown: str,
    tables: list[dict[str, Any]],
    metadata: dict[str, Any],
    *,
    profile: str = "off",
) -> tuple[str, list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    """Redact markdown, tables, and metadata consistently in a single audit pass."""
    redactor = Redactor(profile=profile)
    if redactor.profile == "off":
        return markdown, tables, metadata, redactor.audit().to_dict()

    redacted_md = redactor.redact_text(markdown)
    redacted_tables: list[dict[str, Any]] = []
    for tbl in tables:
        redacted_tables.append(
            {
                **tbl,
                "columns": [redactor.redact_text(str(c)) for c in tbl.get("columns", [])],
                "rows": [
                    [redactor.redact_text(str(cell)) if isinstance(cell, str) else cell for cell in row]
                    for row in tbl.get("rows", [])
                ],
            }
        )
    redacted_meta = redactor.redact_value(metadata, _skip_keys=_METADATA_SAFE_KEYS)
    return redacted_md, redacted_tables, redacted_meta, redactor.audit().to_dict()


def mask_line_for_sarif(line: str, *, max_len: int = 160) -> str:
    """Mask all sensitive tokens in a line using ``[TYPE_REDACTED]`` labels."""
    if not line:
        return ""
    masked = Redactor(profile="strict", static_redacted_labels=True).redact_text(line.strip())
    if len(masked) <= max_len:
        return masked
    return masked[: max_len - 3].rstrip() + "..."


def scan_text_findings(text: str, *, profile: str = "strict") -> list[dict[str, Any]]:
    """Return structured compliance findings without exposing raw PII values."""
    norm_profile = validate_profile(profile)
    if norm_profile == "off" or not text:
        return []

    detector = Redactor(profile=norm_profile, static_redacted_labels=True)
    strict_masker = Redactor(profile="strict", static_redacted_labels=True)
    findings: list[dict[str, Any]] = []

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        matches = detector._collect_matches(raw_line)
        if not matches:
            continue

        # Mask the entire line (or bounded context window for huge minified lines)
        if len(raw_line) <= 4096:
            full_masked = strict_masker.redact_text(raw_line.strip())
            for start, end, etype, _val in matches:
                snippet = full_masked
                if len(snippet) > 160:
                    center = min(len(snippet), max(0, start))
                    win_start = max(0, center - 60)
                    win_end = min(len(snippet), win_start + 160)
                    snippet = snippet[win_start:win_end].strip()
                findings.append(
                    {
                        "rule_id": RULE_ID_MAP.get(etype, f"VD-PII-{etype}"),
                        "entity_type": etype,
                        "line": line_no,
                        "start_col": start + 1,
                        "end_col": end + 1,
                        "masked_snippet": snippet or f"[{etype}_REDACTED]",
                    }
                )
        else:
            for start, end, etype, _val in matches:
                w_start = max(0, start - 100)
                w_end = min(len(raw_line), end + 100)
                # Expand slightly to whitespace so edge tokens are never split mid-PII
                while w_start > 0 and not raw_line[w_start - 1].isspace() and (start - w_start) < 40:
                    w_start -= 1
                while w_end < len(raw_line) and not raw_line[w_end].isspace() and (w_end - end) < 40:
                    w_end += 1
                snippet = strict_masker.redact_text(raw_line[w_start:w_end].strip())[:160]
                findings.append(
                    {
                        "rule_id": RULE_ID_MAP.get(etype, f"VD-PII-{etype}"),
                        "entity_type": etype,
                        "line": line_no,
                        "start_col": start + 1,
                        "end_col": end + 1,
                        "masked_snippet": snippet or f"[{etype}_REDACTED]",
                    }
                )

    return findings
