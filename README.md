# VergeDocs PII & Legacy Document Compliance Gate

**Zero-egress, zero-dependency GitHub Action** that scans legacy binary documents, spreadsheets, emails, tax filings, and project schedules in memory—blocking unmasked PII, HIPAA PHI, IRS 1099 TINs, payment cards, and malformed/malicious archives before they merge.

> **Why teams pair VergeDocs with code secret scanners:** Tools like Gitleaks and TruffleHog inspect source code and text patterns, leaving blind spots in committed `.xlsx`, `.ods`, `.msg`, `.eml`, `.pst`, `.mpp`, `.xer`, `.vsdx`, `.pub`, `.mdb`, `.wpd`, and IRS FIRE `1099` files. VergeDocs unpacks and scans 20+ binary and structured formats in RAM with **zero Docker pulls**, **zero `pip install`**, **zero outbound API calls**, and **redacted SARIF 2.1.0** (`[TYPE_REDACTED]`) so raw SSNs and card numbers never leak into CI logs.

- **100% Offline & Zero Telemetry:** Pure Python 3.10+ stdlib engine. No `pip install`, no Docker image pull, no outbound network calls, no organization license key gates, and zero telemetry.
- **20+ Native Binary & Legacy Parsers:** Catches SSNs, EINs, TINs, HIPAA MRNs/DOBs, and payment cards buried inside `.xer`, `.mpp`, `.vsdx`, `.msg`, `.pst`, `.eml`, `.mbox`, `.pub`, `.mdb`, `.accdb`, `.ods`, `.odt`, `.odp`, `.xlsx`, `.docx`, `.rtf`, `.xps`, `.wpd`, and IRS Pub. 1220 `1099` files—where code-only regex scanners fail or require heavy `.ignore` allowlists.
- **Redacted SARIF 2.1.0 Output:** Emits valid SARIF 2.1.0 for GitHub Code Scanning while masking all sensitive tokens (`[SSN_REDACTED]`, `[CC_REDACTED]`, `[EIN_REDACTED]`, etc.) so raw PII never leaks into CI artifacts.
- **Archive & Container Safety:** Flags corrupt containers, zip bombs, and path-traversal archive entries without crashing.

## Why VergeDocs vs. Code-Only & SaaS Scanners

| Capability | VergeDocs Compliance Gate | Code-Only Regex Scanners (`Gitleaks`) | Live-Verify / Docker Scanners (`TruffleHog`) | Cloud SaaS DLP (`Nightfall`) |
| :--- | :--- | :--- | :--- | :--- |
| **Legacy Binary Docs** (`.xer`, `.mpp`, `.msg`, `.pst`, `.pub`, `.mdb`, `.fire`) | **20+ native in-memory parsers** | Code/text regex only; noisy on binaries | Archive/image strings; misses binary schema | Cloud upload / API required |
| **Zero-Egress Airgap Execution** | **100% offline stdlib** (`0` HTTP calls) | Local CLI; org GitHub Action needs license key | Live verification makes outbound API calls | Requires external SaaS API & tokens |
| **CI Startup Overhead** | **< 1s** (`0` Docker pull, `0` pip) | Fast Go binary | Docker container pull + history scan latency | SaaS webhook / polling |
| **SARIF & Log PII Safety** | **Mandatory `[TYPE_REDACTED]` masking** | Raw match tuning via `.gitleaksignore` | Raw/verified secret triage | External SaaS dashboard |
| **Licensing & Seat Model** | **MIT Open Source** (unlimited org repos) | Commercial key required for GitHub orgs | AGPL-3.0 OSS / Enterprise tier | Per-seat annual SaaS contract |

**Common CI/CD Keywords & Use Cases:** `pii scanner github action`, `hipaa compliance ci gate`, `irs 1099 tin scanner`, `sarif pii redaction`, `scan binary documents github actions`, `zero egress secret and pii gate`, `legacy office document dlp`.

---

## Quick Start

```yaml
name: Document Compliance Gate

on:
  pull_request:
  push:
    branches: [main]

jobs:
  vergedocs-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Run VergeDocs Compliance Gate
        id: compliance
        uses: vergedocs/vergedocs-action@v1
        with:
          paths: "."
          profile: "strict"
          fail-on-findings: "true"
          sarif-output: "vergedocs-compliance.sarif"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.compliance.outputs.sarif-file }}
```

---

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `paths` | `.` | Comma-separated files or directories to scan. |
| `profile` | `strict` | Detection profile: `strict`, `hipaa`, `tax_1099`, or `off`. |
| `fail-on-findings` | `true` | Exit with code `1` when findings are detected (`true` or `false`). |
| `sarif-output` | `vergedocs-compliance.sarif` | Output path for the generated SARIF 2.1.0 JSON report. |
| `max-files` | `500` | Maximum number of supported documents to scan per run. |
| `exclude-paths` | `.git,.venv,node_modules` | Comma-separated directory names or relative prefixes to exclude. |

## Outputs

| Output | Description |
| --- | --- |
| `findings-count` | Total compliance and archive-safety findings detected. |
| `files-scanned` | Total documents scanned. |
| `sarif-file` | Path to the generated SARIF 2.1.0 report. |

---

## Compliance Profiles

| Profile | Detectors Enabled |
| --- | --- |
| `strict` | SSN, EIN, TIN/ITIN, Luhn-valid payment cards, emails, phone numbers, DOB, MRN, IPv4, plus archive safety checks |
| `hipaa` | SSN, emails, phone numbers, Luhn-valid payment cards, DOB, MRN, IPv4, plus archive safety checks |
| `tax_1099` | SSN, EIN, TIN/ITIN, emails, phone numbers, Luhn-valid payment cards, plus archive safety checks |
| `off` | Scanning disabled (exits `0` with empty SARIF results) |

---

## Supported Document Formats (20+ Native Parsers)

| Category | Formats |
| --- | --- |
| **Project & Diagrams** | Primavera P6 (`.xer`), Microsoft Project (`.mpp`), Microsoft Visio (`.vsdx`) |
| **OpenDocument** | OpenDocument Spreadsheet (`.ods`), Text (`.odt`), Presentation (`.odp`) |
| **Office & Fixed Layout** | Word (`.docx`), Excel (`.xlsx`), Rich Text (`.rtf`), XPS / OpenXPS (`.xps`, `.oxps`), Delimited (`.csv`) |
| **Email & Archives** | RFC 5322 Email (`.eml`), Mailbox (`.mbox`), Outlook Message (`.msg`), Outlook PST (`.pst`) |
| **Legacy & Tax** | IRS Pub. 1220 FIRE 1099 (`.fire`, `.txt`), Microsoft Publisher (`.pub`), Access (`.mdb`, `.accdb`), WordPerfect (`.wpd`) |
| **Structured & Text** | Plaintext (`.txt`), Markdown (`.md`), JSON (`.json`) |

---

## Example PR Step Summary

When findings are detected, the gate writes a concise, PII-free summary directly to `$GITHUB_STEP_SUMMARY`:

> ### VergeDocs PII & Legacy Document Compliance Gate
>
> **Status:** ❌ Failed — **3** finding(s) across **4** file(s) (profile: `strict`)
>
> | Rule ID | Category | Findings | Redacted Preview |
> | --- | --- | ---: | --- |
> | `VD-PII-SSN` | UnmaskedSSN | 2 | `[SSN_REDACTED]` |
> | `VD-PII-CC` | UnmaskedPaymentCard | 1 | `[CC_REDACTED]` |
>
> | File | Findings |
> | --- | ---: |
> | `exports/payroll_2026.ods` | 2 |
> | `inbox/vendor_invoice.eml` | 1 |

---

## Security & Zero-Telemetry Guarantee

- **In-memory execution:** All ZIP, XML, OLE2 CFBF, RTF, email, and IRS FIRE parsers run inside `io.BytesIO` buffers with zero temporary plaintext dumps.
- **No external runtime dependencies:** Zero `pip install` steps, zero subprocess calls to external binaries, and zero outbound HTTP requests.
- **SARIF privacy invariant:** Every SARIF `snippet.text` and `message.text` passes through `[TYPE_REDACTED]` masking so sensitive digits are never stored in workflow logs or SARIF uploads.

Need the full air-gapped REST & RAG extraction engine for enterprise pipelines? Explore **[VergeDocs Airgap](https://vergedocs.com/airgap/)**.

---

## License

MIT License — Copyright (c) 2026 VergeDocs.
