"""
Tabular Vulnerability Ingestion — CSV / Excel Parser

Converts ServiceNow+Qualys Classic and Qualys VMDR spreadsheet exports
into lists of row dicts for the normalizer. Each row dict has a
`__tabular_format__` key that tells the normalizer which branch to use.

Supported formats (auto-detected from column headers):
  - servicenow_qualys : ServiceNow VR + Qualys Classic (VUL/VIT IDs, QIDs)
  - qualys_vmdr       : Qualys VMDR with TruRisk (TruRisk, QVS, RTI, Deep Scan)
  - generic_csv       : Any other tabular CSV/Excel (passed to generic normalizer)
"""

import csv
import io
from pathlib import Path
from typing import Union


# ── Format detection ──────────────────────────────────────────────────

_SN_QUALYS_MARKERS = {"vul", "vit", "remediation scope", "driveIT - server status".lower(), "vulnerability.id", "vulnerability.source_severity"}
_VMDR_MARKERS = {"trurisk score", "qvs score", "rti", "deep scan result", "vuln patchable", "times detected"}


def _detect_format_from_headers(headers: list[str]) -> str:
    """Detect which tabular format these column headers represent."""
    lower_headers = {h.strip().lower() for h in headers}
    if lower_headers & _VMDR_MARKERS:
        return "qualys_vmdr"
    if lower_headers & _SN_QUALYS_MARKERS:
        return "servicenow_qualys"
    return "generic_csv"


def _clean_row(row: dict, fmt: str) -> dict:
    """Strip whitespace from all string values and inject the format hint."""
    cleaned = {}
    for k, v in row.items():
        if k is None:
            continue
        clean_k = str(k).strip()
        if not clean_k:
            continue
        cleaned[clean_k] = str(v).strip() if v is not None else ""
    cleaned["__tabular_format__"] = fmt
    return cleaned


# ── CSV parser ────────────────────────────────────────────────────────

def parse_csv_bytes(content: bytes, filename: str = "") -> list[dict]:
    """Parse UTF-8 (or UTF-8 BOM) CSV bytes into a list of row dicts."""
    text = content.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    rows = []
    fmt: str | None = None
    for i, row in enumerate(reader):
        if i == 0:
            fmt = _detect_format_from_headers(list(row.keys()))
        rows.append(_clean_row(row, fmt or "generic_csv"))
    return rows


# ── Excel parser ──────────────────────────────────────────────────────

def parse_excel_bytes(content: bytes, filename: str = "") -> list[dict]:
    """Parse Excel (.xlsx/.xls) bytes.

    Processes every worksheet. For each sheet it finds the first row that
    looks like a header (≥3 non-empty string cells) and uses that as column
    names, skipping blank rows below it.
    """
    try:
        import openpyxl
    except ImportError as exc:
        raise ImportError(
            "openpyxl is required for Excel uploads: pip install openpyxl"
        ) from exc

    wb = openpyxl.load_workbook(io.BytesIO(content), read_only=True, data_only=True)
    all_rows: list[dict] = []

    for sheet in wb.worksheets:
        raw_rows = list(sheet.iter_rows(values_only=True))
        if not raw_rows:
            continue

        # Find the first row with enough non-empty cells to be a header
        header_idx = None
        for i, row in enumerate(raw_rows):
            non_empty = [c for c in row if c is not None and str(c).strip()]
            if len(non_empty) >= 3:
                header_idx = i
                break
        if header_idx is None:
            continue

        headers = [
            str(c).strip() if c is not None else f"col_{j}"
            for j, c in enumerate(raw_rows[header_idx])
        ]
        fmt = _detect_format_from_headers(headers)

        for row in raw_rows[header_idx + 1:]:
            # Skip fully empty rows
            if all(c is None or str(c).strip() == "" for c in row):
                continue
            raw_dict = {
                headers[j]: (str(v).strip() if v is not None else "")
                for j, v in enumerate(row)
                if j < len(headers)
            }
            all_rows.append(_clean_row(raw_dict, fmt))

    return all_rows


# ── Public interface ──────────────────────────────────────────────────

def parse_bytes(content: bytes, filename: str) -> list[dict]:
    """Dispatch to the correct parser based on file extension."""
    suffix = Path(filename).suffix.lower()
    if suffix in (".xlsx", ".xls"):
        return parse_excel_bytes(content, filename)
    return parse_csv_bytes(content, filename)


def parse_file(filepath: Union[str, Path]) -> list[dict]:
    """Parse a CSV or Excel file from disk."""
    path = Path(filepath)
    return parse_bytes(path.read_bytes(), path.name)
