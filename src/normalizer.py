"""
Tenable Output Normalizer — Format-Agnostic
Auto-detects and normalizes vulnerability data from ANY format:
  - Tenable.io Vulnerability Export (nested definition/asset)
  - Tenable Classic / Nessus (flat keys)
  - Qualys-style, Rapid7-style, or arbitrary JSON

The intelligence is here: throw whatever you want at it and
it extracts the best vulnerability data it can find.
"""

import json
import re
import hashlib
from datetime import datetime, timezone
from typing import Any


class TenableNormalizer:
    """Normalizes vulnerability scan output from any format into a structured schema."""

    SEVERITY_MAP = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}
    SEVERITY_STR_MAP = {"info": 0, "informational": 0, "low": 1, "medium": 2, "med": 2, "high": 3, "critical": 4, "crit": 4}

    def __init__(self):
        self._counter = 0

    def _generate_id(self) -> str:
        self._counter += 1
        return f"VULN-{self._counter:03d}"

    def _calculate_days_open(self, first_found: str, last_found: str) -> int:
        try:
            first = datetime.fromisoformat(first_found.replace("Z", "+00:00"))
            last = datetime.fromisoformat(last_found.replace("Z", "+00:00"))
            return max((last - first).days, 0)
        except (ValueError, AttributeError, TypeError):
            return 0

    # ── Format Detection ─────────────────────────────────────────────

    def _detect_format(self, raw: dict) -> str:
        """Detect which vulnerability scanner format this data matches."""
        # Explicit hint set by the ingestion module takes priority
        tabular_fmt = raw.get("__tabular_format__")
        if tabular_fmt in ("servicenow_qualys", "qualys_vmdr"):
            return tabular_fmt

        # Auto-detect Qualys VMDR from well-known column names
        if "TruRisk Score" in raw or "QVS Score" in raw or "RTI" in raw:
            return "qualys_vmdr"

        # Auto-detect ServiceNow + Qualys Classic
        if "VUL" in raw and "VIT" in raw:
            return "servicenow_qualys"
        if "vulnerability.id" in raw and "vulnerability.source_severity" in raw:
            return "servicenow_qualys"

        # Tenable formats
        if "definition" in raw:
            return "tenable_io"
        if "asset" in raw and isinstance(raw.get("asset"), dict) and "host_name" in raw.get("asset", {}):
            return "tenable_io"
        if "plugin_id" in raw and "plugin_name" in raw:
            return "tenable_classic"
        if "plugin_name" in raw or "plugin_id" in raw:
            return "tenable_classic"
        # Fallback: generic/unknown format — we'll do our best
        return "generic"

    # ── Deep Key Search ──────────────────────────────────────────────

    def _deep_get(self, data: dict, *paths: str, default=None):
        """Try multiple dot-separated key paths, return first hit."""
        for path in paths:
            obj = data
            found = True
            for key in path.split("."):
                if isinstance(obj, dict) and key in obj:
                    obj = obj[key]
                else:
                    found = False
                    break
            if found and obj is not None:
                return obj
        return default

    def _extract_severity(self, raw: dict) -> tuple[str, int]:
        """Extract severity string and numeric score from any format."""
        sev = self._deep_get(
            raw,
            "definition.severity", "severity", "risk", "risk_level",
            "threat_level", "vuln_severity", "finding_severity",
        )
        if sev is None:
            # Try to infer from CVSS
            cvss = self._extract_cvss_score(raw)
            if cvss >= 9.0:
                return "critical", 4
            elif cvss >= 7.0:
                return "high", 3
            elif cvss >= 4.0:
                return "medium", 2
            elif cvss > 0:
                return "low", 1
            return "info", 0

        if isinstance(sev, (int, float)):
            sev_int = int(sev)
            return self.SEVERITY_MAP.get(sev_int, "unknown"), sev_int

        sev_str = str(sev).lower().strip()
        sev_int = self.SEVERITY_STR_MAP.get(sev_str, 0)
        sev_label = sev_str if sev_str in self.SEVERITY_STR_MAP else "unknown"
        return sev_label, sev_int

    def _extract_cvss_score(self, raw: dict) -> float:
        """Extract CVSS v3 score from any format."""
        score = self._deep_get(
            raw,
            "definition.cvss3.base_score", "cvss3.base_score",
            "cvss3_base_score", "cvss_v3_score", "cvss_v3",
            "definition.cvss4.base_score", "cvss4.base_score",
            "cvss_base_score", "cvss2.base_score",
            "definition.cvss2.base_score",
        )
        try:
            return float(score) if score else 0.0
        except (ValueError, TypeError):
            return 0.0

    def _extract_cves(self, raw: dict) -> list[str]:
        """Extract CVE list from any format."""
        cves = self._deep_get(
            raw,
            "definition.cve", "cve", "cves", "cve_ids",
            "vulnerability.cve", "finding.cve",
        )
        if isinstance(cves, list):
            return cves
        if isinstance(cves, str):
            return re.findall(r"CVE-\d{4}-\d+", cves)
        # Last resort: scan all string values
        text = json.dumps(raw)
        found = re.findall(r"CVE-\d{4}-\d+", text)
        return list(set(found))

    def _extract_title(self, raw: dict) -> str:
        """Extract vulnerability title from any format."""
        return self._deep_get(
            raw,
            "definition.name", "plugin_name", "title", "name",
            "vulnerability_name", "vuln_name", "finding_name",
            "vulnerability.title", "finding.title",
            "definition.synopsis",
            default="Unknown Vulnerability",
        )

    def _extract_description(self, raw: dict) -> str:
        """Extract vulnerability description from any format."""
        return self._deep_get(
            raw,
            "definition.description", "description", "details",
            "vulnerability.description", "finding.description",
            "definition.synopsis", "synopsis", "summary",
            default="",
        )

    def _extract_solution(self, raw: dict) -> str:
        """Extract remediation solution from any format."""
        return self._deep_get(
            raw,
            "definition.solution", "solution", "fix", "remediation",
            "recommendation", "vulnerability.solution",
            "finding.solution", "resolution",
            default="",
        )

    # ── Tenable.io Format ────────────────────────────────────────────

    def _normalize_tenable_io(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Normalize a Tenable.io Vulnerability Export finding."""
        defn = raw.get("definition", {})
        asset = raw.get("asset", {})
        cvss3 = defn.get("cvss3", {})
        vpr = defn.get("vpr", {})

        severity_str, severity_num = self._extract_severity(raw)
        first_seen = raw.get("first_observed", raw.get("first_found", ""))
        last_seen = raw.get("last_seen", raw.get("last_found", ""))

        return {
            "id": self._generate_id(),
            "source": raw.get("source", "tenable"),
            "plugin_id": defn.get("id", raw.get("plugin_id")),
            "title": defn.get("name", raw.get("plugin_name", "Unknown Plugin")),
            "severity": severity_str,
            "severity_score": severity_num,
            "cvss_v3_score": cvss3.get("base_score", 0),
            "cvss_v3_vector": cvss3.get("base_vector", ""),
            "cves": defn.get("cve", []),
            "exploit_available": defn.get("exploited_by_malware", False) or defn.get("malware", False),
            "exploit_ease": defn.get("exploitability_ease", "Unknown"),
            "vpr_score": vpr.get("score"),
            "epss_score": defn.get("epss", {}).get("score"),
            "asset": {
                "ip_address": asset.get("display_ipv4_address", (asset.get("ipv4_addresses") or [""])[0]),
                "hostname": asset.get("host_name", asset.get("name", "")),
                "fqdn": asset.get("display_fqdn", asset.get("host_name", "")),
                "os": asset.get("operating_system", (asset.get("operating_systems") or ["Unknown"])[0]),
                "system_type": asset.get("system_type", "unknown"),
                "tags": asset.get("tags", []),
            },
            "service": {
                "protocol": raw.get("protocol", ""),
                "port": raw.get("port", 0),
            },
            "finding": {
                "synopsis": defn.get("synopsis", ""),
                "description": defn.get("description", ""),
                "solution": defn.get("solution", ""),
                "workaround": defn.get("workaround", ""),
                "evidence": raw.get("output", ""),
            },
            "references": defn.get("see_also", defn.get("references", [])),
            "timeline": {
                "first_seen": first_seen,
                "last_seen": last_seen,
                "days_open": self._calculate_days_open(first_seen, last_seen),
                "patch_published": defn.get("patch_published", ""),
                "vuln_published": defn.get("vulnerability_published", ""),
            },
            "threat_intel": {
                "in_the_news": defn.get("in_the_news", False),
                "threat_intensity": defn.get("threat_intensity", ""),
                "threat_sources": defn.get("threat_sources", []),
            },
            "scan_metadata": {
                "scan_name": raw.get("scan", {}).get("target", "Unknown Scan"),
            },
        }

    # ── Qualys Deep Scan Result Parser ──────────────────────────────

    def _parse_qualys_table_result(self, text: str) -> list[dict]:
        """Parse Qualys #table cols="3" result block into structured package dicts.

        Input example::
            #table cols="3"
            Package Installed_Version Required_Version
            kernel-modules 5.14.0-570.62.1.el9__6.x86__64 5.14.0-611.5.1.el9__7
        """
        if not text or not text.strip() or text.strip() in ("'-", "-", "\'~", "\'\'"):
            return []
        packages: list[dict] = []
        header_skipped = False
        for line in text.strip().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # Skip the column-name header row
            if not header_skipped and any(
                w in line for w in ("Package", "Installed_Version", "Required_Version")
            ):
                header_skipped = True
                continue
            parts = line.split()
            if len(parts) >= 3:
                packages.append({
                    "package": parts[0],
                    "installed_version": parts[1].replace("__", "_"),
                    "required_version": parts[2].replace("__", "_"),
                })
            elif len(parts) == 2:
                packages.append({
                    "package": parts[0],
                    "installed_version": parts[1].replace("__", "_"),
                    "required_version": "",
                })
        # Deduplicate on (package, installed_version)
        seen: set[tuple] = set()
        unique: list[dict] = []
        for p in packages:
            key = (p["package"], p["installed_version"])
            if key not in seen:
                seen.add(key)
                unique.append(p)
        return unique

    # ── ServiceNow + Qualys Classic Format ───────────────────────────

    def _normalize_servicenow_qualys(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Normalize a ServiceNow Vulnerability Response + Qualys Classic row.

        Handles the ServiceNow ITSM export that integrates Qualys QID-based
        findings with organizational tracking (VUL/VIT tickets, CMDB assets,
        department/region metadata).
        """
        # Qualys 1-5 urgency scale → internal 0-4 severity
        _q_map = {1: ("info", 0), 2: ("low", 1), 3: ("medium", 2), 4: ("high", 3), 5: ("critical", 4)}
        try:
            q_sev = int(raw.get("vulnerability.source_severity", 0))
        except (ValueError, TypeError):
            q_sev = 0
        sev_str, sev_num = _q_map.get(q_sev, ("unknown", 0))

        first_found = raw.get("first_found", "")
        last_found  = raw.get("last_found", "")
        # Ignore Excel display artefacts like "#########"
        if first_found.startswith("#"):
            first_found = ""

        description = raw.get("description", "")
        cves = re.findall(r"CVE-\d{4}-\d+", description)

        server_status = raw.get("DriveIT - Server Status", "")
        tags = [t for t in [server_status, raw.get("DriveIT - AG", "")] if t]

        return {
            "id": self._generate_id(),
            "source": "qualys_servicenow",
            "plugin_id": raw.get("vulnerability.id", ""),  # e.g. "QID-105413"
            "title": raw.get("vulnerability.summary") or raw.get("AFFECTED PRODUCT") or "Unknown Vulnerability",
            "severity": sev_str,
            "severity_score": sev_num,
            "cvss_v3_score": 0.0,
            "cvss_v3_vector": "",
            "cves": cves,
            "exploit_available": False,
            "exploit_ease": "Unknown",
            "patch_available": raw.get("PATCH AVAILABLE", "").upper() == "YES",
            "affected_product": raw.get("AFFECTED PRODUCT", ""),
            "asset": {
                "ip_address": "",
                "hostname": raw.get("src_ci.cmdb_ci_name", ""),
                "fqdn": raw.get("src_ci.cmdb_ci_name", ""),
                "os": raw.get("QUALYS OS") or raw.get("QUALYS VERSION") or "Unknown",
                "system_type": "server",
                "tags": tags,
                "server_status": server_status,
            },
            "service": {"protocol": "", "port": 0},
            "finding": {
                "synopsis": raw.get("vulnerability.summary", ""),
                "description": description,
                "solution": (
                    f"Update to a supported version of {raw.get('AFFECTED PRODUCT', 'the affected software')}."
                    if not cves else
                    f"Apply vendor patch for {raw.get('AFFECTED PRODUCT', 'affected software')}."
                ),
                "evidence": description,
            },
            "references": [],
            "timeline": {
                "first_seen": first_found,
                "last_seen": last_found,
                "days_open": self._calculate_days_open(first_found, last_found),
                "patch_published": raw.get("vulnerability.date_published", ""),
            },
            "org_context": {
                "region": raw.get("REGION GEO", ""),
                "assignment_group": raw.get("ASSIGNMENT GROUP") or raw.get("assignment_group", ""),
                "remediation_scope": raw.get("REMEDIATION SCOPE", ""),
                "department": raw.get("DEPARTMENT", ""),
                "application": raw.get("APPLICATION", ""),
                "managed_by": raw.get("MANAGED BY", ""),
                "state": raw.get("STATE", ""),
                "ticket_vul": raw.get("VUL", ""),
                "ticket_vit": raw.get("VIT", ""),
            },
            "risk_signals": {
                "qualys_severity": q_sev,
                "patch_available": raw.get("PATCH AVAILABLE", "").upper() == "YES",
            },
            "scan_metadata": {"scan_name": "ServiceNow + Qualys Classic"},
        }

    # ── Qualys VMDR with TruRisk Format ──────────────────────────────

    def _normalize_qualys_vmdr(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Normalize a Qualys VMDR with TruRisk row.

        Handles the full Qualys VMDR export format including TruRisk scores,
        QVS, Real-Time Threat Indicators (RTI), and the #table deep scan
        results that list exact package versions requiring patching.
        """
        def _safe_int(v: Any, default: int = 0) -> int:
            try:
                return int(v)
            except (ValueError, TypeError):
                return default

        def _safe_float(v: Any, default: float = 0.0) -> float:
            try:
                return float(v)
            except (ValueError, TypeError):
                return default

        # Qualys 1-5 urgency → internal severity
        _q_map = {1: ("info", 0), 2: ("low", 1), 3: ("medium", 2), 4: ("high", 3), 5: ("critical", 4)}
        q_sev = _safe_int(raw.get("Severity", 0))
        sev_str, sev_num = _q_map.get(q_sev, ("unknown", 0))

        # Use CVSSv3.1 to set severity when Qualys scale under-represents risk
        cvss_v3 = _safe_float(raw.get("CVSSv3.1 Base (nvd)", 0) or 0)
        if cvss_v3 > 0:
            if cvss_v3 >= 9.0:
                sev_str, sev_num = "critical", 4
            elif cvss_v3 >= 7.0:
                sev_str, sev_num = "high", 3
            elif cvss_v3 >= 4.0:
                sev_str, sev_num = "medium", 2
            elif cvss_v3 > 0:
                sev_str, sev_num = "low", 1

        cve_raw = raw.get("CVE", "")
        cves = re.findall(r"CVE-\d{4}-\d+", cve_raw) if cve_raw else []

        # RTI: comma-separated threat indicator list
        rti_raw = raw.get("RTI", "")
        rti_list = (
            [r.strip() for r in rti_raw.split(",") if r.strip() and r.strip() not in ("'-", "-")]
            if rti_raw and rti_raw.strip() not in ("'-", "-")
            else []
        )
        has_public_exploit = any("exploit" in r.lower() for r in rti_list)

        # Asset tags
        tags_raw = raw.get("Asset Tags", "")
        asset_tags = [t.strip() for t in tags_raw.split(",") if t.strip()] if tags_raw else []

        # IP addresses (may be comma-separated list)
        ip_raw = raw.get("Asset IPV4") or raw.get("Asset IPV4 ", "")
        ip_list = [ip.strip() for ip in ip_raw.split(",") if ip.strip()] if ip_raw else []
        primary_ip = ip_list[0] if ip_list else ""

        # Deep scan: package → version table in the Results column
        affected_packages = self._parse_qualys_table_result(raw.get("Results", ""))

        first_found = raw.get("First Detected", "")
        last_found  = raw.get("Last Detected", "")
        detection_age = _safe_int(raw.get("Detection AGE", 0))
        vuln_patchable = str(raw.get("Vuln Patchable", "")).strip().lower() in ("yes", "true", "1", "y")

        # Vulnerability tags
        vuln_tags_raw = raw.get("Vulnerability Tags", "")
        vuln_tags = [t.strip() for t in vuln_tags_raw.split(",") if t.strip()] if vuln_tags_raw else []

        return {
            "id": self._generate_id(),
            "source": "qualys_vmdr",
            "plugin_id": raw.get("QID", ""),
            "title": raw.get("Title") or (cves[0] if cves else "Unknown Vulnerability"),
            "severity": sev_str,
            "severity_score": sev_num,
            "cvss_v3_score": cvss_v3,
            "cvss_v3_vector": "",
            "cves": cves,
            "exploit_available": has_public_exploit,
            "exploit_ease": "Public Exploit Available" if has_public_exploit else "Unknown",
            "patch_available": vuln_patchable,
            "affected_packages": affected_packages,
            "asset": {
                "ip_address": primary_ip,
                "ip_addresses": ip_list,
                "hostname": raw.get("Asset Name", ""),
                "fqdn": raw.get("Asset Name", ""),
                "os": raw.get("Operating System", "Unknown"),
                "system_type": "server",
                "asset_id": raw.get("Asset Id", ""),
                "tags": asset_tags,
            },
            "service": {
                "protocol": raw.get("Protocol", ""),
                "port": _safe_int(raw.get("Port", 0)),
            },
            "finding": {
                "synopsis": raw.get("Title", ""),
                "description": raw.get("CVE-Description", ""),
                "solution": raw.get("Solution", ""),
                "evidence": raw.get("Results", ""),
            },
            "references": [],
            "timeline": {
                "first_seen": first_found,
                "last_seen": last_found,
                "days_open": detection_age,
                "patch_published": raw.get("Published Date", ""),
                "patch_released": raw.get("Patch Released", ""),
                "last_fixed": raw.get("Last Fixed", ""),
                "last_reopened": raw.get("Last Reopened", ""),
            },
            "threat_intel": {
                "rti": rti_list,
                "in_the_news": False,
                "threat_intensity": raw.get("Threat", ""),
                "threat_sources": [],
            },
            "risk_signals": {
                "trurisk_score": _safe_int(raw.get("TruRisk Score", 0)),
                "qvs_score": _safe_int(raw.get("QVS Score", 0)),
                "asset_critical_score": _safe_int(raw.get("Asset Critical Score", 0)),
                "qualys_severity": q_sev,
                "times_detected": _safe_int(raw.get("Times Detected", 0)),
                "detection_age_days": detection_age,
                "rti": rti_list,
                "patch_available": vuln_patchable,
                "cvss_rating": raw.get("CVSS Rating Labels", ""),
                "vulnerability_tags": vuln_tags,
            },
            "org_context": {
                "status": raw.get("Status", ""),
                "category": raw.get("Category", ""),
            },
            "scan_metadata": {"scan_name": "Qualys VMDR"},
        }

    # ── Tenable Classic Format ───────────────────────────────────────

    def _normalize_classic(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Normalize a Tenable Classic (Nessus) finding with flat keys."""
        severity_str, severity_num = self._extract_severity(raw)
        return {
            "id": self._generate_id(),
            "source": "tenable",
            "plugin_id": raw.get("plugin_id"),
            "title": raw.get("plugin_name", "Unknown Plugin"),
            "severity": severity_str,
            "severity_score": severity_num,
            "cvss_v3_score": raw.get("cvss3_base_score", raw.get("cvss_base_score", 0)),
            "cvss_v3_vector": raw.get("cvss3_vector", ""),
            "cves": raw.get("cve", []),
            "exploit_available": raw.get("exploit_available", False),
            "exploit_ease": raw.get("exploit_ease", "Unknown"),
            "asset": {
                "ip_address": raw.get("ip_address", ""),
                "hostname": raw.get("hostname", ""),
                "fqdn": raw.get("fqdn", raw.get("hostname", "")),
                "os": raw.get("operating_system", "Unknown"),
                "system_type": raw.get("system_type", "unknown"),
            },
            "service": {
                "protocol": raw.get("protocol", ""),
                "port": raw.get("port", 0),
            },
            "finding": {
                "synopsis": raw.get("synopsis", ""),
                "description": raw.get("description", ""),
                "solution": raw.get("solution", ""),
                "evidence": raw.get("plugin_output", ""),
            },
            "references": raw.get("see_also", []),
            "timeline": {
                "first_seen": raw.get("first_found", ""),
                "last_seen": raw.get("last_found", ""),
                "days_open": self._calculate_days_open(
                    raw.get("first_found", ""), raw.get("last_found", "")
                ),
            },
            "scan_metadata": {
                "scan_name": raw.get("scan_name", "Unknown Scan"),
            },
        }

    # ── Generic / Unknown Format ─────────────────────────────────────

    def _normalize_generic(self, raw: dict[str, Any]) -> dict[str, Any]:
        """
        Normalize ANY arbitrary JSON that contains vulnerability-like data.
        Uses deep search across all possible key patterns to extract useful info.
        This is where the intelligence lives — the agent figures it out.
        """
        severity_str, severity_num = self._extract_severity(raw)
        cvss_score = self._extract_cvss_score(raw)
        cves = self._extract_cves(raw)
        title = self._extract_title(raw)
        description = self._extract_description(raw)
        solution = self._extract_solution(raw)

        # If CVSS is available but severity was "info", upgrade severity
        if severity_num == 0 and cvss_score > 0:
            if cvss_score >= 9.0:
                severity_str, severity_num = "critical", 4
            elif cvss_score >= 7.0:
                severity_str, severity_num = "high", 3
            elif cvss_score >= 4.0:
                severity_str, severity_num = "medium", 2
            else:
                severity_str, severity_num = "low", 1

        # Asset extraction — try every reasonable path
        ip = self._deep_get(raw, "asset.display_ipv4_address", "asset.ip_address",
                            "ip_address", "ip", "host_ip", "target_ip",
                            "asset.ipv4_addresses", default="")
        if isinstance(ip, list):
            ip = ip[0] if ip else ""

        hostname = self._deep_get(raw, "asset.host_name", "asset.name", "hostname",
                                  "host", "host_name", "target", "asset_name", default="")
        fqdn = self._deep_get(raw, "asset.display_fqdn", "asset.fqdn", "fqdn",
                              "dns_name", "target_host", default=hostname)
        os_name = self._deep_get(raw, "asset.operating_system", "operating_system",
                                 "os", "os_name", "platform", default="Unknown")
        if isinstance(os_name, list):
            os_name = os_name[0] if os_name else "Unknown"

        # Service
        port = self._deep_get(raw, "port", "service.port", "target_port", default=0)
        protocol = self._deep_get(raw, "protocol", "service.protocol", "proto", default="")

        # Evidence
        evidence = self._deep_get(raw, "output", "plugin_output", "evidence",
                                  "proof", "finding.evidence", "details", default="")
        if isinstance(evidence, dict):
            evidence = json.dumps(evidence)

        # Synopsis
        synopsis = self._deep_get(raw, "definition.synopsis", "synopsis",
                                  "summary", "brief", default="")

        # Timeline
        first_seen = self._deep_get(raw, "first_observed", "first_found",
                                    "first_seen", "discovered_at", "created_at", default="")
        last_seen = self._deep_get(raw, "last_seen", "last_found",
                                   "last_observed", "updated_at", "scan_time", default="")

        # References
        refs = self._deep_get(raw, "definition.see_also", "definition.references",
                              "see_also", "references", "urls", "links", default=[])
        if isinstance(refs, str):
            refs = [refs]

        # Exploit info
        exploit = self._deep_get(raw, "exploit_available", "exploitable",
                                 "definition.exploited_by_malware", "definition.malware",
                                 "has_exploit", default=False)

        return {
            "id": self._generate_id(),
            "source": self._deep_get(raw, "source", "scanner", "scan_type", default="unknown"),
            "plugin_id": self._deep_get(raw, "definition.id", "plugin_id", "id",
                                        "vuln_id", "finding_id", default=None),
            "title": title,
            "severity": severity_str,
            "severity_score": severity_num,
            "cvss_v3_score": cvss_score,
            "cvss_v3_vector": self._deep_get(raw, "definition.cvss3.base_vector",
                                             "cvss3_vector", "cvss_v3_vector", default=""),
            "cves": cves,
            "exploit_available": bool(exploit),
            "exploit_ease": self._deep_get(raw, "definition.exploitability_ease",
                                           "exploit_ease", "exploitability", default="Unknown"),
            "asset": {
                "ip_address": ip,
                "hostname": hostname,
                "fqdn": fqdn,
                "os": os_name,
                "system_type": self._deep_get(raw, "asset.system_type", "system_type", default="unknown"),
            },
            "service": {
                "protocol": str(protocol),
                "port": int(port) if port else 0,
            },
            "finding": {
                "synopsis": synopsis,
                "description": description,
                "solution": solution,
                "evidence": str(evidence) if evidence else "",
            },
            "references": refs if isinstance(refs, list) else [],
            "timeline": {
                "first_seen": first_seen,
                "last_seen": last_seen,
                "days_open": self._calculate_days_open(first_seen, last_seen),
            },
            "scan_metadata": {
                "scan_name": self._deep_get(raw, "scan.target", "scan_name",
                                            "scan.name", "report_name", default="Unknown Scan"),
            },
        }

    # ── Public Interface ─────────────────────────────────────────────

    def normalize_single(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Normalize a single finding, auto-detecting the format."""
        fmt = self._detect_format(raw)
        if fmt == "tenable_io":
            return self._normalize_tenable_io(raw)
        elif fmt == "tenable_classic":
            return self._normalize_classic(raw)
        elif fmt == "servicenow_qualys":
            return self._normalize_servicenow_qualys(raw)
        elif fmt == "qualys_vmdr":
            return self._normalize_qualys_vmdr(raw)
        else:
            return self._normalize_generic(raw)

    def normalize(self, raw_data: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Normalize a list of raw Tenable vulnerability findings."""
        self._counter = 0
        return [self.normalize_single(item) for item in raw_data]

    def extract_validation_hints(self, normalized: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """
        Extract cross-check hints for the validator from normalized vulnerability data.
        Surfaces raw scanner signals the analysis agent may have under/overweighted —
        vendor-suggested fixes, patch availability, exploit scores, exposure age, and
        deep-scan package data. Passed verbatim to the validation prompt.
        """
        hints = []
        for vuln in normalized:
            finding = vuln.get("finding", {})
            timeline = vuln.get("timeline", {})
            threat_intel = vuln.get("threat_intel", {})
            risk_signals = vuln.get("risk_signals", {})

            hint: dict[str, Any] = {
                "vuln_id": vuln.get("id"),
                "title": vuln.get("title"),
            }

            # Vendor-suggested remediation — scanner's own fix, distinct from LLM proposal
            vendor_solution = (finding.get("solution") or "").strip()
            vendor_workaround = (finding.get("workaround") or "").strip()
            if vendor_solution or vendor_workaround:
                hint["vendor_remediation"] = {k: v for k, v in {
                    "solution": vendor_solution or None,
                    "workaround": vendor_workaround or None,
                }.items() if v}

            # Patch availability — urgency must reflect patch existence and date
            patch_avail = vuln.get("patch_available")
            if patch_avail is None:
                patch_avail = risk_signals.get("patch_available")
            patch_published = (
                timeline.get("patch_published") or timeline.get("patch_released") or ""
            )
            if patch_avail is not None or patch_published:
                hint["patch_status"] = {k: v for k, v in {
                    "patch_available": patch_avail,
                    "patch_published": patch_published or None,
                }.items() if v is not None and v != ""}

            # Exposure age — long-open vulns with available patches signal urgency
            days_open = timeline.get("days_open", 0)
            if days_open:
                hint["exposure_days"] = days_open

            # Exploit signals — raw scanner scores the LLM must honour
            exploit_signals: dict[str, Any] = {}
            if vuln.get("exploit_available") is not None:
                exploit_signals["exploit_available"] = vuln["exploit_available"]
            ease = vuln.get("exploit_ease", "")
            if ease and ease not in ("Unknown", ""):
                exploit_signals["exploit_ease"] = ease
            if vuln.get("epss_score") is not None:
                exploit_signals["epss_score"] = vuln["epss_score"]
            if vuln.get("vpr_score") is not None:
                exploit_signals["vpr_score"] = vuln["vpr_score"]
            rti = threat_intel.get("rti") or risk_signals.get("rti") or []
            if rti:
                exploit_signals["rti_indicators"] = rti
            if exploit_signals:
                hint["exploit_signals"] = exploit_signals

            # Threat context
            threat_ctx: dict[str, Any] = {}
            if threat_intel.get("in_the_news"):
                threat_ctx["in_the_news"] = True
            if threat_intel.get("threat_intensity"):
                threat_ctx["threat_intensity"] = threat_intel["threat_intensity"]
            if risk_signals.get("trurisk_score"):
                threat_ctx["trurisk_score"] = risk_signals["trurisk_score"]
            if risk_signals.get("qvs_score"):
                threat_ctx["qvs_score"] = risk_signals["qvs_score"]
            if threat_ctx:
                hint["threat_context"] = threat_ctx

            # Qualys deep-scan: exact package/version — must match current/target_version
            if vuln.get("affected_packages"):
                hint["affected_packages"] = vuln["affected_packages"]

            # Org tracking context
            org_context = vuln.get("org_context", {})
            if org_context:
                significant = {
                    k: v for k, v in org_context.items()
                    if v and k in (
                        "remediation_scope", "assignment_group",
                        "department", "state", "ticket_vul", "ticket_vit",
                    )
                }
                if significant:
                    hint["org_context"] = significant

            hints.append(hint)
        return hints

    def normalize_from_file(self, filepath: str) -> list[dict[str, Any]]:
        """Read raw Tenable JSON from a file and normalize it."""
        with open(filepath, "r") as f:
            raw_data = json.load(f)
        if isinstance(raw_data, dict):
            raw_data = [raw_data]
        return self.normalize(raw_data)

    def save_normalized(self, normalized: list[dict], output_path: str) -> str:
        """Save normalized output to a JSON file."""
        with open(output_path, "w") as f:
            json.dump(normalized, f, indent=2)
        return output_path
