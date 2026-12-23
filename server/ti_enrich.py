"""Free enrichment sources: CISA KEV, FIRST EPSS, NVD."""
from __future__ import annotations

import os
import re
from typing import Any

from ti_common import UNTRUSTED_NOTICE, TIError, age_days, clean, http_get_json

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,7}")


def norm_cve(cve_id: str) -> str:
    cid = str(cve_id).strip().upper()
    if not _CVE_ID.fullmatch(cid):
        raise TIError(f"'{clean(cve_id, 40)}' is not a valid CVE id (expected CVE-YYYY-NNNN)")
    return cid


# ------------------------------------------------------------------------- KEV
def load_kev() -> dict[str, Any]:
    return http_get_json(KEV_URL, ttl=6 * 3600, timeout=60)


def kev_index() -> dict[str, dict[str, Any]]:
    return {v.get("cveID", "").upper(): v for v in load_kev().get("vulnerabilities", [])}


def _kev_row(v: dict[str, Any]) -> dict[str, Any]:
    return {
        "cve": v.get("cveID"),
        "vendor": clean(v.get("vendorProject"), 80),
        "product": clean(v.get("product"), 80),
        "name": clean(v.get("vulnerabilityName"), 160),
        "date_added": v.get("dateAdded"),
        "due_date": v.get("dueDate"),
        "ransomware_use": v.get("knownRansomwareCampaignUse"),
        "required_action": clean(v.get("requiredAction"), 300),
        "description": clean(v.get("shortDescription"), 400),
    }


def kev_search(query: str | None = None, vendor: str | None = None, product: str | None = None,
               added_within_days: int | None = None, ransomware_only: bool = False,
               limit: int = 25) -> dict[str, Any]:
    cat = load_kev()
    rows = cat.get("vulnerabilities", [])
    q = (query or "").lower().strip()

    def keep(v: dict[str, Any]) -> bool:
        hay = " ".join(str(v.get(k, "")) for k in
                       ("cveID", "vulnerabilityName", "shortDescription", "vendorProject", "product", "notes")).lower()
        if q and q not in hay:
            return False
        if vendor and vendor.lower() not in str(v.get("vendorProject", "")).lower():
            return False
        if product and product.lower() not in str(v.get("product", "")).lower():
            return False
        if ransomware_only and str(v.get("knownRansomwareCampaignUse", "")).lower() != "known":
            return False
        if added_within_days is not None:
            a = age_days(v.get("dateAdded"))
            if a is None or a > added_within_days:
                return False
        return True

    hits = sorted((v for v in rows if keep(v)), key=lambda v: v.get("dateAdded", ""), reverse=True)
    return {
        "_notice": UNTRUSTED_NOTICE,
        "catalog_version": cat.get("catalogVersion"),
        "catalog_released": cat.get("dateReleased"),
        "total_in_catalog": cat.get("count"),
        "matches": len(hits),
        "returned": len(hits[: max(1, min(limit, 100))]),
        "vulnerabilities": [_kev_row(v) for v in hits[: max(1, min(limit, 100))]],
    }


# ------------------------------------------------------------------------ EPSS
def epss_scores(cve_ids: list[str]) -> dict[str, dict[str, Any]]:
    ids = []
    for c in cve_ids:
        n = norm_cve(c)
        if n not in ids:
            ids.append(n)
    out: dict[str, dict[str, Any]] = {}
    for i in range(0, len(ids), 50):
        chunk = ids[i:i + 50]
        data = http_get_json(EPSS_URL, params={"cve": ",".join(chunk)}, ttl=12 * 3600)
        for row in data.get("data", []):
            try:
                out[row["cve"].upper()] = {"epss": float(row["epss"]), "percentile": float(row["percentile"]),
                                           "date": row.get("date")}
            except (KeyError, ValueError):
                continue
    return out


# ------------------------------------------------------------------------- NVD
def nvd_lookup(cve_id: str) -> dict[str, Any]:
    cid = norm_cve(cve_id)
    headers = {"apiKey": os.environ["NVD_API_KEY"]} if os.environ.get("NVD_API_KEY") else {}
    data = http_get_json(NVD_URL, params={"cveId": cid}, headers=headers, ttl=24 * 3600,
                         min_interval=0.7 if headers else 6.5)
    vulns = data.get("vulnerabilities") or []
    if not vulns:
        raise TIError(f"{cid} not found in NVD")
    cve = vulns[0].get("cve", {})
    desc = next((d.get("value") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    cvss = None
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        m = (cve.get("metrics") or {}).get(k)
        if m:
            d = m[0].get("cvssData", {})
            cvss = {"version": d.get("version"), "score": d.get("baseScore"),
                    "severity": d.get("baseSeverity") or m[0].get("baseSeverity"),
                    "vector": d.get("vectorString")}
            break
    refs = [r for r in cve.get("references", [])
            if set(r.get("tags") or []) & {"Vendor Advisory", "Patch", "Mitigation"}][:6]
    cwes = [d.get("value") for w in cve.get("weaknesses", []) for d in w.get("description", [])]
    return {
        "id": cid,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "status": cve.get("vulnStatus"),
        "description": clean(desc, 800),
        "cvss": cvss,
        "cwes": [c for c in cwes if c and c.startswith("CWE")][:5],
        "fix_references": [{"url": clean(r.get("url"), 300), "tags": r.get("tags")} for r in refs],
    }


def prioritize(kev: dict[str, Any] | None, epss: dict[str, Any] | None, cvss_score: float | None) -> tuple[str, str]:
    """Simple, explainable patch-priority heuristic."""
    if kev:
        why = "listed in CISA KEV (exploited in the wild)"
        if str(kev.get("ransomware_use") or kev.get("knownRansomwareCampaignUse", "")).lower() == "known":
            why += "; used in ransomware campaigns"
        return "P1", why
    if epss and epss["epss"] >= 0.1:
        return "P2", f"EPSS {epss['epss']:.0%} chance of exploitation in 30 days"
    if cvss_score is not None and cvss_score >= 9.0:
        return "P2", f"critical CVSS {cvss_score}"
    if epss and epss["epss"] >= 0.01:
        return "P3", f"EPSS {epss['epss']:.1%}"
    return "P4", "no sign of active exploitation; patch in normal cycle"


def cve_enrich(cve_id: str) -> dict[str, Any]:
    cid = norm_cve(cve_id)
    out: dict[str, Any] = {"_notice": UNTRUSTED_NOTICE, "cve": cid, "errors": []}
    try:
        out["nvd"] = nvd_lookup(cid)
    except TIError as e:
        out["nvd"] = None
        out["errors"].append(f"NVD: {e}")
    kev = kev_index().get(cid)
    out["kev"] = _kev_row(kev) if kev else None
    try:
        out["epss"] = epss_scores([cid]).get(cid)
    except TIError as e:
        out["epss"] = None
        out["errors"].append(f"EPSS: {e}")
    score = ((out["nvd"] or {}).get("cvss") or {}).get("score")
    out["priority"], out["priority_reason"] = prioritize(out["kev"], out["epss"], score)
    return out
