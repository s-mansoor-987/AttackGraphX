"""Defensive context: optional CISA KEV feed and transparent remediation rules."""
import os
import time
import threading
import httpx
from vulnerability_engine import usable_score, severity

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_lock = threading.Lock()
_cache = None


def kev_context(cves, demo=False):
    global _cache
    if demo:
        # Illustrative fixture, not a fetched catalog.
        catalog, status, date = {"CVE-2021-44228": {"requiredAction": "Review vendor updates."}}, "synthetic_fixture", None
    elif not cves:
        catalog, status, date = {}, "not_needed", None
    elif os.getenv("ATTACKGRAPHX_OFFLINE") == "1" or os.getenv("ATTACKGRAPHX_ENABLE_KEV", "1") != "1":
        catalog, status, date = {}, "disabled", None
    else:
        with _lock:
            if _cache and time.monotonic() - _cache[0] < 3600:
                _, catalog, date = _cache
                status = "cached"
            else:
                try:
                    response = httpx.get(KEV_URL, timeout=12, follow_redirects=False)
                    response.raise_for_status()
                    data = response.json()
                    catalog = {x["cveID"]: x for x in data["vulnerabilities"]}
                    date = data.get("dateReleased")
                    _cache = (time.monotonic(), catalog, date)
                    status = "success"
                except (httpx.HTTPError, ValueError, TypeError, KeyError):
                    catalog, status, date = {}, "unavailable", None
    for f in cves:
        entry = catalog.get(f.get("cve"))
        f["kev"] = bool(entry) if status in ("success", "cached", "synthetic_fixture") else None
        if entry:
            f["kev_action"] = entry.get("requiredAction", "")
    return {"source": "CISA KEV" if not demo else "Illustrative KEV fixture", "status": status,
            "catalog_date": date, "matches": sum(f.get("kev") is True for f in cves)}


def recommendations(findings, cves):
    out = []
    for f, is_cve in [(x,False) for x in findings]+[(x,True) for x in cves]:
        score = f.get("score") if usable_score(f.get("score")) else None
        kev = f.get("kev") is True
        priority = "P1" if kev or (score is not None and score >= 9) else "P2" if score is not None and score >= 7 else "P3" if score is not None and score >= 4 else "Review"
        out.append({
            "priority": priority, "host": f.get("host"), "port": f.get("port"),
            "finding": f.get("cve") if is_cve else f.get("title"),
            "score": score, "reason": ("KEV context; " if kev else "") + ("Potential CVE match; verify applicability" if is_cve else "Observed open port; review necessity"),
            "action": f.get("recommendation", "Review configuration."),
            "validation": "Confirm installed product/version and prerequisites; rescan after approved update." if is_cve else "Confirm intended access, review firewall/configuration, then rescan.",
            "source": "Explainable rule-based expert system"
        })
    order = {"P1": 0, "P2": 1, "P3": 2, "Review": 3}
    return sorted(out, key=lambda x: (order[x["priority"]], -(x["score"] if x["score"] is not None else -1), str(x["finding"]), str(x["host"])))
