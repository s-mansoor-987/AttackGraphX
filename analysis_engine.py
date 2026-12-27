"""Evidence-linked exposure graph, without invented lateral or exploit transitions."""
from vulnerability_engine import severity, usable_score
from intelligence import recommendations
try:
    import networkx as nx
except ImportError:
    nx = None

RULES = {
    21: ("FTP exposure", 6, "Disable unnecessary FTP or use SFTP"),
    23: ("Telnet exposure", 8, "Disable Telnet; use SSH"),
    80: ("HTTP exposure", 4, "Review configuration and use HTTPS where appropriate"),
    445: ("SMB exposure", 7, "Restrict SMB to authorized networks"),
    3306: ("Database exposure", 8, "Restrict database access"),
    5432: ("Database exposure", 8, "Restrict database access"),
    3389: ("RDP exposure", 7, "Restrict RDP and require MFA"),
}


def analyze(hosts, mode, cve_findings=None):
    nodes, edges, findings, paths = {}, set(), [], []
    def node(i, **attrs):
        nodes[i] = dict(id=i, **attrs)
    def edge(a, b):
        edges.add((a, b))
    def route(ids, exposure, cvss=None):
        score = max(exposure or 0, cvss or 0)
        paths.append({"nodes": ids, "risk_score": score, "cvss_score": cvss,
                      "exposure_score": exposure, "severity": severity(score) if score else "Unrated",
                      "description": "Hypothetical exposure route; not verified exploitation" if len(ids)==3 else "Potential CVE-associated exposure route; applicability unverified"})
    node("entry", label="Assessment origin", kind="entry")
    services = set()
    for h in hosts:
        ip = h["ip"]
        node(ip, label=ip, kind="host", status=h.get("status", "unknown"))
        for p in sorted(set(h["ports"])):
            sid = f"{ip}:{p}"
            services.add(sid)
            node(sid, label=f"{ip}:{p}", kind="service")
            edge("entry", sid)
            edge(sid, ip)
            score = RULES[p][1] if p in RULES else 0
            route(["entry", sid, ip], score)
            if p in RULES:
                title, score, fix = RULES[p]
                findings.append(dict(host=ip, port=p, title=title, score=score, severity=severity(score),
                                     recommendation=fix, evidence="Open TCP port; configuration review required", cve="Not verified"))
    seen = set()
    for f in cve_findings or []:
        ip, port, cid = f.get("host"), f.get("port"), f.get("cve")
        sid = f"{ip}:{port}"
        key = (sid, cid)
        if sid not in services or not cid or key in seen:
            continue
        seen.add(key)
        i = f"{sid}:{cid}"
        score = f.get("score") if usable_score(f.get("score")) else None
        node(i, label=cid, kind="vulnerability", severity=f.get("severity", "Unknown"), score=score,
             status=f.get("status", "Potential match"), host=ip, port=port, product=f.get("product"), kev=f.get("kev"))
        edge(sid, i)
        edge(i, ip)
        route(["entry", sid, i, ip], RULES.get(port, ("", 0))[1], score)
    paths.sort(key=lambda p: (-p["risk_score"], tuple(p["nodes"])))
    for rank, path in enumerate(paths, 1):
        path["rank"] = rank
    graph_edges = [dict(source=a, target=b) for a, b in sorted(edges)]
    if nx is not None:
        g = nx.DiGraph()
        g.add_nodes_from(nodes)
        g.add_edges_from(edges)
        for p in paths:
            assert nx.is_path(g, p["nodes"])
    return dict(mode=mode, hosts=hosts, findings=findings, nodes=list(nodes.values()), edges=graph_edges,
                paths=paths, risk=max((f["score"] for f in findings), default=0))


def complete_assessment(hosts, mode, services, cve_data, threat):
    cves = cve_data["findings"]
    data = analyze(hosts, mode, cves)
    statuses = cve_data["lookup_status"]
    completed = sum(s["status"] in ("success", "synthetic_fixture") for s in statuses)
    assessed_scores = [f["score"] for f in cves if usable_score(f.get("score"))]
    data.update(services=services, cve_findings=cves, cve_lookup_status=statuses,
                cve_risk=max(assessed_scores, default=None), threat_intelligence=threat,
                recommendations=recommendations(data["findings"], cves),
                coverage={"services": len(services), "complete_lookups": completed,
                          "unknown_cvss": sum(not usable_score(f.get("score")) for f in cves),
                          "basis": "Version-specific CPE matches; manual verification required"},
                asset_summary=[{"host": h["ip"], "open_ports": len(h["ports"]),
                                "exposure": max((f["score"] for f in data["findings"] if f["host"]==h["ip"]), default=0),
                                "cvss": max((f["score"] for f in cves if f["host"]==h["ip"] and usable_score(f.get("score"))), default=None)}
                               for h in hosts])
    return data
