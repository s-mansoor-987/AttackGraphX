const $ = (id) => document.getElementById(id);
async function api(url, body) {
    let r = await fetch(
        "/api/" + url,
        body === undefined
            ? {}
            : {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(body),
            },
    );
    let d = await r.json();
    if (!r.ok)
        throw Error(typeof d.detail === "string" ? d.detail : "Request failed");
    return d;
}
function run(fn) {
    return async (e) => {
        e?.preventDefault();
        $("message").textContent = "";
        $("authmessage").textContent = "";
        try {
            await fn();
        } catch (e) {
            ($("auth").hidden ? $("message") : $("authmessage")).textContent =
                e.message;
        }
    };
}
function credentials() {
    return {
        username: $("username").value.trim(),
        password: $("password").value,
    };
}
function show(on) {
    $("auth").hidden = on;
    $("workspace").hidden = !on;
    if(on) document.querySelector('[data-page="dashboard"]').click();
    else {
        $("profileForm").reset();
        $("passwordForm").reset();
        $("profileUsername").value="";
        $("profileName").textContent="Your account";
        $("profileAvatar").textContent="AG";
        $("activityRows").replaceChildren();
        $("authorized").checked=false;
        $("target").value="127.0.0.1";
        $("identity").textContent="";
    }
}
let currentAssessment = null;
let chosenRank = null;
let graphView = null;
let baseView = null;
let drag = null;
function applyView() {
    if (graphView) $("networkGraph").setAttribute("viewBox", graphView.join(" "));
}
function zoomGraph(factor) {
    if (!graphView) return;
    const [x,y,w,h] = graphView;
    const nw = Math.max(baseView[2]/4, Math.min(baseView[2]*2,w*factor));
    const nh = h*nw/w;
    graphView = [x+(w-nw)/2,y+(h-nh)/2,nw,nh]; applyView();
}
function graph(d, preserveView = false) {
    const svg = $("networkGraph");
    svg.replaceChildren();

    const ns = "http://www.w3.org/2000/svg";
    const pos = Object.create(null);

    const nodes = d.nodes || [];
    const edges = d.edges || [];
    const findings = d.cve_findings || [];
    const rankedPaths = (d.paths || []).map((p,i)=>({...p,rank:p.rank||i+1}));
    const selected = rankedPaths.find(p=>p.rank===chosenRank);
    const highlightedEdges = new Set();
    if (selected) for(let i=0;i<selected.nodes.length-1;i++) highlightedEdges.add(JSON.stringify([selected.nodes[i],selected.nodes[i+1]]));
    $("selectedPath").textContent = selected
        ? "Selected path #" + selected.rank + " · priority " + (selected.risk_score ?? "Unrated") + " · " + selected.nodes.join(" → ")
        : rankedPaths.length ? "All routes shown. Select a ranked route." : "No exposure routes recorded.";
    for (const button of document.querySelectorAll("[data-rank]")) {
        const active = Number(button.dataset.rank)===chosenRank;
        button.setAttribute("aria-pressed", String(active));
        button.classList.toggle("selected-route", active);
    }

    function el(tag, attrs, text, parent = svg) {
        const e = document.createElementNS(ns, tag);

        for (const [k, v] of Object.entries(attrs)) {
            e.setAttribute(k, v);
        }

        if (text !== undefined) {
            e.textContent = text;
        }

        parent.append(e);
        return e;
    }

    const kinds = [...new Set([
        "entry",
        "service",
        "vulnerability",
        "cve",
        "host",
        ...nodes.map(n => n.kind)
    ])].filter(k =>
        nodes.some(n => n.kind === k)
    );

    const maxNodes = Math.max(
        1,
        ...kinds.map(k =>
            nodes.filter(n => n.kind === k).length
        )
    );

    const width = Math.max(1000, kinds.length * 250);
    const height = Math.max(400, maxNodes * 48 + 100);

    baseView = [0,0,width,height];
    if (!preserveView || !graphView) graphView = [...baseView];
    applyView();

    svg.style.width = "100%";
    svg.style.height = "auto";
    svg.style.minHeight = "350px";

    const defs = el("defs", {});

    for(const [id, color] of [["attackArrow","#64748b"],["criticalArrow","#ef4444"]]) {
        const marker=el("marker",{id,markerWidth:8,markerHeight:8,refX:7,refY:4,orient:"auto"},undefined,defs);
        el("path",{d:"M0,0 L8,4 L0,8 Z",fill:color},undefined,marker);
    }

    function getFinding(n) {
        return findings.find(f => (f.cve_id || f.id || f.cve) === n.label &&
          (n.host ? f.host===n.host && f.port===n.port : n.id === `${f.host}:${f.port}:${f.cve}`)) || {};
    }

    function getSeverity(n) {
        const finding = getFinding(n);

        const severity = String(
            n.severity || finding.severity || ""
        ).toUpperCase();

        if ([
            "CRITICAL", "HIGH", "MEDIUM", "LOW"
        ].includes(severity)) {
            return severity;
        }

        const score = n.score ?? finding.score;

        if (typeof score !== "number") return "UNKNOWN";
        if (score >= 9) return "CRITICAL";
        if (score >= 7) return "HIGH";
        if (score >= 4) return "MEDIUM";
        if (score > 0) return "LOW";

        return "NONE";
    }

    function getColor(n) {
        if (
            n.kind === "vulnerability" ||
            n.kind === "cve"
        ) {
            return {
                CRITICAL: "#dc2626",
                HIGH: "#f97316",
                MEDIUM: "#ca8a04",
                LOW: "#16a34a",
                NONE: "#64748b",
                UNKNOWN: "#64748b"
            }[getSeverity(n)];
        }

        return {
            entry: "#a65c2d",
            service: "#6545a8",
            host: "#225f9e"
        }[n.kind] || "#64748b";
    }

    // Calculate node positions

    for (const [i, kind] of kinds.entries()) {
        const group = nodes.filter(
            n => n.kind === kind
        );

        const x = kinds.length === 1
            ? width / 2
            : 110 + i * (
                (width - 220) /
                (kinds.length - 1)
            );

        const gap = (height - 100) / group.length;

        group.forEach((n, j) => {
            pos[n.id] = [
                x,
                60 + (j + 0.5) * gap
            ];
        });

        el("text", {
            x: x,
            y: 30,
            fill: "#94a3b8",
            "font-size": 14,
            "font-weight": "bold",
            "text-anchor": "middle"
        }, {
            entry: "ENTRY POINT",
            service: "NETWORK SERVICES",
            vulnerability: "VULNERABILITIES",
            cve: "CVE FINDINGS",
            host: "TARGET HOSTS"
        }[kind] || kind.toUpperCase());
    }

   // Draw attack path connections
for (const e of edges) {
    if (!pos[e.source] || !pos[e.target]) {
        console.warn("Missing graph position:", e);
        continue;
    }

    const [x, y] = pos[e.source];
    const [a, b] = pos[e.target];

    const isHighestRisk = highlightedEdges.has(
        JSON.stringify([e.source, e.target])
    );

    const direction = a >= x ? 1 : -1;

    const startX = x + 85 * direction;
    const endX = a - 85 * direction;
    const midX = (startX + endX) / 2;

    el("path", {
        d: `M ${startX} ${y}
            C ${midX} ${y},
              ${midX} ${b},
              ${endX} ${b}`,
        fill: "none",
        stroke: isHighestRisk ? "#ef4444" : "#64748b",
        "stroke-width": isHighestRisk ? 3.5 : 1.5,
        opacity: isHighestRisk ? 1 : 0.45,
        "marker-end": isHighestRisk ? "url(#criticalArrow)" : "url(#attackArrow)"
    });
}
    // Draw graph nodes

    for (const n of nodes) {
        if (!pos[n.id]) continue;

        const [x, y] = pos[n.id];
        const finding = getFinding(n);

        const group = el("g", {
            cursor: "default"
        });

        el("rect", {
            x: x - 85,
            y: y - 17,
            width: 170,
            height: 34,
            rx: 7,
            fill: getColor(n),
            stroke: "#94a3b8",
            "stroke-width": 0.5
        }, undefined, group);

        el("text", {
            x: x,
            y: y + 4,
            "text-anchor": "middle",
            fill: "#ffffff",
            "font-size": 12,
            "font-weight": "500"
        }, n.label || n.id, group);

        const isVulnerability =
            n.kind === "vulnerability" ||
            n.kind === "cve";

        const tooltip = isVulnerability
            ? [
                n.label,
                `Severity: ${getSeverity(n)}`,
                `CVSS: ${n.score ?? finding.score ?? "Unknown"}`,
                `Product: ${finding.product || "Unknown"}`,
                `Status: ${finding.status || "Potential match"}`
            ].join("\n")
            : `${n.label || n.id}\nType: ${n.kind}`;

        el("title", {}, tooltip, group);
    }
}
function rows(id, data) {
    let b = $(id);
    b.replaceChildren();
    for (let row of data) {
        let tr = document.createElement("tr");
        for (let v of row) {
            let td = document.createElement("td");
            td.textContent = v;
            tr.append(td);
        }
        b.append(tr);
    }
}
function lines(id, data) {
    $(id).replaceChildren();
    for (let v of data) {
        let e = document.createElement("div");
        e.textContent = v;
        $(id).append(e);
    }
}
function render(d) {
    currentAssessment = d.id ? d : null;
    chosenRank = d.paths?.length ? (d.paths[0].rank || 1) : null;
    $("aiResult").textContent = "";
    let f = d.findings || [];
    let cveFindings = d.cve_findings || [];
    let cveLookupStatus = d.cve_lookup_status || [];
    let detectedServices = d.services || [];
    let cveRisk = d.cve_risk ?? null;
    const riskCves = d.cve_findings || [];

const riskCount = (severity) =>
    riskCves.filter(
        x => String(x.severity || "").toUpperCase() === severity
    ).length;

const classifyRisk = (score) =>
    score == null ? "Not assessed" :
    score >= 9 ? "CRITICAL" :
    score >= 7 ? "HIGH" :
    score >= 4 ? "MEDIUM" :
    score > 0 ? "LOW" : "NONE";

const exposureClassification = classifyRisk(d.risk);

const riskClassification = classifyRisk(cveRisk);
    let high = f.filter((x) => x.severity === "High").length,
        medium = f.filter((x) => x.severity === "Medium").length,
        critical = f.filter((x) => x.severity === "Critical").length;
    for (let [id, v] of Object.entries({
        nHosts: d.hosts.length,
        nHigh: high,
        nRisk: currentAssessment ? d.risk : "—",
        nPaths: d.paths.length,
        vTotal: f.length,
        vCritical: critical,
        vHigh: high,
        vMedium: medium,
        count: f.length,
        riskValue: currentAssessment ? d.risk + "/10" : "—",
        riskCvss: cveRisk === null ? "Not assessed" : cveRisk + "/10",
        riskLevel: currentAssessment ? exposureClassification : "Not assessed",
        cveRiskLevel: riskClassification,
        riskCritical: riskCount("CRITICAL"),
        riskHigh: riskCount("HIGH"),
        riskMedium: riskCount("MEDIUM"),
        riskLow: riskCount("LOW"),
        mode:
            d.mode === "demo"
                ? "Synthetic demo"
                : "Live: " + (d.target || "localhost"),
    }))
        $(id).textContent = v;
    rows(
        "overviewRows",
        d.hosts.map((h) => [
            h.ip,
            Math.max(0, ...f.filter((x) => x.host === h.ip).map((x) => x.score)),
            (()=>{const scores=cveFindings.filter(x=>x.host===h.ip && Number.isFinite(x.score)).map(x=>x.score);return scores.length?Math.max(...scores):"Not assessed";})(),
            f.filter((x) => x.host === h.ip).length,
        ]),
    );
    rows(
        "hostRows",
        d.hosts.map((h) => [h.ip, h.ports.join(", ") || "None observed", h.status || "Not recorded"]),
    );
    rows(
        "findingRows",
        f.map((x) => [x.host, x.port, x.title, x.score, x.severity, x.cve]),
    );
    if ($("cveRows")) {
        const tbody = $("cveRows");
        tbody.replaceChildren();

        if (cveFindings.length === 0) {
            const tr = document.createElement("tr");
            const td = document.createElement("td");

            td.colSpan = 9;
            td.textContent =
                "No CVE matches retrieved. Check the CVE lookup status below.";
            td.style.textAlign = "center";
            td.style.padding = "20px";

            tr.appendChild(td);
            tbody.appendChild(tr);
        } else {
            cveFindings.forEach((x) => {
                const tr = document.createElement("tr");
                const cveId = x.cve_id || x.cve || "N/A";

                const cveCell = document.createElement("td");

                if (/^CVE-\d{4}-\d{4,}$/i.test(cveId)) {
                    const link = document.createElement("a");

                    link.href =
                        "https://nvd.nist.gov/vuln/detail/" + cveId;
                    link.textContent = cveId;
                    link.target = "_blank";
                    link.rel = "noopener noreferrer";
                    link.style.color = "#60a5fa";
                    link.title = x.description || "View NVD details";

                    cveCell.appendChild(link);
                } else {
                    cveCell.textContent = cveId;
                }

                tr.appendChild(cveCell);

                const values = [
                    `${x.host || "Unknown"}:${x.port ?? "?"}`,
                    x.product || "Unknown",
                    x.version || "Unknown",
                    x.score == null ? "N/A" : `${x.score} (v${x.cvss_version || "?"})`,
                    x.severity || "Unknown",
                    x.kev === true ? "Listed / fixture" : x.kev === false ? "Not listed" : "Unknown",
                    x.status || "Potential match",
                    x.recommendation || "Manual verification required"
                ];

                values.forEach((value) => {
                    const td = document.createElement("td");
                    td.textContent = value;
                    tr.appendChild(td);
                });

                tbody.appendChild(tr);
            });
        }
    }

    if ($("serviceRows")) {
        rows(
            "serviceRows",
            detectedServices.map((x) => [
                x.host || "Unknown",
                x.port,
                x.protocol || "TCP",
                x.service || "Unknown",
                x.product || "Unknown",
                x.version || "Unknown",
                x.version_source || "Unknown",
                x.cpe || "Unavailable",
            ]),
        );
    }

    if ($("cveLookupRows")) {
        rows(
            "cveLookupRows",
            cveLookupStatus.map((x) => [
                `${x.host || "Unknown"}:${x.port ?? "?"}`,
                [x.product,x.cpe].filter(Boolean).join(" / ") || "Unknown",
                x.status || "Unknown",
                x.total_results ?? "N/A",
            ]),
        );
    }

    if ($("cveRiskValue")) {
        $("cveRiskValue").textContent =
            cveRisk === null ? "Not assessed" : cveRisk + "/10";
    }
    const pathBody=$("paths");
    pathBody.replaceChildren();
    (d.paths || []).forEach((p,i)=>{
        const tr=document.createElement("tr");
        const rank=p.rank||i+1;
        [rank,p.nodes.join(" → "),p.exposure_score ?? "Unknown",p.cvss_score ?? "Unknown",p.risk_score ?? "Unrated"].forEach(v=>{
            const td=document.createElement("td"); td.textContent=v; tr.append(td);
        });
        const td=document.createElement("td"),button=document.createElement("button");
        button.textContent="View route";button.dataset.rank=rank;button.type="button";
        button.onclick=()=>{chosenRank=rank;graph(d,true);};
        td.append(button);tr.append(td);pathBody.append(tr);
    });
    if(!d.paths?.length){const tr=document.createElement("tr"),td=document.createElement("td");td.colSpan=6;td.textContent="No paths recorded.";tr.append(td);pathBody.append(tr);}
    const coverage=d.coverage || {};
    $("coverageSummary").textContent=currentAssessment ? `CVE coverage: ${coverage.complete_lookups ?? "Unknown"} complete lookups / ${coverage.services ?? detectedServices.length} detected services · unknown CVSS: ${coverage.unknown_cvss ?? "Unknown"}. Unavailable evidence does not establish safety.` : "Run an assessment to see coverage.";
    const plan=d.recommendations || [...f,...cveFindings].map(x=>({priority:"Review",host:x.host,port:x.port,finding:x.cve && x.cve!=="Not verified"?x.cve:x.title,action:x.recommendation,reason:"Historical result",validation:"Verify applicability and rescan."}));
    const rec=$("recommendations");rec.replaceChildren();
    for (const item of plan) {
        const entry=document.createElement("article");entry.className="remediation-item";
        const title=document.createElement("strong");title.textContent=`${item.priority} · ${item.finding} · ${item.host || "Unknown"}:${item.port ?? "?"}`;
        const action=document.createElement("p");action.textContent=item.action || "Review configuration.";
        const reason=document.createElement("small");reason.textContent=(item.reason||"")+" • "+(item.validation||"");
        entry.append(title,action,reason);rec.append(entry);
    }
    if(!plan.length) rec.textContent="No recommendations recorded.";
    const intel=d.threat_intelligence || {};
    $("threatStatus").textContent=currentAssessment ? `${intel.source || "No feed recorded"} · ${intel.status || "Unknown"} · ${intel.matches ?? "Unknown"} catalog matches · ${intel.catalog_date || "Catalog date unavailable"}` : "No assessment loaded.";
    lines("threatRows", [...cveFindings.map(x=>`${x.cve || x.cve_id} · ${x.host || "Unknown"}:${x.port ?? "?"} · KEV: ${x.kev===true?"listed / demo fixture":x.kev===false?"not listed":"unknown"}`),...f.map(x=>x.host+": "+x.title)]);
    $("severity").replaceChildren();
    for (let [label, n] of [
        ["Critical", critical],
        ["High", high],
        ["Medium", medium],
    ]) {
        let e = document.createElement("div");
        e.className = "severity-line";
        e.textContent = label + " — " + n;
        let bar = document.createElement("progress");
        bar.max = Math.max(1, f.length);
        bar.value = n;
        e.append(bar);
        $("severity").append(e);
    }
    graph(d);
}
async function history() {
    let data = await api("history");
    $("history").replaceChildren();
    for (let d of data) {
        let row = document.createElement("div"),
            b = document.createElement("button"),
            a = document.createElement("a");
        b.className = "primary-btn";
        b.textContent = new Date(d.created * 1000).toLocaleString() + " " + d.mode;
        b.onclick = () => {
            render(d);
            document.querySelector('[data-page="dashboard"]').click();
        };
        a.textContent = "Download PDF";
        a.href = "/api/report/" + d.id;
        const j=document.createElement("a");
        j.textContent="Export JSON"; j.href="/api/export/"+d.id;
        row.append(b, a, j);
        $("history").append(row);
    }
    if (data.length) render(data[0]);
    else clearData();
}
function clearData() {
    render({
        hosts: [],
        findings: [],
        paths: [],
        nodes: [],
        edges: [],
        risk: 0,
        mode: "",
    });
    $("mode").textContent = "No assessment";
    $("history").replaceChildren();
}
$("login").onsubmit = run(async () => {
    let u = await api("login", credentials());
    $("identity").textContent = u.username;
    $("password").value = "";
    show(true);
    await history();
});
function authMode(signup) {
    $("login").hidden = signup;
    $("signup").hidden = !signup;
    $("authmessage").textContent = "";
}
$("register").onclick = () => authMode(true);
$("backlogin").onclick = () => authMode(false);
document
    .querySelectorAll("[data-toggle]")
    .forEach(
        (c) =>
        (c.onchange = () =>
            c.dataset.toggle
                .split(",")
                .forEach((id) => ($(id).type = c.checked ? "text" : "password"))),
    );
$("signup").onsubmit = run(async () => {
    let username = $("newuser").value.trim(),
        password = $("newpass").value;
    if (!strongPassword(password, username))
        throw Error("Password does not meet the security requirements.");
    if (password !== $("confirm").value) throw Error("Passwords do not match.");
    let button = $("signup").querySelector("button.primary");
    button.disabled = true;
    try {
        await api("register", { username, password });
        try {
            let u = await api("login", { username, password });
            $("identity").textContent = u.username;
            show(true);
            await history();
        } catch (e) {
            authMode(false);
            $("username").value = username;
            throw Error("Account created. Please sign in. " + e.message);
        } finally {
            $("signup").reset();
        }
    } finally {
        button.disabled = false;
    }
}); /* =========================================================
   ATTACKGRAPHX FRONTEND JAVASCRIPT
========================================================= */

/* =========================================================
   PAGE NAVIGATION
========================================================= */

const buttons = document.querySelectorAll(".menu button[data-page]");

const pages = document.querySelectorAll(".page");

const topTitle = document.getElementById("topTitle");

buttons.forEach(function (button) {
    button.addEventListener("click", function () {
        /* Get selected page */

        const page = button.getAttribute("data-page");

        /* Remove active from menu */

        buttons.forEach(function (btn) {
            btn.classList.remove("active");
        });

        /* Activate clicked button */

        button.classList.add("active");

        /* Hide all pages */

        pages.forEach(function (pageElement) {
            pageElement.classList.remove("active");
        });

        /* Show selected page */

        const selectedPage = document.getElementById(page);

        if (selectedPage) {
            selectedPage.classList.add("active");
        }

        /* Change top bar title */

        topTitle.textContent = button.textContent.trim();
    });
});

$("logout").onclick = run(async () => {
    await api("logout", {});
    clearData();
    show(false);
    authMode(false);
});
async function scan(mode) {
    $("scanStatus").textContent = "Assessment running…";
    $("demo").disabled = $("local").disabled = true;
    try {
        await api("scan", {
            mode,
            target: mode === "local" ? $("target").value.trim() : "",
            authorized: mode === "local" && $("authorized").checked,
        });
        await history();
        $("scanStatus").textContent = "Assessment complete.";
    } catch (e) {
        $("scanStatus").textContent = e.message;
        throw e;
    } finally {
        $("demo").disabled = $("local").disabled = false;
    }
}
$("demo").onclick = run(() => scan("demo"));
$("local").onclick = run(async () => {
    if (!$("authorized").checked) throw Error("Confirm authorization first.");
    if (!$("target").value.trim()) throw Error("Enter a target.");
    await scan("local");
});
api("me")
    .then((u) => {
        $("identity").textContent = u.username;
        show(true);
        return history();
    })
    .catch(() => show(false));
function strongPassword(p, u) {
    return (
        p.length >= 12 &&
        p.length <= 128 &&
        /[A-Z]/.test(p) &&
        /[a-z]/.test(p) &&
        /[0-9]/.test(p) &&
        /[^A-Za-z0-9\s]/.test(p) &&
        (!u || !p.toLowerCase().includes(u.toLowerCase()))
    );
}
for (const id of ["newpass", "newuser"])
    $(id).addEventListener("input", () => {
        $("passwordRules").classList.toggle(
            "valid",
            strongPassword($("newpass").value, $("newuser").value.trim()),
        );
    });
const profileFields = [
    "first_name",
    "middle_name",
    "last_name",
    "age",
    "email",
    "organization",
    "role",
];
function displayProfile(p) {
    $("profileUsername").value = p.username;
    for (const k of profileFields) $("pf_" + k).value = p[k] ?? "";
    $("profileName").textContent =
        [p.first_name, p.middle_name, p.last_name].filter(Boolean).join(" ") ||
        p.username;
    $("profileAvatar").textContent = (p.first_name || p.username)
        .slice(0, 2)
        .toUpperCase();
}
document.querySelector('[data-page="profile"]').addEventListener(
    "click",
    run(async () => {
        $("profileStatus").textContent = "";
        displayProfile(await api("profile"));
        const events=await api("activity");
        lines("activityRows",events.map(e=>new Date(e.created*1000).toLocaleString()+" · "+e.event));
    }),
);
$("profileForm").onsubmit = run(async () => {
    let p = {};
    for (const k of profileFields)
        p[k] =
            k === "age"
                ? $("pf_age").value
                    ? Number($("pf_age").value)
                    : null
                : $("pf_" + k).value.trim();
    displayProfile(await api("profile", p));
    $("profileStatus").textContent = "Profile saved successfully.";
});


$("zoomIn").onclick=()=>zoomGraph(.8);
$("zoomOut").onclick=()=>zoomGraph(1.25);
$("resetGraph").onclick=()=>{if(baseView){graphView=[...baseView];applyView();}};
$("highestPath").onclick=()=>{if(currentAssessment){chosenRank=currentAssessment.paths?.[0]?.rank || (currentAssessment.paths?.length?1:null);graph(currentAssessment,true);}};
$("allPaths").onclick=()=>{if(currentAssessment){chosenRank=null;graph(currentAssessment,true);}};
const graphSvg=$("networkGraph");
graphSvg.addEventListener("pointerdown",e=>{if(!graphView)return;drag={x:e.clientX,y:e.clientY,view:[...graphView]};graphSvg.setPointerCapture(e.pointerId);});
graphSvg.addEventListener("pointermove",e=>{if(!drag)return;const scale=graphView[2]/graphSvg.getBoundingClientRect().width;graphView=[drag.view[0]-(e.clientX-drag.x)*scale,drag.view[1]-(e.clientY-drag.y)*scale,drag.view[2],drag.view[3]];applyView();});
for(const event of ["pointerup","pointercancel","lostpointercapture"])graphSvg.addEventListener(event,()=>drag=null);
$("passwordForm").onsubmit=run(async()=>{
    if($("changePassword").value!==$("confirmPassword").value)throw Error("New passwords do not match.");
    if(!strongPassword($("changePassword").value,$("identity").textContent))throw Error("Password does not meet requirements.");
    const result=await api("password",{current_password:$("currentPassword").value,new_password:$("changePassword").value});
    $("passwordForm").reset();clearData();show(false);authMode(false);$("authmessage").textContent=result.message;
});
$("aiSummary").onclick=run(async()=>{
    if(!currentAssessment)throw Error("Run an assessment first.");
    const b=$("aiSummary");b.disabled=true;$("aiResult").textContent="Generating local summary…";
    try{const result=await api("ai-summary",{scan_id:currentAssessment.id});$("aiResult").textContent=result.summary;}
    catch(e){$("aiResult").textContent=e.message;}
    finally{b.disabled=false;}
});
