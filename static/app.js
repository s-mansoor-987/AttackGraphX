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
}
function graph(d) {
    const svg = $("networkGraph");
    svg.replaceChildren();

    const ns = "http://www.w3.org/2000/svg";
    const pos = Object.create(null);

    const nodes = d.nodes || [];
    const edges = d.edges || [];
    const findings = d.cve_findings || [];
    const rankedPaths = (d.paths || [])
    .filter(p => Number.isFinite(p.risk_score))
    .sort((a, b) => b.risk_score - a.risk_score);

const highestRiskPath = rankedPaths[0];

const highlightedEdges = new Set();

if (highestRiskPath && highestRiskPath.risk_score > 0) {
    const pathNodes = highestRiskPath.nodes || [];

    for (let i = 0; i < pathNodes.length - 1; i++) {
        highlightedEdges.add(
            JSON.stringify([pathNodes[i], pathNodes[i + 1]])
        );
    }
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

    svg.setAttribute(
        "viewBox",
        `0 0 ${width} ${height}`
    );

    svg.style.width = "100%";
    svg.style.height = "auto";
    svg.style.minHeight = "350px";

    const defs = el("defs", {});

    const marker = el("marker", {
        id: "attackArrow",
        markerWidth: 8,
        markerHeight: 8,
        refX: 7,
        refY: 4,
        orient: "auto"
    }, undefined, defs);

    el("path", {
        d: "M0,0 L8,4 L0,8 Z",
        fill: "#64748b"
    }, undefined, marker);

    function getFinding(n) {
        return findings.find(f =>
            (f.cve_id || f.id || f.cve) === n.label
        ) || {};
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
        "marker-end": "url(#attackArrow)"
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
        nRisk: d.risk,
        nPaths: d.paths.length,
        vTotal: f.length,
        vCritical: critical,
        vHigh: high,
        vMedium: medium,
        count: f.length,
        riskValue: d.risk + "/10",
        riskCvss: cveRisk === null ? "Not assessed" : cveRisk + "/10",
        riskLevel: exposureClassification,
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
            f.filter((x) => x.host === h.ip).length,
        ]),
    );
    rows(
        "hostRows",
        d.hosts.map((h) => [h.ip, h.ports.join(", ") || "None", "Not assessed"]),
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

            td.colSpan = 7;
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
                    x.product || "Unknown",
                    x.version || "Unknown",
                    x.score ?? "N/A",
                    x.severity || "Unknown",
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
                x.port,
                x.protocol || "TCP",
                x.service || "Unknown",
                x.product || "Unknown",
                x.version || "Unknown",
                x.cpe || "Unavailable",
            ]),
        );
    }

    if ($("cveLookupRows")) {
        rows(
            "cveLookupRows",
            cveLookupStatus.map((x) => [
                x.product || x.cpe || "Unknown",
                x.status || "Unknown",
                x.total_results ?? "N/A",
            ]),
        );
    }

    if ($("cveRiskValue")) {
        $("cveRiskValue").textContent =
            cveRisk === null ? "Not assessed" : cveRisk + "/10";
    }
    lines(
        "paths",
        d.paths.map((x) => x.nodes.join(" → ")),
    );
    const exposureRecommendations = [...f].map(x => ({
    score: x.score ?? 0,
    text: `[${x.severity}] ${x.host}: ${x.recommendation}`
}));

const cveRecommendations = (d.cve_findings || []).map(x => ({
    score: x.score ?? 0,
    text: `[${x.severity || "UNKNOWN"}] ${x.cve_id || x.id || "CVE"} - ${x.product || "Unknown product"}: ${x.recommendation || "Verify applicability and apply the vendor-recommended security update."}`
}));

const allRecommendations = [
    ...exposureRecommendations,
    ...cveRecommendations
].sort((a, b) => b.score - a.score);

lines(
    "recommendations",
    [...new Set(allRecommendations.map(x => x.text))]
);
    lines(
        "threatRows",
        f.map((x) => x.host + ": " + x.title),
    );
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
        row.append(b, a);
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
