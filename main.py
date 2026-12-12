import socket, re, sqlite3, hashlib, secrets, json, time, io, subprocess, xml.etree.ElementTree as ET, ipaddress
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
import networkx as nx
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from xml.sax.saxutils import escape
from vulnerability_engine import lookup_cves
from importlib.metadata import version, PackageNotFoundError
ROOT=Path(__file__).parent
app=FastAPI(title='AttackGraphX')
app.mount('/static',StaticFiles(directory=ROOT/'static'),name='static')
def db():
 c=sqlite3.connect(ROOT/'data.db'); c.row_factory=sqlite3.Row; return c
with db() as c:
 c.executescript('CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY,salt TEXT,pw TEXT); CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,name TEXT,expires INTEGER); CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY,name TEXT,data TEXT,created INTEGER);')
with db() as c:
 c.execute('CREATE TABLE IF NOT EXISTS profiles(name TEXT PRIMARY KEY, details TEXT NOT NULL)')
class Profile(BaseModel):
 first_name:str=''
 middle_name:str=''
 last_name:str=''
 age:int|None=None
 email:str=''
 organization:str=''
 role:str=''
class Credentials(BaseModel):
 username:str
 password:str
class Scan(BaseModel):
 mode:str='demo'
 target:str='127.0.0.1'
 authorized:bool=False
def digest(p,s): return hashlib.scrypt(p.encode(),salt=bytes.fromhex(s),n=16384,r=8,p=1).hex()
def user(r):
 token=r.cookies.get('session','')
 with db() as c: row=c.execute('SELECT name FROM sessions WHERE token=? AND expires>?',(token,int(time.time()))).fetchone()
 if not row: raise HTTPException(401,'Please sign in')
 return row['name']
@app.get('/')
def home(): return FileResponse(ROOT/'static/index.html')
@app.post('/api/register')
def register(a:Credentials):
 if not re.fullmatch(r'[A-Za-z0-9]{3,40}',a.username): raise HTTPException(400,'Username must contain 3–40 letters or numbers')
 if not (12<=len(a.password)<=128 and all(re.search(p,a.password) for p in [r'[A-Z]',r'[a-z]',r'[0-9]',r'[^A-Za-z0-9\s]'])) or a.username.lower() in a.password.lower(): raise HTTPException(400,'Use 12–128 characters with uppercase, lowercase, number and symbol; exclude your username')
 s=secrets.token_hex(16)
 try:
  with db() as c:
   c.execute('BEGIN IMMEDIATE')
   if c.execute('SELECT 1 FROM users WHERE lower(name)=lower(?)',(a.username,)).fetchone(): raise HTTPException(409,'Username already exists')
   c.execute('INSERT INTO users VALUES(?,?,?)',(a.username,s,digest(a.password,s)))
 except sqlite3.IntegrityError: raise HTTPException(409,'Username already exists')
 return {'message':'Account created'}
@app.post('/api/login')
def login(a:Credentials,response:Response):
 with db() as c:
  row=c.execute('SELECT * FROM users WHERE name=?',(a.username,)).fetchone()
  if len(a.password)>128 or not row or not secrets.compare_digest(row['pw'],digest(a.password,row['salt'])): raise HTTPException(401,'Invalid credentials')
  t=secrets.token_urlsafe(32); c.execute('INSERT INTO sessions VALUES(?,?,?)',(t,a.username,int(time.time())+28800))
 response.set_cookie('session',t,httponly=True,samesite='strict',max_age=28800); return {'username':a.username}
@app.post('/api/logout')
def logout(r:Request,response:Response):
 with db() as c: c.execute('DELETE FROM sessions WHERE token=?',(r.cookies.get('session',''),))
 response.delete_cookie('session'); return {'ok':True}
@app.get('/api/me')
def me(r:Request): return {'username':user(r)}
@app.get('/api/profile')
def get_profile(r:Request):
 name=user(r)
 with db() as c: row=c.execute('SELECT details FROM profiles WHERE name=?',(name,)).fetchone()
 return dict(username=name,**(json.loads(row['details']) if row else Profile().model_dump()))
@app.post('/api/profile')
def save_profile(a:Profile,r:Request):
 name=user(r); details=a.model_dump()
 if a.age is not None and not 1<=a.age<=120: raise HTTPException(400,'Age must be between 1 and 120')
 if any(len(v)>150 for v in details.values() if isinstance(v,str)): raise HTTPException(400,'Profile field too long')
 if a.email and not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',a.email): raise HTTPException(400,'Enter a valid email')
 with db() as c: c.execute('INSERT OR REPLACE INTO profiles VALUES(?,?)',(name,json.dumps(details)))
 return dict(username=name,**details)
def resolve_target(target):
 target=target.strip()
 try: addresses=[ipaddress.ip_address(target)]
 except ValueError:
  if len(target)>253 or not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?',target): raise HTTPException(400,'Enter one IP address or hostname, not a URL or range')
  try: addresses=list({ipaddress.ip_address(x[4][0]) for x in socket.getaddrinfo(target,None,socket.AF_INET)})
  except OSError: raise HTTPException(400,'Unable to resolve hostname')
 allowed=[ipaddress.ip_network(x) for x in ['127.0.0.0/8','10.0.0.0/8','172.16.0.0/12','192.168.0.0/16']]
 if not addresses or any(not any(a in n for n in allowed) for a in addresses): raise HTTPException(400,'Only local/private IPv4 lab targets are supported')
 return str(sorted(addresses)[0])
def detect_local_version(product):
    packages = {
        "uvicorn": "uvicorn"
    }

    package = packages.get(product.lower().strip())

    if not package:
        return ""

    try:
        return version(package)
    except PackageNotFoundError:
        return ""

def extract_services(root, target=None):
    services = []

    for port in root.findall(".//port"):
        state = port.find("state")

        if state is None or state.get("state") != "open":
            continue

        service = port.find("service")

        if service is None:
            continue

        product = service.get("product", "")
        detected_version = service.get("version", "")
        version_source = "nmap" if detected_version else "unknown"
        cpe = ""

        for item in service.findall("cpe"):
            value = (item.text or "").strip()

            if value.startswith("cpe:/a:"):
                parts = value[5:].split(":")

                if 3 <= len(parts) <= 7 and all(
                    re.fullmatch(r"[A-Za-z0-9_.-]+", p)
                    for p in parts
                ):
                    parts += ["*"] * (11 - len(parts))
                    cpe = "cpe:2.3:" + ":".join(parts)
                    break

            elif value.startswith("cpe:2.3:a:"):
                cpe = value
                break

        if (
            not detected_version
            and target == "127.0.0.1"
            and product.lower() == "uvicorn"
            and port.get("portid") == "8000"
        ):
            detected_version = detect_local_version(product)

            if detected_version:
                version_source = "local_package_metadata"

        if cpe and detected_version:
            parts = cpe.split(":")

            if (
                len(parts) == 13
                and parts[5] == "*"
                and re.fullmatch(r"[A-Za-z0-9_.-]+", detected_version)
            ):
                parts[5] = detected_version
                cpe = ":".join(parts)

        services.append({
            "host": target,
            "port": int(port.get("portid")),
            "protocol": port.get("protocol", "tcp"),
            "service": service.get("name", "unknown"),
            "product": product,
            "version": detected_version,
            "version_source": version_source,
            "cpe": cpe,
            
        })

    return services


def enrich_vulnerabilities(services):
    findings = []
    lookup_status = []
    cache = {}

    for service in services:
        cpe = service.get("cpe", "")

        details = {
            "host": service.get("host"),
            "port": service.get("port"),
            "product": service.get("product", ""),
            "version": service.get("version", ""),
            "cpe": cpe
        }

        if not cpe:
            lookup_status.append({
                **details,
                "status": "cpe_unavailable",
                "total_results": None
            })
            continue

        if cpe not in cache:
            if len(cache) >= 5:
                lookup_status.append({
                    **details,
                    "status": "lookup_limit_reached",
                    "total_results": None
                })
                continue

            cache[cpe] = lookup_cves(cpe)

        result = cache[cpe]

        lookup_status.append({
            **details,
            "status": result["status"],
            "total_results": result.get("total_results")
        })

        for item in result.get("findings", []):
            findings.append({
                **item,
                **details
            })

    return {
        "findings": findings,
        "lookup_status": lookup_status
    }

def analyze(hosts, mode, cve_findings=None):
    g = nx.DiGraph()

    g.add_node(
        "entry",
        label="Assumed entry",
        kind="entry"
    )

    findings = []
    cve_findings = cve_findings or []

    rules = {
        21: ("FTP exposure", 6, "Disable FTP or use SFTP"),
        23: ("Telnet exposure", 8, "Disable Telnet; use SSH"),
        80: ("HTTP exposure", 4, "Use HTTPS and review configuration"),
        445: ("SMB exposure", 7, "Restrict SMB to trusted networks"),
        3306: ("Database exposure", 8, "Restrict database access"),
        5432: ("Database exposure", 8, "Restrict database access"),
        3389: ("RDP exposure", 7, "Restrict RDP and require MFA")
    }

    for h in hosts:
        ip = h["ip"]

        g.add_node(
            ip,
            label=ip,
            kind="host"
        )

        for p in h["ports"]:
            sid = f"{ip}:{p}"

            g.add_node(
                sid,
                label=str(p),
                kind="service"
            )

            g.add_edge("entry", sid)
            g.add_edge(sid, ip)

            if p in rules:
                title, score, fix = rules[p]

                findings.append({
                    "host": ip,
                    "port": p,
                    "title": title,
                    "score": score,
                    "severity": "High" if score >= 7 else "Medium",
                    "recommendation": fix,
                    "evidence": "Open port; configuration review required",
                    "cve": "Not verified"
                })

    # Add CVE nodes to the graph
    for finding in cve_findings:
        ip = finding.get("host")
        port = finding.get("port")
        cve = finding.get("cve")

        if not ip or port is None or not cve:
            continue

        sid = f"{ip}:{port}"

        if sid not in g or ip not in g:
            continue

        cid = f"{sid}:{cve}"

        g.add_node(
            cid,
            label=cve,
            kind="vulnerability",
            severity=finding.get("severity", "Unknown"),
            score=finding.get("score"),
            status=finding.get("status", "Potential match")
        )

        g.add_edge(sid, cid)
        g.add_edge(cid, ip)

        # Generate and prioritize hypothetical attack paths
    paths = []

    for h in hosts:
        for path in nx.all_simple_paths(
            g, "entry", h["ip"], cutoff=4
        ):
            cve_scores = []
            exposure_scores = []

            for node in path:
                data = g.nodes[node]

                if data.get("kind") == "vulnerability":
                    score = data.get("score")

                    if isinstance(score, (int, float)):
                        cve_scores.append(score)

                if data.get("kind") == "service":
                    for finding in findings:
                        service_id = (
                            f'{finding["host"]}:{finding["port"]}'
                        )

                        if service_id == node:
                            exposure_scores.append(
                                finding["score"]
                            )

            has_cve = any(
                g.nodes[node].get("kind") == "vulnerability"
                for node in path
            )

            cvss_score = max(cve_scores, default=None)
            exposure_score = max(exposure_scores, default=0)

            risk_score = max(
                exposure_score,
                cvss_score or 0
            )

            severity = (
                "Critical" if risk_score >= 9 else
                "High" if risk_score >= 7 else
                "Medium" if risk_score >= 4 else
                "Low" if risk_score > 0 else
                "Unrated"
            )

            paths.append({
                "nodes": path,
                "risk_score": risk_score,
                "cvss_score": cvss_score,
                "exposure_score": exposure_score,
                "severity": severity,
                "description": (
                    "Potential CVE-associated exposure route"
                    if has_cve else
                    "Hypothetical exposure route, not verified exploitation"
                )
            })

    paths.sort(
        key=lambda p: p["risk_score"],
        reverse=True
    )

    for index, path in enumerate(paths, start=1):
        path["rank"] = index

    return {
        "mode": mode,
        "hosts": hosts,
        "findings": findings,
        "nodes": [
            dict(id=n, **v)
            for n, v in g.nodes(data=True)
        ],
        "edges": [
            dict(source=a, target=b)
            for a, b in g.edges()
        ],
        "paths": paths,
        "risk": max(
            [f["score"] for f in findings],
            default=0
        )
    }
@app.post('/api/scan')
def scan(a: Scan, r: Request):
    name = user(r)
    services = []
    cve_data = {
        "findings": [],
        "lookup_status": []
    }

    
    if a.mode == 'demo':
        hosts = [
            {'ip': '192.0.2.10', 'ports': [80, 443, 8080]},
            {'ip': '192.0.2.20', 'ports': [22, 3306]},
            {'ip': '192.0.2.30', 'ports': [445, 3389]}
        ]

        services = [
            {
                "host": "192.0.2.10",
                "port": 8080,
                "protocol": "tcp",
                "service": "http",
                "product": "Apache Log4j",
                "version": "2.14.1",
                "version_source": "synthetic_demo",
                "cpe": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"
            }
        ]

        cve_data = enrich_vulnerabilities(services)

        for finding in cve_data["findings"]:
            finding["status"] = "Demo - Potential match"


    elif a.mode == 'local':
        if not a.authorized:
            raise HTTPException(
                400, 'Confirm authorization first'
            )

        target = resolve_target(a.target)

        try:
            result = subprocess.run(
                [
                    'nmap', 
                    '-sT', 
                    '-sV',
                    '--version-intensity', "5", 
                    '-Pn',
                    '--top-ports', '100',
                    '-oX', '-', 
                    target
                ],
                capture_output=True,
                text=True,
                timeout=180,
                check=True
            )

            root = ET.fromstring(result.stdout)

        except (
            OSError,
            subprocess.SubprocessError,
            ET.ParseError
        ):
            raise HTTPException(
                503, 'Nmap unavailable or scan failed'
            )

        hosts = [{
            'ip': target,
            'ports': [
                int(p.attrib['portid'])
                for p in root.findall('.//port')
                if p.find('state') is not None
                and p.find('state').get('state') == 'open'
            ]
        }]

        services = extract_services(root, target)
        cve_data = enrich_vulnerabilities(services)

    else:
        raise HTTPException(400, 'Invalid mode')

    data = analyze(
    hosts,
    a.mode,
    cve_data["findings"]
   )

    data['target'] = (
        a.target if a.mode == 'local'
        else 'Synthetic demo'
    )

    data['services'] = services
    data['cve_findings'] = cve_data['findings']
    data['cve_lookup_status'] = cve_data['lookup_status']

    scores = [
        f['score']
        for f in data['cve_findings']
        if isinstance(f.get('score'), (int, float))
    ]

    data['cve_risk'] = max(scores, default=None)

    with db() as c:
        cur = c.execute(
            'INSERT INTO scans(name,data,created) VALUES(?,?,?)',
            (name, json.dumps(data), int(time.time()))
        )

        data['id'] = cur.lastrowid

    return data

@app.get('/api/history')
def history(r:Request):
 name=user(r)
 with db() as c: return [dict(id=x['id'],created=x['created'],**json.loads(x['data'])) for x in c.execute('SELECT * FROM scans WHERE name=? ORDER BY id DESC LIMIT 20',(name,))]
@app.get('/api/report/{sid}')
def report(sid: int, r: Request):
    from datetime import datetime, timezone
    from collections import Counter

    name = user(r)

    with db() as c:
        row = c.execute(
            'SELECT data FROM scans WHERE id=? AND name=?',
            (sid, name)
        ).fetchone()

    if not row:
        raise HTTPException(404, 'Report not found')

    d = json.loads(row['data'])
    b = io.BytesIO()
    styles = getSampleStyleSheet()
    story = []

    def heading(text):
        story.append(
            Paragraph(escape(str(text)), styles['Heading2'])
        )

    def para(text):
        story.append(
            Paragraph(escape(str(text)), styles['Normal'])
        )
        story.append(Spacer(1, 6))

    def cve_id(f):
        return (
            f.get('cve_id')
            or f.get('cveId')
            or f.get('cve')
            or f.get('id')
            or 'Unknown CVE'
        )

    def score(f):
        value = f.get('score')
        return value if isinstance(value, (int, float)) else -1

    hosts = d.get('hosts') or []
    findings = d.get('findings') or []
    services = d.get('services') or []
    cves = d.get('cve_findings') or []
    paths = d.get('paths') or []
    lookup = d.get('cve_lookup_status') or []

    exposure_risk = d.get('risk', 0)
    cve_risk = d.get('cve_risk')

    if cve_risk is None:
        classification = 'Not assessed'
    elif cve_risk >= 9:
        classification = 'CRITICAL'
    elif cve_risk >= 7:
        classification = 'HIGH'
    elif cve_risk >= 4:
        classification = 'MEDIUM'
    elif cve_risk > 0:
        classification = 'LOW'
    else:
        classification = 'NONE'

    # REPORT TITLE

    story.append(
        Paragraph(
            'AttackGraphX',
            styles['Title']
        )
    )

    story.append(
        Paragraph(
            'Network Security Assessment Report',
            styles['Heading2']
        )
    )

    para('See the Risk. Secure the Path.')

    para(f'Report ID: {sid}')
    para(f'Generated by: {name}')
    para(
        'Generated at: ' +
        datetime.now(timezone.utc).strftime(
            '%Y-%m-%d %H:%M:%S UTC'
        )
    )
    para(f'Assessment mode: {d.get("mode", "Unknown")}')
    para(f'Target: {d.get("target", "Unknown")}')

    # 1. EXECUTIVE SUMMARY

    heading('1. Executive Summary')

    para(
        'This report presents network discovery, service '
        'identification, potential vulnerabilities, '
        'hypothetical attack paths and remediation guidance.'
    )

    para(f'Total hosts: {len(hosts)}')
    para(f'Exposure findings: {len(findings)}')
    para(f'Potential CVE matches: {len(cves)}')
    para(f'Potential attack paths: {len(paths)}')

    para(f'Highest exposure risk: {exposure_risk}/10')

    para(
        'Highest NVD CVSS score: ' +
        (
            'Not assessed'
            if cve_risk is None
            else f'{cve_risk}/10'
        )
    )

    para(f'CVE severity classification: {classification}')

    # 2. NETWORK DISCOVERY

    heading('2. Network Discovery and Host Identification')

    for h in hosts:
        ports = ', '.join(
            str(p) for p in h.get('ports', [])
        )

        para(f'Host: {h.get("ip", "Unknown")}')
        para(f'Open ports: {ports or "None detected"}')

    # 3. SERVICE IDENTIFICATION

    heading('3. Detected Services and Versions')

    if not services:
        para('No service version information available.')

    for s in services:
        para(
            f'Host: {s.get("host", "Unknown")} | '
            f'Port: {s.get("port", "Unknown")} | '
            f'Protocol: {s.get("protocol", "Unknown")}'
        )

        para(
            f'Service: {s.get("service", "Unknown")} | '
            f'Product: {s.get("product", "Unknown")} | '
            f'Version: {s.get("version", "Unknown")}'
        )

        para(
            f'Version source: '
            f'{s.get("version_source", "Unknown")}'
        )

        para(f'CPE: {s.get("cpe") or "Unavailable"}')

    # 4. EXPOSURE ASSESSMENT

    heading('4. Open-Port Exposure Assessment')

    if not findings:
        para('No rule-based exposure findings recorded.')

    for f in sorted(findings, key=score, reverse=True):

        para(
            f'{f.get("host", "Unknown")} | '
            f'Port {f.get("port", "Unknown")} | '
            f'{f.get("title", "Exposure")}'
        )

        para(
            f'Severity: {f.get("severity", "Unknown")} | '
            f'Exposure score: {f.get("score", "Unknown")}/10'
        )

        para(f'Evidence: {f.get("evidence", "Unavailable")}')

        para(
            f'Recommendation: '
            f'{f.get("recommendation", "Review configuration")}'
        )

    # 5. NVD VULNERABILITY INTELLIGENCE

    heading('5. NVD Vulnerability Intelligence')

    para(
        'CVE results are potential matches and require '
        'manual verification.'
    )

    if not cves:
        para('No CVE matches recorded for this assessment.')

    for f in sorted(cves, key=score, reverse=True):

        para(f'CVE ID: {cve_id(f)}')

        para(
            f'Product: {f.get("product", "Unknown")} | '
            f'Version: {f.get("version", "Unknown")}'
        )

        para(
            f'CVSS score: {f.get("score", "Unknown")} | '
            f'Severity: {f.get("severity", "Unknown")}'
        )

        para(
            f'Status: {f.get("status", "Potential match")}'
        )

        para(
            f'Recommendation: '
            f'{f.get("recommendation", "Verify affected version")}'
        )

    # 6. CVE LOOKUP STATUS

    heading('6. CVE Lookup Status')

    if not lookup:
        para('No CVE lookup information available.')

    for item in lookup:
        para(
            ' | '.join(
                f'{k}: {v}' for k, v in item.items()
            )
        )

    # 7. ATTACK PATH ANALYSIS

    heading('7. Potential Attack Path Analysis')

    para(
        'The following paths represent hypothetical '
        'exposure relationships, not verified exploitation.'
    )

    for i, p in enumerate(paths, 1):

        route = ' -> '.join(
            str(n) for n in p.get('nodes', [])
        )

        para(f'Path {i}: {route}')

    # 8. RISK ASSESSMENT

    heading('8. Risk Assessment')

    para(f'Highest exposure risk: {exposure_risk}/10')

    para(
        'Highest CVSS score: ' +
        (
            'Not assessed'
            if cve_risk is None
            else f'{cve_risk}/10'
        )
    )

    para(f'CVE severity classification: {classification}')

    counts = Counter(
        str(f.get('severity', 'Unknown')).upper()
        for f in cves
    )

    for severity in [
        'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'
    ]:
        para(f'{severity}: {counts[severity]}')

    # 9. REMEDIATION RECOMMENDATIONS

    heading('9. Prioritized Remediation Recommendations')

    recommendations = []

    for f in findings:
        recommendations.append((
            score(f),
            f'[{f.get("severity", "Unknown")}] '
            f'{f.get("host", "Unknown")}: '
            f'{f.get("recommendation", "Review configuration")}'
        ))

    for f in cves:
        recommendations.append((
            score(f),
            f'[{f.get("severity", "Unknown")}] '
            f'{cve_id(f)} - '
            f'{f.get("product", "Unknown")}: '
            f'{f.get("recommendation", "Verify and remediate")}'
        ))

    recommendations.sort(
        key=lambda item: item[0],
        reverse=True
    )

    for i, (_, text) in enumerate(recommendations, 1):
        para(f'{i}. {text}')

    # 10. ASSESSMENT LIMITATIONS

    heading('10. Assessment Limitations')

    para(
        'Open ports do not independently prove vulnerabilities. '
        'CVE matches require version and configuration validation. '
        'CVSS measures vulnerability severity, not complete '
        'organizational risk. Attack paths are hypothetical.'
    )

    if d.get('mode') == 'demo':
        para(
            'This assessment uses synthetic demonstration data '
            'and does not represent an actual scanned network.'
        )

    story.append(Spacer(1, 15))

    para('Generated by AttackGraphX Security Assessment Platform.')

    # GENERATE PDF

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont('Helvetica', 9)
        canvas.drawString(
            40, 25, 'AttackGraphX | Security Assessment'
        )
        canvas.drawRightString(
            doc.pagesize[0] - 40,
            25,
            f'Page {doc.page}'
        )
        canvas.restoreState()

    SimpleDocTemplate(
        b,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=45
    ).build(
        story,
        onFirstPage=footer,
        onLaterPages=footer
    )

    return Response(
        b.getvalue(),
        media_type='application/pdf',
        headers={
            'Content-Disposition':
                f'attachment; filename=AttackGraphX_Report_{sid}.pdf'
        }
    )