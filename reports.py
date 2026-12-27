"""Paginated branded security assessment PDF; evidence and limitations preserved."""
import io
from datetime import datetime, timezone
from xml.sax.saxutils import escape
from reportlab.graphics.shapes import Drawing, Rect, String, Line, Polygon
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Image, Table, TableStyle, KeepTogether
from intelligence import recommendations

NAVY=colors.HexColor("#152943")
BLUE=colors.HexColor("#275a93")
MUTED=colors.HexColor("#526579")
RED=colors.HexColor("#c5293a")
LIGHT=colors.HexColor("#e8eff8")


def path_visual(d):
    """Compact drawing of highest-ranked path, not a topology map."""
    paths=d.get("paths",[])
    drawing=Drawing(490,92)
    drawing.add(String(0,80,"Highest-ranked hypothetical exposure route",fontName="Helvetica-Bold",fontSize=10,fillColor=NAVY))
    if not paths:
        drawing.add(String(0,45,"No exposure routes recorded.",fontSize=10,fillColor=MUTED))
        return drawing
    path=paths[0]
    ids=path.get("nodes",[])[:4]
    lookup={n["id"]:n for n in d.get("nodes",[])}
    count=len(ids)
    if not count:
        return drawing
    w=min(112,(490-12*(count-1))/count)
    width=count*w+(count-1)*12
    start=(490-width)/2
    palette={"entry":"#a65c2d","service":"#6545a8","vulnerability":"#c5293a","host":"#275a93"}
    for i,key in enumerate(ids):
        x=start+i*(w+12)
        n=lookup.get(key,{})
        if i:
            drawing.add(Line(x-12,39,x,39,strokeColor=RED,strokeWidth=2))
            drawing.add(Polygon([x,39,x-5,42,x-5,36],fillColor=RED,strokeColor=RED))
        drawing.add(Rect(x,17,w,44,rx=5,ry=5,fillColor=colors.HexColor(palette.get(n.get("kind"),"#64748b")),strokeColor=None))
        label=str(n.get("label",key))
        chunks=[label[j:j+19] for j in range(0,min(len(label),38),19)]
        for j,chunk in enumerate(chunks):
            drawing.add(String(x+w/2,43-j*12,chunk,fontSize=8,fillColor=colors.white,textAnchor="middle"))
    return drawing


def pdf_report(d,sid,name,created,root):
    stream=io.BytesIO()
    styles=getSampleStyleSheet()
    styles.add(ParagraphStyle(name="AGTitle",fontName="Helvetica-Bold",fontSize=25,leading=29,textColor=NAVY,spaceAfter=7))
    styles.add(ParagraphStyle(name="AGHeading",fontName="Helvetica-Bold",fontSize=13,leading=17,textColor=BLUE,spaceBefore=15,spaceAfter=7,keepWithNext=True))
    styles.add(ParagraphStyle(name="AGBody",fontSize=9.3,leading=13,textColor=NAVY,spaceAfter=5,splitLongWords=True))
    styles.add(ParagraphStyle(name="AGSmall",fontSize=8,leading=11,textColor=NAVY,splitLongWords=True))
    styles.add(ParagraphStyle(name="AGHeader",fontName="Helvetica-Bold",fontSize=8,leading=10,textColor=colors.white))
    story=[]
    def p(t,style="AGBody"):
        return Paragraph(escape(str(t)),styles[style])
    def para(t):
        story.append(p(t))
    def heading(t):
        story.append(p(t,"AGHeading"))
    def table(headers,rows,widths):
        cells=[[p(x,"AGHeader") for x in headers]]+[[p(x if x is not None else "Not assessed","AGSmall") for x in row] for row in rows]
        if not rows:
            para("No records available.")
            return
        t=Table(cells,colWidths=widths,repeatRows=1,hAlign="LEFT")
        t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),NAVY),("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,LIGHT]),("VALIGN",(0,0),(-1,-1),"TOP"),("TOPPADDING",(0,0),(-1,-1),5),("BOTTOMPADDING",(0,0),(-1,-1),5),("LINEBELOW",(0,0),(-1,0),.5,BLUE)]))
        story.append(t)
    logo=root/"static/brand-icon.png"
    if logo.exists():
        image=Image(str(logo),width=43,height=48)
        image.hAlign="LEFT"
        story.append(image)
    story.extend([p("AttackGraphX","AGTitle"),p("Network Security Assessment Report","AGHeading")])
    para("See the Risk. Secure the Path.")
    para(f"Report {sid}  |  Account: {name}  |  Assessed: {datetime.fromtimestamp(created,timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    para(f"Mode: {d.get('mode','unknown')}  |  Target: {d.get('target','unknown')}")
    if d.get("mode")=="demo":
        para("SYNTHETIC DEMONSTRATION — no real network was scanned.")
    hosts=d.get("hosts") or []; exposure=d.get("findings") or []; cves=d.get("cve_findings") or []; paths=d.get("paths") or []
    services=d.get("services") or []; lookup=d.get("cve_lookup_status") or []; cov=d.get("coverage",{}); intel=d.get("threat_intelligence",{})
    heading("1. Executive summary")
    table(["Hosts","Exposure findings","Potential CVEs","Exposure score","Max CVSS"],
          [[len(hosts),len(exposure),len(cves),d.get("risk",0),d.get("cve_risk")]], [70,105,105,105,105])
    para(f"{len(paths)} hypothetical paths. CVSS is vulnerability severity, not organizational risk.")
    para(f"CVE coverage: {cov.get('complete_lookups','Unknown')} complete lookups / {cov.get('services',len(services))} detected services. Missing or failed lookups do not establish safety.")
    heading("2. Network discovery and service evidence")
    table(["Host","Status","Observed open TCP ports"],[[h["ip"],h.get("status","Not recorded"),", ".join(map(str,h.get("ports",[]))) or "None observed"] for h in hosts],[110,145,235])
    table(["Host / port","Service","Product / version","Evidence source"],[[f"{s.get('host') or '?'}:{s.get('port')}",s.get("service"),f"{s.get('product') or 'Unknown'} / {s.get('version') or 'Unknown'}",s.get("version_source","Unknown")] for s in services],[110,80,160,140])
    heading("3. Rule-based exposure findings")
    table(["Host / port","Observed exposure","Score","Recommendation"],[[f"{f.get('host')}:{f.get('port')}",f.get("title"),f.get("score"),f.get("recommendation")] for f in exposure],[110,130,45,205])
    heading("4. Potential CVE intelligence")
    para("Potential matches require independent verification of installed software, affected versions and configuration.")
    table(["CVE / asset","Product / version","CVSS / severity","Status / KEV"],[[f"{f.get('cve','Unknown')}\n{f.get('host')}:{f.get('port')}",f"{f.get('product')} {f.get('version')}",f"{f.get('score') if f.get('score') is not None else 'Unknown'} / {f.get('severity')} (v{f.get('cvss_version') or '?'})",f"{f.get('status')} / KEV: {f.get('kev') if f.get('kev') is not None else 'Unknown'}"] for f in cves],[145,120,105,120])
    para(f"Intelligence source: {intel.get('source','Not recorded')}; status: {intel.get('status','Not recorded')}; catalog date: {intel.get('catalog_date') or 'Not available'}.")
    table(["Asset / port","CPE","Lookup status","Total"],[[f"{s.get('host') or '?'}:{s.get('port','?')}",s.get("cpe") or "Unavailable",s.get("status"),s.get("total_results")] for s in lookup],[100,205,130,55])
    heading("5. Ranked hypothetical exposure routes")
    story.append(path_visual(d))
    para("Red edges represent a selected high-ranked route, not proof of exploitation. Separate hosts do not imply lateral movement.")
    table(["Rank","Route","Exposure / CVSS","Priority score"],[[x.get("rank",i), " → ".join(str(n) for n in x.get("nodes",[])),f"{x.get('exposure_score','?')} / {x.get('cvss_score') if x.get('cvss_score') is not None else 'Unknown'}",x.get("risk_score","Unrated")] for i,x in enumerate(paths,1)],[40,300,85,65])
    heading("6. Prioritized remediation plan")
    plan=d.get("recommendations") or recommendations(exposure,cves)
    table(["Priority","Asset / finding","Action / verification"],[[x["priority"],f"{x.get('host')}:{x.get('port')} – {x.get('finding')}",f"{x.get('reason')}. {x.get('action')} {x.get('validation')}"] for x in plan],[55,145,290])
    heading("7. Assessment limitations")
    para("Open ports are observations, not confirmed vulnerabilities. An incomplete or unavailable lookup does not mean an asset is secure. Live assessment is limited to explicitly authorized private IPv4 targets, selected TCP ports, and service fingerprinting. Graph links are hypothetical exposure relationships, not an exploitation or lateral-movement model. Recommendations are rule-based and require review.")
    def footer(canvas,doc):
        canvas.saveState()
        canvas.setStrokeColor(LIGHT); canvas.line(52,40,543,40)
        canvas.setFillColor(MUTED); canvas.setFont("Helvetica",8)
        canvas.drawString(52,27,"AttackGraphX  •  Security assessment")
        canvas.drawRightString(543,27,f"Page {doc.page}")
        canvas.restoreState()
    SimpleDocTemplate(stream,pagesize=A4,rightMargin=52,leftMargin=52,topMargin=38,bottomMargin=52,title=f"AttackGraphX assessment {sid}").build(story,onFirstPage=footer,onLaterPages=footer)
    return stream.getvalue()
