"""AttackGraphX: authorized private-lab security assessment."""
import os, socket, re, sqlite3, hashlib, secrets, json, time, subprocess
import threading
import xml.etree.ElementTree as ET
import ipaddress
from collections import defaultdict
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, Response, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from vulnerability_engine import lookup_cves, valid_cpe
from analysis_engine import analyze, complete_assessment
from intelligence import kev_context
from reports import pdf_report

ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("ATTACKGRAPHX_DB", str(ROOT / "data.db")))
app = FastAPI(title="AttackGraphX API", version="1.0.0")
app.mount("/static", StaticFiles(directory=ROOT/"static"), name="static")
SECURE_COOKIE = os.getenv("ATTACKGRAPHX_SECURE_COOKIE") == "1"
SESSION_TTL = 28800
SCAN_LOCK = threading.Lock()
LIMIT_LOCK = threading.Lock()
LIMITS = {}
PRIVATE = tuple(ipaddress.ip_network(x) for x in ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])


@contextmanager
def db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    try:
        yield c
        c.commit()
    except BaseException:
        c.rollback()
        raise
    finally:
        c.close()


def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY,salt TEXT,pw TEXT);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,name TEXT,expires INTEGER);
        CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY,name TEXT,data TEXT,created INTEGER);
        CREATE TABLE IF NOT EXISTS profiles(name TEXT PRIMARY KEY,details TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,name TEXT,event TEXT,created INTEGER);
        CREATE INDEX IF NOT EXISTS scan_owner ON scans(name,id);
        """)
init_db()


@app.middleware("http")
async def protect(request, call_next):
    if request.url.path.startswith("/api/") and request.method in ("POST", "PUT", "PATCH", "DELETE"):
        origin = request.headers.get("origin")
        if origin and origin != f"{request.url.scheme}://{request.url.netloc}":
            return JSONResponse({"detail":"Cross-origin request blocked"}, status_code=403)
        if request.headers.get("sec-fetch-site") == "cross-site":
            return JSONResponse({"detail":"Cross-site request blocked"}, status_code=403)
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            return JSONResponse({"detail":"JSON request required"}, status_code=415)
        try:
            if int(request.headers.get("content-length", "0")) > 16000:
                return JSONResponse({"detail":"Request too large"}, status_code=413)
        except ValueError:
            return JSONResponse({"detail":"Invalid request length"}, status_code=400)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


class Profile(BaseModel):
    first_name: str = Field("", max_length=150)
    middle_name: str = Field("", max_length=150)
    last_name: str = Field("", max_length=150)
    age: int|None = Field(None, ge=1, le=120)
    email: str = Field("", max_length=150)
    organization: str = Field("", max_length=150)
    role: str = Field("", max_length=150)


class Credentials(BaseModel):
    username: str = Field(max_length=40)
    password: str = Field(max_length=128)


class PasswordChange(BaseModel):
    current_password: str = Field(max_length=128)
    new_password: str = Field(max_length=128)


class Scan(BaseModel):
    mode: str = Field("demo", max_length=12)
    target: str = Field("127.0.0.1", max_length=760)
    authorized: bool = False


def rate(key, count, seconds):
    now = time.monotonic()
    with LIMIT_LOCK:
        if len(LIMITS) >= 4096:
            for k in list(LIMITS):
                if not LIMITS[k] or LIMITS[k][-1] < now - 3600:
                    LIMITS.pop(k, None)
            if len(LIMITS) >= 4096 and key not in LIMITS:
                raise HTTPException(429, "Too many requests; retry later")
        recent = [t for t in LIMITS.get(key, []) if t > now-seconds]
        if len(recent) >= count:
            raise HTTPException(429, "Too many requests; retry later")
        LIMITS[key] = recent + [now]


def ip_key(request):
    return request.client.host if request.client else "unknown"


def audit(name, event):
    with db() as c:
        c.execute("INSERT INTO audit(name,event,created) VALUES(?,?,?)",(name,event,int(time.time())))


def digest(p,s):
    return hashlib.scrypt(p.encode(),salt=bytes.fromhex(s),n=16384,r=8,p=1).hex()


def strong_password(p, username):
    return 12 <= len(p) <= 128 and all(re.search(pattern,p) for pattern in
        (r"[A-Z]",r"[a-z]",r"[0-9]",r"[^A-Za-z0-9\s]")) and username.lower() not in p.lower()


def user(r):
    token = r.cookies.get("session","")
    with db() as c:
        row = c.execute("SELECT name FROM sessions WHERE token=? AND expires>?",(token,int(time.time()))).fetchone()
    if not row:
        raise HTTPException(401,"Please sign in")
    return row["name"]


@app.get("/")
def home():
    return FileResponse(ROOT/"static/index.html")


@app.post("/api/register")
def register(a:Credentials, r:Request):
    rate(("register",ip_key(r)),5,60)
    if not re.fullmatch(r"[A-Za-z0-9]{3,40}",a.username):
        raise HTTPException(400,"Username must contain 3–40 letters or numbers")
    if not strong_password(a.password,a.username):
        raise HTTPException(400,"Use 12–128 characters with uppercase, lowercase, number and symbol; exclude your username")
    s=secrets.token_hex(16)
    pw=digest(a.password,s)
    try:
        with db() as c:
            c.execute("BEGIN IMMEDIATE")
            if c.execute("SELECT 1 FROM users WHERE lower(name)=lower(?)",(a.username,)).fetchone():
                raise HTTPException(409,"Username already exists")
            c.execute("INSERT INTO users VALUES(?,?,?)",(a.username,s,pw))
    except sqlite3.IntegrityError:
        raise HTTPException(409,"Username already exists")
    audit(a.username,"Account created")
    return {"message":"Account created"}


@app.post("/api/login")
def login(a:Credentials,r:Request,response:Response):
    rate(("login-ip",ip_key(r)),15,60)
    rate(("login-name",a.username.lower()),8,60)
    with db() as c:
        row=c.execute("SELECT * FROM users WHERE lower(name)=lower(?)",(a.username,)).fetchone()
        candidate=digest(a.password,row["salt"] if row else "00"*16)
        if not row or not secrets.compare_digest(row["pw"],candidate):
            raise HTTPException(401,"Invalid credentials")
        t=secrets.token_urlsafe(32)
        c.execute("DELETE FROM sessions WHERE expires<=? OR token=?",(int(time.time()),r.cookies.get("session","")))
        c.execute("INSERT INTO sessions VALUES(?,?,?)",(t,row["name"],int(time.time())+SESSION_TTL))
    response.set_cookie("session",t,httponly=True,secure=SECURE_COOKIE,samesite="strict",max_age=SESSION_TTL,path="/")
    audit(row["name"],"Signed in")
    return {"username":row["name"]}


@app.post("/api/logout")
def logout(r:Request,response:Response):
    with db() as c:
        c.execute("DELETE FROM sessions WHERE token=?",(r.cookies.get("session",""),))
    response.delete_cookie("session",path="/",secure=SECURE_COOKIE,httponly=True,samesite="strict")
    return {"ok":True}


@app.get("/api/me")
def me(r:Request):
    return {"username":user(r)}


@app.post("/api/password")
def password_change(a:PasswordChange,r:Request,response:Response):
    name=user(r)
    rate(("password",name),5,300)
    if not strong_password(a.new_password,name) or a.new_password==a.current_password:
        raise HTTPException(400,"Choose a different password meeting the security requirements")
    with db() as c:
        row=c.execute("SELECT * FROM users WHERE name=?",(name,)).fetchone()
        if not secrets.compare_digest(row["pw"],digest(a.current_password,row["salt"])):
            raise HTTPException(401,"Incorrect current password")
        s=secrets.token_hex(16)
        c.execute("UPDATE users SET salt=?,pw=? WHERE name=?",(s,digest(a.new_password,s),name))
        c.execute("DELETE FROM sessions WHERE name=?",(name,))
    response.delete_cookie("session",path="/",secure=SECURE_COOKIE,httponly=True,samesite="strict")
    audit(name,"Password changed; sessions revoked")
    return {"message":"Password changed. Sign in again."}


@app.get("/api/profile")
def get_profile(r:Request):
    name=user(r)
    with db() as c:
        row=c.execute("SELECT details FROM profiles WHERE name=?",(name,)).fetchone()
    return dict(username=name,**(json.loads(row["details"]) if row else Profile().model_dump()))


@app.post("/api/profile")
def save_profile(a:Profile,r:Request):
    name=user(r)
    if a.email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+",a.email):
        raise HTTPException(400,"Enter a valid email")
    details=a.model_dump()
    with db() as c:
        c.execute("INSERT OR REPLACE INTO profiles VALUES(?,?)",(name,json.dumps(details)))
    return dict(username=name,**details)


def resolve_target(target):
    target=target.strip()
    try:
        addresses=[ipaddress.ip_address(target)]
    except ValueError:
        if len(target)>253 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?",target):
            raise HTTPException(400,"Enter an IP address or hostname, not a URL or range")
        try:
            addresses=list({ipaddress.ip_address(x[4][0]) for x in socket.getaddrinfo(target,None,socket.AF_INET)})
        except OSError:
            raise HTTPException(400,"Unable to resolve hostname")
    if not addresses or any(a.version!=4 or not any(a in n for n in PRIVATE) for a in addresses):
        raise HTTPException(400,"Only local/private IPv4 lab targets are supported")
    # Optional fixed administrator-defined approved lab scope.
    scope=os.getenv("ATTACKGRAPHX_ALLOWED_NETWORKS","").strip()
    if scope:
        try:
            networks=[ipaddress.ip_network(x.strip(),strict=False) for x in scope.split(",")]
        except ValueError:
            raise HTTPException(503,"Invalid configured lab scope")
        if any(not any(a in n for n in networks) for a in addresses):
            raise HTTPException(400,"Target outside configured laboratory scope")
    return str(sorted(addresses)[0])


def extract_services(root,target=None):
    services=[]
    for port in root.findall(".//port"):
        state=port.find("state")
        if state is None or state.get("state")!="open":
            continue
        s=port.find("service")
        attrs=s.attrib if s is not None else {}
        product=attrs.get("product","")
        detected_version=attrs.get("version","")
        cpe=""
        for item in s.findall("cpe") if s is not None else []:
            value=(item.text or "").strip()
            if value.startswith("cpe:/a:"):
                parts=value[5:].split(":")
                if 3<=len(parts)<=7:
                    parts+=["*"]*(11-len(parts))
                    value="cpe:2.3:"+":".join(parts)
            if valid_cpe(value):
                parts=value.split(":")
                # Conflicting or missing banner evidence remains unverified.
                if detected_version and parts[5].lower()!=detected_version.lower():
                    continue
                cpe=value
                break
        services.append({"host":target,"port":int(port.get("portid")),"protocol":port.get("protocol","tcp"),
                         "service":attrs.get("name","unknown"),"product":product,"version":detected_version,
                         "version_source":"nmap" if detected_version else "unknown","cpe":cpe})
    return services


def enrich_vulnerabilities(services):
    findings, statuses, cache = [], [], {}
    for s in services:
        cpe=s.get("cpe","")
        details={k:s.get(k) for k in ("host","port","product","version","cpe")}
        if not cpe or not s.get("version"):
            statuses.append(dict(**details,status="cpe_or_version_unavailable",total_results=None))
            continue
        if cpe not in cache:
            if len(cache)>=5:
                statuses.append(dict(**details,status="lookup_limit_reached",total_results=None))
                continue
            cache[cpe]=lookup_cves(cpe)
        result=cache[cpe]
        statuses.append(dict(**details,status=result["status"],total_results=result.get("total_results")))
        findings.extend({**f,**details} for f in result.get("findings",[]))
    return {"findings":findings,"lookup_status":statuses}


def demo():
    hosts=[{"ip":"192.0.2.10","ports":[80,443,8080],"status":"synthetic"},
           {"ip":"192.0.2.20","ports":[22,3306],"status":"synthetic"},
           {"ip":"192.0.2.30","ports":[445,3389],"status":"synthetic"}]
    names={80:"http",443:"https",8080:"http",22:"ssh",3306:"mysql",445:"microsoft-ds",3389:"rdp"}
    services=[dict(host=h["ip"],port=p,protocol="tcp",service=names[p],product="",version="",version_source="synthetic_demo",cpe="") for h in hosts for p in h["ports"]]
    example=next(s for s in services if s["port"]==8080)
    example.update(product="Apache Log4j",version="2.14.1",cpe="cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*")
    findings=[{"host":example["host"],"port":8080,"product":example["product"],"version":example["version"],"cpe":example["cpe"],"cve":cid,
               "score":score,"severity":level,"cvss_version":"3.1","source":"Synthetic demo fixture","status":"Demo – illustrative potential match",
               "description":"Illustrative vulnerability record for the synthetic service; not a live NVD response.",
               "recommendation":"Verify installed software and review the vendor-recommended security update."}
              for cid,score,level in [("CVE-2021-44228",10.0,"Critical"),("CVE-2021-45046",9.0,"Critical")]]
    lookup=[dict(host=s["host"],port=s["port"],product=s["product"],cpe=s["cpe"],
                 status="synthetic_fixture" if s is example else "cpe_or_version_unavailable",total_results=2 if s is example else None) for s in services]
    return hosts,services,{"findings":findings,"lookup_status":lookup}


def live_scan(targets):
    hosts,services=[],[]
    for target in targets:
        try:
            result=subprocess.run(["nmap","-sT","-sV","--version-intensity","5","-Pn","--top-ports","100","-oX","-",target],
                                  capture_output=True,text=True,timeout=180,check=True)
            root=ET.fromstring(result.stdout)
            current=extract_services(root,target)
        except (OSError,subprocess.SubprocessError,ET.ParseError,ValueError):
            raise HTTPException(503,"Nmap unavailable or scan failed. Install Nmap and check authorized lab connectivity.")
        services.extend(current)
        hosts.append({"ip":target,"ports":sorted({s["port"] for s in current}),
                      "status":"open_ports_observed" if current else "no_open_ports_observed; reachability unconfirmed"})
    return hosts,services,enrich_vulnerabilities(services)


@app.post("/api/scan")
def scan(a:Scan,r:Request):
    name=user(r)
    if a.mode not in ("demo","local"):
        raise HTTPException(400,"Invalid mode")
    if a.mode=="demo":
        rate(("demo",name),10,60)
        hosts,services,cve_data=demo()
        target_label="Synthetic demo"
    else:
        if not a.authorized:
            raise HTTPException(400,"Confirm authorization first")
        targets=[x.strip() for x in a.target.split(",") if x.strip()]
        if not 1<=len(targets)<=3:
            raise HTTPException(400,"Enter one to three explicitly authorized lab addresses, separated by commas")
        targets=list(dict.fromkeys(resolve_target(t) for t in targets))
        rate(("scan",name),3,600)
        if not SCAN_LOCK.acquire(blocking=False):
            raise HTTPException(409,"An assessment is already running; retry after it completes")
        try:
            hosts,services,cve_data=live_scan(targets)
        finally:
            SCAN_LOCK.release()
        target_label=", ".join(targets)
    threat=kev_context(cve_data["findings"],demo=a.mode=="demo")
    data=complete_assessment(hosts,a.mode,services,cve_data,threat)
    data["target"]=target_label
    data["assessed_at"]=int(time.time())
    with db() as c:
        cur=c.execute("INSERT INTO scans(name,data,created) VALUES(?,?,?)",(name,json.dumps(data),data["assessed_at"]))
        data["id"]=cur.lastrowid
    audit(name,"Demo assessment completed" if a.mode=="demo" else "Authorized lab assessment completed")
    return data


@app.get("/api/history")
def history(r:Request):
    name=user(r)
    with db() as c:
        return [dict(**json.loads(x["data"]),id=x["id"],created=x["created"]) for x in c.execute("SELECT * FROM scans WHERE name=? ORDER BY id DESC LIMIT 20",(name,))]


def own_scan(sid,r):
    name=user(r)
    with db() as c:
        row=c.execute("SELECT data,created FROM scans WHERE id=? AND name=?",(sid,name)).fetchone()
    if not row:
        raise HTTPException(404,"Report not found")
    return name,json.loads(row["data"]),row["created"]


@app.get("/api/report/{sid}")
def report(sid:int,r:Request):
    name,d,created=own_scan(sid,r)
    return Response(pdf_report(d,sid,name,created,ROOT),media_type="application/pdf",
                    headers={"Content-Disposition":f"attachment; filename=AttackGraphX_Report_{sid}.pdf"})


@app.get("/api/export/{sid}")
def export(sid:int,r:Request):
    _,data,created=own_scan(sid,r)
    data.update(id=sid,created=created)
    return Response(json.dumps(data,indent=2),media_type="application/json",headers={"Content-Disposition":f"attachment; filename=AttackGraphX_Assessment_{sid}.json"})


@app.get("/api/activity")
def activity(r:Request):
    name=user(r)
    with db() as c:
        return [dict(x) for x in c.execute("SELECT event,created FROM audit WHERE name=? ORDER BY id DESC LIMIT 20",(name,))]

class AISummary(BaseModel):
    scan_id:int = Field(gt=0)

@app.post("/api/ai-summary")
def ai_summary(a:AISummary,r:Request):
    from local_ai import summarize
    name,data,_=own_scan(a.scan_id,r)
    rate(("ai",name),3,300)
    try:
        return {"summary":summarize(data.get("recommendations",[]))}
    except RuntimeError as exc:
        raise HTTPException(503,str(exc))
