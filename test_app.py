"""Offline-capable API, security, parsing and graph regression suite."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
import xml.etree.ElementTree as ET

os.environ["ATTACKGRAPHX_OFFLINE"]="1"
_tmp=tempfile.TemporaryDirectory()
os.environ["ATTACKGRAPHX_DB"]=str(Path(_tmp.name)/"test.db")
from fastapi.testclient import TestClient
import main
from vulnerability_engine import parse_nvd,valid_cpe,lookup_cves
from analysis_engine import analyze

XML="""<nmaprun><host><ports>
<port protocol="tcp" portid="8080"><state state="open"/><service name="http" product="Example" version="1.2"><cpe>cpe:/a:example:server:1.2</cpe></service></port>
<port protocol="tcp" portid="135"><state state="open"/></port>
<port protocol="tcp" portid="443"><state state="closed"/></port>
<port protocol="tcp" portid="1234"><state state="open"/><service name="other" product="Example" version="4.0"><cpe>cpe:/a:example:server:1.2</cpe></service></port>
</ports></host></nmaprun>"""
CPE="cpe:2.3:a:example:server:1.2:*:*:*:*:*:*:*"
CRED={"username":"analyst01","password":"SecureExample123!"}


class AttackGraphXTests(unittest.TestCase):
    def setUp(self):
        main.LIMITS.clear()
        with main.db() as c:
            for tab in ("audit","sessions","scans","profiles","users"):
                c.execute(f"DELETE FROM {tab}")
        self.c=TestClient(main.app)
    def auth(self,client=None,cred=CRED):
        c=client or self.c
        self.assertEqual(c.post("/api/register",json=cred).status_code,200)
        self.assertEqual(c.post("/api/login",json=cred).status_code,200)
        return c
    def run_demo(self):
        return self.c.post("/api/scan",json={"mode":"demo"}).json()
    def test_unauthenticated(self):
        for path in ("/api/history","/api/profile","/api/report/1","/api/export/1","/api/activity"):
            self.assertEqual(self.c.get(path).status_code,401)
        self.assertEqual(self.c.post("/api/scan",json={"mode":"demo"}).status_code,401)
    def test_registration_and_login(self):
        self.assertEqual(self.c.post("/api/register",json={**CRED,"password":"weak"}).status_code,400)
        self.auth()
        self.assertEqual(self.c.post("/api/register",json={**CRED,"username":"ANALYST01"}).status_code,409)
        r=self.c.post("/api/login",json={**CRED,"username":"ANALYST01"})
        self.assertEqual(r.status_code,200)
        self.assertIn("HttpOnly",r.headers["set-cookie"])
        self.assertIn("SameSite=strict",r.headers["set-cookie"])
        with main.db() as db:
            row=db.execute("SELECT pw FROM users").fetchone()
            self.assertNotEqual(row["pw"],CRED["password"])
    def test_profile_and_password_change(self):
        self.auth()
        self.assertEqual(self.c.post("/api/profile",json={"first_name":"Alex","age":21}).status_code,200)
        self.assertEqual(self.c.get("/api/profile").json()["first_name"],"Alex")
        self.assertEqual(self.c.post("/api/profile",json={"age":-1}).status_code,422)
        self.assertEqual(self.c.post("/api/password",json={"current_password":"wrong","new_password":"NewExample123!"}).status_code,401)
        self.assertEqual(self.c.post("/api/password",json={"current_password":CRED["password"],"new_password":"NewExample123!"}).status_code,200)
        self.assertEqual(self.c.get("/api/me").status_code,401)
        self.assertEqual(self.c.post("/api/login",json=CRED).status_code,401)
        self.assertEqual(self.c.post("/api/login",json={**CRED,"password":"NewExample123!"}).status_code,200)
    def test_demo_graph_and_reports(self):
        self.auth()
        d=self.run_demo()
        self.assertEqual(len(d["hosts"]),3);self.assertEqual(len(d["services"]),7)
        self.assertEqual(d["cve_risk"],10);self.assertEqual(d["risk"],8)
        self.assertEqual(d["threat_intelligence"]["status"],"synthetic_fixture")
        self.assertTrue(d["recommendations"]);self.assertEqual(d["paths"][0]["rank"],1)
        edges={(e["source"],e["target"]) for e in d["edges"]}
        for p in d["paths"]:
            self.assertTrue(all(e in edges for e in zip(p["nodes"],p["nodes"][1:])))
        self.assertEqual([x["risk_score"] for x in d["paths"]],sorted((x["risk_score"] for x in d["paths"]),reverse=True))
        pdf=self.c.get(f"/api/report/{d['id']}");self.assertEqual(pdf.status_code,200);self.assertTrue(pdf.content.startswith(b"%PDF"))
        self.assertEqual(self.c.get(f"/api/export/{d['id']}").json()["id"],d["id"])
        self.assertEqual(self.c.get("/api/history").json()[0]["id"],d["id"])
    def test_owner_isolation(self):
        self.auth();d=self.run_demo()
        other=self.auth(TestClient(main.app),{"username":"analyst02","password":"AnotherStrong123!"})
        self.assertEqual(other.get("/api/history").json(),[])
        for route in ("report","export"):
            self.assertEqual(other.get(f"/api/{route}/{d['id']}").status_code,404)
        self.assertEqual(other.post("/api/ai-summary",json={"scan_id":d["id"]}).status_code,404)
    def test_scope_rejects_public_and_ranges(self):
        self.auth()
        for target in ("8.8.8.8","192.168.0.0/24","http://localhost","--script","::1","127.0.0.1,8.8.8.8"):
            self.assertEqual(self.c.post("/api/scan",json={"mode":"local","target":target,"authorized":True}).status_code,400)
        self.assertEqual(self.c.post("/api/scan",json={"mode":"local","target":"127.0.0.1"}).status_code,400)
        with patch.dict(os.environ,{"ATTACKGRAPHX_ALLOWED_NETWORKS":"192.168.100.0/24"}):
            self.assertEqual(self.c.post("/api/scan",json={"mode":"local","target":"127.0.0.1","authorized":True}).status_code,400)
    def test_dns_mixed_private_public(self):
        with patch("main.socket.getaddrinfo",return_value=[(0,0,0,"",("127.0.0.1",0)),(0,0,0,"",("8.8.8.8",0))]):
            with self.assertRaises(main.HTTPException):
                main.resolve_target("mixed.local")
    def test_nmap_fixture_and_cpe(self):
        services=main.extract_services(ET.fromstring(XML),"127.0.0.1")
        self.assertEqual(len(services),3)
        self.assertEqual(services[0]["cpe"],CPE)
        self.assertEqual(services[1]["service"],"unknown")
        self.assertEqual(services[2]["cpe"],"")
        self.assertFalse(valid_cpe(CPE.replace("1.2","*")))
        self.assertEqual(lookup_cves(CPE)["status"],"offline")
    def test_live_route_with_fixture(self):
        self.auth()
        with patch("main.subprocess.run",return_value=MagicMock(stdout=XML)) as nmap,patch("main.lookup_cves",return_value={"status":"success","total_results":0,"findings":[]}):
            r=self.c.post("/api/scan",json={"mode":"local","target":"127.0.0.1,192.168.100.10","authorized":True})
        self.assertEqual(r.status_code,200,r.text)
        d=r.json();self.assertEqual(nmap.call_count,2)
        self.assertEqual(len(d["hosts"]),2);self.assertEqual(len(d["services"]),6)
        self.assertIsNone(d["cve_risk"]);self.assertEqual(d["coverage"]["complete_lookups"],2)
        self.assertTrue(all(p["nodes"][0]=="entry" and len(p["nodes"])==3 for p in d["paths"]))
    def test_cve_parser(self):
        data={"vulnerabilities":[{"cve":{"id":"CVE-2024-12345","metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.2,"version":"3.1","baseSeverity":"CRITICAL"}}]}}},{"cve":{"id":"CVE-2024-12346","vulnStatus":"Rejected"}},{"cve":{"id":"CVE-2024-12347"}}]}
        result=parse_nvd(data)
        self.assertEqual(len(result),2);self.assertEqual(result[0]["score"],9.2);self.assertIsNone(result[1]["score"])
    def test_unknown_cve_is_not_zero(self):
        d=analyze([{"ip":"192.0.2.1","ports":[8080]}],"demo",[{"host":"192.0.2.1","port":8080,"cve":"CVE-2024-12345","score":None}])
        path=next(x for x in d["paths"] if len(x["nodes"])==4)
        self.assertIsNone(path["cvss_score"]);self.assertEqual(path["severity"],"Unrated")
    def test_cross_site_and_logout(self):
        self.auth()
        self.assertEqual(self.c.post("/api/scan",json={"mode":"demo"},headers={"Origin":"https://unrelated.example"}).status_code,403)
        self.assertEqual(self.c.post("/api/scan",data={"mode":"demo"}).status_code,415)
        self.assertEqual(self.c.get("/api/me").headers["cache-control"],"no-store")
        self.assertEqual(self.c.post("/api/logout",json={}).status_code,200)
        self.assertEqual(self.c.get("/api/me").status_code,401)
    def test_rate_limit(self):
        for _ in range(8):
            self.assertEqual(self.c.post("/api/login",json=CRED).status_code,401)
        self.assertEqual(self.c.post("/api/login",json=CRED).status_code,429)
    def test_ai_disabled_and_mock(self):
        self.auth();d=self.run_demo()
        with patch.dict(os.environ,{"ATTACKGRAPHX_OLLAMA_MODEL":""}):
            self.assertEqual(self.c.post("/api/ai-summary",json={"scan_id":d["id"]}).status_code,503)
        with patch("local_ai.summarize",return_value="Mock local AI response"):
            self.assertEqual(self.c.post("/api/ai-summary",json={"scan_id":d["id"]}).json()["summary"],"Mock local AI response")
    def test_nmap_failure(self):
        self.auth()
        with patch("main.subprocess.run",side_effect=FileNotFoundError):
            self.assertEqual(self.c.post("/api/scan",json={"mode":"local","target":"127.0.0.1","authorized":True}).status_code,503)


if __name__=="__main__":
    unittest.main()
