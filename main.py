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
def analyze(hosts,mode):
 g=nx.DiGraph(); g.add_node('entry',label='Assumed entry',kind='entry'); findings=[]
 rules={21:('FTP exposure',6,'Disable FTP or use SFTP'),23:('Telnet exposure',8,'Disable Telnet; use SSH'),80:('HTTP exposure',4,'Use HTTPS and review configuration'),445:('SMB exposure',7,'Restrict SMB to trusted networks'),3306:('Database exposure',8,'Restrict database access'),5432:('Database exposure',8,'Restrict database access'),3389:('RDP exposure',7,'Restrict RDP and require MFA')}
 for h in hosts:
  ip=h['ip']; g.add_node(ip,label=ip,kind='host')
  for p in h['ports']:
   sid=f'{ip}:{p}'; g.add_node(sid,label=str(p),kind='service'); g.add_edge('entry',sid); g.add_edge(sid,ip)
   if p in rules:
    title,score,fix=rules[p]; findings.append(dict(host=ip,port=p,title=title,score=score,severity='High' if score>=7 else 'Medium',recommendation=fix,evidence='Open port; configuration review required',cve='Not verified'))
 paths=[]
 for h in hosts:
  for path in nx.all_simple_paths(g,'entry',h['ip'],cutoff=3):
   paths.append({'nodes':path,'description':'Hypothetical exposure route, not verified exploitation'})
 return dict(mode=mode,hosts=hosts,findings=findings,nodes=[dict(id=n,**v) for n,v in g.nodes(data=True)],edges=[dict(source=a,target=b) for a,b in g.edges()],paths=paths,risk=max([f['score'] for f in findings],default=0))
@app.post('/api/scan')
def scan(a:Scan,r:Request):
 name=user(r)
 if a.mode=='demo': hosts=[{'ip':'192.0.2.10','ports':[80,443]},{'ip':'192.0.2.20','ports':[22,3306]},{'ip':'192.0.2.30','ports':[445,3389]}]
 elif a.mode=='local':
  if not a.authorized: raise HTTPException(400,'Confirm authorization first')
  target=resolve_target(a.target)
  try: result=subprocess.run(['nmap','-sT','-Pn','--top-ports','100','-oX','-',target],capture_output=True,text=True,timeout=60,check=True); root=ET.fromstring(result.stdout)
  except (OSError,subprocess.SubprocessError,ET.ParseError): raise HTTPException(503,'Nmap unavailable or scan failed')
  hosts=[{'ip':target,'ports':[int(p.attrib['portid']) for p in root.findall('.//port') if p.find('state').attrib['state']=='open']}]
 else: raise HTTPException(400,'Invalid mode')
 data=analyze(hosts,a.mode); data['target']=a.target if a.mode=='local' else 'Synthetic demo'
 with db() as c: cur=c.execute('INSERT INTO scans(name,data,created) VALUES(?,?,?)',(name,json.dumps(data),int(time.time()))); data['id']=cur.lastrowid
 return data
@app.get('/api/history')
def history(r:Request):
 name=user(r)
 with db() as c: return [dict(id=x['id'],created=x['created'],**json.loads(x['data'])) for x in c.execute('SELECT * FROM scans WHERE name=? ORDER BY id DESC LIMIT 20',(name,))]
@app.get('/api/report/{sid}')
def report(sid:int,r:Request):
 name=user(r)
 with db() as c: row=c.execute('SELECT data FROM scans WHERE id=? AND name=?',(sid,name)).fetchone()
 if not row: raise HTTPException(404,'Report not found')
 d=json.loads(row['data']); b=io.BytesIO(); styles=getSampleStyleSheet(); story=[Paragraph('AttackGraphX Security Assessment',styles['Title']),Paragraph('Mode: '+d['mode']+' | Heuristic risk: '+str(d['risk'])+'/10',styles['Normal']),Paragraph('Findings are potential exposures, not confirmed CVEs or exploits.',styles['Normal'])]
 for h in d['hosts']: story.append(Paragraph(escape(str(h)),styles['Normal']))
 for f in d['findings']: story.extend([Spacer(1,12),Paragraph(escape(f['host']+' — '+f['title']),styles['Heading2']),Paragraph(escape(f['recommendation']),styles['Normal'])])
 for p in d['paths']: story.append(Paragraph(escape(' → '.join(p['nodes'])),styles['Normal']))
 SimpleDocTemplate(b).build(story); return Response(b.getvalue(),media_type='application/pdf',headers={'Content-Disposition':f'attachment; filename=assessment-{sid}.pdf'})
