from fastapi.testclient import TestClient
from main import app
import secrets

def test_workflow():
 c=TestClient(app); assert c.get('/api/history').status_code==401
 a={'username':'test'+secrets.token_hex(5),'password':'Example12345!'}
 assert c.post('/api/register',json=a).status_code==200
 assert c.post('/api/login',json=a).status_code==200
 d=c.post('/api/scan',json={'mode':'demo'}).json(); assert len(d['hosts'])==3 and d['paths'] and d['findings']
 assert c.get('/api/report/'+str(d['id'])).content.startswith(b'%PDF')
 assert c.post('/api/scan',json={'mode':'local','target':'8.8.8.8','authorized':True}).status_code==400
 assert c.post('/api/logout').status_code==200
 assert c.get('/api/history').status_code==401

def test_upgrade():
 c=TestClient(app); u='User'+secrets.token_hex(5); a={'username':u,'password':'SecureExample123!'}
 assert c.post('/api/register',json={**a,'password':'weak'}).status_code==400
 assert c.post('/api/register',json=a).status_code==200
 assert c.post('/api/register',json={**a,'username':u.lower()}).status_code==409
 assert c.post('/api/login',json=a).status_code==200
 assert c.post('/api/profile',json={'first_name':'Alex','age':21}).status_code==200
 assert c.get('/api/profile').json()['first_name']=='Alex'
 assert c.post('/api/scan',json={'mode':'local','target':'192.168.1.1'}).status_code==400
 from main import resolve_target
 assert resolve_target('192.168.1.1')=='192.168.1.1'
 assert resolve_target('localhost')=='127.0.0.1'
