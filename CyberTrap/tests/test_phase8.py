import unittest
import sqlite3
from backend.api import queries as q
from backend.chatbot.query_handler import answer

SCHEMA='''
CREATE TABLE sessions(session_id TEXT,source_ip TEXT,service TEXT,first_seen TEXT,last_seen TEXT);
CREATE TABLE events(id INTEGER,session_id TEXT,event_type TEXT,timestamp TEXT,source_ip TEXT,username TEXT,command TEXT,client_version TEXT);
CREATE TABLE risk_assessments(session_id TEXT,risk_score INTEGER,risk_level TEXT,reasons TEXT,updated_at TEXT);
CREATE TABLE combined_risk(session_id TEXT,rule_score INTEGER,ml_points INTEGER,risk_score INTEGER,risk_level TEXT,reasons TEXT,updated_at TEXT);
CREATE TABLE http_sessions(session_id TEXT,source_ip TEXT,user_agent TEXT,first_seen TEXT,last_seen TEXT);
CREATE TABLE deception_events(event_key TEXT,session_id TEXT,event_type TEXT,event_time TEXT,details TEXT);
CREATE TABLE deception_assessments(session_id TEXT,risk_score INTEGER,risk_level TEXT,reasons TEXT,updated_at TEXT,decoy_accesses INTEGER,honeytoken_triggers INTEGER,max_deception_level INTEGER);
CREATE TABLE ml_results(session_id TEXT,is_anomaly INTEGER,decision_score REAL);
CREATE TABLE device_fingerprints(session_id TEXT);
CREATE TABLE geolocations(session_id TEXT);
CREATE TABLE attack_chains(session_id TEXT,summary TEXT);
CREATE TABLE behavior_profiles(session_id TEXT);
CREATE TABLE attack_chain_events(session_id TEXT,event_id INTEGER,sequence_number INTEGER,event_time TEXT,stage TEXT,description TEXT);
CREATE TABLE session_similarities(session_a TEXT,session_b TEXT,similarity_score REAL);
INSERT INTO sessions VALUES ('a','172.18.0.3','SSH','2026-01-01','2026-01-01');
INSERT INTO risk_assessments VALUES ('a',30,'Medium','["test"]','2026-01-01');
INSERT INTO combined_risk VALUES ('a',30,15,45,'Medium','["test","ML"]','2026-01-01');
INSERT INTO http_sessions VALUES ('HTTP_b','172.18.0.4','test','2026-01-01','2026-01-01');
INSERT INTO deception_assessments VALUES ('HTTP_b',100,'Critical','["token"]','2026-01-01',3,1,3);
INSERT INTO deception_events VALUES ('e','HTTP_b','http.honeytoken.triggered','2026-01-01','{}');
INSERT INTO ml_results VALUES ('a',1,-0.1);
'''
class QueryTests(unittest.TestCase):
    def setUp(self):
        self.c=sqlite3.connect(':memory:'); self.c.row_factory=sqlite3.Row; self.c.executescript(SCHEMA)
    def tearDown(self): self.c.close()
    def test_dashboard(self):
        stats=q.dashboard(self.c)['stats']; self.assertEqual(stats['total_sessions'],2); self.assertEqual(stats['high_risk_sessions'],1); self.assertEqual(stats['honeytoken_triggers'],1)
    def test_ssh(self): self.assertEqual(q.investigate(self.c,'a')['risk']['risk_score'],45)
    def test_http(self): self.assertEqual(q.investigate(self.c,'HTTP_b')['timeline'][0]['event_type'],'http.honeytoken.triggered')
    def test_missing(self): self.assertIsNone(q.investigate(self.c,"' OR 1=1 --"))
    def test_chat(self): self.assertEqual(answer(self.c,'high risk')['evidence'][0]['session_id'],'HTTP_b')
    def test_unknown(self): self.assertEqual(answer(self.c,'run shell command')['evidence'],[])
if __name__=='__main__': unittest.main()
