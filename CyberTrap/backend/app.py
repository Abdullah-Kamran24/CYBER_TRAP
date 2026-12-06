"""
CyberTrap administrator API and live event stream (private dashboard backend).

This is the ADMINISTRATOR service. It is separate from the attacker-facing
honeypots (Cowrie and the HTTP honeypot run in Docker on the internal lab
network and are reached only through the ingress gateway).

Security notes:
* Binds to 127.0.0.1; the React dashboard reaches it through the Vite proxy
  on the same machine. Requests are refused (403) unless the client address
  (the proxy forwards it in X-Forwarded-For) is loopback or listed in
  CYBERTRAP_ADMIN_ALLOWED_IPS, so the API cannot be used from the attacker
  laptop even if the dashboard port were exposed by mistake.
* Every /api route except /api/auth/* requires an administrator session
  (backend/auth.py: hashed passwords, HttpOnly SameSite=Strict cookie).
* The only writes are: login/logout, notification read/clear state, audit
  records and (when CYBERTRAP_LAB_CONTROL=1) starting/stopping the three
  named lab containers. No endpoint accepts a shell command.
* No CORS headers are sent. POST requests with a foreign Origin are refused.
* Per-client rate limits protect login, chatbot, exports and the stream.
* All SQL is parameterised; identifiers from the URL are validated.
"""

import ipaddress
import json
import os
import re
import secrets
import sqlite3
import subprocess
import threading
import time
from collections import defaultdict, deque
from contextlib import closing
from datetime import timedelta
from flask import Flask, jsonify, request, Response, stream_with_context
from flask import session as admin_session
from backend import auth
from backend import notifications as notes
from backend.api import intel
from backend.deception.catalog import deep_redact
from backend.api import queries as q
from backend.chatbot.query_handler import answer
from backend.detection import risk_config
from backend.streaming import event_stream

SESSION_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
ATTACKER_ID = re.compile(r"^(ip:[0-9A-Fa-f:.]{1,64}|ip:unknown|[A-Za-z0-9_.:-]{1,80})$")
TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?)?(Z|[+-]\d{2}:\d{2})?$")
RISK_LEVELS = {"Low", "Medium", "High", "Critical"}
SERVICES = {"SSH", "HTTP"}
ALLOWED_ORIGINS = {
    origin.strip() for origin in os.environ.get(
        "CYBERTRAP_ALLOWED_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173",
    ).split(",") if origin.strip()
}
PUBLIC_ROUTES = {"/api/auth/login", "/api/auth/me", "/api/auth/logout"}
EVENT_CATEGORIES = {"failed_login", "suspicious", "decoy", "honeytoken"}
ALERT_TYPES = {"decoy.accessed", "decoy.downloaded", "honeytoken.triggered"}
# Lab controls: fixed container names only (same defaults as scripts/common.sh).
LAB_TARGETS = {
    "cowrie": os.environ.get("COWRIE_CONTAINER", "cybertrap_cowrie"),
    "http": os.environ.get("HTTP_CONTAINER", "cybertrap_http"),
    "ingress": os.environ.get("INGRESS_CONTAINER", "cybertrap_ingress"),
}
PROJECT = q.ROOT


def admin_networks():
    """Addresses allowed to use the administrator API (loopback plus CYBERTRAP_ADMIN_ALLOWED_IPS)."""
    networks = [ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128")]
    for item in os.environ.get("CYBERTRAP_ADMIN_ALLOWED_IPS", "").split(","):
        item = item.strip()
        if item:
            try:
                networks.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                pass
    return networks


def client_address():
    """The real client: the last X-Forwarded-For hop added by the local proxy, else the socket peer."""
    peer = request.remote_addr or ""
    forwarded = request.headers.get("X-Forwarded-For")
    try:
        loopback = ipaddress.ip_address(peer).is_loopback
    except ValueError:
        loopback = False
    if loopback and forwarded:
        return forwarded.split(",")[-1].strip()
    return peer


def address_allowed(address, networks):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip in network for network in networks)


class RateLimiter:
    """Sliding-window limit per (client address, bucket). In memory, per process."""

    def __init__(self):
        self.hits = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key, limit, seconds=60):
        now = time.monotonic()
        with self.lock:
            window = self.hits[key]
            while window and window[0] <= now - seconds:
                window.popleft()
            if len(window) >= limit:
                return False
            window.append(now)
            return True


SUSPICIOUS_STAGES = ("'Credential access','Tool download','Execution preparation','Persistence',"
                     "'Defense evasion','Privilege escalation'")
EVENT_CATEGORY_SQL = {
    "failed_login": "event_type IN ('cowrie.login.failed','http.login.failed','http.admin.login_attempt')",
    "suspicious": "(event_type IN ('http.probe.suspicious','http.token.invalid','http.token.missing') "
                  f"OR stage IN ({SUSPICIOUS_STAGES}))",
    "decoy": "(event_type IN ('decoy.accessed','decoy.downloaded','http.decoy.accessed') OR (command IS NOT NULL "
             "AND command NOT LIKE 'ls%' AND (command LIKE '%admin_passwords.txt%' OR command LIKE '%database_backup.sql%' "
             "OR command LIKE '%config.txt%')))",
    "honeytoken": "event_type IN ('honeytoken.triggered','http.honeytoken.triggered')",
}


def events_query(conn):
    """EVENTS plus the session risk level and the attack-chain stage of SSH commands."""
    stage = ("(SELECT a.stage FROM attack_chain_events a WHERE e.service = 'SSH' "
             "AND a.event_id = CAST(e.event_key AS INTEGER) LIMIT 1)") if q.one(
        conn, "SELECT COUNT(*) AS n FROM sqlite_master WHERE name='attack_chain_events'")['n'] else "NULL"
    return (f"SELECT e.*, s.risk_level, s.risk_score, {stage} AS stage "
            f"FROM ({q.EVENTS}) e LEFT JOIN ({q.SESSIONS}) s ON s.session_id = e.session_id")


def create_app(db_path=q.DB, require_auth=True):
    """require_auth=False is used only by automated tests of the read endpoints."""
    app=Flask(__name__)
    app.config.update(
        MAX_CONTENT_LENGTH=16384,
        SECRET_KEY=auth.secret_key() if require_auth else secrets.token_hex(32),
        SESSION_COOKIE_NAME='cybertrap_admin',
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Strict',
        SESSION_COOKIE_SECURE=os.environ.get('CYBERTRAP_COOKIE_SECURE')=='1',
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    )
    networks=admin_networks()

    limiter=RateLimiter()

    @app.before_request
    def guard():
        if not address_allowed(client_address(),networks):
            return jsonify(error='The administrator API is only available from the administrator machine.'),403
        origin=request.headers.get('Origin')
        if request.method not in ('GET','HEAD','OPTIONS') and origin and origin not in ALLOWED_ORIGINS:
            return jsonify(error='Cross-origin request refused'),403
        if require_auth and request.path.startswith('/api/') and request.path not in PUBLIC_ROUTES \
                and not admin_session.get('admin'):
            return jsonify(error='Authentication required'),401
        return None

    @app.after_request
    def headers(response):
        response.headers['Cache-Control']='no-store'
        response.headers['X-Content-Type-Options']='nosniff'
        response.headers['Referrer-Policy']='no-referrer'
        return response

    def limited(bucket, limit):
        if not limiter.allow((request.remote_addr, bucket), limit):
            return jsonify(error='Too many requests. Wait a moment and try again.'),429
        return None

    def bad(message): return jsonify(error=message),400

    def paging(default=50, maximum=200):
        limit=int(request.args.get('limit',default)); offset=int(request.args.get('offset',0))
        if not 1<=limit<=maximum or not 0<=offset<=1000000: raise ValueError()
        return limit,offset

    def optional_time(name):
        value=request.args.get(name)
        if value and not TIMESTAMP.match(value): raise ValueError(name)
        return value or None

    @app.errorhandler(sqlite3.Error)
    def database_error(error):
        app.logger.warning('Database query failed: %s',error)
        return jsonify(error='Database unavailable or schema incomplete. Run the earlier phases.'),503

    @app.errorhandler(400)
    @app.errorhandler(404)
    @app.errorhandler(413)
    @app.errorhandler(415)
    @app.errorhandler(405)
    def http_error(error):
        return jsonify(error=error.name),error.code

    def connection(): return closing(q.connect(db_path))

    def writer():
        """Read-write connection, used only for login state, notification state and audit records."""
        conn=sqlite3.connect(str(db_path),timeout=10)
        conn.row_factory=sqlite3.Row
        conn.execute('PRAGMA busy_timeout = 10000')
        return closing(conn)

    @app.get('/api/health')
    def health():
        with connection() as c:
            tables={r['name'] for r in q.rows(c,"SELECT name FROM sqlite_master WHERE type='table'")}
        missing=sorted(q.REQUIRED-tables)
        return jsonify(status='ready' if not missing else 'incomplete',missing_tables=missing,model_file_exists=(q.ROOT/'ml/saved_model/isolation_forest.joblib').is_file(),mode='local_lab'),503 if missing else 200

    @app.get('/api/dashboard')
    def dashboard():
        with connection() as c: return jsonify(q.dashboard(c))

    def page(sql, filters=(), params=(), order='session_id'):
        try:
            limit=int(request.args.get('limit',50)); offset=int(request.args.get('offset',0))
            if not 1<=limit<=200 or not 0<=offset<=1000000: raise ValueError()
        except ValueError: return jsonify(error='Invalid limit or offset'),400
        where=' WHERE '+' AND '.join(filters) if filters else ''
        with connection() as c:
            base=f'SELECT * FROM ({sql})'+where
            total=q.one(c,f'SELECT COUNT(*) AS n FROM ({base})',params)['n']
            items=q.rows(c,base+' ORDER BY '+order+' LIMIT ? OFFSET ?',(*params,limit,offset))
        return jsonify(items=deep_redact(items),total=total,limit=limit,offset=offset)

    def session_filters():
        filters=[]; params=[]
        for name in ('service','session_id'):
            value=request.args.get(name)
            if value: filters.append(name+'=?'); params.append(value)
        return filters,params

    @app.get('/api/sessions')
    def sessions():
        f,p=session_filters()
        if request.args.get('service') and request.args['service'] not in SERVICES: return bad('service must be SSH or HTTP')
        level=request.args.get('risk_level')
        if level:
            if level not in RISK_LEVELS | {'Unassessed'}: return bad('Invalid risk_level')
            if level=='Unassessed': f.append('risk_level IS NULL')
            else: f.append('risk_level=?'); p.append(level)
        search=(request.args.get('q') or '').strip()
        if search:
            if len(search)>64: return bad('Search text too long')
            f.append("(session_id LIKE ? ESCAPE '\\' OR source_ip LIKE ? ESCAPE '\\' OR COALESCE(attacker_name,'') LIKE ? ESCAPE '\\')")
            like='%'+search.replace('\\','\\\\').replace('%','\\%').replace('_','\\_')+'%'
            p+= [like,like,like]
        if request.args.get('attacker'):
            f.append('lab_attacker_id=?'); p.append(request.args['attacker'])
        with connection() as c: sql=intel.sessions_query(c)
        return page(sql,f,p,'last_seen DESC,session_id')

    @app.get('/api/overview')
    def overview():
        with connection() as c: return jsonify(deep_redact(intel.overview(c,q.dashboard(c))))

    @app.get('/api/sessions/<sid>/events')
    def session_events(sid):
        if not SESSION_ID.match(sid): return bad('Invalid session ID')
        try: limit,offset=paging(200,1000)
        except ValueError: return bad('Invalid limit or offset')
        with connection() as c:
            if not q.one(c,f'SELECT 1 AS x FROM ({q.SESSIONS}) WHERE session_id=?',(sid,)): return jsonify(error='Session not found'),404
            return jsonify(intel.session_events(c,sid,limit,offset))

    @app.get('/api/sessions/<sid>/related')
    def session_related(sid):
        if not SESSION_ID.match(sid): return bad('Invalid session ID')
        with connection() as c: data=intel.session_related(c,sid)
        return jsonify(data) if data else (jsonify(error='Session not found'),404)

    @app.get('/api/compare')
    def compare():
        a=request.args.get('a',''); b=request.args.get('b','')
        if not SESSION_ID.match(a) or not SESSION_ID.match(b): return bad('Give two session IDs: ?a=...&b=...')
        if a==b: return bad('Choose two different sessions')
        with connection() as c: data=intel.compare(c,a,b)
        return jsonify(data) if data else (jsonify(error='Session not found'),404)

    @app.get('/api/attackers')
    def attackers():
        with connection() as c: data=intel.attackers(c)
        kind=request.args.get('kind')
        if kind:
            if kind not in ('lab_attacker','source_ip_group'): return bad('Invalid kind')
            data['items']=[a for a in data['items'] if a['kind']==kind]; data['total']=len(data['items'])
        return jsonify(data)

    @app.get('/api/attackers/<path:attacker_id>')
    def attacker(attacker_id):
        if not ATTACKER_ID.match(attacker_id): return bad('Invalid attacker ID')
        with connection() as c: data=intel.attacker_detail(c,attacker_id)
        return jsonify(data) if data else (jsonify(error='Attacker not found'),404)

    @app.get('/api/lab/runs')
    def runs():
        with connection() as c: return jsonify(intel.lab_runs(c))

    @app.get('/api/lab/status')
    def lab():
        with connection() as c: data=intel.lab_status(c)
        data['controls_enabled']=os.environ.get('CYBERTRAP_LAB_CONTROL')=='1'
        return jsonify(data)

    @app.get('/api/fingerprints')
    def fingerprints():
        with connection() as c: return jsonify(intel.fingerprints(c))

    @app.get('/api/ml/status')
    def ml_status():
        with connection() as c: return jsonify(intel.ml_status(c))

    @app.get('/api/map/summary')
    def map_summary():
        with connection() as c: return jsonify(intel.map_summary(c))

    @app.get('/api/topology')
    def topology():
        try: since=optional_time('since')
        except ValueError: return bad('Invalid since timestamp')
        with connection() as c: return jsonify(intel.topology(c,since))

    @app.get('/api/topology/events')
    def topology_events():
        try:
            since=optional_time('since'); until=optional_time('until')
            limit=int(request.args.get('limit',500))
            if not 1<=limit<=2000: raise ValueError()
        except ValueError: return bad('Invalid since, until or limit')
        sid=request.args.get('session_id'); attacker_id=request.args.get('attacker')
        if sid and not SESSION_ID.match(sid): return bad('Invalid session ID')
        if attacker_id and not ATTACKER_ID.match(attacker_id): return bad('Invalid attacker ID')
        with connection() as c: return jsonify(intel.topology_events(c,sid,attacker_id,since,until,limit))

    @app.get('/api/stream')
    def stream():
        blocked=limited('stream',120)
        if blocked: return blocked
        if not event_stream.try_acquire(): return jsonify(error='Too many live streams open'),503
        last=request.headers.get('Last-Event-ID') or request.args.get('cursor')
        generator=event_stream.stream(db_path,last)
        return Response(stream_with_context(generator),mimetype='text/event-stream',
                        headers={'Cache-Control':'no-cache','X-Accel-Buffering':'no'})

    @app.get('/api/events')
    def events():
        f,p=session_filters()
        if request.args.get('service') and request.args['service'] not in SERVICES: return bad('service must be SSH or HTTP')
        if request.args.get('event_type'): f.append('event_type=?'); p.append(request.args['event_type'])
        category=request.args.get('category')
        if category:
            if category not in EVENT_CATEGORIES: return bad('Invalid category')
            f.append(EVENT_CATEGORY_SQL[category])
        level=request.args.get('risk_level')
        if level:
            if level not in ('High','Critical','High+'): return bad('risk_level must be High, Critical or High+')
            if level=='High+': f.append("risk_level IN ('High','Critical')")
            else: f.append('risk_level=?'); p.append(level)
        search=(request.args.get('q') or '').strip()
        if search:
            if len(search)>64: return bad('Search text too long')
            like='%'+search.replace('\\','\\\\').replace('%','\\%').replace('_','\\_')+'%'
            f.append("(session_id LIKE ? ESCAPE '\\' OR COALESCE(source_ip,'') LIKE ? ESCAPE '\\')"); p+=[like,like]
        with connection() as c: sql=events_query(c)
        return page(sql,f,p,'event_time DESC,event_key')

    @app.get('/api/sessions/<sid>')
    def session(sid):
        with connection() as c: data=deep_redact(q.investigate(c,sid))
        return jsonify(data) if data else (jsonify(error='Session not found'),404)

    @app.get('/api/devices')
    def devices(): return page('SELECT * FROM device_fingerprints')

    @app.get('/api/geolocation')
    def geolocation(): return page('SELECT * FROM geolocations')

    @app.get('/api/attack-chains')
    def chains(): return page('SELECT * FROM attack_chains',order='end_time DESC,session_id')

    @app.get('/api/attack-chains/http')
    def http_chains(): return page(intel.HTTP_CHAINS,order='end_time DESC,session_id')

    @app.get('/api/behavior')
    def behavior(): return page('SELECT * FROM session_similarities',order='similarity_score DESC,session_a,session_b')

    @app.get('/api/ml/results')
    def ml(): return page('SELECT * FROM ml_results',order='decision_score,session_id')

    @app.get('/api/ml/evaluation')
    def evaluation():
        try: return jsonify(json.loads(q.EVALUATION.read_text()))
        except (OSError,ValueError): return jsonify(error='Model evaluation unavailable. Train the model first.'),404

    @app.get('/api/risk')
    @app.get('/api/risks')
    def risks():
        f,p=session_filters()
        with connection() as c: sql=q.get_risks_query(c)
        return page(sql,f,p,'risk_score DESC,session_id')

    @app.get('/api/deception')
    def deception():
        with connection() as c:
            stats=q.one(c,'SELECT COUNT(*) AS sessions,COALESCE(SUM(decoy_accesses),0) AS decoy_accesses,COALESCE(SUM(honeytoken_triggers),0) AS honeytoken_triggers FROM deception_assessments')
            files=q.rows(c,"SELECT json_extract(details,'$.filename') AS filename,COUNT(*) AS count FROM deception_events WHERE event_type='http.decoy.accessed' GROUP BY 1 ORDER BY count DESC")
            levels=q.rows(c,'SELECT max_deception_level AS level,COUNT(*) AS count FROM deception_assessments GROUP BY 1')
        return jsonify(stats=stats,files=files,levels=levels)

    @app.get('/api/honeytokens')
    def honeytokens(): return page("SELECT * FROM deception_events WHERE event_type='http.honeytoken.triggered'",order='event_time DESC,event_key')

    @app.get('/api/deception/events')
    def deception_events():
        f=[]; p=[]
        for name in ('session_id','event_type'):
            value=request.args.get(name)
            if value: f.append(name+'=?'); p.append(value)
        return page(q.DECEPTION_EVENTS,f,p,'event_time DESC,event_key')

    @app.get('/api/map')
    def map_data():
        f=[]; p=[]
        level=request.args.get('risk_level')
        if level:
            if level not in RISK_LEVELS: return bad('Invalid risk_level')
            f.append('risk_level=?'); p.append(level)
        try: since=optional_time('since')
        except ValueError: return bad('Invalid since timestamp')
        if since: f.append('lookup_time>=?'); p.append(since)
        code=request.args.get('country_code')
        if code:
            if not re.fullmatch(r'[A-Za-z]{2}',code): return bad('Invalid country_code')
            f.append('country_code=?'); p.append(code.upper())
        return page(q.MAP,f,p,order='session_id')

    @app.post('/api/chatbot')
    def chatbot():
        blocked=limited('chatbot',30)
        if blocked: return blocked
        payload=request.get_json(silent=True)
        if not isinstance(payload,dict): return jsonify(error='Expected JSON object'),400
        question=payload.get('question'); sid=payload.get('session_id')
        if not isinstance(question,str) or not 1<=len(question.strip())<=500 or (sid is not None and (not isinstance(sid,str) or len(sid)>128)):
            return jsonify(error='Invalid question or session ID'),400
        with connection() as c: return jsonify(deep_redact(answer(c,question,sid)))

    @app.get('/api/reports')
    def reports():
        return jsonify(items=[{'type':k,'description':v[0],'formats':['csv','json'],
                               'url':f'/api/reports/export?type={k}&format=csv'} for k,v in intel.EXPORTS.items()],
                       session_report='/api/reports/<session_id> (JSON investigation)')

    @app.get('/api/reports/export')
    def export():
        blocked=limited('export',20)
        if blocked: return blocked
        kind=request.args.get('type',''); fmt=request.args.get('format','csv')
        if kind not in intel.EXPORTS or fmt not in ('csv','json'): return bad('type must be one of '+', '.join(intel.EXPORTS)+' and format csv or json')
        with connection() as c: items=intel.export_rows(c,kind)
        stamp=time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())
        if fmt=='json':
            body=json.dumps({'type':kind,'exported_at':stamp,'count':len(items),'items':items},indent=2,ensure_ascii=True,default=str)
            return Response(body,mimetype='application/json',headers={'Content-Disposition':f'attachment; filename="cybertrap-{kind}-{stamp}.json"'})
        return Response(intel.to_csv(items),mimetype='text/csv',headers={'Content-Disposition':f'attachment; filename="cybertrap-{kind}-{stamp}.csv"'})

    # ------------------------------------------------------------ authentication

    def current_admin(): return admin_session.get('admin')

    def record(action, outcome='success', **details):
        with writer() as c:
            with c: auth.audit(c,action,outcome,current_admin(),client_address(),details)

    @app.post('/api/auth/login')
    def login():
        blocked=limited('login',10)
        if blocked: return blocked
        payload=request.get_json(silent=True)
        if not isinstance(payload,dict) or not isinstance(payload.get('username'),str) or not isinstance(payload.get('password'),str) \
                or not 1<=len(payload['username'])<=64 or not 1<=len(payload['password'])<=256:
            return bad('Username and password are required')
        username=payload['username'].strip()
        with writer() as c:
            with c:
                user=auth.verify(c,username,payload['password'])
                auth.audit(c,'admin.login','success' if user else 'failure',username[:64],client_address())
        if not user:
            return jsonify(error='Invalid username or password'),401
        admin_session.clear(); admin_session.permanent=True
        admin_session['admin']=user['username']
        return jsonify(authenticated=True,username=user['username'])

    @app.post('/api/auth/logout')
    def logout():
        if current_admin(): record('admin.logout')
        admin_session.clear()
        return jsonify(authenticated=False)

    @app.get('/api/auth/me')
    def me():
        if not require_auth: return jsonify(authenticated=True,username='test',auth_required=False)
        with connection() as c: count=auth.admin_count(c) if q.one(c,"SELECT COUNT(*) AS n FROM sqlite_master WHERE name='admin_users'")['n'] else 0
        return jsonify(authenticated=bool(current_admin()),username=current_admin(),auth_required=True,
                       setup_required=count==0,
                       setup_command='python3 -m backend.auth create-admin --username admin' if count==0 else None)

    @app.get('/api/audit')
    def audit_log():
        try: limit,offset=paging(100,500)
        except ValueError: return bad('Invalid limit or offset')
        with connection() as c: return jsonify(auth.audit_listing(c,limit,offset))

    # ------------------------------------------------------------ notifications

    @app.get('/api/notifications')
    def notification_list():
        try:
            limit=int(request.args.get('limit',50))
            if not 1<=limit<=200: raise ValueError()
        except ValueError: return bad('Invalid limit')
        with connection() as c: return jsonify(notes.listing(c,limit,request.args.get('unread')=='1'))

    @app.post('/api/notifications/read')
    def notification_read():
        payload=request.get_json(silent=True) or {}
        ids=payload.get('ids')
        if payload.get('all') is True: ids=None
        elif not isinstance(ids,list) or not ids or len(ids)>500 or not all(isinstance(i,int) and i>0 for i in ids):
            return bad('Give {"ids": [1, 2]} or {"all": true}')
        with writer() as c:
            with c:
                changed=notes.mark_read(c,ids)
                if ids is None: auth.audit(c,'notifications.read_all','success',current_admin(),client_address(),{'count':changed})
        return jsonify(updated=changed)

    @app.post('/api/notifications/clear')
    def notification_clear():
        with writer() as c:
            with c:
                cleared=notes.clear(c)
                auth.audit(c,'notifications.clear','success',current_admin(),client_address(),{'count':cleared,'events_deleted':0})
        return jsonify(cleared=cleared,note='Notification history hidden; security events were not changed.')

    # ------------------------------------------------------------ deception, risk, reports

    @app.get('/api/deception/overview')
    def deception_overview():
        with connection() as c: return jsonify(intel.deception_overview(c))

    @app.get('/api/deception/alerts')
    def deception_alerts():
        kind=request.args.get('alert_type'); protocol=request.args.get('protocol'); ip=request.args.get('source_ip')
        if kind and kind not in ALERT_TYPES: return bad('Invalid alert_type')
        if protocol and protocol not in SERVICES: return bad('protocol must be SSH or HTTP')
        if ip and len(ip)>64: return bad('Invalid source_ip')
        try: limit,offset=paging(50,200)
        except ValueError: return bad('Invalid limit or offset')
        with connection() as c: return jsonify(intel.deception_alerts(c,kind,protocol,ip,limit,offset))

    @app.get('/api/risk/config')
    def risk_settings():
        return jsonify(risk_config.describe())

    @app.get('/api/risk/changes')
    def risk_changes():
        """Latest before-and-after attacker risk changes (Live Monitoring 'Risk updates')."""
        try: limit=max(1,min(100,int(request.args.get('limit',20))))
        except ValueError: return bad('Invalid limit')
        with connection() as c: return jsonify(items=intel.recent_risk_changes(c,limit))

    def report_range():
        start=optional_time('from'); end=optional_time('to')
        return start,end

    @app.get('/api/reports/summary')
    def report_summary():
        try: start,end=report_range()
        except ValueError: return bad('Invalid from or to timestamp')
        with connection() as c: return jsonify(intel.report_summary(c,start,end))

    @app.get('/api/reports/summary/export')
    def report_summary_export():
        blocked=limited('export',20)
        if blocked: return blocked
        try: start,end=report_range()
        except ValueError: return bad('Invalid from or to timestamp')
        fmt=request.args.get('format','pdf')
        if fmt not in ('pdf','csv'): return bad('format must be pdf or csv')
        with connection() as c: summary=intel.report_summary(c,start,end)
        record('report.generated',format=fmt,range_from=start,range_to=end)
        stamp=time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())
        if fmt=='pdf':
            return Response(intel.report_pdf(summary),mimetype='application/pdf',
                            headers={'Content-Disposition':f'attachment; filename="cybertrap-report-{stamp}.pdf"'})
        rows=[{'section':'totals','name':k,'value':v} for k,v in summary['totals'].items()]
        rows+=[{'section':'top_sources','name':s['source_ip'],'value':s['events'],'risk_level':s['risk_level'],'risk_score':s['risk_score']} for s in summary['top_sources']]
        rows+=[{'section':'alerts','name':f"{a['alert_type']} {a['protocol']}",'value':a['count']} for a in summary['alerts']]
        rows+=[{'section':'top_sessions','name':s['session_id'],'value':s['risk_score'],'risk_level':s['risk_level'],
                'source_ip':s['source_ip'],'rules':' | '.join(f"{r['rule']} +{r['points']}" for r in s.get('rules',[])),
                'reasons':' | '.join(s['reasons'])} for s in summary['top_sessions']]
        rows+=[{'section':'deception','name':d['alert_type'],'value':d.get('repeat_count'),'time':d['first_seen'],
                'protocol':d['protocol'],'source_ip':d['source_ip'],'session_id':d['session_id'],
                'decoy_or_token':d.get('token_id') or d.get('decoy_id'),'risk_score':d.get('session_risk_score'),
                'risk_level':d.get('session_risk_level')} for d in summary.get('deception',[])]
        rows+=[{'section':'risk_changes','name':c['source_ip'],'time':c['assessed_at'],'previous_score':c['previous_score'],
                'previous_level':c['previous_level'],'value':c['risk_score'],'risk_level':c['risk_level'],
                'score_change':c['score_change'],'rules':c['trigger_rule'],'event_type':c['trigger_event_type'],
                'session_id':c['trigger_session_id'],'reasons':c['explanation']} for c in summary.get('risk_changes',[])]
        return Response(intel.to_csv(rows),mimetype='text/csv',
                        headers={'Content-Disposition':f'attachment; filename="cybertrap-report-{stamp}.csv"'})

    # ------------------------------------------------------------ lab controls (opt-in)

    @app.post('/api/lab/actions')
    def lab_action():
        payload=request.get_json(silent=True) or {}
        action=payload.get('action'); target=payload.get('target')
        if action not in ('start','stop','refresh'): return bad('action must be start, stop or refresh')
        if action!='refresh' and target not in LAB_TARGETS: return bad('target must be cowrie, http or ingress')
        if payload.get('confirm') is not True: return bad('Confirmation required: send "confirm": true')
        if os.environ.get('CYBERTRAP_LAB_CONTROL')!='1':
            record('lab.'+action,'refused',target=target,reason='lab control disabled')
            return jsonify(error='Lab controls are disabled. Start the backend with CYBERTRAP_LAB_CONTROL=1 to allow '
                                 'start/stop of the CyberTrap containers (never delete).'),403
        blocked=limited('lab',10)
        if blocked: return blocked
        if action=='refresh': command=['bash',str(PROJECT/'scripts'/'lab_setup.sh'),'--status']
        else: command=['docker',action,LAB_TARGETS[target]]
        try:
            result=subprocess.run(command,cwd=PROJECT,capture_output=True,text=True,timeout=90,check=False)
            ok=result.returncode==0
            output=(result.stdout+result.stderr)[-1500:]
        except (OSError,subprocess.TimeoutExpired) as error:
            ok=False; output=type(error).__name__
        if action!='refresh':
            subprocess.run(['bash','-c','source scripts/common.sh && write_lab_status_json'],cwd=PROJECT,
                           capture_output=True,timeout=60,check=False)
        record('lab.'+action,'success' if ok else 'failure',target=target)
        return jsonify(ok=ok,action=action,target=target,output=re.sub(r'\x1b\[[0-9;]*m','',output)),200 if ok else 502

    @app.get('/api/reports/<sid>')
    def report(sid):
        with connection() as c: data=q.investigate(c,sid)
        if not data: return jsonify(error='Session not found'),404
        return Response(json.dumps(data,indent=2,ensure_ascii=True),mimetype='application/json',headers={'Content-Disposition':'attachment; filename="cybertrap-investigation.json"'})
    return app

app=create_app()
if __name__=='__main__':
    # threaded=True lets the live stream run beside normal API requests.
    app.run(host='127.0.0.1',port=5000,debug=False,threaded=True)
