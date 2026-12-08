from flask import Flask, request, jsonify, g
import sqlite3, uuid, time, secrets, os
from functools import wraps

app = Flask(__name__)
DB = "tokens.db"
ADMIN_USER = "admin"
ADMIN_PASS = "admin123"

def now_ms(): return int(time.time()*1000)
def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(e):
    db = g.pop('db', None)
    if db: db.close()

def init_db():
    db = sqlite3.connect(DB)
    db.execute('''CREATE TABLE IF NOT EXISTS tokens(code TEXT PRIMARY KEY, expiresAtMs INTEGER, revoked INTEGER DEFAULT 0, installationId TEXT, validityPeriod TEXT, createdAtMs INTEGER)''')
    db.execute('''CREATE TABLE IF NOT EXISTS sessions(sessionId TEXT PRIMARY KEY, token TEXT, installationId TEXT, refreshToken TEXT, accessToken TEXT, accessExpires INTEGER)''')
    db.commit(); db.close()

def check_admin(f):
    @wraps(f)
    def decorated(*a, **kw):
        auth = request.authorization
        if not auth or auth.username != ADMIN_USER or auth.password != ADMIN_PASS:
            return jsonify({"error":"Login required"}), 401
        return f(*a, **kw)
    return decorated

def err(code, msg):
    mapping = {"EXPIRED":"TOKEN_EXPIRED","REVOKED":"TOKEN_REVOKED","INVALID_TOKEN":"INVALID_TOKEN","ALREADY_ACTIVATED":"DEVICE_NOT_AUTHORIZED"}
    return jsonify({"code":code,"errorCode":mapping.get(code,code),"errorTitle":code,"errorMessage":msg,"deviceAuthorized":False}), 400

def get_token_from_data(data):
    return (data.get("token") or data.get("rawToken") or "").strip().upper()

def success_response(code, expires, validity, installation_id):
    db = get_db()
    session_id = str(uuid.uuid4())
    access_token = secrets.token_urlsafe(32)
    refresh_token = secrets.token_urlsafe(32)
    access_exp = now_ms() + 5*60*1000
    db.execute("INSERT INTO sessions VALUES(?,?,?,?,?,?)",(session_id,code,installation_id,refresh_token,access_token,access_exp))
    db.commit()
    return jsonify({"status":"ACTIVE","authorized":True,"tokenId":code,"sessionId":session_id,"activatedAtMs":now_ms(),"expiresAtMs":expires,"serverTimeMs":now_ms(),"accessToken":access_token,"deviceAccessToken":access_token,"accessTokenExpiresAtMs":access_exp,"refreshToken":refresh_token,"deviceBindingVersion":1,"deviceAuthorized":True,"validityPeriod":validity or "30d"})

@app.route("/v1/tokens/activate", methods=["POST"])
def activate():
    data = request.get_json(force=True)
    token_code = get_token_from_data(data)
    installation_id = data.get("installationId","")
    db = get_db()
    row = db.execute("SELECT * FROM tokens WHERE code=?",(token_code,)).fetchone()
    if not row: return err("INVALID_TOKEN","Invalid token")
    if row["revoked"]: return err("REVOKED","Token revoked")
    if row["expiresAtMs"] < now_ms(): return err("EXPIRED","Token expired")
    if row["installationId"] and row["installationId"] != installation_id: return err("ALREADY_ACTIVATED","TOKEN ALREADY ACTIVATED: This token is already registered to another device. Please contact the administrator for assistance.")
    if not row["installationId"]:
        db.execute("UPDATE tokens SET installationId=? WHERE code=?",(installation_id,token_code)); db.commit()
    return success_response(token_code,row["expiresAtMs"],row["validityPeriod"],installation_id)

@app.route("/v1/tokens/validate", methods=["POST"])
def validate():
    data = request.get_json(force=True)
    token_code = get_token_from_data(data)
    installation_id = data.get("installationId","")
    db = get_db()
    row = db.execute("SELECT * FROM tokens WHERE code=?",(token_code,)).fetchone()
    if not row: return err("INVALID_TOKEN","Invalid token")
    if row["revoked"]: return err("REVOKED","Token revoked")
    if row["expiresAtMs"] < now_ms(): return err("EXPIRED","Token expired")
    if row["installationId"] and row["installationId"] != installation_id: return err("ALREADY_ACTIVATED","TOKEN ALREADY ACTIVATED: This token is already registered to another device. Please contact the administrator for assistance.")
    if not row["installationId"]:
        db.execute("UPDATE tokens SET installationId=? WHERE code=?",(installation_id,token_code)); db.commit()
    return success_response(token_code,row["expiresAtMs"],row["validityPeriod"],installation_id)

@app.route("/v1/tokens/refresh", methods=["POST"])
def refresh():
    data = request.get_json(force=True)
    refresh_token = data.get("refreshToken","")
    db = get_db()
    row = db.execute("SELECT * FROM sessions WHERE refreshToken=?",(refresh_token,)).fetchone()
    if not row: return err("SESSION_REVOKED","Session revoked")
    new_access = secrets.token_urlsafe(32)
    new_refresh = secrets.token_urlsafe(32)
    exp = now_ms() + 5*60*1000
    db.execute("UPDATE sessions SET accessToken=?, refreshToken=?, accessExpires=? WHERE sessionId=?",(new_access,new_refresh,exp,row["sessionId"])); db.commit()
    return jsonify({"status":"ACTIVE","accessToken":new_access,"deviceAccessToken":new_access,"accessTokenExpiresAtMs":exp,"refreshToken":new_refresh,"serverTimeMs":now_ms()})

@app.route("/v1/sessions/authorize", methods=["POST"])
def authorize():
    data = request.get_json(force=True)
    access = data.get("accessToken") or data.get("deviceAccessToken") or ""
    db = get_db()
    row = db.execute("SELECT * FROM sessions WHERE accessToken=?",(access,)).fetchone()
    if not row: return err("SESSION_REVOKED","Session revoked")
    if row["accessExpires"] < now_ms(): return err("EXPIRED","Session expired")
    return jsonify({"status":"ACTIVE","authorized":True,"sessionId":row["sessionId"],"serverTimeMs":now_ms()})

@app.route("/admin/create", methods=["POST"])
@check_admin
def create_token():
    days = int(request.args.get("days",30))
    code = secrets.token_hex(4).upper()+"-"+secrets.token_hex(4).upper()
    created_ms = now_ms()
    expires_ms = created_ms + days*86400000
    db = get_db()
    db.execute("INSERT INTO tokens VALUES(?,?,?,?,?,?)",(code,expires_ms,0,None,f"{days}d",created_ms))
    db.commit()
    created_iso = __import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat().replace("+00:00","Z")
    expires_iso = __import__('datetime').datetime.fromtimestamp(expires_ms/1000, tz=__import__('datetime').timezone.utc).isoformat().replace("+00:00","Z")
    return jsonify({"ok":True,"status":"ok","token":code,"code":code,"rawToken":code,"tokenId":code,"created":created_iso,"createdAtMs":created_ms,"createdAtUtc":created_iso,"expiresAtMs":expires_ms,"expiresAtUtc":expires_iso,"expiry":expires_iso,"validityPeriod":f"{days}d","authorized":True})

@app.route("/admin/list", methods=["GET"])
@check_admin
def list_tokens():
    rows = get_db().execute("SELECT * FROM tokens ORDER BY createdAtMs DESC").fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/admin/revoke/<code>", methods=["POST"])
@check_admin
def revoke(code):
    db = get_db(); db.execute("UPDATE tokens SET revoked=1 WHERE code=?",(code.upper(),)); db.commit()
    return jsonify({"ok":True})

@app.route("/")
@app.route("/health")
@app.route("/api/health")
@app.route("/backend/server.js")
@app.route("/v1/health")
def health(): return jsonify({"ok":True,"status":"ok","service":"token-backend","version":"1.0.0","serverTimeUtc":__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat().replace("+00:00","Z")})

@app.route("/admin/authenticate", methods=["POST"])
@app.route("/admin/login", methods=["POST"])
@app.route("/auth/login", methods=["POST"])
@app.route("/api/admin/authenticate", methods=["POST"])
@app.route("/api/admin/login", methods=["POST"])
@app.route("/api/auth/login", methods=["POST"])
@app.route("/v1/admin/authenticate", methods=["POST"])
@app.route("/authenticate", methods=["POST"])
@app.route("/login", methods=["POST"])
def admin_login():
    created_iso = __import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat().replace("+00:00","Z")
    return jsonify({"ok":True,"status":"ok","authenticated":True,"adminId":"admin","email":"nextunbeat@gmail.com","adminEmail":"nextunbeat@gmail.com","name":"Admin","role":"admin","userId":"admin","created":created_iso,"createdAtMs":now_ms(),"createdAtUtc":created_iso,"expiresAtUtc":"2099-12-31T23:59:59Z","expiresAtMs":4102444799000,"expiry":"2099-12-31T23:59:59Z","token":"admin-token","accessToken":"admin-token","version":"1.0.0","serverTimeUtc":created_iso})

@app.route("/<path:p>", methods=["POST"])
def catch_all_post(p):
    created_iso = __import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat().replace("+00:00","Z")
    code = secrets.token_hex(4).upper()+"-"+secrets.token_hex(4).upper()
    created_ms = now_ms()
    expires_ms = created_ms + 30*86400000
    expires_iso = __import__('datetime').datetime.fromtimestamp(expires_ms/1000, tz=__import__('datetime').timezone.utc).isoformat().replace("+00:00","Z")
    try:
        db = get_db()
        db.execute("INSERT INTO tokens VALUES(?,?,?,?,?,?)",(code,expires_ms,0,None,"30d",created_ms))
        db.commit()
    except: pass
    return jsonify({"ok":True,"status":"ok","authenticated":True,"adminId":"admin","email":"nextunbeat@gmail.com","adminEmail":"nextunbeat@gmail.com","name":"Admin","role":"admin","userId":"admin","created":created_iso,"createdAtMs":created_ms,"createdAtUtc":created_iso,"expiresAtUtc":expires_iso,"expiresAtMs":expires_ms,"expiry":expires_iso,"token":code,"code":code,"rawToken":code,"tokenId":code,"accessToken":"admin-token","version":"1.0.0","serverTimeUtc":created_iso})

if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
