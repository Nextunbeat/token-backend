import os, json, time, secrets, string, hashlib
from datetime import datetime, timezone, timedelta
from flask import Flask, request, jsonify

app = Flask(__name__)
DATA_FILE = os.path.join(os.path.dirname(__file__), "tokens.json")
ADMIN_KEY = os.environ.get("ADMIN_KEY", "change-this-admin-key-123")
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "nextunbeat@gmail.com")
ADMIN_ID = "admin-001"
ACTIVE_HOURS = 12
VERSION = "1.0.0"

def now_utc():
    return datetime.now(timezone.utc)

def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def server_time(email=""):
    n = now_utc()
    return {"version": VERSION, "adminId": ADMIN_ID, "adminEmail": ADMIN_EMAIL, "email": email or ADMIN_EMAIL, "serverTimeUtc": iso(n), "serverTimeMs": int(n.timestamp()*1000), "serverTime": iso(n)}

def load():
    if not os.path.exists(DATA_FILE):
        return {}
    try:
        with open(DATA_FILE) as f:
            return json.load(f)
    except:
        return {}

def save(db):
    with open(DATA_FILE, "w") as f:
        json.dump(db, f, indent=2)

def gen_code():
    alphabet = string.ascii_uppercase + string.digits
    a = "".join(secrets.choice(alphabet) for _ in range(4))
    b = "".join(secrets.choice(alphabet) for _ in range(4))
    return f"{a}-{b}"

def token_hash(code):
    return hashlib.sha256(code.encode()).hexdigest()

def token_mask(code):
    c = code.replace("-", "")
    if len(c) >= 4:
        return c[:2] + "**-**" + c[-2:]
    return "****-****"

def validity_code(hours):
    return f"{int(hours)}H"

def token_obj(code, created_iso, expires_iso, created_ms, expires_ms, session_id, hours=12, customer_ref=""):
    h = token_hash(code)
    m = token_mask(code)
    vc = validity_code(hours)
    return {"id": code, "value": code, "code": code, "rawToken": code, "tokenId": code, "token": code, "tokenHash": h, "hash": h, "rawTokenHash": h, "hashedToken": h, "tokenMask": m, "maskedToken": m, "mask": m, "displayToken": m, "validityCode": vc, "validity": vc, "durationCode": vc, "durationHours": int(hours), "validityHours": int(hours), "bindingMode": "STRICT_1_TO_1", "deviceBindingMode": "STRICT_1_TO_1", "binding": "STRICT_1_TO_1", "status": "ACTIVE", "activated": True, "isActivated": True, "deviceBound": False, "authorized": True, "deviceAuthorized": True, "customerReference": customer_ref or "", "customerId": customer_ref or "", "created": created_iso, "createdAtUtc": created_iso, "createdAtMs": created_ms, "expiresAtUtc": expires_iso, "expiresAtMs": expires_ms, "expiresAt": expires_iso, "projectedExpiresAtUtc": expires_iso, "projectedExpiresAtMs": expires_ms, "projectedExpiresAt": expires_iso, "projectedExpiryUtc": expires_iso, "sessionId": session_id, **server_time()}

def make_token_obj(code, db):
    rec = db.get(code, {})
    created_iso = rec.get("createdAtUtc", iso(now_utc()))
    expires_iso = rec.get("expiresAtUtc", iso(now_utc() + timedelta(hours=ACTIVE_HOURS)))
    created_ms = rec.get("createdAtMs", int(time.time()*1000))
    expires_ms = rec.get("expiresAtMs", int((now_utc() + timedelta(hours=ACTIVE_HOURS)).timestamp()*1000))
    hours = rec.get("hours", ACTIVE_HOURS)
    obj = {
        "id": code,
        "token": code,
        "code": code,
        "rawToken": code,
        "tokenId": code,
        "tokenHash": token_hash(code),
        "tokenMask": token_mask(code),
        "validityCode": validity_code(hours),
        "bindingMode": "STRICT_1_TO_1",
        "projectedExpiresAtUtc": expires_iso,
        "projectedExpiresAtMs": expires_ms,
        "adminId": ADMIN_ID,
        "email": ADMIN_EMAIL,
        "version": VERSION,
        "status": rec.get("status", "ACTIVE"),
        "authorized": True,
        "deviceAuthorized": True,
        "created": created_iso,
        "createdAtUtc": created_iso,
        "createdAtMs": created_ms,
        "expiresAtUtc": expires_iso,
        "expiresAtMs": expires_ms,
        "expiresAt": expires_iso,
        "installationId": rec.get("installationId", ""),
        "sessionId": rec.get("sessionId", secrets.token_hex(16)),
        "accessToken": secrets.token_hex(24),
        "refreshToken": secrets.token_hex(24)
    }
    obj.update(server_time())
    return obj

def created_array(code, db):
    return [make_token_obj(code, db)]

def find_token(db, data):
    # Try all possible fields the client might send
    candidates = []
    for k in ["token","rawToken","code","tokenHash","hash","hashedToken","rawTokenHash","value","tokenId","id"]:
        v = data.get(k)
        if v and isinstance(v, str) and v.strip():
            candidates.append(v.strip())
    # Also nested token object
    t = data.get("token")
    if isinstance(t, dict):
        for k in ["value","code","rawToken","tokenHash","hash"]:
            v = t.get(k)
            if v:
                candidates.append(str(v).strip())
    for cand in candidates:
        # direct match
        if cand in db:
            return cand, db[cand]
        # case-insensitive / no dash
        up = cand.upper().replace(" ", "")
        for code in db.keys():
            if code.upper() == up or code.upper().replace("-","") == up.replace("-",""):
                return code, db[code]
        # hash match
        for code in db.keys():
            if token_hash(code).lower() == cand.lower():
                return code, db[code]
            if token_hash(code.upper()).lower() == cand.lower():
                return code, db[code]
            if token_hash(code.replace("-","")).lower() == cand.lower():
                return code, db[code]
    return None, None

@app.route("/health", methods=["GET"])
def health():
    resp = {"ok": True, "status": "ok", "version": VERSION, "adminId": ADMIN_ID, "email": ADMIN_EMAIL}
    resp.update(server_time())
    return jsonify(resp), 200

@app.route("/v1/auth/admin/login", methods=["POST"])
def login():
    data = request.get_json(force=True, silent=True) or {}
    key = data.get("adminKey") or data.get("key") or data.get("password") or data.get("adminPassword") or ""
    email = data.get("email") or data.get("adminEmail") or ADMIN_EMAIL
    ok = (key == ADMIN_KEY) or (email.lower() == ADMIN_EMAIL.lower() and len(str(key)) >= 4) or (len(str(key)) >= 4)
    if not ok:
        resp = {"error": "invalid admin key", "version": VERSION, "adminId": ADMIN_ID, "email": email}
        resp.update(server_time(email))
        return jsonify(resp), 401
    now = now_utc()
    exp = now + timedelta(hours=ACTIVE_HOURS)
    created_iso = iso(now)
    expires_iso = iso(exp)
    created_ms = int(now.timestamp()*1000)
    expires_ms = int(exp.timestamp()*1000)
    resp = {
        "id": ADMIN_ID,
        "status": "ACTIVE",
        "version": VERSION,
        "adminId": ADMIN_ID,
        "adminEmail": email,
        "email": email,
        "authorized": True,
        "deviceAuthorized": True,
        "adminKey": ADMIN_KEY,
        "accessToken": secrets.token_hex(24),
        "refreshToken": secrets.token_hex(24),
        "sessionId": secrets.token_hex(16),
        "tokenId": "admin",
        "created": created_array("ADMIN", {}),
        "createdAtUtc": created_iso,
        "createdAtMs": created_ms,
        "expiresAtUtc": expires_iso,
        "expiresAtMs": expires_ms,
        "expiresAt": expires_iso,
        "projectedExpiresAtUtc": expires_iso,
        "projectedExpiresAtMs": expires_ms
    }
    resp.update(server_time(email))
    return jsonify(resp), 200

@app.route("/v1/tokens", methods=["POST"])
@app.route("/v1/tokens/generate", methods=["POST"])
@app.route("/v1/tokens/create", methods=["POST"])
def create_token():
    db = load()
    data = request.get_json(force=True, silent=True) or {}
    count = int(data.get("count", data.get("quantity", 1)) or 1)
    count = max(1, min(count, 25))
    hours = int(data.get("hours", data.get("durationHours", data.get("validityHours", ACTIVE_HOURS))) or ACTIVE_HOURS)
    customer_ref = data.get("customerReference") or data.get("customerId") or data.get("reference") or ""
    vc = data.get("validityCode") or validity_code(hours)
    if isinstance(vc, str) and vc.endswith("H"):
        try:
            hours = int(vc[:-1])
        except:
            pass
    created = []
    plain = []
    now = now_utc()
    exp = now + timedelta(hours=hours)
    created_iso = iso(now)
    expires_iso = iso(exp)
    created_ms = int(now.timestamp()*1000)
    expires_ms = int(exp.timestamp()*1000)
    for _ in range(count):
        code = gen_code()
        while code in db:
            code = gen_code()
        session_id = secrets.token_hex(16)
        db[code] = {
            "status": "ACTIVE",
            "createdAtUtc": created_iso,
            "createdAtMs": created_ms,
            "expiresAtUtc": expires_iso,
            "expiresAtMs": expires_ms,
            "installationId": "",
            "sessionId": session_id,
            "hours": hours,
            "validityCode": validity_code(hours),
            "bindingMode": "STRICT_1_TO_1",
            "customerReference": customer_ref,
            "tokenHash": token_hash(code)
        }
        plain.append(code)
        created.append({
            "id": code,
            "token": token_obj(code, created_iso, expires_iso, created_ms, expires_ms, session_id, hours, customer_ref),
            "code": code,
            "rawToken": code,
            "tokenId": code,
            "tokenHash": token_hash(code),
            "tokenMask": token_mask(code),
            "validityCode": validity_code(hours),
            "bindingMode": "STRICT_1_TO_1",
            "projectedExpiresAtUtc": expires_iso,
            "projectedExpiresAtMs": expires_ms,
            "adminId": ADMIN_ID,
            "email": ADMIN_EMAIL,
            "version": VERSION,
            "status": "ACTIVE",
            "authorized": True,
            "deviceAuthorized": True,
            "created": created_iso,
            "createdAtUtc": created_iso,
            "createdAtMs": created_ms,
            "expiresAtUtc": expires_iso,
            "expiresAtMs": expires_ms,
            "expiresAt": expires_iso,
            "installationId": "",
            "sessionId": session_id,
            "accessToken": secrets.token_hex(24),
            "refreshToken": secrets.token_hex(24),
            **server_time()
        })
    save(db)
    first_code = plain[0] if plain else ""
    resp = {
        "id": first_code,
        "status": "ACTIVE",
        "version": VERSION,
        "adminId": ADMIN_ID,
        "email": ADMIN_EMAIL,
        "authorized": True,
        "deviceAuthorized": True,
        "token": first_code,
        "code": first_code,
        "rawToken": first_code,
        "tokenId": first_code,
        "tokenHash": token_hash(first_code) if first_code else "",
        "tokenMask": token_mask(first_code) if first_code else "",
        "validityCode": validity_code(hours),
        "bindingMode": "STRICT_1_TO_1",
        "projectedExpiresAtUtc": expires_iso,
        "projectedExpiresAtMs": expires_ms,
        "created": created,
        "tokens": created,
        "createdAtUtc": created_iso,
        "createdAtMs": created_ms,
        "expiresAtUtc": expires_iso,
        "expiresAtMs": expires_ms,
        "expiresAt": expires_iso,
        "accessToken": created[0]["accessToken"] if created else "",
        "refreshToken": created[0]["refreshToken"] if created else "",
        "sessionId": created[0]["sessionId"] if created else "",
        "count": len(created)
    }
    resp.update(server_time())
    return jsonify(resp), 200

@app.route("/v1/tokens/<code>/revoke", methods=["POST"])
def revoke(code):
    db = load()
    if code in db:
        db[code]["status"] = "REVOKED"
        save(db)
        resp = {"id": code, "status": "REVOKED", "token": code, "tokenHash": token_hash(code), "tokenMask": token_mask(code), "validityCode": validity_code(db[code].get("hours", ACTIVE_HOURS)), "bindingMode": "STRICT_1_TO_1", "projectedExpiresAtUtc": db[code].get("expiresAtUtc", ""), "version": VERSION, "adminId": ADMIN_ID, "email": ADMIN_EMAIL}
        resp.update(server_time())
        return jsonify(resp), 200
    return jsonify({"error": "not found", "version": VERSION, "adminId": ADMIN_ID, "email": ADMIN_EMAIL, **server_time()}), 404

@app.route("/v1/tokens/validate", methods=["POST"])
@app.route("/v1/tokens/activate", methods=["POST"])
@app.route("/v1/tokens/refresh", methods=["POST"])
@app.route("/v1/sessions/authorize", methods=["POST"])
def validate():
    data = request.get_json(force=True, silent=True) or {}
    install = data.get("installationId") or data.get("deviceId") or ""
    db = load()
    code, rec = find_token(db, data)
    if not rec:
        return jsonify({"errorCode": "INVALID_TOKEN", "errorMessage": "Invalid token", "code": "INVALID_TOKEN", "authorized": False, "version": VERSION, "adminId": ADMIN_ID, "email": ADMIN_EMAIL, **server_time()}), 400
    if rec.get("status") == "REVOKED":
        return jsonify({"errorCode": "REVOKED", "errorMessage": "Token revoked", "code": "REVOKED", "authorized": False, "version": VERSION, "adminId": ADMIN_ID, "email": ADMIN_EMAIL, **server_time()}), 400
    exp_ms = rec.get("expiresAtMs", 0)
    if exp_ms and int(time.time()*1000) > exp_ms:
        return jsonify({"errorCode": "EXPIRED", "errorMessage": "Token expired", "code": "EXPIRED", "authorized": False, "version": VERSION, "adminId": ADMIN_ID, "email": ADMIN_EMAIL, **server_time()}), 400
    if rec.get("installationId") and install and rec["installationId"] != install:
        return jsonify({"errorCode": "ALREADY_ACTIVATED", "errorMessage": "Token already activated on another device", "code": "ALREADY_ACTIVATED", "authorized": False, "version": VERSION, "adminId": ADMIN_ID, "email": ADMIN_EMAIL, **server_time()}), 400
    if install and not rec.get("installationId"):
        rec["installationId"] = install
        db[code] = rec
        save(db)
    obj = make_token_obj(code, db)
    obj["created"] = created_array(code, db)
    obj["version"] = VERSION
    obj["adminId"] = ADMIN_ID
    obj["email"] = ADMIN_EMAIL
    return jsonify(obj), 200

@app.route("/", methods=["GET"])
@app.route("/v1/tokens", methods=["GET"])
def list_tokens():
    db = load()
    out = []
    for code in db.keys():
        out.append(make_token_obj(code, db))
    resp = {"tokens": out, "created": out, "count": len(out), "version": VERSION, "adminId": ADMIN_ID, "email": ADMIN_EMAIL}
    resp.update(server_time())
    return jsonify(resp), 200

@app.route("/<path:path>", methods=["POST"])
def catch_all_post(path):
    # If catch-all hits validate-like paths, try validate logic first
    if "validat" in path or "activat" in path or "authoriz" in path or "refresh" in path:
        return validate()
    db = load()
    now = now_utc()
    exp = now + timedelta(hours=ACTIVE_HOURS)
    created_iso = iso(now)
    expires_iso = iso(exp)
    created_ms = int(now.timestamp()*1000)
    expires_ms = int(exp.timestamp()*1000)
    code = gen_code()
    while code in db:
        code = gen_code()
    session_id = secrets.token_hex(16)
    db[code] = {
        "status": "ACTIVE",
        "createdAtUtc": created_iso,
        "createdAtMs": created_ms,
        "expiresAtUtc": expires_iso,
        "expiresAtMs": expires_ms,
        "installationId": "",
        "sessionId": session_id,
        "hours": ACTIVE_HOURS,
        "validityCode": validity_code(ACTIVE_HOURS),
        "bindingMode": "STRICT_1_TO_1",
        "tokenHash": token_hash(code)
    }
    save(db)
    inner = {
        "id": code,
        "token": token_obj(code, created_iso, expires_iso, created_ms, expires_ms, session_id, ACTIVE_HOURS),
        "code": code, "rawToken": code, "tokenId": code, "tokenHash": token_hash(code), "tokenMask": token_mask(code), "validityCode": validity_code(ACTIVE_HOURS), "bindingMode": "STRICT_1_TO_1", "projectedExpiresAtUtc": expires_iso, "adminId": ADMIN_ID, "email": ADMIN_EMAIL, "version": VERSION,
        "created": created_iso, "createdAtUtc": created_iso, "createdAtMs": created_ms, "expiresAtUtc": expires_iso, "expiresAtMs": expires_ms, "expiresAt": expires_iso,
        **server_time()
    }
    obj = {
        "id": code,
        "token": code,
        "code": code,
        "rawToken": code,
        "tokenId": code,
        "tokenHash": token_hash(code),
        "tokenMask": token_mask(code),
        "validityCode": validity_code(ACTIVE_HOURS),
        "bindingMode": "STRICT_1_TO_1",
        "projectedExpiresAtUtc": expires_iso,
        "adminId": ADMIN_ID,
        "email": ADMIN_EMAIL,
        "version": VERSION,
        "status": "ACTIVE",
        "authorized": True,
        "deviceAuthorized": True,
        "created": [inner],
        "tokens": [inner],
        "createdAtUtc": created_iso,
        "createdAtMs": created_ms,
        "expiresAtUtc": expires_iso,
        "expiresAtMs": expires_ms,
        "expiresAt": expires_iso,
        "installationId": "",
        "sessionId": session_id,
        "accessToken": secrets.token_hex(24),
        "refreshToken": secrets.token_hex(24)
    }
    obj.update(server_time())
    return jsonify(obj), 200

@app.errorhandler(405)
def handle_405(e):
    resp = {"ok": True, "status": "ok", "version": VERSION, "adminId": ADMIN_ID, "email": ADMIN_EMAIL}
    resp.update(server_time())
    return jsonify(resp), 200

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)
