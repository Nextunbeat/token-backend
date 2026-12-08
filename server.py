import os, json, time, secrets, string
from datetime import datetime, timezone, timedelta
from flask import Flask, request, jsonify

app = Flask(__name__)
DATA_FILE = os.path.join(os.path.dirname(__file__), "tokens.json")
ADMIN_KEY = os.environ.get("ADMIN_KEY", "change-this-admin-key-123")
ACTIVE_HOURS = 12

def now_utc():
    return datetime.now(timezone.utc)

def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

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

def make_token_obj(code, db):
    rec = db.get(code, {})
    created_iso = rec.get("createdAtUtc", iso(now_utc()))
    expires_iso = rec.get("expiresAtUtc", iso(now_utc() + timedelta(hours=ACTIVE_HOURS)))
    created_ms = rec.get("createdAtMs", int(time.time()*1000))
    expires_ms = rec.get("expiresAtMs", int((now_utc() + timedelta(hours=ACTIVE_HOURS)).timestamp()*1000))
    return {
        "token": code,
        "code": code,
        "rawToken": code,
        "tokenId": code,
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

def created_array(code, db):
    obj = make_token_obj(code, db)
    return [obj]

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"ok": True, "status": "ok"}), 200

@app.route("/v1/auth/admin/login", methods=["POST"])
def login():
    data = request.get_json(force=True, silent=True) or {}
    key = data.get("adminKey") or data.get("key") or data.get("password") or ""
    if key != ADMIN_KEY:
        return jsonify({"error": "invalid admin key"}), 401
    now = now_utc()
    exp = now + timedelta(hours=ACTIVE_HOURS)
    created_iso = iso(now)
    expires_iso = iso(exp)
    created_ms = int(now.timestamp()*1000)
    expires_ms = int(exp.timestamp()*1000)
    return jsonify({
        "status": "ACTIVE",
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
        "expiresAt": expires_iso
    }), 200

@app.route("/v1/tokens", methods=["POST"])
@app.route("/v1/tokens/generate", methods=["POST"])
@app.route("/v1/tokens/create", methods=["POST"])
def create_token():
    db = load()
    data = request.get_json(force=True, silent=True) or {}
    count = int(data.get("count", data.get("quantity", 1)) or 1)
    count = max(1, min(count, 25))
    hours = int(data.get("hours", data.get("durationHours", ACTIVE_HOURS)) or ACTIVE_HOURS)
    created = []
    created_codes = []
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
        db[code] = {
            "status": "ACTIVE",
            "createdAtUtc": created_iso,
            "createdAtMs": created_ms,
            "expiresAtUtc": expires_iso,
            "expiresAtMs": expires_ms,
            "installationId": "",
            "sessionId": secrets.token_hex(16)
        }
        created_codes.append(code)
        created.append({
            "token": code,
            "code": code,
            "rawToken": code,
            "tokenId": code,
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
            "sessionId": db[code]["sessionId"],
            "accessToken": secrets.token_hex(24),
            "refreshToken": secrets.token_hex(24)
        })
    save(db)
    first = created[0] if created else {}
    return jsonify({
        "status": "ACTIVE",
        "authorized": True,
        "deviceAuthorized": True,
        "token": first.get("token", ""),
        "code": first.get("code", ""),
        "rawToken": first.get("rawToken", ""),
        "tokenId": first.get("tokenId", ""),
        "created": created,
        "tokens": created,
        "createdAtUtc": created_iso,
        "createdAtMs": created_ms,
        "expiresAtUtc": expires_iso,
        "expiresAtMs": expires_ms,
        "expiresAt": expires_iso,
        "accessToken": first.get("accessToken", ""),
        "refreshToken": first.get("refreshToken", ""),
        "sessionId": first.get("sessionId", ""),
        "count": len(created)
    }), 200

@app.route("/v1/tokens/<code>/revoke", methods=["POST"])
def revoke(code):
    db = load()
    if code in db:
        db[code]["status"] = "REVOKED"
        save(db)
        return jsonify({"status": "REVOKED", "token": code}), 200
    return jsonify({"error": "not found"}), 404

@app.route("/v1/tokens/validate", methods=["POST"])
@app.route("/v1/tokens/activate", methods=["POST"])
@app.route("/v1/tokens/refresh", methods=["POST"])
@app.route("/v1/sessions/authorize", methods=["POST"])
def validate():
    data = request.get_json(force=True, silent=True) or {}
    token = (data.get("token") or data.get("rawToken") or data.get("code") or "").strip()
    install = data.get("installationId") or data.get("deviceId") or ""
    db = load()
    rec = db.get(token)
    if not rec:
        return jsonify({"errorCode": "INVALID_TOKEN", "errorMessage": "Invalid token", "code": "INVALID_TOKEN", "authorized": False}), 400
    if rec.get("status") == "REVOKED":
        return jsonify({"errorCode": "REVOKED", "errorMessage": "Token revoked", "code": "REVOKED", "authorized": False}), 400
    exp_ms = rec.get("expiresAtMs", 0)
    if exp_ms and int(time.time()*1000) > exp_ms:
        return jsonify({"errorCode": "EXPIRED", "errorMessage": "Token expired", "code": "EXPIRED", "authorized": False}), 400
    if rec.get("installationId") and install and rec["installationId"] != install:
        return jsonify({"errorCode": "ALREADY_ACTIVATED", "errorMessage": "Token already activated on another device", "code": "ALREADY_ACTIVATED", "authorized": False}), 400
    if install and not rec.get("installationId"):
        rec["installationId"] = install
        db[token] = rec
        save(db)
    obj = make_token_obj(token, db)
    obj["created"] = created_array(token, db)
    return jsonify(obj), 200

@app.route("/", methods=["GET"])
@app.route("/v1/tokens", methods=["GET"])
def list_tokens():
    db = load()
    out = []
    for code in db.keys():
        out.append(make_token_obj(code, db))
    return jsonify({"tokens": out, "created": out, "count": len(out)}), 200

@app.route("/<path:path>", methods=["POST"])
def catch_all_post(path):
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
    db[code] = {
        "status": "ACTIVE",
        "createdAtUtc": created_iso,
        "createdAtMs": created_ms,
        "expiresAtUtc": expires_iso,
        "expiresAtMs": expires_ms,
        "installationId": "",
        "sessionId": secrets.token_hex(16)
    }
    save(db)
    obj = {
        "token": code,
        "code": code,
        "rawToken": code,
        "tokenId": code,
        "status": "ACTIVE",
        "authorized": True,
        "deviceAuthorized": True,
        "created": [{"token": code, "code": code, "rawToken": code, "tokenId": code, "created": created_iso, "createdAtUtc": created_iso, "createdAtMs": created_ms, "expiresAtUtc": expires_iso, "expiresAtMs": expires_ms, "expiresAt": expires_iso}],
        "tokens": [{"token": code, "code": code, "rawToken": code, "tokenId": code, "created": created_iso, "createdAtUtc": created_iso, "createdAtMs": created_ms, "expiresAtUtc": expires_iso, "expiresAtMs": expires_ms, "expiresAt": expires_iso}],
        "createdAtUtc": created_iso,
        "createdAtMs": created_ms,
        "expiresAtUtc": expires_iso,
        "expiresAtMs": expires_ms,
        "expiresAt": expires_iso,
        "installationId": "",
        "sessionId": db[code]["sessionId"],
        "accessToken": secrets.token_hex(24),
        "refreshToken": secrets.token_hex(24)
    }
    return jsonify(obj), 200

@app.errorhandler(405)
def handle_405(e):
    return jsonify({"ok": True, "status": "ok"}), 200

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)
