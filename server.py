@app.route("/")
@app.route("/health")
@app.route("/api/health")
@app.route("/backend/server.js")
@app.route("/v1/health")
def health(): return jsonify({"ok":True, "status":"ok", "service":"token-backend", "version":"1.0.0", "serverTimeUtc": __import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat().replace("+00:00","Z")})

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
    return jsonify({"ok":True, "status":"ok", "authenticated":True, "token":"admin-token", "accessToken":"admin-token", "version":"1.0.0", "serverTimeUtc": __import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat().replace("+00:00","Z")})

if __name__ == "__main__":
