"""
Deliberately-vulnerable Flask app, used ONLY to test the IDOR Hunter addon.
Not part of the shipped tool. Do not deploy.

Endpoints:
  GET /api/users/<id>      VULNERABLE: returns any user, no ownership check.
  GET /api/private/<id>    SAFE: only id 100 is "yours", others get 403.
  GET /health              baseline, no ids.
"""
from flask import Flask, jsonify, abort

app = Flask(__name__)

USERS = {
    str(i): {"id": i, "name": f"user{i}", "email": f"user{i}@test.local"}
    for i in range(100, 110)
}

# Pretend the authenticated user owns id 100.
MY_ID = "100"


@app.route("/api/users/<uid>")
def get_user(uid):
    # BUG: no check that uid belongs to the caller -> IDOR.
    if uid not in USERS:
        abort(404)
    return jsonify(USERS[uid])


@app.route("/api/private/<uid>")
def get_private(uid):
    # Correct: only the owner's own record is returned.
    if uid != MY_ID:
        abort(403)
    if uid not in USERS:
        abort(404)
    return jsonify(USERS[uid])


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)
