import os
import time

import jwt
import requests
from flask import Flask, jsonify, request
from jwt import PyJWKClient
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)
# Cloud Run terminates TLS; trust X-Forwarded-Proto so request.host_url reflects the public https URL.
# X-Forwarded-Host stays untrusted: callers could set it to choose the expected token audience.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=0)

GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
GITHUB_API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
jwks_client = PyJWKClient(f"{GITHUB_ISSUER}/.well-known/jwks")

APP_ID = os.environ["GITHUB_APP_ID"]  # Numeric App ID or Client ID
PRIVATE_KEY = os.environ["GITHUB_APP_PRIVATE_KEY"]  # Mounted from Secret Manager
# Optional explicit audience; defaults to the Cloud Run URL the request arrived on.
BROKER_AUDIENCE = os.environ.get("BROKER_AUDIENCE")
ALLOWED_OWNER = os.environ["ALLOWED_GITHUB_OWNER"]

# Upper bound for every token, whatever the App itself has been granted.
MAX_PERMISSIONS = {
    "actions": "write",
    "administration": "read",
    "checks": "write",
    "contents": "write",
    "issues": "write",
    "metadata": "read",
    "pull_requests": "write",
    "statuses": "write",
    "vulnerability_alerts": "read",
    "workflows": "write",
}
LEVELS = ("read", "write", "admin")

def _audience():
    return (BROKER_AUDIENCE or request.host_url).rstrip("/")

def _permissions(granted, requested):
    """Permissions for the token: installation grant capped by MAX_PERMISSIONS, optionally narrowed by the caller."""
    allowed = {
        name: min(level, granted[name], key=LEVELS.index)
        for name, level in MAX_PERMISSIONS.items()
        if name in granted
    }
    if requested is None:
        return allowed
    if not isinstance(requested, dict):
        return None
    for name, level in requested.items():
        if name not in allowed or level not in LEVELS or LEVELS.index(level) > LEVELS.index(allowed[name]):
            return None
    return requested

@app.get("/healthz")
def healthz():
    return jsonify({"status": "ok"})

@app.post("/token")
def mint_token():
    # 1. Extract and verify GitHub's OIDC JWT
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "Missing Bearer token"}), 401
    oidc_token = auth_header.split(" ", 1)[1]

    try:
        signing_key = jwks_client.get_signing_key_from_jwt(oidc_token)
        claims = jwt.decode(
            oidc_token,
            signing_key.key,
            algorithms=["RS256"],
            issuer=GITHUB_ISSUER,
            audience=_audience(),
            options={"require": ["exp", "repository", "repository_id", "repository_owner"]},
        )
    except Exception:
        app.logger.warning("Rejected OIDC token", exc_info=True)
        return jsonify({"error": "Invalid OIDC token"}), 401

    # 2. Enforce owner and extract the single caller repository
    if claims["repository_owner"].lower() != ALLOWED_OWNER.lower():
        return jsonify({"error": "Repository owner not allowed"}), 403
    full_repo = claims["repository"]  # e.g. "plengauer/thoth"

    # Older versions of the action send no body and get the default permissions.
    requested = None
    if request.get_data():
        body = request.get_json(force=True, silent=True)
        if not isinstance(body, dict) or body.get("permissions") is None:
            return jsonify({"error": "Invalid request body"}), 400
        requested = body["permissions"]

    # 3. Sign a short-lived JWT as the GitHub App
    now = int(time.time())
    app_jwt = jwt.encode(
        {"iat": now - 60, "exp": now + 540, "iss": APP_ID},
        PRIVATE_KEY,
        algorithm="RS256",
    )
    gh_headers = {
        "Authorization": f"Bearer {app_jwt}",
        "Accept": "application/vnd.github+json",
    }

    # 4. Look up the Installation ID for this specific repo
    inst_resp = requests.get(
        f"{GITHUB_API}/repos/{full_repo}/installation",
        headers=gh_headers,
        timeout=10,
    )
    if inst_resp.status_code != 200:
        return jsonify({"error": "App not installed on this repo"}), 403
    installation = inst_resp.json()
    installation_id = installation["id"]
    permissions = _permissions(installation["permissions"], requested)
    # GitHub reads an empty permission set as "everything", so never send one.
    if not permissions:
        return jsonify({"error": "Permissions not allowed"}), 403

    # 5. Mint a 1-hour installation token scoped ONLY to this single repo
    token_resp = requests.post(
        f"{GITHUB_API}/app/installations/{installation_id}/access_tokens",
        headers=gh_headers,
        json={"repository_ids": [int(claims["repository_id"])], "permissions": permissions},
        timeout=10,
    )
    if token_resp.status_code != 201:
        return jsonify({"error": "Failed to mint installation token"}), 502

    data = token_resp.json()
    return jsonify({"token": data["token"], "expires_at": data["expires_at"]})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
