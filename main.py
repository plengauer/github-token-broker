import os
import re
import time
from urllib.parse import quote

import jwt
import requests
import yaml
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
# Upper bound for every token, on top of what the App was granted and what the calling job declares.
MAX_PERMISSIONS = {
    "actions": "write",
    "checks": "write",
    "contents": "write",
    "copilot_requests": "write",  # autoversion calls Copilot with the broker token
    "issues": "write",
    "metadata": "read",
    "pull_requests": "write",
    "statuses": "write",
    "vulnerability_alerts": "read",
    "workflows": "write",
}
LEVELS = ("read", "write", "admin")
WORKFLOW_PATH = re.compile(r"([\w.-]+/[\w.-]+)/(\.github/workflows/[^/@]+)@(.+)")

def _audience():
    return (BROKER_AUDIENCE or request.host_url).rstrip("/")

def _intersect(a, b):
    return {name: min(a[name], b[name], key=LEVELS.index) for name in a.keys() & b.keys()}

def _declared(block):
    """A workflow's `permissions:` value in the App's permission names."""
    if block in ("read-all", "write-all"):
        return {name: block.split("-")[0] for name in MAX_PERMISSIONS}
    if not isinstance(block, dict):
        return {}
    return {name.replace("-", "_"): level for name, level in block.items() if level in ("read", "write")}

def _name_pattern(key, job):
    """Matches the display names GitHub can give a job: expressions match anything, matrix jobs get a suffix."""
    parts = re.split(r"\$\{\{.*?\}\}", str(job.get("name", key)), flags=re.DOTALL)
    suffix = r"(?: \(.*?\))?" if "matrix" in (job.get("strategy") or {}) else ""
    return ".*?".join(re.escape(part) for part in parts) + suffix

def _job_permissions(load, location, job_name, inherited, depth=0):
    """What the job displayed as job_name declares, following reusable workflows ("caller / called").

    Returns None if no job matches. If several match, only what all of them declare is returned,
    so an ambiguous name can never add permissions.
    """
    workflow = load(*location)
    candidates = []
    for key, job in workflow["jobs"].items():
        block = job.get("permissions", workflow.get("permissions"))
        permissions = inherited if block is None else _declared(block)
        # A called workflow can never exceed its caller.
        if block is not None and depth:
            permissions = _intersect(permissions, inherited)
        pattern = _name_pattern(key, job)
        if "uses" not in job:
            if re.fullmatch(pattern, job_name, re.DOTALL):
                candidates.append(permissions)
            continue
        for separator in re.finditer(" / ", job_name):
            if depth < 10 and re.fullmatch(pattern, job_name[:separator.start()], re.DOTALL):
                called = _called_workflow(job["uses"], location)
                found = _job_permissions(load, called, job_name[separator.end():], permissions, depth + 1)
                if found is not None:
                    candidates.append(found)
    if not candidates:
        return None
    result = candidates[0]
    for candidate in candidates[1:]:
        result = _intersect(result, candidate)
    return result

def _called_workflow(uses, caller):
    """(repository, path, ref) of a `uses:` reference to a reusable workflow."""
    if uses.startswith("./"):
        return caller[0], uses[2:], caller[2]
    return WORKFLOW_PATH.fullmatch(uses).groups()

def _workflow_permissions(claims, token):
    """Permissions the calling job declares, read from the workflow files of this very run."""
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    job_url = f"{GITHUB_API}/repos/{claims['repository']}/actions/jobs/{int(claims['check_run_id'])}"
    response = requests.get(job_url, headers=headers, timeout=10)
    response.raise_for_status()
    job = response.json()
    if str(job["run_id"]) != claims["run_id"]:
        raise ValueError("Job does not belong to the calling run")

    repository, path, _ = WORKFLOW_PATH.fullmatch(claims["workflow_ref"]).groups()
    top = (repository, path, claims["workflow_sha"])
    called = claims.get("job_workflow_ref")

    def load(repository, path, ref):
        # Pin the job's own reusable workflow to the commit that is running, not wherever its ref points now.
        if called and called.startswith(f"{repository}/{path}@") and (repository, path, ref) != top:
            ref = claims["job_workflow_sha"]
        response = requests.get(
            f"{GITHUB_API}/repos/{repository}/contents/{quote(path)}",
            headers={**headers, "Accept": "application/vnd.github.raw+json"},
            params={"ref": ref},
            timeout=10,
        )
        response.raise_for_status()
        return yaml.safe_load(response.text)

    # Without any `permissions:` block GitHub's read-only default applies.
    permissions = _job_permissions(load, top, job["name"], {"contents": "read"})
    if permissions is None:
        raise ValueError(f"No job in the workflow matches {job['name']!r}")
    permissions["metadata"] = "read"
    # `permissions:` cannot express `workflows`, so it comes with write access to contents.
    if permissions.get("contents") == "write":
        permissions["workflows"] = "write"
    return permissions

def _permissions(granted, declared, requested):
    """Permissions for the token: MAX_PERMISSIONS, limited to what was granted and declared, optionally narrowed."""
    allowed = _intersect(_intersect(MAX_PERMISSIONS, granted), declared)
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
            options={"require": [
                "exp", "repository", "repository_id", "run_id", "check_run_id", "workflow_ref", "workflow_sha",
            ]},
        )
    except Exception:
        app.logger.warning("Rejected OIDC token", exc_info=True)
        return jsonify({"error": "Invalid OIDC token"}), 401

    # 2. Extract the single caller repository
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

    def create_token(permissions):
        return requests.post(
            f"{GITHUB_API}/app/installations/{installation_id}/access_tokens",
            headers=gh_headers,
            json={"repository_ids": [int(claims["repository_id"])], "permissions": permissions},
            timeout=10,
        )

    # 5. Read what the calling job declares, with a read-only token that never leaves the broker
    lookup_resp = create_token({"actions": "read", "contents": "read"})
    if lookup_resp.status_code != 201:
        return jsonify({"error": "App needs read access to actions and contents"}), 403
    try:
        declared = _workflow_permissions(claims, lookup_resp.json()["token"])
    except Exception:
        app.logger.warning("Could not determine job permissions", exc_info=True)
        return jsonify({"error": "Could not determine the permissions of the calling job"}), 403

    permissions = _permissions(installation["permissions"], declared, requested)
    # GitHub reads an empty permission set as "everything", so never send one.
    if not permissions:
        return jsonify({"error": "Permissions not allowed"}), 403

    # 6. Mint a 1-hour installation token scoped ONLY to this single repo
    token_resp = create_token(permissions)
    if token_resp.status_code != 201:
        return jsonify({"error": "Failed to mint installation token"}), 502

    data = token_resp.json()
    return jsonify({"token": data["token"], "expires_at": data["expires_at"]})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
