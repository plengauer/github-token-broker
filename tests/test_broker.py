import os
os.environ.setdefault("GITHUB_APP_ID", "1")
os.environ.setdefault("GITHUB_APP_PRIVATE_KEY", "x")

import time
from types import SimpleNamespace
from unittest.mock import MagicMock

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import main
from main import app

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
).decode()
URL = "https://broker.a.run.app"


WORKFLOW = """
on: push
permissions:
  contents: read
jobs:
  build:
    permissions: {id-token: write, contents: write, issues: read, secrets: write, administration: write}
  lint: {}
  copilot:
    permissions: {copilot-requests: write}
  matrix:
    strategy: {matrix: {os: [a, b]}}
    permissions: {issues: write}
  named:
    name: Deploy ${{ matrix.env }}
    permissions: {contents: write, issues: write}
  twin:
    name: Deploy prod
    permissions: {contents: read}
  call:
    permissions: {contents: write, pull-requests: read}
    uses: ./.github/workflows/called.yml
"""
CALLED = """
on: workflow_call
jobs:
  inherit: {}
  greedy:
    permissions: write-all
"""


@pytest.fixture
def github(monkeypatch):
    """Fakes the OIDC key and the GitHub API. Lets tests set the job name and see the token requests."""
    fake = SimpleNamespace(job="build", sent=[])
    granted = {
        "actions": "write", "contents": "write", "issues": "write", "pull_requests": "write",
        "workflows": "write", "copilot_requests": "write", "secrets": "write", "administration": "write", "metadata": "read",
    }

    def get(url, **kwargs):
        if url.endswith("/installation"):
            body = {"id": 7, "permissions": granted}
        elif "/actions/jobs/" in url:
            body = {"run_id": 5, "name": fake.job}
        else:
            assert kwargs["params"] == {"ref": "abc"}
            return MagicMock(text=CALLED if url.endswith("called.yml") else WORKFLOW)
        return MagicMock(status_code=200, json=lambda: body)

    def post(url, **kwargs):
        fake.sent.append(kwargs["json"])
        return MagicMock(status_code=201, json=lambda: {"token": "t", "expires_at": "x"})

    monkeypatch.setattr(main, "PRIVATE_KEY", PEM)
    monkeypatch.setattr(main, "BROKER_AUDIENCE", None)
    monkeypatch.setattr(main.jwks_client, "get_signing_key_from_jwt", lambda t: MagicMock(key=KEY.public_key()))
    monkeypatch.setattr(main.requests, "get", get)
    monkeypatch.setattr(main.requests, "post", post)
    return fake


def call(aud=URL, headers=None, run_id="5", **kwargs):
    claims = {
        "iss": main.GITHUB_ISSUER, "aud": aud, "exp": int(time.time()) + 300,
        "repository": "someone/repo", "repository_id": "42", "run_id": run_id, "check_run_id": "9",
        "workflow_ref": "someone/repo/.github/workflows/ci.yml@refs/heads/main", "workflow_sha": "abc",
    }
    headers = {"Authorization": "Bearer " + jwt.encode(claims, KEY, algorithm="RS256"), **(headers or {})}
    return app.test_client().post("/token", base_url=URL, headers=headers, **kwargs)


@pytest.mark.parametrize("job, expected", [
    ("build", {"contents": "write", "issues": "read", "workflows": "write"}),
    ("lint", {"contents": "read"}),
    ("copilot", {"copilot_requests": "write"}),
    ("matrix (a)", {"issues": "write"}),
    ("Deploy test", {"contents": "write", "issues": "write", "workflows": "write"}),
    ("Deploy prod", {"contents": "read"}),
    ("call / inherit", {"contents": "write", "pull_requests": "read", "workflows": "write"}),
    ("call / greedy", {"contents": "write", "pull_requests": "read", "workflows": "write"}),
])
def test_token_follows_the_job(github, job, expected):
    github.job = job
    assert call().status_code == 200
    lookup, token = github.sent
    assert lookup["permissions"] == {"actions": "read", "contents": "read"}
    assert token == {"repository_ids": [42], "permissions": {**expected, "metadata": "read"}}


@pytest.mark.parametrize("job, run_id", [("unknown", "5"), ("call / unknown", "5"), ("build", "6")])
def test_unknown_job(github, job, run_id):
    github.job = job
    assert call(run_id=run_id).status_code == 403
    assert len(github.sent) == 1  # only the lookup token


def test_narrowed_permissions(github):
    assert call(json={"permissions": {"contents": "read"}}).status_code == 200
    assert github.sent[-1]["permissions"] == {"contents": "read"}


@pytest.mark.parametrize("permissions", [
    {}, {"secrets": "write"}, {"issues": "write"}, {"administration": "write"}, {"contents": ["write"]}, "write",
])
def test_permissions_cannot_be_widened(github, permissions):
    assert call(json={"permissions": permissions}).status_code == 403
    assert len(github.sent) == 1


@pytest.mark.parametrize("data", ["nope", "[]", "{}", '{"permission": {}}'])
def test_invalid_body(github, data):
    assert call(data=data).status_code == 400
    assert github.sent == []


def test_forwarded_host_does_not_change_audience(github):
    r = call(aud="https://other.example.com", headers={"X-Forwarded-Host": "other.example.com"})
    assert r.status_code == 401
    assert github.sent == []


def test_health():
    assert app.test_client().get("/healthz").status_code == 200


def test_missing_bearer():
    assert app.test_client().post("/token").status_code == 401


def test_invalid_bearer():
    r = app.test_client().post("/token", headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401
