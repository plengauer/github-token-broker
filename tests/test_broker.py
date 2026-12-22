import os
os.environ.setdefault("GITHUB_APP_ID", "1")
os.environ.setdefault("GITHUB_APP_PRIVATE_KEY", "x")
os.environ.setdefault("ALLOWED_GITHUB_OWNER", "plengauer")

import time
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


@pytest.fixture
def github(monkeypatch):
    """Fakes the OIDC key and the GitHub API, returns the token requests sent to GitHub."""
    sent = []
    granted = {"contents": "write", "issues": "read", "secrets": "write", "administration": "write"}

    def post(url, **kwargs):
        sent.append(kwargs["json"])
        return MagicMock(status_code=201, json=lambda: {"token": "t", "expires_at": "x"})

    monkeypatch.setattr(main, "PRIVATE_KEY", PEM)
    monkeypatch.setattr(main, "ALLOWED_OWNER", "plengauer")
    monkeypatch.setattr(main, "BROKER_AUDIENCE", None)
    monkeypatch.setattr(main.jwks_client, "get_signing_key_from_jwt", lambda t: MagicMock(key=KEY.public_key()))
    monkeypatch.setattr(main.requests, "get", lambda url, **kwargs: MagicMock(
        status_code=200, json=lambda: {"id": 7, "permissions": granted}))
    monkeypatch.setattr(main.requests, "post", post)
    return sent


def call(owner="plengauer", aud=URL, headers=None, **kwargs):
    claims = {
        "iss": main.GITHUB_ISSUER, "aud": aud, "exp": int(time.time()) + 300,
        "repository": f"{owner}/repo", "repository_id": "42", "repository_owner": owner,
    }
    headers = {"Authorization": "Bearer " + jwt.encode(claims, KEY, algorithm="RS256"), **(headers or {})}
    return app.test_client().post("/token", base_url=URL, headers=headers, **kwargs)


def test_default_permissions_are_capped(github):
    assert call().status_code == 200
    assert github == [{
        "repository_ids": [42],
        "permissions": {"administration": "read", "contents": "write", "issues": "read"},
    }]


def test_narrowed_permissions(github):
    assert call(json={"permissions": {"contents": "read"}}).status_code == 200
    assert github[0]["permissions"] == {"contents": "read"}


@pytest.mark.parametrize("permissions", [
    {}, {"secrets": "write"}, {"issues": "write"}, {"administration": "write"}, {"contents": ["write"]}, "write",
])
def test_permissions_cannot_be_widened(github, permissions):
    assert call(json={"permissions": permissions}).status_code == 403
    assert github == []


@pytest.mark.parametrize("data", ["nope", "[]", "{}", '{"permission": {}}'])
def test_invalid_body(github, data):
    assert call(data=data).status_code == 400
    assert github == []


def test_foreign_owner(github):
    assert call(owner="stranger").status_code == 403
    assert github == []


def test_forwarded_host_does_not_change_audience(github):
    r = call(aud="https://other.example.com", headers={"X-Forwarded-Host": "other.example.com"})
    assert r.status_code == 401
    assert github == []


def test_health():
    assert app.test_client().get("/healthz").status_code == 200


def test_missing_bearer():
    assert app.test_client().post("/token").status_code == 401


def test_invalid_bearer():
    r = app.test_client().post("/token", headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401
