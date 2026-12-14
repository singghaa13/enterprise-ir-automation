"""API tests: run from the backend folder with `python -m pytest tests`."""
import os
import sys
import tempfile

import pytest

_db_dir = tempfile.mkdtemp()
os.environ["DATABASE_URL"] = f"sqlite:///{os.path.join(_db_dir, 'test.db')}"
os.environ["SECRET_KEY"] = "test-secret-key-for-unit-tests-only-0123456789"
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
import models  # noqa: E402
from database import SessionLocal  # noqa: E402
from routers import scans as scans_router  # noqa: E402

client = TestClient(main.app)
started = []


@pytest.fixture(autouse=True)
def no_powershell(monkeypatch):
    """Record scans instead of running PowerShell."""
    started.clear()
    monkeypatch.setattr(scans_router, "run_ir_workflow", lambda *a, **k: started.append(a))
    monkeypatch.setattr(scans_router, "check_deep_scan", lambda: {"Ready": True, "Problems": []})


def _token(email="admin@example.com", password="correct-horse-battery"):
    r = client.post("/token", data={"username": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_first_account_then_registration_closes():
    assert client.get("/setup-status").json() == {"needs_first_user": True}
    r = client.post("/register", json={"email": "admin@example.com", "password": "correct-horse-battery"})
    assert r.status_code == 200, r.text
    assert client.get("/setup-status").json() == {"needs_first_user": False}

    # A stranger can no longer sign up...
    r = client.post("/register", json={"email": "evil@example.com", "password": "whatever-123"})
    assert r.status_code == 403
    # ...but a signed-in user can add a colleague.
    r = client.post("/register", json={"email": "analyst@example.com", "password": "another-pass-1"}, headers=_token())
    assert r.status_code == 200, r.text


def test_wrong_password_is_rejected():
    assert client.post("/token", data={"username": "admin@example.com", "password": "nope"}).status_code == 401


@pytest.mark.parametrize("method,path", [
    ("get", "/endpoints/"), ("post", "/endpoints/"), ("delete", "/endpoints/1"),
    ("get", "/scans/"), ("post", "/scans/"), ("post", "/scans/global"),
    ("get", "/scans/1"), ("get", "/scans/1/findings"), ("get", "/scans/1/log"),
    ("get", "/scans/deep/readiness"),
])
def test_routes_need_sign_in(method, path):
    assert getattr(client, method)(path).status_code == 401
    bad = {"Authorization": "Bearer not-a-real-token"}
    assert getattr(client, method)(path, headers=bad).status_code == 401


@pytest.mark.parametrize("hostname", ["WS-001.corp.local", "localhost", "10.0.0.5", "fe80::1"])
def test_valid_hostnames_accepted(hostname):
    r = client.post("/endpoints/", json={"hostname": hostname}, headers=_token())
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("hostname", ["evil\nDC01", "# comment", "-oops", "a b", "", "host;calc"])
def test_bad_hostnames_rejected(hostname):
    r = client.post("/endpoints/", json={"hostname": hostname}, headers=_token())
    assert r.status_code == 422, r.text


def test_bad_ip_rejected():
    r = client.post("/endpoints/", json={"hostname": "WS-9", "ip_address": "999.1.1.1"}, headers=_token())
    assert r.status_code == 422


def test_password_is_never_returned():
    h = _token()
    r = client.post("/endpoints/", json={"hostname": "WS-PW", "username": "CORP\\ir", "password": "s3cret"}, headers=h)
    assert r.status_code == 200 and "password" not in r.json()
    assert all("password" not in e for e in client.get("/endpoints/", headers=h).json())


def test_global_scan_skips_hosts_already_scanning():
    h = _token()
    first = client.post("/scans/global", headers=h).json()
    assert len(first) > 0 and len(started) == len(first)
    started.clear()
    # Every host still shows a running scan, so nothing new starts.
    assert client.post("/scans/global", headers=h).json() == []
    assert started == []


def test_scan_list_is_newest_first():
    ids = [s["id"] for s in client.get("/scans/", headers=_token()).json()]
    assert ids == sorted(ids, reverse=True)


def test_log_with_bad_bytes_is_still_readable():
    h = _token()
    scan_id = client.get("/scans/", headers=h).json()[0]["id"]
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    path = os.path.join(root, f"scan_{scan_id}_output.log")
    with open(path, "wb") as f:
        f.write(b"ok \xff\xfe done")
    try:
        r = client.get(f"/scans/{scan_id}/log", headers=h)
        assert r.status_code == 200 and "done" in r.text
    finally:
        os.remove(path)


def test_cors_only_allows_dashboard():
    ok = client.options("/endpoints/", headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "GET"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:3000"
    bad = client.options("/endpoints/", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"})
    assert bad.headers.get("access-control-allow-origin") is None


def test_stale_running_scans_are_failed_on_startup():
    import importlib
    with SessionLocal() as db:
        ep = db.query(models.Endpoint).first()
        db.add(models.Scan(endpoint_id=ep.id, status="running", deep=True))
        db.commit()
    importlib.reload(main)
    with SessionLocal() as db:
        assert db.query(models.Scan).filter(models.Scan.status == "running").count() == 0
