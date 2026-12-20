# -*- coding: utf-8 -*-
"""B11 — CSRF guard tập trung cho mọi request cookie-mutating (§6, D-09).

Phạm vi:
- Guard `before_request` đăng ký trong `create_platform` NGAY SAU identity
  middleware; chỉ miễn `mobile_bearer`, `web_cookie` bắt buộc token, kind lạ
  fail-closed.
- Public login/reset miễn guard; chưa đăng nhập vẫn do `@require_login` trả
  401/302 đúng hợp đồng.
- Một request bị từ chối chỉ ghi MỘT audit `auth.csrf.denied`, không chứa token.
- 13 view nghiệp vụ đã bọc `@require_login`; invariant chạy thật (B11).

Mọi test chạy trên `hospital_forecast_test` (conftest đổi DATABASE_URL trước
khi import app). Không dùng DB chính, không sửa file nghiệp vụ.
"""
import os
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest
import sqlalchemy as sa
from flask import Flask, g, jsonify, request

from platform_core import auth_routes, create_platform, db, rbac, security
from platform_core.models import AuthSession, User, UserRole

import app as app_module

sys.stdout.reconfigure(encoding="utf-8")

ALLOWED_ORIGINS = ["http://localhost:5000", "http://127.0.0.1:5000"]
PASSWORD = "TestPassword!123"
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
FIXTURES = os.path.join(BASE_DIR, "platform_core", "tests", "fixtures")

_created_users = []


# ---------------------------------------------------------------------------
# Helpers — user/session/reset token trên DB test
# ---------------------------------------------------------------------------
def _mk_user(roles=("system_admin",), status="active"):
    username = f"csrftest_{uuid4().hex[:12]}"
    user = User(
        username=username,
        password_hash=security.hash_password(PASSWORD),
        display_name="CSRF Test",
        status=status,
    )
    db.session.add(user)
    db.session.flush()
    for role_name in roles:
        role_id = db.session.execute(
            sa.text("SELECT id FROM roles WHERE name = :n"), {"n": role_name}
        ).scalar()
        db.session.add(UserRole(user_id=user.id, role_id=role_id, granted_by=None))
    db.session.commit()
    _created_users.append(user.id)
    return user


def _mk_session(user):
    token = security.generate_token()
    now = datetime.now(timezone.utc)
    sess = AuthSession(
        user_id=user.id, token_hash=security.hash_token(token), kind="web_cookie",
        expires_at=now + timedelta(hours=12),
        absolute_expires_at=now + timedelta(hours=24),
    )
    db.session.add(sess)
    db.session.commit()
    return sess


def _mk_reset_token(user_id):
    token = security.generate_token()
    now = datetime.now(timezone.utc)
    db.session.execute(sa.text(
        "INSERT INTO password_reset_tokens "
        "(id, user_id, token_hash, expires_at, issued_by, created_at) "
        "VALUES (gen_random_uuid(), :u, :h, :e, 'admin', :c)"),
        {"u": user_id, "h": security.hash_token(token),
         "e": now + timedelta(minutes=30), "c": now})
    db.session.commit()
    return token


def _cleanup():
    for uid in _created_users:
        db.session.execute(sa.text(
            "DELETE FROM audit_logs WHERE actor_user_id = :i "
            "OR (actor_user_id IS NULL AND object_id = :s)"),
            {"i": uid, "s": str(uid)})
        db.session.execute(sa.text(
            "DELETE FROM password_reset_tokens WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM auth_sessions WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM user_roles WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM users WHERE id = :i"), {"i": uid})
    db.session.commit()
    _created_users.clear()


def _make_app(name):
    app = Flask(name)
    create_platform(app)
    app.config["RATELIMIT_ENABLED"] = False
    app.config["WEB_ALLOWED_ORIGINS"] = list(ALLOWED_ORIGINS)

    @app.route("/api/_csrf/probe", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    @rbac.require_login
    def csrf_probe():
        return jsonify({"success": True, "method": request.method})

    return app


@pytest.fixture(scope="module")
def csrf_app():
    app = _make_app("csrf-guard-test")
    yield app
    with app.app_context():
        _cleanup()


@pytest.fixture()
def client(csrf_app):
    return csrf_app.test_client()


def _login(client, username, origin=ALLOWED_ORIGINS[0], headers=None):
    hdrs = {"Origin": origin, "Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    return client.post("/api/auth/login", headers=hdrs,
                       json={"username": username, "password": PASSWORD})


@pytest.fixture()
def logged_in(csrf_app, client):
    with csrf_app.app_context():
        user = _mk_user()
    rv = _login(client, user.username)
    assert rv.status_code == 200, rv.get_data(as_text=True)
    with csrf_app.app_context():
        session_id = db.session.execute(
            sa.text("SELECT id FROM auth_sessions WHERE user_id = :i "
                    "ORDER BY created_at DESC LIMIT 1"), {"i": user.id}).scalar()
    return {
        "client": client,
        "user_id": user.id,
        "username": user.username,
        "csrf": rv.get_json()["csrf_token"],
        "session_id": session_id,
    }


@pytest.fixture()
def real_client():
    app_module.app.config["RATELIMIT_ENABLED"] = False
    app_module.app.config["WEB_ALLOWED_ORIGINS"] = list(ALLOWED_ORIGINS)
    return app_module.app.test_client()


@pytest.fixture()
def real_logged_in(real_client):
    with app_module.app.app_context():
        user = _mk_user()
    rv = _login(real_client, user.username)
    assert rv.status_code == 200, rv.get_data(as_text=True)
    return {
        "client": real_client,
        "user_id": user.id,
        "csrf": rv.get_json()["csrf_token"],
    }


def _csrf_audit_count(user_id):
    return db.session.execute(sa.text(
        "SELECT COUNT(*) FROM audit_logs "
        "WHERE actor_user_id = :i AND action = 'auth.csrf.denied'"),
        {"i": user_id}).scalar()


# ---------------------------------------------------------------------------
# Guard: POST/PUT/PATCH/DELETE thiếu/sai/đúng token
# ---------------------------------------------------------------------------
def test_csrf_post_missing_token(logged_in):
    c = logged_in["client"]
    rv = c.post("/api/_csrf/probe", headers={"Origin": ALLOWED_ORIGINS[0]})
    assert rv.status_code == 403
    assert rv.get_json()["code"] == "csrf_invalid"


def test_csrf_post_wrong_token(logged_in):
    c = logged_in["client"]
    rv = c.post("/api/_csrf/probe", headers={"X-CSRF-Token": "f" * 64})
    assert rv.status_code == 403
    assert rv.get_json()["code"] == "csrf_invalid"


def test_csrf_post_valid_token(logged_in):
    c = logged_in["client"]
    rv = c.post("/api/_csrf/probe", headers={"X-CSRF-Token": logged_in["csrf"]})
    assert rv.status_code == 200
    assert rv.get_json() == {"success": True, "method": "POST"}


def test_csrf_get_unaffected(logged_in):
    c = logged_in["client"]
    rv = c.get("/api/_csrf/probe")
    assert rv.status_code == 200
    assert rv.get_json()["method"] == "GET"


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_csrf_method_matrix(logged_in, method):
    c = logged_in["client"]
    denied = c.open("/api/_csrf/probe", method=method)
    assert denied.status_code == 403, method
    assert denied.get_json()["code"] == "csrf_invalid"
    allowed = c.open("/api/_csrf/probe", method=method,
                     headers={"X-CSRF-Token": logged_in["csrf"]})
    assert allowed.status_code == 200, method
    assert allowed.get_json()["method"] == method


# ---------------------------------------------------------------------------
# Public exemptions + 401/302 semantics
# ---------------------------------------------------------------------------
def test_public_login_exempt_with_existing_cookie(csrf_app, client):
    with csrf_app.app_context():
        user = _mk_user()
    assert _login(client, user.username).status_code == 200
    # Cookie cũ vẫn còn; login lần 2 KHÔNG gửi CSRF → phải chạy bình thường.
    rv = _login(client, user.username)
    assert rv.status_code == 200
    assert rv.get_json()["csrf_token"]


def test_public_reset_exempt(csrf_app, client):
    with csrf_app.app_context():
        user = _mk_user()
        token = _mk_reset_token(user.id)
    rv = client.post(
        "/api/auth/reset-password",
        headers={"Origin": ALLOWED_ORIGINS[0], "Content-Type": "application/json"},
        json={"token": token, "new_password": "NewPassword!456"},
    )
    assert rv.status_code == 200, rv.get_data(as_text=True)
    assert rv.get_json() == {"success": True}


def test_unauthenticated_semantics(real_client):
    c = real_client
    rv = c.post("/api/forecast-runs", json={
        "start_date": "2026-07-01", "end_date": "2026-07-31",
        "period_mode": "calendar_month",
    })
    assert rv.status_code == 401
    assert rv.get_json()["code"] == "unauthenticated"
    page = c.get("/")
    assert page.status_code == 302
    assert page.headers["Location"].endswith("/login")
    assert c.get("/api/health").status_code == 200


def test_bearer_exempt_and_unknown_kind_fail_closed(csrf_app, logged_in):
    with csrf_app.app_context():
        user = db.session.get(User, logged_in["user_id"])
        session = db.session.get(AuthSession, logged_in["session_id"])

        with csrf_app.test_request_context("/api/_csrf/probe", method="POST"):
            g.identity = rbac.Identity(
                user=user,
                auth_session=SimpleNamespace(id=session.id, kind="mobile_bearer"),
                permissions=[],
            )
            assert auth_routes.csrf_guard() is None

        with csrf_app.test_request_context("/api/_csrf/probe", method="POST"):
            g.identity = rbac.Identity(
                user=user,
                auth_session=SimpleNamespace(id=session.id, kind="bearer_unknown"),
                permissions=[],
            )
            rv = auth_routes.csrf_guard()
            assert rv is not None
            assert rv[1] == 403
            assert rv[0].get_json()["code"] == "csrf_invalid"


# ---------------------------------------------------------------------------
# Audit: đúng một event, không chứa token
# ---------------------------------------------------------------------------
def test_csrf_denied_audits_exactly_once_without_token(csrf_app, logged_in):
    c = logged_in["client"]
    supplied = "SECRET-TOKEN-MUST-NOT-BE-LOGGED-" + "a" * 20
    with csrf_app.app_context():
        before = _csrf_audit_count(logged_in["user_id"])
    rv = c.post("/api/_csrf/probe", headers={"X-CSRF-Token": supplied})
    assert rv.status_code == 403
    with csrf_app.app_context():
        after = _csrf_audit_count(logged_in["user_id"])
        assert after == before + 1, "mỗi request bị từ chối chỉ ghi MỘT audit"
        detail_text, actor_type, result, object_type = db.session.execute(sa.text(
            "SELECT detail::text, actor_type, result, object_type FROM audit_logs "
            "WHERE actor_user_id = :i AND action = 'auth.csrf.denied' "
            "ORDER BY created_at DESC LIMIT 1"), {"i": logged_in["user_id"]}).first()
        assert actor_type == "user"
        assert result == "denied"
        assert object_type == "http_request"
        assert "csrf_invalid" in detail_text
        assert supplied not in detail_text


def test_auth_route_denied_one_audit(csrf_app, logged_in):
    """Logout có cả guard + @_require_csrf: guard chặn trước → vẫn 1 audit."""
    c = logged_in["client"]
    with csrf_app.app_context():
        before = _csrf_audit_count(logged_in["user_id"])
    rv = c.post("/api/auth/logout")
    assert rv.status_code == 403
    assert rv.get_json()["code"] == "csrf_invalid"
    with csrf_app.app_context():
        assert _csrf_audit_count(logged_in["user_id"]) == before + 1


# ---------------------------------------------------------------------------
# Business routes: guard trước logic + stale-token retry contract (B9)
# ---------------------------------------------------------------------------
def test_business_post_denied_without_side_effect(real_logged_in):
    c = real_logged_in["client"]
    runs_dir = os.path.join(BASE_DIR, "model", "forecast_runs")
    before = sorted(os.listdir(runs_dir)) if os.path.isdir(runs_dir) else []
    rv = c.post("/api/forecast-runs", json={
        "start_date": "2026-07-01", "end_date": "2026-07-31",
        "period_mode": "calendar_month",
    })
    assert rv.status_code == 403
    assert rv.get_json()["code"] == "csrf_invalid"
    after = sorted(os.listdir(runs_dir)) if os.path.isdir(runs_dir) else []
    assert before == after, "request bị CSRF chặn không được tạo side effect"


def test_business_post_valid_token_reaches_view(real_logged_in):
    c = real_logged_in["client"]
    with open(os.path.join(FIXTURES, "empty.csv"), "rb") as fh:
        rv = c.post(
            "/api/validate-upload",
            headers={"X-CSRF-Token": real_logged_in["csrf"]},
            data={"file": (fh, "empty.csv")},
            content_type="multipart/form-data",
        )
    assert rv.status_code != 403, rv.get_data(as_text=True)
    assert rv.get_json().get("code") != "csrf_invalid"


def test_stale_token_retry_after_relogin(csrf_app, client):
    with csrf_app.app_context():
        user = _mk_user()
    first = _login(client, user.username)
    assert first.status_code == 200
    stale = first.get_json()["csrf_token"]
    second = _login(client, user.username)  # cookie mới + session mới
    assert second.status_code == 200
    assert second.get_json()["csrf_token"] != stale

    denied = client.post("/api/_csrf/probe", headers={"X-CSRF-Token": stale})
    assert denied.status_code == 403
    assert denied.get_json()["code"] == "csrf_invalid"

    me = client.get("/api/auth/me")
    assert me.status_code == 200
    fresh = me.get_json()["csrf_token"]
    retried = client.post("/api/_csrf/probe", headers={"X-CSRF-Token": fresh})
    assert retried.status_code == 200


# ---------------------------------------------------------------------------
# T-11-1 — invariant chạy thật với 13 decorator
# ---------------------------------------------------------------------------
def test_t11_1_release_invariant():
    from platform_core import rbac as rbac_module
    from platform_core.tests.test_release_invariant import (
        ALLOWLIST, REQUIRE_LOGIN_WIRED,
    )

    assert REQUIRE_LOGIN_WIRED is True
    expected = {
        "index", "get_forecast", "list_forecast_runs", "create_forecast_run",
        "export_forecast_run_csv", "list_models", "retrain_model",
        "activate_model", "delete_model", "get_import_logs",
        "get_import_log_detail", "validate_actual_upload", "get_analytics_data",
    }
    assert expected <= rbac_module.PROTECTED_ENDPOINTS

    failures = []
    for rule in app_module.app.url_map.iter_rules():
        if rule.endpoint in ALLOWLIST:
            continue
        if rule.endpoint in rbac_module.PROTECTED_ENDPOINTS:
            continue
        failures.append(f"{rule} ({rule.endpoint})")
    assert not failures, "route public ngoài allowlist: " + ", ".join(failures)
    assert "health_check" not in rbac_module.PROTECTED_ENDPOINTS
