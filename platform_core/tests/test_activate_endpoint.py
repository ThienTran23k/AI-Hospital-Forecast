# -*- coding: utf-8 -*-
"""T5 — activation endpoint + guards + config tests (Proposal V3 đã duyệt).

Phủ: GET /activate (public, no-store), POST /api/auth/activate (happy/
invalid/expired/reused/origin/CSRF-exempt/rate-limit/policy retry), login
pending rejection, PATCH guards (pending→active 409, pending→disabled +
revoke token, disabled-từng-active re-enable OK, disabled-chưa-từng-active
409), recover-admin guard, APP_BASE_URL validation, audit sau rollback
không chứa token/password, admin filter pending.
"""
import json
import sys
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import sqlalchemy as sa
from flask import Flask

from platform_core import create_platform, db, invitations, security
from platform_core.models import AccountActivationToken, User

sys.stdout.reconfigure(encoding="utf-8")

ALLOWED_ORIGINS = ["http://localhost:5000", "http://127.0.0.1:5000"]
ADMIN_PASSWORD = "TestPassword!123"          # 16 ký tự
VALID_PASSWORD = "ActivatePassword!2026"     # 21 ký tự
WEAK_PASSWORD = "Ngan14"                     # 6 ký tự — password_too_short

_module_start = datetime.now(timezone.utc)
_created_users = []


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _mk_user(username=None, status="pending_activation", password=ADMIN_PASSWORD,
             roles=("system_admin",), activated=None):
    username = username or f"acttest_{uuid4().hex[:12]}"
    user = User(
        username=username,
        password_hash=security.hash_password(password),
        display_name="Activate Test",
        status=status,
        must_change_password=(status == "pending_activation"),
        activated_at=activated,
    )
    db.session.add(user)
    db.session.flush()
    for role_name in roles:
        role_id = db.session.execute(
            sa.text("SELECT id FROM roles WHERE name = :n"), {"n": role_name}
        ).scalar()
        from platform_core.models import UserRole
        db.session.add(UserRole(user_id=user.id, role_id=role_id, granted_by=None))
    db.session.commit()
    _created_users.append(user.id)
    return user


def _cleanup():
    # Xóa NGƯỢC thứ tự tạo: user được admin tạo sau (created_by/granted_by
    # trỏ tới admin) phải xóa trước admin — FK RESTRICT trên users.created_by
    # và user_roles.granted_by.
    for uid in reversed(_created_users):
        db.session.execute(sa.text(
            "DELETE FROM user_roles WHERE granted_by = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM account_activation_tokens WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM auth_sessions WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM audit_logs WHERE actor_user_id = :i "
            "OR (actor_user_id IS NULL AND object_id = :s)"),
            {"i": uid, "s": str(uid)})
        db.session.execute(sa.text(
            "DELETE FROM user_roles WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM users WHERE id = :i"), {"i": uid})
    db.session.execute(sa.text(
        "DELETE FROM audit_logs WHERE actor_user_id IS NULL "
        "AND action LIKE 'auth.activate%' AND created_at >= :t"),
        {"t": _module_start})
    db.session.commit()
    _created_users.clear()


def _make_app(name, enable_limiter=False):
    app = Flask(name)
    create_platform(app)
    app.config["RATELIMIT_ENABLED"] = enable_limiter
    app.config["WEB_ALLOWED_ORIGINS"] = ALLOWED_ORIGINS
    app.config["APP_BASE_URL"] = "http://127.0.0.1:5000"
    return app


@pytest.fixture(scope="module")
def act_app():
    app = _make_app("activate-test")
    yield app
    with app.app_context():
        _cleanup()


@pytest.fixture()
def client(act_app):
    return act_app.test_client()


def _login(cl, username, password):
    rv = cl.post("/api/auth/login",
                 headers={"Origin": "http://localhost:5000",
                          "Content-Type": "application/json"},
                 json={"username": username, "password": password})
    return rv


def _post_activate(cl, token, password, origin="http://127.0.0.1:5000"):
    headers = {"Content-Type": "application/json"}
    if origin:
        headers["Origin"] = origin
    return cl.post("/api/auth/activate", headers=headers,
                   json={"token": token, "new_password": password})


def _admin_headers(cl, username="admin"):
    rv = _login(cl, username, ADMIN_PASSWORD)
    assert rv.status_code == 200, rv.get_data(as_text=True)
    csrf = rv.get_json()["csrf_token"]
    return {"X-CSRF-Token": csrf, "Content-Type": "application/json"}


# ---------------------------------------------------------------------------
# GET /activate — trang public
# ---------------------------------------------------------------------------
def test_t5_activate_page_public_no_store(client):
    rv = client.get("/activate")
    assert rv.status_code == 200
    assert rv.headers.get("Cache-Control") == "no-store"
    html = rv.get_data(as_text=True)
    assert "activate-form" in html and "Tối thiểu 15 ký tự" in html
    # fragment flow giống reset: replaceState xóa token ngay khi load
    assert "replaceState" in html and "location.hash" in html


# ---------------------------------------------------------------------------
# POST /api/auth/activate
# ---------------------------------------------------------------------------
def test_t5_activate_endpoint_happy(client, act_app):
    with act_app.app_context():
        user = _mk_user()
        username = user.username
        uid = user.id
        row, raw = invitations.issue_activation(user)
        db.session.commit()
        assert invitations.build_activation_url(raw).startswith(
            "http://127.0.0.1:5000/activate#token=")
    rv = _post_activate(client, raw, VALID_PASSWORD)
    assert rv.status_code == 200, rv.get_data(as_text=True)
    assert rv.get_json() == {"success": True}
    with act_app.app_context():
        u = db.session.get(User, uid)
        assert u.status == "active" and u.activated_at is not None
        assert security.verify_password(u.password_hash, VALID_PASSWORD)
    # login bằng mật khẩu mới
    rv2 = _login(act_app.test_client(), username, VALID_PASSWORD)
    assert rv2.status_code == 200


def test_t5_activate_invalid_expired_reused(client, act_app):
    with act_app.app_context():
        user = _mk_user()
        # invalid — token chưa tồn tại
        rv = _post_activate(client, "totally-unknown-token", VALID_PASSWORD)
        assert rv.status_code == 400
        assert rv.get_json()["code"] == "invalid_or_expired_token"
        # expired
        _row_e, raw_e = invitations.issue_activation(user, ttl_hours=-1)
        db.session.commit()
        rv2 = _post_activate(client, raw_e, VALID_PASSWORD)
        assert rv2.status_code == 400
        assert rv2.get_json()["code"] == "invalid_or_expired_token"
        # reused
        _row_ok, raw_ok = invitations.issue_activation(user)
        db.session.commit()
    assert _post_activate(client, raw_ok, VALID_PASSWORD).status_code == 200
    assert _post_activate(client, raw_ok, VALID_PASSWORD).status_code == 400


def test_t5_activate_weak_password_retry_with_same_token(client, act_app):
    with act_app.app_context():
        user = _mk_user()
        uid = user.id
        _row, raw = invitations.issue_activation(user)
        db.session.commit()
    rv = _post_activate(client, raw, WEAK_PASSWORD)
    assert rv.status_code == 400
    body = rv.get_json()
    assert body["code"] == "password_too_short"
    # token chưa tiêu — dùng lại với mật khẩu hợp lệ
    rv2 = _post_activate(client, raw, VALID_PASSWORD)
    assert rv2.status_code == 200
    with act_app.app_context():
        u = db.session.get(User, uid)
        assert u.status == "active"


def test_t5_activate_origin_and_input_guards(client, act_app):
    # Origin ngoài allowlist
    with act_app.app_context():
        user = _mk_user()
        _row, raw = invitations.issue_activation(user)
        row_id = str(_row.id)
        db.session.commit()
    rv = _post_activate(client, raw, VALID_PASSWORD, origin="http://evil.example")
    assert rv.status_code == 403
    assert rv.get_json()["code"] == "origin_not_allowed"
    # thiếu Origin/Referer
    rv2 = _post_activate(client, raw, VALID_PASSWORD, origin=None)
    assert rv2.status_code == 403
    # non-JSON
    rv3 = client.post("/api/auth/activate", headers={"Origin": "http://127.0.0.1:5000"},
                      data="token=x")
    assert rv3.status_code == 400
    assert rv3.get_json()["code"] == "invalid_content_type"
    # thiếu field
    rv4 = client.post("/api/auth/activate",
                      headers={"Origin": "http://127.0.0.1:5000",
                               "Content-Type": "application/json"},
                      json={"token": raw})
    assert rv4.status_code == 400
    assert rv4.get_json()["code"] == "invalid_input"
    # token vẫn còn (chưa bị các request trên tiêu)
    with act_app.app_context():
        row_now = db.session.get(AccountActivationToken, row_id)
        assert row_now.revoked_at is None and row_now.used_at is None


def test_t5_activate_rate_limit():
    """10/hour/IP — request thứ 11 nhận 429 (app riêng bật limiter)."""
    app = _make_app("activate-ratelimit", enable_limiter=True)
    cl = app.test_client()
    last = None
    for _ in range(11):
        last = _post_activate(cl, "unknown-token-for-ratelimit", VALID_PASSWORD)
    assert last.status_code == 429


def test_t5_already_active_via_endpoint(client, act_app):
    with act_app.app_context():
        user = _mk_user()
        uid = user.id
        old_hash = user.password_hash
        _row, raw = invitations.issue_activation(user)
        db.session.commit()
        user.status = "active"           # mô phỏng đã active nơi khác
        user.activated_at = datetime.now(timezone.utc)
        db.session.commit()
    rv = _post_activate(client, raw, VALID_PASSWORD)
    assert rv.status_code == 200
    body = rv.get_json()
    assert body.get("success") is True and body.get("already_active") is True
    with act_app.app_context():
        u = db.session.get(User, uid)
        assert u.password_hash == old_hash


# ---------------------------------------------------------------------------
# Login pending rejection + middleware
# ---------------------------------------------------------------------------
def test_t5_pending_login_rejected(client, act_app):
    with act_app.app_context():
        user = _mk_user()  # pending, password = ADMIN_PASSWORD (16 ký tự)
        username = user.username
        uid = user.id
        token = security.generate_token()
        now = datetime.now(timezone.utc)
        from platform_core.models import AuthSession
        db.session.add(AuthSession(
            user_id=uid, token_hash=security.hash_token(token), kind="web_cookie",
            expires_at=now + timedelta(hours=12),
            absolute_expires_at=now + timedelta(hours=24)))
        db.session.commit()
    # login bị từ chối — response giống thông tin sai
    rv = _login(client, username, ADMIN_PASSWORD)
    assert rv.status_code == 401
    assert rv.get_json()["code"] == "invalid_credentials"
    # middleware chặn cookie của user pending
    other = act_app.test_client()
    other.set_cookie("hf_session", token)
    assert other.get("/api/auth/me").status_code == 401
    # audit reason riêng
    with act_app.app_context():
        details = db.session.execute(
            sa.select(sa.text("detail")).select_from(sa.text("audit_logs")).where(
                sa.text("action = 'auth.login.failure' AND actor_user_id = :u")),
            {"u": uid}).scalars().all()
        assert any(d and d.get("reason") == "pending_activation" for d in details)


# ---------------------------------------------------------------------------
# PATCH guards (admin_routes.update_user)
# ---------------------------------------------------------------------------
def test_t5_patch_pending_to_active_blocked(client, act_app):
    with act_app.app_context():
        admin = _mk_user(username=None, status="active",
                         activated=datetime.now(timezone.utc))
        admin_username = admin.username
        target = _mk_user()  # pending
        target_id = target.id
    client.get("/")  # no-op warm
    rv = _login(client, admin_username, ADMIN_PASSWORD)
    headers = {"X-CSRF-Token": rv.get_json()["csrf_token"],
               "Content-Type": "application/json"}
    rv2 = client.patch(f"/api/admin/users/{target_id}", headers=headers,
                       json={"status": "active"})
    assert rv2.status_code == 409
    assert rv2.get_json()["code"] == "activation_required"
    with act_app.app_context():
        assert db.session.get(User, target_id).status == "pending_activation"
        # audit denial
        details = db.session.execute(
            sa.select(sa.text("detail")).select_from(sa.text("audit_logs")).where(
                sa.text("action = 'user.update' AND result = 'denied'")),
            {}).scalars().all()
        assert details


def test_t5_patch_pending_to_disabled_revokes_token(client, act_app):
    with act_app.app_context():
        admin = _mk_user(status="active", activated=datetime.now(timezone.utc))
        admin_username = admin.username
        target = _mk_user()
        target_id = target.id
        _row, raw = invitations.issue_activation(target)
        row_id = str(_row.id)
        db.session.commit()
    rv = _login(client, admin_username, ADMIN_PASSWORD)
    headers = {"X-CSRF-Token": rv.get_json()["csrf_token"],
               "Content-Type": "application/json"}
    rv2 = client.patch(f"/api/admin/users/{target_id}", headers=headers,
                       json={"status": "disabled"})
    assert rv2.status_code == 200
    with act_app.app_context():
        assert db.session.get(User, target_id).status == "disabled"
        row_now = db.session.get(AccountActivationToken, row_id)
        assert row_now.revoked_at is not None
        assert row_now.revoked_reason == "admin_revoked"
    # token đã revoke → activate generic
    rv3 = _post_activate(client, raw, VALID_PASSWORD)
    assert rv3.status_code == 400


def test_t5_patch_disabled_formerly_active_reenable_ok(client, act_app):
    with act_app.app_context():
        admin = _mk_user(status="active", activated=datetime.now(timezone.utc))
        admin_username = admin.username
        target = _mk_user(status="disabled",
                          activated=datetime.now(timezone.utc) - timedelta(days=1))
        target_id = target.id
    rv = _login(client, admin_username, ADMIN_PASSWORD)
    headers = {"X-CSRF-Token": rv.get_json()["csrf_token"],
               "Content-Type": "application/json"}
    rv2 = client.patch(f"/api/admin/users/{target_id}", headers=headers,
                       json={"status": "active"})
    assert rv2.status_code == 200, rv2.get_data(as_text=True)
    with act_app.app_context():
        assert db.session.get(User, target_id).status == "active"


def test_t5_patch_disabled_never_active_blocked(client, act_app):
    with act_app.app_context():
        admin = _mk_user(status="active", activated=datetime.now(timezone.utc))
        admin_username = admin.username
        # disabled CHƯA từng active (activated_at NULL)
        target = _mk_user(status="disabled", activated=None)
        target_id = target.id
    rv = _login(client, admin_username, ADMIN_PASSWORD)
    headers = {"X-CSRF-Token": rv.get_json()["csrf_token"],
               "Content-Type": "application/json"}
    rv2 = client.patch(f"/api/admin/users/{target_id}", headers=headers,
                       json={"status": "active"})
    assert rv2.status_code == 409
    assert rv2.get_json()["code"] == "activation_required"
    with act_app.app_context():
        assert db.session.get(User, target_id).status == "disabled"


def test_t5_admin_filter_pending(client, act_app):
    with act_app.app_context():
        admin = _mk_user(status="active", activated=datetime.now(timezone.utc))
        admin_username = admin.username
        target = _mk_user()
        target_username = target.username
    rv = _login(client, admin_username, ADMIN_PASSWORD)
    headers = {"X-CSRF-Token": rv.get_json()["csrf_token"]}
    rv2 = client.get("/api/admin/users?status=pending_activation", headers=headers)
    assert rv2.status_code == 200
    usernames = [u["username"] for u in rv2.get_json()["users"]]
    assert target_username in usernames


def test_t6_create_user_pending_with_invitation(client, act_app):
    """T6 thay thế hành vi T5-interim: create_user → pending_activation,
    activated_at NULL, invitation URL trả đúng một lần trong response."""
    with act_app.app_context():
        admin = _mk_user(status="active", activated=datetime.now(timezone.utc))
        admin_username = admin.username
    rv = _login(client, admin_username, ADMIN_PASSWORD)
    headers = {"X-CSRF-Token": rv.get_json()["csrf_token"],
               "Content-Type": "application/json"}
    uname = f"newpending_{uuid4().hex[:8]}"
    rv2 = client.post("/api/admin/users", headers=headers,
                      json={"username": uname, "roles": ["viewer"]})
    assert rv2.status_code == 201, rv2.get_data(as_text=True)
    body = rv2.get_json()
    uid = body["user"]["id"]
    _created_users.append(uid)
    assert body["user"]["status"] == "pending_activation"
    assert body["user"]["activated_at"] is None
    assert "#token=" in body["invitation"]["activate_url"]
    with act_app.app_context():
        u = db.session.get(User, uid)
        assert u.status == "pending_activation"
        assert u.activated_at is None, "T6: tạo user không kích hoạt sẵn"
        token = db.session.execute(
            sa.text("SELECT COUNT(*) FROM account_activation_tokens "
                    "WHERE user_id = :i"), {"i": uid}).scalar_one()
        assert token == 1


# ---------------------------------------------------------------------------
# recover-admin guard (CLI)
# ---------------------------------------------------------------------------
def test_t5_recover_admin_refuses_never_activated(act_app):
    with act_app.app_context():
        user = _mk_user()  # pending — activated_at NULL
        username = user.username
        uid = user.id
    runner = act_app.test_cli_runner()
    result = runner.invoke(args=["recover-admin", "--username", username])
    assert result.exit_code != 0
    assert "chưa từng được kích hoạt" in result.output
    with act_app.app_context():
        u = db.session.get(User, uid)
        assert u.status == "pending_activation"


# ---------------------------------------------------------------------------
# APP_BASE_URL validation (create_platform fail-loud)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("bad_url", [
    "http://evil.example",                    # origin ngoài allowlist
    "http://127.0.0.1:5000/admin",            # có path
    "http://user:pass@127.0.0.1:5000",        # có userinfo
    "http://127.0.0.1:5000/?x=1",             # có query
    "http://127.0.0.1:5000/#frag",            # có fragment
    "ftp://127.0.0.1:5000",                   # scheme sai
    "http://127.0.0.1:notaport",              # port sai định dạng
])
def test_t5_app_base_url_mismatch_rejected(bad_url, monkeypatch):
    monkeypatch.setenv("APP_BASE_URL", bad_url)
    app = Flask(f"t5-url-{uuid4().hex[:6]}")
    with pytest.raises(RuntimeError):
        create_platform(app)


def test_t5_app_base_url_unset_boot_ok_build_fails(monkeypatch):
    monkeypatch.delenv("APP_BASE_URL", raising=False)
    app = Flask(f"t5-nourl-{uuid4().hex[:6]}")
    create_platform(app)
    app.config["WEB_ALLOWED_ORIGINS"] = ALLOWED_ORIGINS
    assert app.config["APP_BASE_URL"] is None
    with app.app_context():
        with pytest.raises(RuntimeError):
            invitations.build_activation_url("whatever")


def test_t5_app_base_url_valid_accepted(monkeypatch):
    monkeypatch.setenv("APP_BASE_URL", "http://127.0.0.1:5000/")
    app = Flask(f"t5-okurl-{uuid4().hex[:6]}")
    create_platform(app)
    assert app.config["APP_BASE_URL"] == "http://127.0.0.1:5000"


# ---------------------------------------------------------------------------
# Audit sau rollback — không chứa token/password
# ---------------------------------------------------------------------------
def test_t5_endpoint_audit_survives_rollback_no_secrets(client, act_app):
    with act_app.app_context():
        user = _mk_user()
        uid = user.id
        _row, raw = invitations.issue_activation(user)
        db.session.commit()
    # weak qua endpoint → 400 (rollback trong service)
    assert _post_activate(client, raw, WEAK_PASSWORD).status_code == 400
    assert _post_activate(client, raw, "hospitalforecasting").status_code == 400
    with act_app.app_context():
        details = db.session.execute(
            sa.select(sa.text("detail")).select_from(sa.text("audit_logs")).where(
                sa.text("action = 'auth.activate' AND result = 'failure' "
                        "AND actor_user_id = :u")),
            {"u": uid}).scalars().all()
        reasons = [d.get("reason") for d in details if d]
        assert "password_too_short" in reasons and "password_blocked" in reasons
        blob = json.dumps(details, ensure_ascii=False, default=str)
        assert raw not in blob
        for pw in (WEAK_PASSWORD, "hospitalforecasting", VALID_PASSWORD):
            assert pw not in blob
