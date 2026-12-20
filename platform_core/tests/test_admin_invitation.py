# -*- coding: utf-8 -*-
"""T6 — Admin Invitation UI backend tests (create/resend/revoke/re-invite +
reset-token guard + permission + rollback + audit + XSS).

Chạy trên `hospital_forecast_test` qua conftest. RBAC/SoD/last-admin
regression: T-C6-2 (SoD), T-C6-5 (last-admin), permission matrix giữ nguyên
trong suite — file này chỉ thêm case mới của T6.
"""
import json
import sys
import uuid
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import sqlalchemy as sa
from flask import Flask

import platform_core.audit as audit_module
from platform_core import create_platform, db, invitations, security
from platform_core.models import (
    AccountActivationToken,
    AuditLog,
    AuthSession,
    User,
)

sys.stdout.reconfigure(encoding="utf-8")

ADMIN_PASSWORD = "TestPassword!123"          # 16 ký tự
VALID_PASSWORD = "ActivatePassword!2026"     # 21 ký tự
HOSTILE_DISPLAY = "<img src=x onerror=alert(1)> Nv"

_module_start = datetime.now(timezone.utc)
_created_users = []


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _mk_user(username=None, status="active", password=ADMIN_PASSWORD,
             roles=("system_admin",), activated=None, display_name="Admin Test"):
    username = username or f"t6test_{uuid4().hex[:12]}"
    user = User(
        username=username,
        password_hash=security.hash_password(password),
        display_name=display_name,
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
    # rollback trước (test 500 có thể để session ở trạng thái failed)
    db.session.rollback()
    # xóa NGƯỢC thứ tự tạo: user tạo sau (created_by/granted_by trỏ admin) trước
    for uid in reversed(_created_users):
        db.session.execute(sa.text(
            "DELETE FROM user_roles WHERE granted_by = :i OR user_id = :i"),
            {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM account_activation_tokens WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM password_reset_tokens WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM auth_sessions WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM audit_logs WHERE actor_user_id = :i "
            "OR (actor_user_id IS NULL AND object_id = :s)"), {"i": uid, "s": str(uid)})
        db.session.execute(sa.text(
            "DELETE FROM users WHERE id = :i"), {"i": uid})
    db.session.execute(sa.text(
        "DELETE FROM audit_logs WHERE actor_user_id IS NULL "
        "AND created_at >= :t AND action IN ('auth.activate','auth.login.failure')"),
        {"t": _module_start})
    db.session.commit()
    _created_users.clear()


def _make_app(name):
    app = Flask(name)
    create_platform(app)
    app.config["RATELIMIT_ENABLED"] = False
    app.config["WEB_ALLOWED_ORIGINS"] = ["http://localhost:5000",
                                         "http://127.0.0.1:5000"]
    app.config["APP_BASE_URL"] = "http://127.0.0.1:5000"
    return app


@pytest.fixture(scope="module")
def t6_app():
    app = _make_app("t6-test")
    yield app
    with app.app_context():
        _cleanup()


@pytest.fixture()
def client(t6_app):
    return t6_app.test_client()


def _login(cl, username, password):
    return cl.post("/api/auth/login",
                   headers={"Origin": "http://localhost:5000",
                            "Content-Type": "application/json"},
                   json={"username": username, "password": password})


@pytest.fixture()
def admin_client(client, t6_app):
    """Admin (system_admin) đã đăng nhập — mọi mutate đi qua _mutate."""
    with t6_app.app_context():
        admin = _mk_user(status="active", activated=datetime.now(timezone.utc))
        admin_username = admin.username
    rv = _login(client, admin_username, ADMIN_PASSWORD)
    assert rv.status_code == 200
    csrf = rv.get_json()["csrf_token"]

    def mutate(method, path, json_body=None):
        return getattr(client, method)(path, json=json_body,
                                       headers={"X-CSRF-Token": csrf})
    client._t6_mutate = mutate  # type: ignore[attr-defined]
    return client


def _mutate(client, method, path, json_body=None):
    return client._t6_mutate(method, path, json_body)


def _create_user(client, username=None, roles=("viewer",), display_name=None):
    username = username or f"t6new_{uuid4().hex[:8]}"
    payload = {"username": username, "roles": list(roles)}
    if display_name:
        payload["display_name"] = display_name
    rv = _mutate(client, "post", "/api/admin/users", payload)
    assert rv.status_code == 201, rv.get_data(as_text=True)
    body = rv.get_json()
    _created_users.append(body["user"]["id"])
    raw_token = body["invitation"]["activate_url"].split("#token=", 1)[1]
    return body, raw_token


def _details(action, result=None):
    q = sa.text("SELECT detail, actor_user_id, result FROM audit_logs "
                "WHERE action = :a")
    params = {"a": action}
    if result:
        q = sa.text("SELECT detail, actor_user_id, result FROM audit_logs "
                    "WHERE action = :a AND result = :r")
        params["r"] = result
    return db.session.execute(q, params).all()


# ---------------------------------------------------------------------------
# A — create pending account: user + role + token + audit trong 1 transaction
# ---------------------------------------------------------------------------
def test_t6_create_pending_full_transaction(admin_client, t6_app):
    with t6_app.app_context():
        before_tokens = db.session.execute(
            sa.text("SELECT COUNT(*) FROM account_activation_tokens")).scalar_one()
    uname = f"t6create_{uuid4().hex[:8]}"
    body, raw = _create_user(admin_client, username=uname)
    user = body["user"]
    assert user["status"] == "pending_activation"
    assert user["activated_at"] is None
    invitation = body["invitation"]
    assert invitation["activate_url"].startswith(
        "http://127.0.0.1:5000/activate#token=")
    assert raw and len(raw) >= 80
    assert invitation["delivery_attempts"] == 1
    assert invitation["delivery_result"] == "manual"
    # TTL ~24h
    expires = datetime.fromisoformat(invitation["expires_at"])
    assert timedelta(hours=23, minutes=59) < expires - datetime.now(timezone.utc) \
        <= timedelta(hours=24)

    with t6_app.app_context():
        uid = user["id"]
        u = db.session.get(User, uid)
        assert u.status == "pending_activation" and u.activated_at is None
        assert u.must_change_password is True
        # đúng 1 token mới (before+1)
        after_tokens = db.session.execute(
            sa.text("SELECT COUNT(*) FROM account_activation_tokens")).scalar_one()
        assert after_tokens == before_tokens + 1
        # audits: user.create + user.invite.issued — không chứa raw token
        create_rows = db.session.execute(
            sa.select(AuditLog).where(AuditLog.action == "user.create",
                                      AuditLog.object_id == str(uid))
        ).scalars().all()
        assert create_rows
        issued = db.session.execute(
            sa.text("SELECT detail FROM audit_logs WHERE action = 'user.invite.issued' "
                    "AND detail->>'username' = :n"), {"n": uname}).scalars().all()
        assert issued, "audit user.invite.issued phải tồn tại"
        create_blob = " ".join(json.dumps(l.detail, ensure_ascii=False, default=str)
                               for l in create_rows)
        issued_blob = json.dumps(issued, ensure_ascii=False, default=str)
        for blob in (create_blob, issued_blob):
            assert raw not in blob
            assert VALID_PASSWORD not in blob


def test_t6_create_rollback_on_failure_midway(admin_client, t6_app, monkeypatch):
    """Audit 'user.invite.issued' fail GIỮA transaction → rollback toàn bộ:
    không user, không role, không token, không audit user.create."""
    with t6_app.app_context():
        before_users = db.session.execute(
            sa.text("SELECT COUNT(*) FROM users")).scalar_one()
        before_tokens = db.session.execute(
            sa.text("SELECT COUNT(*) FROM account_activation_tokens")).scalar_one()

    orig = audit_module.write_audit

    def boom(actor, action=None, *args, **kwargs):
        if action == "user.invite.issued":
            raise RuntimeError("simulated audit failure giữa transaction")
        return orig(actor, action, *args, **kwargs)

    monkeypatch.setattr(audit_module, "write_audit", boom)
    rolled_back_username = f"t6rollback_{uuid4().hex[:8]}"
    rv = _mutate(admin_client, "post", "/api/admin/users",
                 {"username": rolled_back_username, "roles": ["viewer"]})
    assert rv.status_code == 500
    monkeypatch.undo()

    with t6_app.app_context():
        db.session.rollback()
        after_users = db.session.execute(
            sa.text("SELECT COUNT(*) FROM users")).scalar_one()
        after_tokens = db.session.execute(
            sa.text("SELECT COUNT(*) FROM account_activation_tokens")).scalar_one()
        assert after_users == before_users, "rollback toàn bộ user"
        assert after_tokens == before_tokens, "rollback toàn bộ token"
        # không audit user.create còn sót cho username của lần rollback này
        leftover = db.session.execute(
            sa.text("SELECT COUNT(*) FROM audit_logs WHERE action = 'user.create' "
                    "AND detail->>'username' = :n"),
            {"n": rolled_back_username}).scalar_one()
        assert leftover == 0


# ---------------------------------------------------------------------------
# C — resend invitation
# ---------------------------------------------------------------------------
def test_t6_resend_flow(admin_client, t6_app):
    body1, raw1 = _create_user(admin_client)
    uid = body1["user"]["id"]
    rv = _mutate(admin_client, "post",
                 f"/api/admin/users/{uid}/resend-invitation")
    assert rv.status_code == 200, rv.get_data(as_text=True)
    invitation = rv.get_json()["invitation"]
    raw2 = invitation["activate_url"].split("#token=", 1)[1]
    assert raw2 != raw1
    assert invitation["delivery_attempts"] == 2
    with t6_app.app_context():
        tokens = db.session.execute(
            sa.select(AccountActivationToken).where(
                AccountActivationToken.user_id == uid)
            .order_by(AccountActivationToken.created_at)).scalars().all()
        assert len(tokens) == 2
        assert tokens[0].revoked_reason == "replaced" and tokens[0].revoked_at is not None
        assert tokens[1].revoked_at is None and tokens[1].used_at is None
        issued = [d for (d, a, r) in _details("user.invite.issued")]
        assert len(issued) >= 2


def test_t6_resend_refuses_non_pending(admin_client, t6_app):
    with t6_app.app_context():
        active = _mk_user(status="active", activated=datetime.now(timezone.utc))
        active_id = active.id
    rv = _mutate(admin_client, "post",
                 f"/api/admin/users/{active_id}/resend-invitation")
    assert rv.status_code == 409
    assert rv.get_json()["code"] == "resend_not_applicable"
    with t6_app.app_context():
        denials = [d for (d, a, r) in _details("user.invite.resent", result="denied")]
        assert denials


# ---------------------------------------------------------------------------
# D — revoke invitation
# ---------------------------------------------------------------------------
def test_t6_revoke_flow(admin_client, t6_app):
    body, raw = _create_user(admin_client)
    uid = body["user"]["id"]
    rv = _mutate(admin_client, "post", f"/api/admin/users/{uid}/revoke-invitation")
    assert rv.status_code == 200
    assert rv.get_json() == {"revoked": 1}
    with t6_app.app_context():
        tokens = db.session.execute(
            sa.select(AccountActivationToken).where(
                AccountActivationToken.user_id == uid)).scalars().all()
        assert len(tokens) == 1
        assert tokens[0].revoked_reason == "admin_revoked"
        assert tokens[0].used_at is None
        # user VẪN pending (chỉ Admin disable mới đổi)
        assert db.session.get(User, uid).status == "pending_activation"
        audits = db.session.execute(
            sa.select(AuditLog).where(AuditLog.action == "user.invite.revoked")
        ).scalars().all()
        assert audits
        assert all(raw not in json.dumps(a.detail, default=str) for a in audits)
    # revoke lần nữa → no-op 0
    rv2 = _mutate(admin_client, "post", f"/api/admin/users/{uid}/revoke-invitation")
    assert rv2.status_code == 200
    assert rv2.get_json() == {"revoked": 0}
    # token đã revoke → activate generic
    rv3 = admin_client.post("/api/auth/activate",
                            headers={"Origin": "http://127.0.0.1:5000",
                                     "Content-Type": "application/json"},
                            json={"token": raw, "new_password": VALID_PASSWORD})
    assert rv3.status_code == 400
    assert rv3.get_json()["code"] == "invalid_or_expired_token"


def test_t6_revoke_no_live_token_noop(admin_client, t6_app):
    with t6_app.app_context():
        user = _mk_user(status="active", activated=datetime.now(timezone.utc))
        uid = user.id
    rv = _mutate(admin_client, "post", f"/api/admin/users/{uid}/revoke-invitation")
    assert rv.status_code == 200
    assert rv.get_json() == {"revoked": 0}


# ---------------------------------------------------------------------------
# E — re-invite disabled chưa từng active
# ---------------------------------------------------------------------------
def test_t6_reinvite_disabled_never_active_full(admin_client, t6_app):
    body, raw1 = _create_user(admin_client)
    uid = body["user"]["id"]
    username = body["user"]["username"]
    # Admin disable — token bị revoke admin_revoked (T5 path)
    rv_dis = _mutate(admin_client, "patch", f"/api/admin/users/{uid}",
                     {"status": "disabled"})
    assert rv_dis.status_code == 200
    # Re-invite
    rv = _mutate(admin_client, "post", f"/api/admin/users/{uid}/reinvite")
    assert rv.status_code == 200, rv.get_data(as_text=True)
    payload = rv.get_json()
    assert payload["user"]["status"] == "pending_activation"
    assert payload["user"]["activated_at"] is None
    raw2 = payload["invitation"]["activate_url"].split("#token=", 1)[1]
    assert raw2 != raw1
    with t6_app.app_context():
        tokens = db.session.execute(
            sa.select(AccountActivationToken).where(
                AccountActivationToken.user_id == uid)
            .order_by(AccountActivationToken.created_at)).scalars().all()
        assert len(tokens) == 2
        assert tokens[0].revoked_reason == "admin_revoked"   # do disable
        assert tokens[1].revoked_at is None                   # token mới sống
        reinvited = db.session.execute(
            sa.select(AuditLog).where(AuditLog.action == "user.invite.reinvited")
        ).scalars().all()
        assert reinvited
        assert reinvited[-1].detail["previous_status"] == "disabled"
        assert reinvited[-1].actor_user_id is not None
    # URL mới hoạt động end-to-end: activate → active
    rv_act = admin_client.post("/api/auth/activate",
                               headers={"Origin": "http://127.0.0.1:5000",
                                        "Content-Type": "application/json"},
                               json={"token": raw2, "new_password": VALID_PASSWORD})
    assert rv_act.status_code == 200
    with t6_app.app_context():
        u = db.session.get(User, uid)
        assert u.status == "active" and u.activated_at is not None
        assert security.verify_password(u.password_hash, VALID_PASSWORD)


def test_t6_reinvite_refuses_formerly_active(admin_client, t6_app):
    with t6_app.app_context():
        user = _mk_user(status="active", activated=datetime.now(timezone.utc))
        uid = user.id
    rv_dis = _mutate(admin_client, "patch", f"/api/admin/users/{uid}",
                     {"status": "disabled"})
    assert rv_dis.status_code == 200
    rv = _mutate(admin_client, "post", f"/api/admin/users/{uid}/reinvite")
    assert rv.status_code == 409
    assert rv.get_json()["code"] == "reinvite_not_applicable"
    # quy trình cũ cho user từng active: PATCH active → 200
    rv2 = _mutate(admin_client, "patch", f"/api/admin/users/{uid}",
                  {"status": "active"})
    assert rv2.status_code == 200


def test_t6_reinvite_refuses_active_and_pending(admin_client, t6_app):
    with t6_app.app_context():
        active = _mk_user(status="active", activated=datetime.now(timezone.utc))
        active_id = active.id
    body, _raw = _create_user(admin_client)
    pending_id = body["user"]["id"]
    for uid in (active_id, pending_id):
        rv = _mutate(admin_client, "post", f"/api/admin/users/{uid}/reinvite")
        assert rv.status_code == 409
        assert rv.get_json()["code"] == "reinvite_not_applicable"


# ---------------------------------------------------------------------------
# F — reset-token guard cho pending / disabled-chưa-active
# ---------------------------------------------------------------------------
def test_t6_reset_token_refuses_never_activated(admin_client, t6_app):
    body, _raw = _create_user(admin_client)
    pending_id = body["user"]["id"]
    rv = _mutate(admin_client, "post", f"/api/admin/users/{pending_id}/reset-token")
    assert rv.status_code == 409
    assert rv.get_json()["code"] == "user_not_activated_no_reset"
    with t6_app.app_context():
        user = _mk_user(status="disabled", activated=None)  # chưa từng active
        disabled_id = user.id
    rv2 = _mutate(admin_client, "post", f"/api/admin/users/{disabled_id}/reset-token")
    assert rv2.status_code == 409
    assert rv2.get_json()["code"] == "user_not_activated_no_reset"
    # active vẫn phát bình thường (luồng reset giữ nguyên)
    with t6_app.app_context():
        active = _mk_user(status="active", activated=datetime.now(timezone.utc))
        active_id = active.id
    rv3 = _mutate(admin_client, "post", f"/api/admin/users/{active_id}/reset-token")
    assert rv3.status_code == 200
    assert "#token=" in rv3.get_json()["reset_url"]


def test_t6_cli_reset_token_refuses_pending(t6_app):
    with t6_app.app_context():
        user = _mk_user()  # pending
        username = user.username
    runner = t6_app.test_cli_runner()
    result = runner.invoke(args=["issue-reset-token", "--username", username])
    assert result.exit_code != 0
    assert "chưa từng được kích hoạt" in result.output


# ---------------------------------------------------------------------------
# Permission denial cho endpoint mới
# ---------------------------------------------------------------------------
def test_t6_permission_denied_resend_revoke_reinvite(t6_app):
    with t6_app.app_context():
        viewer = _mk_user(status="active", activated=datetime.now(timezone.utc),
                          roles=("viewer",))
        viewer_name = viewer.username
        target = _mk_user()  # pending
        target_id = target.id
    cl = t6_app.test_client()
    rv = _login(cl, viewer_name, ADMIN_PASSWORD)
    assert rv.status_code == 200
    csrf = rv.get_json()["csrf_token"]
    for path in (f"/api/admin/users/{target_id}/resend-invitation",
                 f"/api/admin/users/{target_id}/revoke-invitation",
                 f"/api/admin/users/{target_id}/reinvite"):
        rv2 = cl.post(path, headers={"X-CSRF-Token": csrf}, json={})
        assert rv2.status_code == 403, path
        assert rv2.get_json()["code"] == "forbidden"


# ---------------------------------------------------------------------------
# Raw token chỉ ra response ĐÚNG MỘT LẦN; không vào GET/PATCH/audit
# ---------------------------------------------------------------------------
def test_t6_raw_token_not_in_subsequent_responses(admin_client, t6_app):
    body, raw = _create_user(admin_client)
    uid = body["user"]["id"]
    # GET users list — không chứa raw token
    rv = _mutate(admin_client, "get", "/api/admin/users?limit=200")
    assert rv.status_code == 200
    assert raw not in rv.get_data(as_text=True)
    # PATCH display — không chứa token
    rv2 = _mutate(admin_client, "patch", f"/api/admin/users/{uid}",
                  {"display_name": "Đổi tên"})
    assert rv2.status_code == 200
    assert raw not in rv2.get_data(as_text=True)
    # response của PATCH/GET không có invitation field
    assert "invitation" not in rv2.get_json()["user"]


# ---------------------------------------------------------------------------
# XSS — hostile display_name giữ nguyên trong JSON; admin.js không innerHTML
# ---------------------------------------------------------------------------
def test_t6_xss_hostile_display_name_verbatim(admin_client, t6_app):
    body, _raw = _create_user(admin_client,
                              display_name=HOSTILE_DISPLAY)
    username = body["user"]["username"]
    rv = _mutate(admin_client, "get",
                 f"/api/admin/users?search={username}")
    assert rv.status_code == 200
    users = rv.get_json()["users"]
    match = [u for u in users if u["username"] == username]
    assert match and match[0]["display_name"] == HOSTILE_DISPLAY, \
        "backend trả nguyên văn — render an toàn thuộc về textContent ở frontend"


def test_t6_admin_js_no_innerhtml():
    """Regression guard: admin.js phải render bằng textContent — không
    innerHTML với dữ liệu user (chống XSS, P2-3)."""
    with open("static/js/admin.js", encoding="utf-8") as f:
        src = f.read()
    # chỉ cho phép nhắc đến trong comment
    for line in src.splitlines():
        code = line.split("//")[0]
        assert "innerHTML" not in code, f"dòng có innerHTML thật: {line}"
