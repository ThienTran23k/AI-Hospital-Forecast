# -*- coding: utf-8 -*-
"""T-C6-1..T-C6-10 — admin mutation đơn (C6).

- D-46: cấm 0-role; disable không xóa user_roles.
- D-47: disable → revoke session ngay + last-admin guard; unlock → clear
  `locked_until` + reset attempts, không revoke; no-op → 200 không audit.
- D-51(b) (chủ dự án duyệt): backend tự sinh mật khẩu khởi tạo, KHÔNG trả cho
  admin; onboarding qua reset-token. **T-C6-11/T-C6-12 KHÔNG áp dụng** — chúng
  điều kiện trên D-51(a) (gate `must_change_password`) mà chủ dự án KHÔNG
  duyệt; `must_change_password` chỉ là tín hiệu UI.
- D-53: DELETE collection = revoke tất cả; DELETE item = revoke một.

Chạy trên `hospital_forecast_test` qua conftest; CSRF theo session (§6) —
mọi mutating call gắn `X-CSRF-Token`.
"""
import sys
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import sqlalchemy as sa
from flask import Flask

from platform_core import create_platform, db, security
from platform_core.auth_routes import csrf_token_for
from platform_core.models import (
    AuditLog,
    AuthSession,
    PasswordResetToken,
    User,
    UserRole,
)
from platform_core.rbac import COOKIE_NAME

sys.stdout.reconfigure(encoding="utf-8")

ORIGIN = "http://localhost:5000"
_created_users = []
_user_ids = {}


def _mk_user(roles=(), *, username=None, status="active", email=None,
             display_name=None, key=None, must_change=False):
    # T5/T6 semantics: user "active" = đã từng active (activated_at set);
    # chỉ status khác active mới giữ NULL. Không set khi tạo disabled để test
    # disabled-chưa-từng-active giữ ý nghĩa.
    user = User(
        username=username or f"adm6_{uuid4().hex[:12]}",
        password_hash=security.hash_password("TestPassword!123"),
        display_name=display_name,
        email=email,
        status=status,
        must_change_password=must_change,
        activated_at=(datetime.now(timezone.utc) if status == "active" else None),
    )
    db.session.add(user)
    db.session.flush()
    for role_name in roles:
        role_id = db.session.execute(
            sa.text("SELECT id FROM roles WHERE name = :n"), {"n": role_name}
        ).scalar_one()
        db.session.add(UserRole(user_id=user.id, role_id=role_id, granted_by=None))
    db.session.commit()
    _created_users.append(user.id)
    if key:
        _user_ids[key] = user.id
    return user


def _track_created(user_id):
    """Track user tạo qua API (POST /api/admin/users) để cleanup xóa đúng
    thứ tự — user_roles.granted_by tham chiếu admin (FK RESTRICT)."""
    _created_users.append(user_id)


def _mk_session(user, key=None):
    token = security.generate_token()
    now = datetime.now(timezone.utc)
    sess = AuthSession(
        user_id=user.id,
        token_hash=security.hash_token(token),
        kind="web_cookie",
        expires_at=now + timedelta(hours=12),
        absolute_expires_at=now + timedelta(hours=24),
    )
    db.session.add(sess)
    db.session.commit()
    if key:
        _user_ids[f"{key}_sess"] = sess.id
    return token, csrf_token_for(sess.id)


def _cleanup():
    # xóa NGƯỢC thứ tự tạo: user sau có created_by tham chiếu user trước
    for uid in reversed(_created_users):
        db.session.execute(sa.text(
            "DELETE FROM audit_logs WHERE actor_user_id = :i"), {"i": uid})
        # T6 — create_user sinh activation token cho mọi user mới
        db.session.execute(sa.text(
            "DELETE FROM account_activation_tokens WHERE user_id = :i"), {"i": uid})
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
    _user_ids.clear()


@pytest.fixture(scope="module")
def admin_app():
    app = Flask("admin-users-test")
    create_platform(app)
    app.config["WEB_ALLOWED_ORIGINS"] = [ORIGIN]
    app.config["APP_BASE_URL"] = "http://localhost:5000"  # T6 — create_user sinh invitation URL
    yield app
    with app.app_context():
        _cleanup()


@pytest.fixture(scope="module")
def admin_auth(admin_app):
    """Admin chính (system_admin) — token + CSRF cho mutating calls."""
    with admin_app.app_context():
        admin = _mk_user(roles=("system_admin",), display_name="Admin C6",
                         key="admin")
        token, csrf = _mk_session(admin, key="admin")
        return token, csrf


@pytest.fixture(scope="module")
def admin2_user(admin_app):
    """Admin thứ hai — dùng cho last-admin/self-disable kịch bản."""
    with admin_app.app_context():
        return _mk_user(roles=("system_admin",), display_name="Admin 2 C6",
                        key="admin2")


def _client(app, token=None, csrf=None):
    client = app.test_client()
    if token:
        client.set_cookie(COOKIE_NAME, token)
    if csrf:
        client._c6_csrf = csrf  # type: ignore[attr-defined]
    return client


def _mutate(client, method, path, json_body=None, csrf=None):
    csrf = csrf or getattr(client, "_c6_csrf", None)
    headers = {"X-CSRF-Token": csrf} if csrf else {}
    return getattr(client, method)(path, json=json_body, headers=headers)


# ---------------------------------------------------------------------------
# T-C6-1 — POST user: normalize; duplicate case-insensitive → 409; Argon2id;
# must_change_password=true; mật khẩu backend tự sinh, không trả (D-51(b))
# ---------------------------------------------------------------------------
def test_t_c6_1_post_user_normalize_duplicate_hash_flag(admin_app, admin_auth):
    token, csrf = admin_auth
    client = _client(admin_app, token, csrf)

    rv = _mutate(client, "post", "/api/admin/users", {
        "username": f"  MixedCase_{uuid4().hex[:6]}  ",
        "display_name": "New User", "roles": ["viewer"],
    })
    assert rv.status_code == 201
    body = rv.get_json()["user"]
    assert body["username"] == body["username"].strip().lower()
    # T6 — user mới = pending_activation, kích hoạt qua invitation link
    assert body["status"] == "pending_activation"
    assert body["activated_at"] is None
    assert body["roles"] == ["viewer"]
    invitation = rv.get_json()["invitation"]
    assert "#token=" in invitation["activate_url"]
    assert invitation["delivery_result"] == "manual"
    raw = rv.get_data(as_text=True)
    assert "password" not in raw           # D-51(b): không trả mật khẩu
    assert "password_hash" not in raw

    with admin_app.app_context():
        row = db.session.get(User, body["id"])
        assert row.password_hash.startswith("$argon2id$")
        assert row.must_change_password is True   # tín hiệu UI (D-51(b))
        assert row.created_by == _user_ids["admin"]
        assert row.activated_at is None            # T6 — chưa kích hoạt
        assert row.password_hash != security.hash_password("TestPassword!123")
    _track_created(body["id"])

    # duplicate case-insensitive → 409 username_exists
    with admin_app.app_context():
        existing = db.session.get(User, body["id"])
        dup_name = existing.username.upper()
    rv = _mutate(client, "post", "/api/admin/users",
                 {"username": f"  {dup_name} ", "roles": ["viewer"]})
    assert rv.status_code == 409
    assert rv.get_json()["code"] == "username_exists"

    # username rỗng → 400
    rv = _mutate(client, "post", "/api/admin/users",
                 {"username": "   ", "roles": ["viewer"]})
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "invalid_username"


# ---------------------------------------------------------------------------
# T-C6-2 — POST roles rỗng/lạ → 400 (D-46); SoD khởi tạo → 409; hợp lệ → 201
# + audit user.create
# ---------------------------------------------------------------------------
def test_t_c6_2_post_user_roles_validation_and_audit(admin_app, admin_auth):
    token, csrf = admin_auth
    client = _client(admin_app, token, csrf)
    uname = f"rolecheck_{uuid4().hex[:8]}"

    rv = _mutate(client, "post", "/api/admin/users",
                 {"username": uname, "roles": []})
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "invalid_roles"   # D-46

    rv = _mutate(client, "post", "/api/admin/users",
                 {"username": uname, "roles": ["no_such_role"]})
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "unknown_role"

    # SoD trên tập role khởi tạo (§9) — operator × approver → 409 nguyên khối
    rv = _mutate(client, "post", "/api/admin/users", {
        "username": uname, "roles": ["data_operator", "model_approver"]})
    assert rv.status_code == 409
    assert rv.get_json()["code"] == "sod_conflict"
    with admin_app.app_context():
        assert db.session.execute(
            sa.select(sa.func.count()).select_from(User)
            .where(User.username == uname)).scalar_one() == 0  # không partial

    # hợp lệ → 201 + audit user.create
    rv = _mutate(client, "post", "/api/admin/users",
                 {"username": uname, "roles": ["viewer", "analyst_manager"]})
    assert rv.status_code == 201
    _track_created(rv.get_json()["user"]["id"])
    with admin_app.app_context():
        row = db.session.execute(
            sa.select(AuditLog).where(
                AuditLog.action == "user.create",
                AuditLog.result == "success",
                AuditLog.actor_user_id == _user_ids["admin"],
            ).order_by(AuditLog.id.desc()).limit(1)
        ).scalars().first()
        assert row is not None
        assert row.detail["username"] == uname
        assert sorted(row.detail["roles"]) == ["analyst_manager", "viewer"]


# ---------------------------------------------------------------------------
# T-C6-3 — PATCH display/email → user.update; email trùng → 409 email_exists
# ---------------------------------------------------------------------------
def test_t_c6_3_patch_display_email(admin_app, admin_auth):
    token, csrf = admin_auth
    client = _client(admin_app, token, csrf)
    with admin_app.app_context():
        tag = uuid4().hex[:8]
        target = _mk_user(roles=("viewer",), key="upd",
                          email=f"old.{tag}@example.com")
        other = _mk_user(roles=("viewer",), email=f"taken.{tag}@example.com")
        target_id, other_email = target.id, other.email

    rv = _mutate(client, "patch", f"/api/admin/users/{target_id}", {
        "display_name": "Tên Mới", "email": f"new.{tag}@example.com"})
    assert rv.status_code == 200
    body = rv.get_json()["user"]
    assert body["display_name"] == "Tên Mới"
    assert body["email"] == f"new.{tag}@example.com"

    with admin_app.app_context():
        row = db.session.execute(
            sa.select(AuditLog).where(
                AuditLog.action == "user.update",
                AuditLog.object_id == str(target_id),
                AuditLog.result == "success",
            ).order_by(AuditLog.id.desc()).limit(1)
        ).scalars().first()
        assert row is not None
        assert sorted(row.detail["fields"]) == ["display_name", "email"]

    # email trùng user khác → 409 email_exists
    rv = _mutate(client, "patch", f"/api/admin/users/{target_id}",
                 {"email": other_email})
    assert rv.status_code == 409
    assert rv.get_json()["code"] == "email_exists"

    # email sai định dạng → 400
    rv = _mutate(client, "patch", f"/api/admin/users/{target_id}",
                 {"email": "not-an-email"})
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "invalid_email"

    # PATCH user không tồn tại → 404
    rv = _mutate(client, "patch", "/api/admin/users/99999999",
                 {"display_name": "x"})
    assert rv.status_code == 404


# ---------------------------------------------------------------------------
# T-C6-4 — PATCH disable: revoke session ngay (request kế → 401) + audit
# user.lock; user_roles giữ nguyên (D-46)
# ---------------------------------------------------------------------------
def test_t_c6_4_patch_disable_revokes_sessions_keeps_roles(admin_app, admin_auth):
    token, csrf = admin_auth
    client = _client(admin_app, token, csrf)
    with admin_app.app_context():
        target = _mk_user(roles=("viewer",), key="dis")
        target_id = target.id
        t_token, _ = _mk_session(target)
        role_count = db.session.execute(
            sa.select(sa.func.count()).select_from(UserRole)
            .where(UserRole.user_id == target_id)).scalar_one()
        assert role_count == 1

    t_client = _client(admin_app, t_token)
    assert t_client.get("/api/auth/me").status_code == 200

    rv = _mutate(client, "patch", f"/api/admin/users/{target_id}",
                 {"status": "disabled"})
    assert rv.status_code == 200
    assert rv.get_json()["user"]["status"] == "disabled"

    # revocation TỨC THÌ — session target request kế → 401
    assert t_client.get("/api/auth/me").status_code == 401

    with admin_app.app_context():
        # user_roles GIỮ NGUYÊN (disable ≠ xóa role — D-46)
        assert db.session.execute(
            sa.select(sa.func.count()).select_from(UserRole)
            .where(UserRole.user_id == target_id)).scalar_one() == 1
        row = db.session.execute(
            sa.select(AuditLog).where(
                AuditLog.action == "user.lock",
                AuditLog.object_id == str(target_id),
                AuditLog.result == "success",
            ).order_by(AuditLog.id.desc()).limit(1)
        ).scalars().first()
        assert row is not None
        assert row.detail["sessions_revoked"] >= 1


# ---------------------------------------------------------------------------
# T-C6-5 — PATCH disable admin cuối → 409 last_admin_protection + audit denied
# (transaction riêng sau rollback — target vẫn active)
# ---------------------------------------------------------------------------
def test_t_c6_5_patch_disable_last_admin_409(admin_app, admin_auth, admin2_user):
    token, csrf = admin_auth
    with admin_app.app_context():
        admin2_id = _user_ids["admin2"]
        # requester = admin2 (session riêng); tạm disable mọi admin active
        # KHÁC (kể cả admin_test — pattern GĐ2 test_auth_routes T-8-0b:
        # snapshot + restore trong finally, D-41)
        a2_token, a2_csrf = _mk_session(db.session.get(User, admin2_id))
        admin_ids = db.session.execute(sa.text(
            "SELECT ur.user_id FROM user_roles ur "
            "JOIN roles r ON r.id = ur.role_id "
            "JOIN users u ON u.id = ur.user_id "
            "WHERE r.name='system_admin' AND u.status='active' "
            "AND ur.user_id != :i"), {"i": admin2_id}).scalars().all()
        prev_status = {uid: db.session.execute(
            sa.text("SELECT status FROM users WHERE id = :i"),
            {"i": uid}).scalar_one() for uid in admin_ids}
        for uid in admin_ids:
            db.session.execute(sa.text(
                "UPDATE users SET status='disabled' WHERE id = :i"), {"i": uid})
        db.session.commit()
        remaining = db.session.execute(sa.text(
            "SELECT COUNT(*) FROM user_roles ur JOIN roles r ON r.id=ur.role_id "
            "JOIN users u ON u.id=ur.user_id "
            "WHERE r.name='system_admin' AND u.status='active'")).scalar_one()
        assert remaining == 1  # admin2 là admin active duy nhất

    client = _client(admin_app, a2_token, a2_csrf)
    try:
        rv = _mutate(client, "patch", f"/api/admin/users/{admin2_id}",
                     {"status": "disabled"})
        assert rv.status_code == 409
        assert rv.get_json()["code"] == "last_admin_protection"
        with admin_app.app_context():
            # rollback — target vẫn active, không mutation
            assert db.session.get(User, admin2_id).status == "active"
            # audit denied bằng transaction RIÊNG sau rollback
            row = db.session.execute(
                sa.select(AuditLog).where(
                    AuditLog.action == "user.lock",
                    AuditLog.result == "denied",
                    AuditLog.object_id == str(admin2_id),
                ).order_by(AuditLog.id.desc()).limit(1)
            ).scalars().first()
            assert row is not None
            assert row.detail["reason"] == "last_admin_protection"
    finally:
        with admin_app.app_context():
            for uid, status in prev_status.items():
                db.session.execute(sa.text(
                    "UPDATE users SET status = :s WHERE id = :i"),
                    {"s": status, "i": uid})
            db.session.commit()


# ---------------------------------------------------------------------------
# T-C6-6 — PATCH unlock: active + clear locked_until + reset attempts +
# KHÔNG revoke session + audit user.unlock (D-47)
# ---------------------------------------------------------------------------
def test_t_c6_6_patch_unlock_clears_lock_keeps_sessions(admin_app, admin_auth):
    token, csrf = admin_auth
    client = _client(admin_app, token, csrf)
    with admin_app.app_context():
        target = _mk_user(roles=("viewer",), key="unlock")
        target_id = target.id
        target.status = "locked"
        target.locked_until = datetime.now(timezone.utc) + timedelta(minutes=10)
        target.failed_login_attempts = 7
        db.session.commit()
        t_token, _ = _mk_session(target)

    rv = _mutate(client, "patch", f"/api/admin/users/{target_id}",
                 {"status": "active"})
    assert rv.status_code == 200
    assert rv.get_json()["user"]["status"] == "active"

    with admin_app.app_context():
        row = db.session.get(User, target_id)
        assert row.status == "active"
        assert row.locked_until is None
        assert row.failed_login_attempts == 0
        audit_row = db.session.execute(
            sa.select(AuditLog).where(
                AuditLog.action == "user.unlock",
                AuditLog.object_id == str(target_id),
            ).order_by(AuditLog.id.desc()).limit(1)
        ).scalars().first()
        assert audit_row is not None

    # session KHÔNG bị revoke (unlock ≠ sự cố)
    assert _client(admin_app, t_token).get("/api/auth/me").status_code == 200


# ---------------------------------------------------------------------------
# T-C6-7 — PATCH self-disable: còn admin khác → cho phép (session mình chết
# ngay); là admin cuối → 409 (T-C6-5 phủ)
# ---------------------------------------------------------------------------
def test_t_c6_7_self_disable_allowed_with_other_admin(admin_app, admin_auth):
    # admin + admin_test đang active → admin2 tự disable chính mình được
    with admin_app.app_context():
        admin2_id = _user_ids["admin2"]
        a2_token, a2_csrf = _mk_session(db.session.get(User, admin2_id))
    client = _client(admin_app, a2_token, a2_csrf)

    rv = _mutate(client, "patch", f"/api/admin/users/{admin2_id}",
                 {"status": "disabled"})
    assert rv.status_code == 200
    assert rv.get_json()["user"]["status"] == "disabled"

    # session của admin2 bị revoke ngay → request kế 401
    assert client.get("/api/auth/me").status_code == 401

    with admin_app.app_context():
        # user_roles giữ nguyên (D-46)
        assert db.session.execute(
            sa.select(sa.func.count()).select_from(UserRole)
            .where(UserRole.user_id == admin2_id)).scalar_one() == 1


# ---------------------------------------------------------------------------
# T-C6-8 — GET sessions (không token gốc); DELETE collection revoke all;
# DELETE item revoke một; 404 session không thuộc user; audit đúng
# ---------------------------------------------------------------------------
def test_t_c6_8_sessions_list_and_revoke(admin_app, admin_auth):
    token, csrf = admin_auth
    client = _client(admin_app, token, csrf)
    with admin_app.app_context():
        target = _mk_user(roles=("viewer",), key="sess")
        target_id = target.id
        s1, _ = _mk_session(target)
        s2, _ = _mk_session(target)
        s_dead, _ = _mk_session(target)
        with admin_app.app_context():
            dead = db.session.execute(
                sa.select(AuthSession).where(
                    AuthSession.token_hash == security.hash_token(s_dead))
            ).scalar_one()
            dead.revoked_at = datetime.now(timezone.utc)
            dead.revoked_reason = "user_revoked"
            db.session.commit()
            # session của user khác — dùng cho case IDOR
            stranger = db.session.get(User, _user_ids["admin"])
            stranger_sess = AuthSession(
                user_id=stranger.id,
                token_hash=security.hash_token(security.generate_token()),
                kind="web_cookie",
                expires_at=datetime.now(timezone.utc) + timedelta(hours=12),
                absolute_expires_at=datetime.now(timezone.utc) + timedelta(hours=24),
            )
            db.session.add(stranger_sess)
            db.session.commit()
            stranger_sess_id = stranger_sess.id
            dead_id = dead.id

    # GET sessions — chỉ hiện metadata, không token/hash
    rv = client.get(f"/api/admin/users/{target_id}/sessions")
    assert rv.status_code == 200
    sessions = rv.get_json()["sessions"]
    assert len(sessions) == 3
    raw = rv.get_data(as_text=True)
    assert "token" not in raw
    for s in sessions:
        assert set(s.keys()) == {
            "id", "kind", "created_at", "last_seen_at", "expires_at",
            "ip_address", "user_agent", "revoked_at",
        }

    # DELETE collection → revoke đúng các session còn hiệu lực (2)
    rv = _mutate(client, "delete", f"/api/admin/users/{target_id}/sessions")
    assert rv.status_code == 200
    assert rv.get_json() == {"revoked": 2}
    with admin_app.app_context():
        audit_row = db.session.execute(
            sa.select(AuditLog).where(
                AuditLog.action == "auth.session.revoked",
                AuditLog.object_id == str(target_id),
            ).order_by(AuditLog.id.desc()).limit(1)
        ).scalars().first()
        assert audit_row is not None
        assert audit_row.detail["count"] == 2
        assert audit_row.detail["target_user"] == target_id

    # DELETE item: session còn hiệu lực của stranger (admin tự quản) → revoked 1
    rv = _mutate(client, "delete",
                 f"/api/admin/users/{_user_ids['admin']}/sessions/{stranger_sess_id}")
    assert rv.status_code == 200
    assert rv.get_json() == {"revoked": 1}

    # DELETE lại session đã revoke → revoked 0 (không audit mới)
    rv = _mutate(client, "delete",
                 f"/api/admin/users/{target_id}/sessions/{dead_id}")
    assert rv.status_code == 200
    assert rv.get_json() == {"revoked": 0}

    # IDOR: session của user khác nhưng path sai user → 404
    rv = _mutate(client, "delete",
                 f"/api/admin/users/{target_id}/sessions/{stranger_sess_id}")
    assert rv.status_code == 404
    assert rv.get_json()["code"] == "session_not_found"

    # user không tồn tại → 404
    assert client.get("/api/admin/users/99999999/sessions").status_code == 404
    rv = _mutate(client, "delete", "/api/admin/users/99999999/sessions")
    assert rv.status_code == 404


# ---------------------------------------------------------------------------
# T-C6-9 — POST reset-token: created_by=admin id, issued_by='admin', một-lần,
# 30 phút, không vào log/audit; token dùng được trên /reset flow GĐ2
# ---------------------------------------------------------------------------
def test_t_c6_9_reset_token_admin_ui_flow(admin_app, admin_auth):
    token, csrf = admin_auth
    client = _client(admin_app, token, csrf)
    with admin_app.app_context():
        target = _mk_user(roles=("viewer",), key="reset")
        target_id = target.id

    rv = _mutate(client, "post", f"/api/admin/users/{target_id}/reset-token", {})
    assert rv.status_code == 200
    body = rv.get_json()
    assert body["expires_in_minutes"] == 30
    assert "#token=" in body["reset_url"]
    reset_token = body["reset_url"].split("#token=", 1)[1]
    assert len(reset_token) >= 40

    with admin_app.app_context():
        row = db.session.execute(
            sa.select(PasswordResetToken).where(
                PasswordResetToken.user_id == target_id)
            .order_by(PasswordResetToken.created_at.desc()).limit(1)
        ).scalars().first()
        assert row is not None
        assert row.issued_by == "admin"
        assert row.created_by == _user_ids["admin"]
        assert row.used_at is None
        assert row.token_hash == security.hash_token(reset_token)
        assert row.expires_at > datetime.now(timezone.utc)
        assert row.expires_at < datetime.now(timezone.utc) + timedelta(minutes=31)
        # token KHÔNG vào log/audit (§9, D-15)
        audits = db.session.execute(sa.select(AuditLog)).scalars().all()
        assert not any(reset_token in str(a.detail or "") for a in audits)

    # Dùng token qua luồng GĐ2 — POST /api/auth/reset-password (JSON + Origin)
    rv = admin_app.test_client().post(
        "/api/auth/reset-password",
        json={"token": reset_token, "new_password": "BrandNew!Pass99"},
        headers={"Origin": ORIGIN},
    )
    assert rv.status_code == 200

    with admin_app.app_context():
        row_user = db.session.get(User, target_id)
        assert row_user.must_change_password is False
        assert security.verify_password(row_user.password_hash,
                                        "BrandNew!Pass99")
        token_row = db.session.execute(
            sa.select(PasswordResetToken).where(
                PasswordResetToken.user_id == target_id)
            .order_by(PasswordResetToken.created_at.desc()).limit(1)
        ).scalars().first()
        assert token_row.used_at is not None

    # token đã dùng → không dùng lại được (một-lần)
    rv = admin_app.test_client().post(
        "/api/auth/reset-password",
        json={"token": reset_token, "new_password": "Another!Pass99"},
        headers={"Origin": ORIGIN},
    )
    assert rv.status_code == 400

    # đăng nhập bằng mật khẩu mới (luồng GĐ2 khép kín)
    with admin_app.app_context():
        uname = db.session.get(User, target_id).username
    rv = admin_app.test_client().post(
        "/api/auth/login",
        json={"username": uname, "password": "BrandNew!Pass99"},
        headers={"Origin": ORIGIN},
    )
    assert rv.status_code == 200


# ---------------------------------------------------------------------------
# T-C6-10 — PATCH status không hợp lệ → 400; PATCH hợp lệ không đổi dữ liệu →
# 200 no-op, KHÔNG audit mutation mới (D-47)
# ---------------------------------------------------------------------------
def test_t_c6_10_patch_invalid_status_and_noop(admin_app, admin_auth):
    token, csrf = admin_auth
    client = _client(admin_app, token, csrf)
    with admin_app.app_context():
        target = _mk_user(roles=("viewer",), display_name="Keep", key="noop")
        target_id = target.id

    # status sai → 400
    rv = _mutate(client, "patch", f"/api/admin/users/{target_id}",
                 {"status": "frozen"})
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "invalid_status"

    # không có field hợp lệ nào → 400 no_fields
    rv = _mutate(client, "patch", f"/api/admin/users/{target_id}",
                 {"bogus_field": 1})
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "no_fields"

    with admin_app.app_context():
        before = db.session.execute(
            sa.select(sa.func.count()).select_from(AuditLog)
            .where(AuditLog.object_id == str(target_id))).scalar_one()

    # no-op: gửi lại đúng giá trị hiện tại → 200, KHÔNG audit mutation
    rv = _mutate(client, "patch", f"/api/admin/users/{target_id}", {
        "display_name": "Keep", "status": "active"})
    assert rv.status_code == 200
    assert rv.get_json()["user"]["status"] == "active"

    with admin_app.app_context():
        after = db.session.execute(
            sa.select(sa.func.count()).select_from(AuditLog)
            .where(AuditLog.object_id == str(target_id))).scalar_one()
        assert after == before, "no-op không được ghi audit mutation"
        # dữ liệu không đổi
        row = db.session.get(User, target_id)
        assert row.display_name == "Keep"
        assert row.status == "active"
