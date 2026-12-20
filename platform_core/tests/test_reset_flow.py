# -*- coding: utf-8 -*-
"""T-RT-1..T-RT-5 — reset password flow (Architecture §6.1, D-03/D-15/D-38).

Chạy trên `hospital_forecast_test` qua conftest (Quy tắc 4 — KHÔNG DB chính).
- T-RT-1: token dùng lần 2 bị từ chối.
- T-RT-2: token hết hạn 30 phút bị từ chối.
- T-RT-3: giá trị token không xuất hiện trong audit log/app log.
- T-RT-4: `GET /reset` nằm trong url_map + allowlist đóng (invariant).
- T-RT-5: reset thành công → mọi session cũ của user bị revoke.
T-RT-6 (browser thật, server test riêng port 5001) thực hiện thủ công sau khi
pytest PASS — không tự động hóa ở đây.

Ngoài 5 ID trên, file kiểm thêm: CLI `issue-reset-token` (một-lần, sha256,
issued_by='admin', URL fragment in đúng một lần) và lớp bảo vệ public
Origin/JSON/body-only của endpoint reset.
"""
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import sqlalchemy as sa
from flask import Flask

from platform_core import create_platform, db, security
from platform_core.models import (
    AuditLog,
    AuthSession,
    PasswordResetToken,
    User,
    UserRole,
)

ALLOWED_ORIGINS = ["http://localhost:5000", "http://127.0.0.1:5000"]
OLD_PASSWORD = "TestPassword!123"
NEW_PASSWORD = "ResetPassword!456"

_module_start = datetime.now(timezone.utc)
_created_users = []


def _mk_user(username=None):
    username = username or f"resettest_{uuid4().hex[:12]}"
    user = User(
        username=username,
        password_hash=security.hash_password(OLD_PASSWORD),
        display_name="Reset Test",
        status="active",
        must_change_password=False,
        # T6 — active user = đã từng active (guard issue-reset-token đọc field này)
        activated_at=datetime.now(timezone.utc),
    )
    db.session.add(user)
    db.session.flush()
    role_id = db.session.execute(
        sa.text("SELECT id FROM roles WHERE name = 'system_admin'")
    ).scalar()
    db.session.add(UserRole(user_id=user.id, role_id=role_id, granted_by=None))
    db.session.commit()
    _created_users.append(user.id)
    return user, user.id, user.username


def _mk_session(user_id):
    token = security.generate_token()
    now = datetime.now(timezone.utc)
    db.session.add(AuthSession(
        user_id=user_id, token_hash=security.hash_token(token), kind="web_cookie",
        expires_at=now + timedelta(hours=12),
        absolute_expires_at=now + timedelta(hours=24),
    ))
    db.session.commit()
    return token


def _issue_token(user_id, ttl_minutes=30):
    token = security.generate_token()
    row = PasswordResetToken(
        user_id=user_id,
        token_hash=security.hash_token(token),
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes),
        issued_by="admin",
        created_by=None,
    )
    db.session.add(row)
    db.session.commit()
    return token, row.id


def _cleanup():
    db.session.rollback()
    for uid in _created_users:
        db.session.execute(sa.text(
            "DELETE FROM password_reset_tokens WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM auth_sessions WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM audit_logs WHERE actor_user_id = :i OR object_id = :s"),
            {"i": uid, "s": str(uid)})
        db.session.execute(sa.text(
            "DELETE FROM user_roles WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text("DELETE FROM users WHERE id = :i"), {"i": uid})
    # Audit của nhánh token sai có actor NULL/object_id NULL — dọn theo mốc chạy.
    db.session.execute(sa.text(
        "DELETE FROM audit_logs WHERE actor_user_id IS NULL "
        "AND action LIKE 'auth.reset.%' AND created_at >= :t"),
        {"t": _module_start})
    db.session.commit()
    _created_users.clear()


def _make_app(name):
    app = Flask(name)
    create_platform(app)
    app.config["RATELIMIT_ENABLED"] = False
    app.config["WEB_ALLOWED_ORIGINS"] = ALLOWED_ORIGINS
    return app


@pytest.fixture(scope="module")
def reset_app():
    app = _make_app("reset-flow-test")
    yield app
    with app.app_context():
        _cleanup()


@pytest.fixture()
def client(reset_app):
    return reset_app.test_client()


def _post_reset(client, token, new_password=NEW_PASSWORD,
                origin="http://localhost:5000", path="/api/auth/reset-password",
                body=None, content_type="application/json"):
    headers = {}
    if origin:
        headers["Origin"] = origin
    if body is None:
        headers["Content-Type"] = "application/json"
        return client.post(path, headers=headers,
                           json={"token": token, "new_password": new_password})
    headers["Content-Type"] = content_type
    return client.post(path, headers=headers, data=body)


def _login(client, username, password):
    return client.post(
        "/api/auth/login",
        headers={"Origin": "http://localhost:5000",
                 "Content-Type": "application/json"},
        json={"username": username, "password": password},
    )


# ---------------------------------------------------------------------------
# T-RT-1 — token một-lần: dùng lần 2 bị từ chối
# ---------------------------------------------------------------------------
def test_t_rt_1_token_single_use(reset_app, client):
    with reset_app.app_context():
        _user, uid, _name = _mk_user()
        token, row_id = _issue_token(uid)

    rv = _post_reset(client, token)
    assert rv.status_code == 200, rv.get_data(as_text=True)

    rv2 = _post_reset(client, token, new_password="SecondUse!789")
    assert rv2.status_code == 400
    assert rv2.get_json()["code"] == "invalid_or_expired_token"

    with reset_app.app_context():
        row = db.session.get(PasswordResetToken, row_id)
        assert row.used_at is not None, "token phải được đánh dấu đã dùng"
        user = db.session.get(User, uid)
        assert security.verify_password(user.password_hash, NEW_PASSWORD)
        assert not security.verify_password(user.password_hash, "SecondUse!789")


# ---------------------------------------------------------------------------
# T-RT-2 — token hết hạn 30 phút bị từ chối
# ---------------------------------------------------------------------------
def test_t_rt_2_expired_token_rejected(reset_app, client):
    with reset_app.app_context():
        _user, uid, _name = _mk_user()
        token, row_id = _issue_token(uid, ttl_minutes=-1)

    rv = _post_reset(client, token)
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "invalid_or_expired_token"

    with reset_app.app_context():
        row = db.session.get(PasswordResetToken, row_id)
        assert row.used_at is None
        user = db.session.get(User, uid)
        assert security.verify_password(user.password_hash, OLD_PASSWORD)
        assert not security.verify_password(user.password_hash, NEW_PASSWORD)


# ---------------------------------------------------------------------------
# T-RT-3 — token không xuất hiện trong audit log/app log
# ---------------------------------------------------------------------------
def test_t_rt_3_token_never_logged(reset_app, client, caplog):
    with reset_app.app_context():
        _user, uid, _name = _mk_user()
        token, _row_id = _issue_token(uid)

    before = datetime.now(timezone.utc)
    caplog.set_level(logging.DEBUG)
    rv = _post_reset(client, token)
    assert rv.status_code == 200
    assert token not in rv.get_data(as_text=True)
    assert token not in caplog.text, "token không được xuất hiện trong app log"

    with reset_app.app_context():
        rows = db.session.execute(
            sa.select(AuditLog).where(AuditLog.created_at >= before)
        ).scalars().all()
        assert rows, "phải có audit cho reset"
        for row in rows:
            text = json.dumps({
                "action": row.action, "object_type": row.object_type,
                "object_id": row.object_id, "detail": row.detail,
                "user_agent": row.user_agent,
            }, ensure_ascii=False)
            assert token not in text, f"token lọt vào audit {row.action}"


# ---------------------------------------------------------------------------
# T-RT-4 — GET /reset trong url_map + allowlist đóng
# ---------------------------------------------------------------------------
def test_t_rt_4_reset_route_declared(reset_app):
    from platform_core.tests.test_release_invariant import ALLOWLIST

    rules = {rule.rule: rule for rule in reset_app.url_map.iter_rules()}
    assert "/reset" in rules
    assert rules["/reset"].endpoint == "auth.reset_page"
    assert "GET" in rules["/reset"].methods
    assert "/api/auth/reset-password" in rules
    assert rules["/api/auth/reset-password"].endpoint == "auth.reset_password"
    assert "POST" in rules["/api/auth/reset-password"].methods
    assert "auth.reset_page" in ALLOWLIST
    assert "auth.reset_password" in ALLOWLIST

    # Trang reset: no-store + no-referrer (D-15) — fragment không vào server.
    rv = reset_app.test_client().get("/reset")
    assert rv.status_code == 200
    assert "no-store" in rv.headers.get("Cache-Control", "")
    assert rv.headers.get("Referrer-Policy") == "no-referrer"


# ---------------------------------------------------------------------------
# T-RT-5 — reset thành công → mọi session cũ bị revoke
# ---------------------------------------------------------------------------
def test_t_rt_5_reset_revokes_all_sessions(reset_app):
    client = reset_app.test_client()
    with reset_app.app_context():
        _user, uid, name = _mk_user()

    rv = _login(client, name, OLD_PASSWORD)
    assert rv.status_code == 200
    with reset_app.app_context():
        _mk_session(uid)  # session thứ hai, không thuộc client này

    with reset_app.app_context():
        token, _row_id = _issue_token(uid)

    reset_client = reset_app.test_client()
    rv = _post_reset(reset_client, token)
    assert rv.status_code == 200

    # Session cũ (cookie của client) bị từ chối ngay.
    rv = client.get("/api/auth/me")
    assert rv.status_code == 401
    assert rv.get_json()["code"] == "unauthenticated"

    with reset_app.app_context():
        rows = db.session.execute(
            sa.select(AuthSession).where(AuthSession.user_id == uid)
        ).scalars().all()
        assert len(rows) == 2
        assert all(s.revoked_at is not None for s in rows)
        assert {s.revoked_reason for s in rows} == {"password_reset"}

    # Mật khẩu cũ không còn dùng được; mật khẩu mới đăng nhập OK.
    old_client = reset_app.test_client()
    assert _login(old_client, name, OLD_PASSWORD).status_code == 401
    new_client = reset_app.test_client()
    rv = _login(new_client, name, NEW_PASSWORD)
    assert rv.status_code == 200
    assert rv.get_json()["user"]["username"] == name


# ---------------------------------------------------------------------------
# Bổ sung — CLI issue-reset-token: sha256, 30 phút, issued_by='admin',
# URL fragment in đúng một lần, không vào audit/log.
# ---------------------------------------------------------------------------
def test_issue_reset_token_cli(reset_app, caplog):
    with reset_app.app_context():
        _user, uid, name = _mk_user()

    caplog.set_level(logging.DEBUG)
    runner = reset_app.test_cli_runner()
    result = runner.invoke(args=["issue-reset-token", "--username", name.upper()])
    assert result.exit_code == 0, result.output

    match = re.search(r"/reset#token=([A-Za-z0-9_-]+)", result.output)
    assert match, f"CLI phải in URL fragment: {result.output!r}"
    token = match.group(1)
    assert result.output.count(token) == 1, "token chỉ được in đúng một lần"
    assert "http://localhost:5000/reset#token=" in result.output
    assert token not in caplog.text

    with reset_app.app_context():
        row = db.session.execute(
            sa.select(PasswordResetToken).where(
                PasswordResetToken.token_hash == security.hash_token(token)
            )
        ).scalar_one()
        assert row.user_id == uid
        assert row.issued_by == "admin"
        assert row.created_by is None
        assert row.used_at is None
        remaining = row.expires_at - datetime.now(timezone.utc)
        assert timedelta(minutes=29) < remaining <= timedelta(minutes=30)

        audit_row = db.session.execute(
            sa.select(AuditLog).where(
                AuditLog.action == "auth.reset.request",
                AuditLog.object_id == str(row.id),
            )
        ).scalar_one()
        assert audit_row.actor_type == "system"
        assert token not in json.dumps(audit_row.detail, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Bổ sung — endpoint public: bắt buộc JSON + Origin, token chỉ đọc từ body.
# ---------------------------------------------------------------------------
def test_reset_requires_json_origin_and_body_token(reset_app, client):
    with reset_app.app_context():
        _user, uid, _name = _mk_user()
        token, row_id = _issue_token(uid)

    # Thiếu Origin/Referer → 403 (fail-closed, D-36).
    rv = _post_reset(client, token, origin=None)
    assert rv.status_code == 403
    assert rv.get_json()["code"] == "origin_not_allowed"

    # Không phải JSON → 400.
    rv = _post_reset(client, token, body="token=...", content_type="text/plain")
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "invalid_content_type"

    # Token chỉ nằm ở query string → KHÔNG được chấp nhận.
    rv = _post_reset(
        client, "", path=f"/api/auth/reset-password?token={token}",
        body=json.dumps({"new_password": NEW_PASSWORD}),
    )
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "invalid_input"

    with reset_app.app_context():
        assert db.session.get(PasswordResetToken, row_id).used_at is None

    # Sau các lần bị từ chối, token vẫn dùng được đúng một lần.
    rv = _post_reset(client, token)
    assert rv.status_code == 200
