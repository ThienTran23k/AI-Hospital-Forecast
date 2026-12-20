# -*- coding: utf-8 -*-
"""T-C1-1..T-C1-6 — decorator `require_permission` + registry (C1).

Chạy trên `hospital_forecast_test` qua conftest. App test riêng để không phụ
thuộc app.py (C1 chưa swap decorator); ba route mẫu đại diện API all-of,
API một code có `deny_action`, và trang HTML.
"""
import sys
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import sqlalchemy as sa
from flask import Flask, jsonify

from platform_core import create_platform, db, rbac, security
from platform_core.models import AuditLog, AuthSession, User, UserRole
from platform_core.rbac import COOKIE_NAME

sys.stdout.reconfigure(encoding="utf-8")

_created_users = []


def _mk_user(roles=()):
    user = User(
        username=f"permtest_{uuid4().hex[:12]}",
        password_hash=security.hash_password("TestPassword!123"),
        display_name="Permission Test",
        status="active",
        must_change_password=False,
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
    return user


def _mk_session(user):
    token = security.generate_token()
    now = datetime.now(timezone.utc)
    db.session.add(AuthSession(
        user_id=user.id,
        token_hash=security.hash_token(token),
        kind="web_cookie",
        expires_at=now + timedelta(hours=12),
        absolute_expires_at=now + timedelta(hours=24),
    ))
    db.session.commit()
    return token


def _cleanup():
    for uid in _created_users:
        db.session.execute(sa.text("DELETE FROM audit_logs WHERE actor_user_id = :i"),
                           {"i": uid})
        db.session.execute(sa.text("DELETE FROM auth_sessions WHERE user_id = :i"),
                           {"i": uid})
        db.session.execute(sa.text("DELETE FROM user_roles WHERE user_id = :i"),
                           {"i": uid})
        db.session.execute(sa.text("DELETE FROM users WHERE id = :i"), {"i": uid})
    db.session.commit()
    _created_users.clear()


@pytest.fixture(scope="module")
def perm_app():
    app = Flask("permission-decorator-test")
    create_platform(app)

    @app.route("/api/perm/two")
    @rbac.require_permission("forecast.view", "importlog.view")
    def api_two_codes():
        return jsonify({"ok": True})

    @app.route("/api/perm/delete")
    @rbac.require_permission("model.delete", deny_action="model.delete")
    def api_delete_code():
        return jsonify({"ok": True})

    @app.route("/perm/page")
    @rbac.require_permission("user.manage")
    def page_manage():
        return "secret page"

    yield app
    with app.app_context():
        _cleanup()


def _client(perm_app, token):
    client = perm_app.test_client()
    client.set_cookie(COOKIE_NAME, token)
    return client


def test_t_c1_1_wiring_registers_both_registries(perm_app):
    assert "api_two_codes" in rbac.PROTECTED_ENDPOINTS
    assert "api_delete_code" in rbac.PROTECTED_ENDPOINTS
    assert "page_manage" in rbac.PROTECTED_ENDPOINTS
    assert rbac.PERMISSION_REQUIREMENTS["api_two_codes"] == frozenset(
        {"forecast.view", "importlog.view"}
    )
    assert rbac.PERMISSION_REQUIREMENTS["page_manage"] == frozenset({"user.manage"})


def test_t_c1_2_unauthenticated_api_401_and_page_302(perm_app):
    client = perm_app.test_client()
    api = client.get("/api/perm/two")
    assert api.status_code == 401
    assert api.get_json()["code"] == "unauthenticated"

    page = client.get("/perm/page")
    assert page.status_code == 302
    assert page.headers["Location"].endswith("/login")


def test_t_c1_3_allowed_runs_view(perm_app):
    with perm_app.app_context():
        user = _mk_user(roles=("system_admin",))
        token = _mk_session(user)
    rv = _client(perm_app, token).get("/api/perm/two")
    assert rv.status_code == 200
    assert rv.get_json() == {"ok": True}


def test_t_c1_4_missing_one_of_all_of(perm_app):
    with perm_app.app_context():
        # viewer có forecast.view nhưng KHÔNG có importlog.view
        user = _mk_user(roles=("viewer",))
        token = _mk_session(user)
    rv = _client(perm_app, token).get("/api/perm/two")
    assert rv.status_code == 403
    body = rv.get_json()
    assert body["code"] == "forbidden"
    assert body["missing"] == ["importlog.view"]


def test_t_c1_5_page_denied_403_html_no_redirect(perm_app):
    with perm_app.app_context():
        user = _mk_user(roles=("viewer",))  # không có user.manage
        token = _mk_session(user)
    rv = _client(perm_app, token).get("/perm/page")
    assert rv.status_code == 403
    assert "Location" not in rv.headers
    assert rv.headers["Content-Type"].startswith("text/html")
    assert "Không có quyền" in rv.get_data(as_text=True)


def test_t_c1_6_denied_writes_audit_with_action_and_missing(perm_app):
    with perm_app.app_context():
        user = _mk_user(roles=("viewer",))  # không có model.delete
        token = _mk_session(user)
        user_id = user.id
    rv = _client(perm_app, token).get("/api/perm/delete")
    assert rv.status_code == 403
    assert rv.get_json()["missing"] == ["model.delete"]

    with perm_app.app_context():
        row = db.session.execute(
            sa.select(AuditLog)
            .where(AuditLog.actor_user_id == user_id)
            .order_by(AuditLog.id.desc())
        ).scalars().first()
        assert row is not None, "thiếu audit denied"
        assert row.action == "model.delete"          # deny_action canonical
        assert row.result == "denied"
        assert row.object_type == "endpoint"
        assert row.object_id == "/api/perm/delete"
        assert row.detail["missing"] == ["model.delete"]
        assert row.detail["endpoint"] == "/api/perm/delete"
