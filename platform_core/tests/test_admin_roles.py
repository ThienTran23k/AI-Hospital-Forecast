# -*- coding: utf-8 -*-
"""T-C7-1..T-C7-8 — PUT roles nguyên khối: SoD + last-admin (C7).

Trình tự §10: advisory lock → SoD (tái dùng sod_violations) → last-admin
guard (enforce_last_admin) → audit diff → COMMIT. Vi phạm → rollback + 409
nguyên khối + audit denial transaction riêng. D-46: `roles: []` → 400.
"""
import sys
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import sqlalchemy as sa
from flask import Flask

from platform_core import create_platform, db, rbac_seed, security
from platform_core.auth_routes import csrf_token_for
from platform_core.models import AuditLog, AuthSession, User, UserRole
from platform_core.rbac import COOKIE_NAME

sys.stdout.reconfigure(encoding="utf-8")

ORIGIN = "http://localhost:5000"
_created_users = []
_user_ids = {}


def _mk_user(roles=(), *, username=None, status="active", key=None):
    user = User(
        username=username or f"adm7_{uuid4().hex[:12]}",
        password_hash=security.hash_password("TestPassword!123"),
        status=status,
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
    if key:
        _user_ids[key] = user.id
    return user


def _mk_session(user):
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
    return token, csrf_token_for(sess.id)


def _cleanup():
    for uid in reversed(_created_users):
        db.session.execute(sa.text(
            "UPDATE users SET created_by = NULL WHERE created_by = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM audit_logs WHERE actor_user_id = :i OR object_id = :s"),
            {"i": uid, "s": str(uid)})
        db.session.execute(sa.text(
            "DELETE FROM auth_sessions WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM user_roles WHERE user_id = :i OR granted_by = :i"),
            {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM users WHERE id = :i"), {"i": uid})
    db.session.commit()
    _created_users.clear()
    _user_ids.clear()


def _drop(uid):
    """Xóa ngay một user test + phụ thuộc (dùng trong test, không đợi teardown) —
    tránh để lại admin active cản trở các test last-admin phía sau."""
    db.session.execute(sa.text(
        "UPDATE users SET created_by = NULL WHERE created_by = :i"), {"i": uid})
    db.session.execute(sa.text(
        "DELETE FROM audit_logs WHERE actor_user_id = :i OR object_id = :s"),
        {"i": uid, "s": str(uid)})
    db.session.execute(sa.text(
        "DELETE FROM auth_sessions WHERE user_id = :i"), {"i": uid})
    db.session.execute(sa.text(
        "DELETE FROM user_roles WHERE user_id = :i OR granted_by = :i"),
        {"i": uid})
    db.session.execute(sa.text(
        "DELETE FROM users WHERE id = :i"), {"i": uid})
    db.session.commit()
    if uid in _created_users:
        _created_users.remove(uid)


def _validate_seed_ok(app):
    """T-C7-7 — sau mutation, validate_seed() phải PASS (không SoD trong DB)."""
    with app.app_context():
        rbac_seed.validate_seed(db.session.connection())


@pytest.fixture(scope="module")
def roles_app():
    app = Flask("admin-roles-test")
    create_platform(app)
    app.config["WEB_ALLOWED_ORIGINS"] = [ORIGIN]
    yield app
    with app.app_context():
        _cleanup()


@pytest.fixture(scope="module")
def admin_auth(roles_app):
    with roles_app.app_context():
        admin = _mk_user(roles=("system_admin",), key="admin")
        return _mk_session(admin)


def _client(app, token, csrf):
    client = app.test_client()
    client.set_cookie(COOKIE_NAME, token)
    return client


# ---------------------------------------------------------------------------
# T-C7-1 — PUT roles nguyên khối: thay tập; audit diff từng role; không audit
# role giữ nguyên
# ---------------------------------------------------------------------------
def test_t_c7_1_put_roles_atomic_diff_audit(roles_app, admin_auth):
    token, csrf = admin_auth
    client = _client(roles_app, token, csrf)
    with roles_app.app_context():
        target = _mk_user(roles=("viewer",), key="diff")
        target_id = target.id

    # viewer → viewer + analyst_manager: chỉ analyst_manager được grant
    rv = client.put(f"/api/admin/users/{target_id}/roles",
                    json={"roles": ["viewer", "analyst_manager"]},
                    headers={"X-CSRF-Token": csrf})
    assert rv.status_code == 200
    assert sorted(rv.get_json()["user"]["roles"]) == ["analyst_manager", "viewer"]
    with roles_app.app_context():
        grants = db.session.execute(
            sa.select(AuditLog).where(
                AuditLog.action == "user.role.granted",
                AuditLog.object_id == str(target_id))
        ).scalars().all()
        revokes = db.session.execute(
            sa.select(AuditLog).where(
                AuditLog.action == "user.role.revoked",
                AuditLog.object_id == str(target_id))
        ).scalars().all()
        assert len(grants) == 1 and grants[0].detail["role"] == "analyst_manager"
        assert grants[0].detail["granted_by"] == _user_ids["admin"]
        assert len(revokes) == 0  # viewer giữ nguyên → không audit thừa

    # rút analyst_manager → một dòng user.role.revoked
    rv = client.put(f"/api/admin/users/{target_id}/roles",
                    json={"roles": ["viewer"]},
                    headers={"X-CSRF-Token": csrf})
    assert rv.status_code == 200
    with roles_app.app_context():
        revokes = db.session.execute(
            sa.select(AuditLog).where(
                AuditLog.action == "user.role.revoked",
                AuditLog.object_id == str(target_id))
        ).scalars().all()
        assert len(revokes) == 1 and revokes[0].detail["role"] == "analyst_manager"
        assert revokes[0].detail["revoked_by"] == _user_ids["admin"]
    _validate_seed_ok(roles_app)


# ---------------------------------------------------------------------------
# T-C7-2 — SoD → 409 sod_conflict NGUYÊN KHỐI: không partial, không audit success
# ---------------------------------------------------------------------------
def test_t_c7_2_put_roles_sod_conflict_atomic(roles_app, admin_auth):
    token, csrf = admin_auth
    client = _client(roles_app, token, csrf)
    with roles_app.app_context():
        target = _mk_user(roles=("viewer",), key="sod")
        target_id = target.id

    rv = client.put(f"/api/admin/users/{target_id}/roles",
                    json={"roles": ["data_operator", "model_approver"]},
                    headers={"X-CSRF-Token": csrf})
    assert rv.status_code == 409
    assert rv.get_json()["code"] == "sod_conflict"

    with roles_app.app_context():
        # nguyên khối — tập role KHÔNG đổi, không partial grant
        roles = db.session.execute(sa.text(
            "SELECT r.name FROM user_roles ur JOIN roles r ON r.id=ur.role_id "
            "WHERE ur.user_id = :i"), {"i": target_id}).scalars().all()
        assert roles == ["viewer"]
        # không có audit success cho target; denial có vết (transaction riêng)
        success = db.session.execute(
            sa.select(sa.func.count()).select_from(AuditLog).where(
                AuditLog.object_id == str(target_id),
                AuditLog.result == "success")).scalar_one()
        assert success == 0
        denial = db.session.execute(
            sa.select(AuditLog).where(
                AuditLog.action == "user.role.granted",
                AuditLog.result == "denied",
                AuditLog.object_id == str(target_id))
            .order_by(AuditLog.id.desc()).limit(1)).scalars().first()
        assert denial is not None
        assert denial.detail["reason"] == "sod_conflict"
    _validate_seed_ok(roles_app)


# ---------------------------------------------------------------------------
# T-C7-3 — Exception: user có system_admin ghép được operator + approver
# ---------------------------------------------------------------------------
def test_t_c7_3_put_roles_sod_exception_system_admin(roles_app, admin_auth):
    token, csrf = admin_auth
    client = _client(roles_app, token, csrf)
    with roles_app.app_context():
        target = _mk_user(roles=("system_admin",), key="exc")
        target_id = target.id

    rv = client.put(f"/api/admin/users/{target_id}/roles",
                    json={"roles": ["system_admin", "data_operator",
                                    "model_approver"]},
                    headers={"X-CSRF-Token": csrf})
    assert rv.status_code == 200
    assert sorted(rv.get_json()["user"]["roles"]) == [
        "data_operator", "model_approver", "system_admin"]
    with roles_app.app_context():
        _drop(_user_ids["exc"])
    _validate_seed_ok(roles_app)


# ---------------------------------------------------------------------------
# T-C7-4 — PUT rút admin khỏi admin cuối → 409 last_admin_protection + audit denied
# ---------------------------------------------------------------------------
def test_t_c7_4_put_roles_last_admin_409(roles_app, admin_auth):
    token, csrf = admin_auth
    client = _client(roles_app, token, csrf)
    with roles_app.app_context():
        # admin2 tạm — để rút khỏi tập admin qua API (requester=admin còn active)
        admin2 = _mk_user(roles=("system_admin",), key="admin2")
        admin2_id = admin2.id
        rv = client.put(f"/api/admin/users/{admin2_id}/roles",
                        json={"roles": ["viewer"]},
                        headers={"X-CSRF-Token": csrf})
        assert rv.status_code == 200  # requester vẫn là admin active
        admin_id = _user_ids["admin"]
        # tạm disable admin_test (pattern T-C8-0b GĐ2 — snapshot + restore trong
        # finally, D-41) để requester là admin active DUY NHẤT
        prev = db.session.execute(sa.text(
            "SELECT status FROM users WHERE username='admin_test'")).scalar_one()
        db.session.execute(sa.text(
            "UPDATE users SET status='disabled' WHERE username='admin_test'"))
        db.session.commit()
    try:
        rv = client.put(f"/api/admin/users/{admin_id}/roles",
                        json={"roles": ["viewer"]},
                        headers={"X-CSRF-Token": csrf})
        assert rv.status_code == 409
        assert rv.get_json()["code"] == "last_admin_protection"
        with roles_app.app_context():
            # rollback — requester vẫn giữ system_admin
            roles = db.session.execute(sa.text(
                "SELECT r.name FROM user_roles ur JOIN roles r ON r.id=ur.role_id "
                "WHERE ur.user_id = :i"), {"i": admin_id}).scalars().all()
            assert "system_admin" in roles
            denial = db.session.execute(
                sa.select(AuditLog).where(
                    AuditLog.action == "user.role.revoked",
                    AuditLog.result == "denied",
                    AuditLog.object_id == str(admin_id))
                .order_by(AuditLog.id.desc()).limit(1)).scalars().first()
            assert denial is not None
            assert denial.detail["reason"] == "last_admin_protection"
    finally:
        with roles_app.app_context():
            db.session.execute(sa.text(
                "UPDATE users SET status = :s WHERE username='admin_test'"),
                {"s": prev})
            db.session.commit()
            _drop(admin2_id)
    _validate_seed_ok(roles_app)


# ---------------------------------------------------------------------------
# T-C7-5 — PUT roles rỗng → 400 (D-46); role lạ → 400 unknown_role
# ---------------------------------------------------------------------------
def test_t_c7_5_put_roles_validation(roles_app, admin_auth):
    token, csrf = admin_auth
    client = _client(roles_app, token, csrf)
    with roles_app.app_context():
        target = _mk_user(roles=("viewer",), key="val")
        target_id = target.id

    rv = client.put(f"/api/admin/users/{target_id}/roles", json={"roles": []},
                    headers={"X-CSRF-Token": csrf})
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "invalid_roles"  # D-46 — kể cả target active

    rv = client.put(f"/api/admin/users/{target_id}/roles",
                    json={"roles": ["not_a_role"]},
                    headers={"X-CSRF-Token": csrf})
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "unknown_role"

    # 404 user lạ
    rv = client.put("/api/admin/users/99999999/roles", json={"roles": ["viewer"]},
                    headers={"X-CSRF-Token": csrf})
    assert rv.status_code == 404


# ---------------------------------------------------------------------------
# T-C7-6 — target disabled bị rút admin → KHÔNG tính losing (đếm chỉ active)
# ---------------------------------------------------------------------------
def test_t_c7_6_put_roles_disabled_target_not_losing(roles_app, admin_auth):
    token, csrf = admin_auth
    client = _client(roles_app, token, csrf)
    with roles_app.app_context():
        # target admin bị disable qua API (requester=admin vẫn active)
        target = _mk_user(roles=("system_admin",), key="dis_t")
        target_id = target.id
    rv = client.patch(f"/api/admin/users/{target_id}", json={"status": "disabled"},
                      headers={"X-CSRF-Token": csrf})
    assert rv.status_code == 200

    # rút system_admin khỏi target DISABLED → cho phép (không tính losing)
    rv = client.put(f"/api/admin/users/{target_id}/roles",
                    json={"roles": ["viewer"]},
                    headers={"X-CSRF-Token": csrf})
    assert rv.status_code == 200
    assert rv.get_json()["user"]["roles"] == ["viewer"]
    with roles_app.app_context():
        _drop(target_id)
    _validate_seed_ok(roles_app)


# ---------------------------------------------------------------------------
# T-C7-8 — sod_violations tái dùng, không viết logic SoD mới (grep import)
# ---------------------------------------------------------------------------
def test_t_c7_8_reuse_sod_violations_no_new_logic():
    from pathlib import Path
    source = (Path(__file__).resolve().parents[1] / "admin_routes.py").read_text(
        encoding="utf-8")
    # T6 — admin_routes import thêm invitations (issue_activation cùng transaction)
    assert "from platform_core import audit, db, invitations, rbac, rbac_seed, security" in source
    assert "sod_violations" in source
    # không định nghĩa lại logic SoD / SOD_RULES trong admin_routes
    assert "def sod_violations" not in source
    assert "SOD_RULES = " not in source
