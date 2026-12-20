# -*- coding: utf-8 -*-
"""T-C5-1..T-C5-7 — admin blueprint phần đọc (C5).

Chạy trên `hospital_forecast_test` qua conftest. App test riêng (không phụ
thuộc app.py) — đồng thời chứng minh `create_platform` đăng ký ĐÚNG MỘT LẦN
cả hai blueprint (T-C5-5).
"""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest
import sqlalchemy as sa
from flask import Flask

from platform_core import create_platform, db, security
from platform_core.models import AuditLog, AuthSession, User, UserRole
from platform_core.rbac import COOKIE_NAME
from platform_core.rbac_seed import PERMISSION_CATALOG, ROLE_MATRIX

sys.stdout.reconfigure(encoding="utf-8")

_created_users = []
_user_ids = {}  # tên gọi → user.id (thứ tự tạo không đáng tin — fixtures lazy)
_direct_audit_ids = []


def _mk_user(roles=(), *, username=None, status="active", email=None,
             display_name=None, key=None):
    user = User(
        username=username or f"admintest_{uuid4().hex[:12]}",
        password_hash=security.hash_password("TestPassword!123"),
        display_name=display_name,
        email=email,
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
    db.session.add(AuthSession(
        user_id=user.id,
        token_hash=security.hash_token(token),
        kind="web_cookie",
        expires_at=now + timedelta(hours=12),
        absolute_expires_at=now + timedelta(hours=24),
    ))
    db.session.commit()
    return token


def _mk_audit(actor, action, *, result="success", created_at=None):
    """Audit row trực tiếp — cho phép đặt created_at để test filter from/to."""
    log = AuditLog(
        actor_user_id=actor.id if actor is not None else None,
        actor_type="user" if actor is not None else "system",
        action=action,
        object_type="test_object",
        object_id="c5",
        result=result,
        detail={"probe": "test_admin_read"},
        created_at=created_at or datetime.now(timezone.utc),
    )
    db.session.add(log)
    db.session.commit()
    _direct_audit_ids.append(log.id)
    return log


def _cleanup():
    for log_id in _direct_audit_ids:
        db.session.execute(sa.text("DELETE FROM audit_logs WHERE id = :i"),
                           {"i": log_id})
    db.session.commit()
    _direct_audit_ids.clear()
    for uid in _created_users:
        db.session.execute(sa.text(
            "DELETE FROM audit_logs WHERE actor_user_id = :i"), {"i": uid})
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
    app = Flask("admin-read-test")
    create_platform(app)
    yield app
    with app.app_context():
        _cleanup()


@pytest.fixture(scope="module")
def admin_token(admin_app):
    with admin_app.app_context():
        admin = _mk_user(roles=("system_admin",), display_name="Admin C5",
                         key="admin")
        return _mk_session(admin)


@pytest.fixture(scope="module")
def viewer_token(admin_app):
    with admin_app.app_context():
        viewer = _mk_user(roles=("viewer",), display_name="Viewer C5",
                          key="viewer")
        return _mk_session(viewer)


def _client(app, token=None):
    client = app.test_client()
    if token:
        client.set_cookie(COOKIE_NAME, token)
    return client


# ---------------------------------------------------------------------------
# T-C5-1 — GET users: admin 200 + payload không password_hash + filter/pagination
# ---------------------------------------------------------------------------
def test_t_c5_1_get_users_admin_200_payload_filters_pagination(admin_app, admin_token):
    with admin_app.app_context():
        probe = _mk_user(roles=("viewer",), display_name="Tìm Tôi 5",
                         email="probe.c5@example.com", key="probe")
        probe_name = probe.username
        disabled = _mk_user(roles=("viewer",), status="disabled",
                            display_name="Bị Khóa", key="disabled")
        disabled_name = disabled.username

    client = _client(admin_app, admin_token)
    rv = client.get("/api/admin/users")
    assert rv.status_code == 200
    raw = rv.get_data(as_text=True)
    body = rv.get_json()
    assert set(body.keys()) == {"users", "total", "limit", "offset"}
    assert body["limit"] == 50 and body["offset"] == 0
    assert body["total"] >= 3  # admin + probe + disabled
    for u in body["users"]:
        # T6 — payload thêm activated_at (phân biệt disabled từng/chưa từng active)
        assert set(u.keys()) == {
            "id", "username", "display_name", "email", "status",
            "roles", "last_login_at", "activated_at", "created_at",
        }
    assert "password_hash" not in raw
    admin_row = next(u for u in body["users"] if u["roles"])
    assert "system_admin" in admin_row["roles"]
    assert admin_row["status"] == "active"

    # filter search (khớp username)
    rv = client.get(f"/api/admin/users?search={probe_name}")
    assert rv.status_code == 200
    assert rv.get_json()["total"] == 1
    assert rv.get_json()["users"][0]["email"] == "probe.c5@example.com"

    # filter search theo display_name có dấu
    rv = client.get("/api/admin/users?search=T%C3%ACm%20T%C3%B4i")
    assert rv.get_json()["total"] >= 1

    # filter status — thu hẹp bằng search unique (DB test còn tồn dư của run cũ)
    rv = client.get(f"/api/admin/users?search={probe_name}&status=disabled")
    assert rv.get_json()["total"] == 0  # probe đang active
    rv = client.get(f"/api/admin/users?search={probe_name}&status=active")
    assert rv.get_json()["total"] == 1
    assert rv.get_json()["users"][0]["status"] == "active"
    rv = client.get(f"/api/admin/users?search={disabled_name}&status=disabled")
    assert rv.get_json()["total"] == 1
    assert rv.get_json()["users"][0]["status"] == "disabled"

    # status sai → 400
    rv = client.get("/api/admin/users?status=bogus")
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "invalid_status"

    # pagination limit/offset
    rv = client.get("/api/admin/users?limit=1&offset=0")
    p0 = rv.get_json()
    assert len(p0["users"]) == 1 and p0["total"] >= 3
    rv = client.get("/api/admin/users?limit=1&offset=1")
    p1 = rv.get_json()
    assert p1["users"][0]["id"] != p0["users"][0]["id"]

    # limit vượt trần / limit 0 / offset âm / không phải số → 400
    for qs in ("limit=201", "limit=0", "offset=-1", "limit=abc"):
        assert client.get(f"/api/admin/users?{qs}").status_code == 400


# ---------------------------------------------------------------------------
# T-C5-2 — GET roles/permissions: 5 role + user_count, 14 permission
# ---------------------------------------------------------------------------
def test_t_c5_2_get_roles_and_permissions_catalog(admin_app, admin_token):
    client = _client(admin_app, admin_token)

    rv = client.get("/api/admin/roles")
    assert rv.status_code == 200
    roles = rv.get_json()["roles"]
    assert len(roles) == 5
    by_name = {r["name"]: r for r in roles}
    for name, perms in ROLE_MATRIX.items():
        assert by_name[name]["permissions"] == sorted(perms)
        assert isinstance(by_name[name]["user_count"], int)
    assert by_name["system_admin"]["user_count"] >= 1  # admin giữ system_admin
    assert {"description"} <= set(by_name["system_admin"].keys())

    rv = client.get("/api/admin/permissions")
    assert rv.status_code == 200
    perms = rv.get_json()["permissions"]
    assert len(perms) == 14
    assert {p["code"] for p in perms} == {c for c, _ in PERMISSION_CATALOG}
    assert all(p["description"] for p in perms)


# ---------------------------------------------------------------------------
# T-C5-3 — GET audit-logs: admin 200 + filter action/result/actor/from/to + phân trang
# ---------------------------------------------------------------------------
def test_t_c5_3_get_audit_logs_filters_pagination(admin_app, admin_token):
    # action prefix unique theo run — DB test còn dữ liệu tồn dư của module khác
    run = uuid4().hex[:8]
    action_a, action_b = f"probe.{run}.a", f"probe.{run}.b"
    with admin_app.app_context():
        actor = db.session.get(User, _user_ids["admin"])
        old = _mk_audit(actor, action_a,
                        created_at=datetime.now(timezone.utc) - timedelta(days=3))
        _mk_audit(actor, action_b, result="denied",
                  created_at=datetime.now(timezone.utc) - timedelta(days=1))
        fresh = _mk_audit(actor, action_a, created_at=datetime.now(timezone.utc))
        actor_id = actor.id
        old_id, fresh_id = old.id, fresh.id

    client = _client(admin_app, admin_token)
    rv = client.get(f"/api/admin/audit-logs?action={action_a}")
    assert rv.status_code == 200
    body = rv.get_json()
    assert body["total"] == 2
    assert all(l["action"] == action_a for l in body["logs"])
    # mới nhất trước (order created_at desc)
    assert body["logs"][0]["id"] == fresh_id

    rv = client.get(f"/api/admin/audit-logs?action={action_b}&result=denied")
    assert rv.get_json()["total"] == 1
    assert rv.get_json()["logs"][0]["action"] == action_b

    rv = client.get(f"/api/admin/audit-logs?actor_id={actor_id}")
    assert rv.get_json()["total"] == 3
    assert rv.get_json()["logs"][0]["actor_username"] is not None

    # from/to — chỉ giữ dòng 3 ngày trước
    d_from = (datetime.now(timezone.utc) - timedelta(days=4)).strftime("%Y-%m-%d")
    d_to = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%d")
    rv = client.get(f"/api/admin/audit-logs?action={action_a}&from={d_from}&to={d_to}")
    assert rv.get_json()["total"] == 1
    assert rv.get_json()["logs"][0]["id"] == old_id

    # sai tham số → 400
    for qs in ("result=bogus", "actor_id=xyz", "from=not-a-date",
               "to=2026-13-99", "limit=500"):
        assert client.get(f"/api/admin/audit-logs?{qs}").status_code == 400

    # pagination trên audit-logs
    rv = client.get(f"/api/admin/audit-logs?action={action_a}&limit=1&offset=1")
    assert rv.get_json()["total"] == 2 and len(rv.get_json()["logs"]) == 1
    assert rv.get_json()["logs"][0]["id"] == old_id

    # payload đầy đủ trường, không rò hash
    log = body["logs"][0]
    assert set(log.keys()) == {
        "id", "created_at", "actor_type", "actor_user_id", "actor_username",
        "action", "object_type", "object_id", "result", "detail",
        "ip_address",
    }
    assert "password_hash" not in rv.get_data(as_text=True)
    assert log["actor_user_id"] == actor_id


# ---------------------------------------------------------------------------
# T-C5-4 — user thường thiếu user.manage → 403 + audit denied; thiếu audit.view
# trên audit-logs → 403
# ---------------------------------------------------------------------------
def test_t_c5_4_viewer_denied_403_audit_denied(admin_app, admin_token, viewer_token):
    with admin_app.app_context():
        viewer_id = _user_ids["viewer"]
    client = _client(admin_app, viewer_token)

    for path in ("/api/admin/users", "/api/admin/roles", "/api/admin/permissions"):
        rv = client.get(path)
        assert rv.status_code == 403, path
        body = rv.get_json()
        assert body["code"] == "forbidden"
        assert body["missing"] == ["user.manage"]

    rv = client.get("/api/admin/audit-logs")
    assert rv.status_code == 403
    assert rv.get_json()["missing"] == ["audit.view"]  # viewer không có audit.view

    with admin_app.app_context():
        rows = db.session.execute(
            sa.select(AuditLog).where(
                AuditLog.actor_user_id == viewer_id,
                AuditLog.result == "denied",
            ).order_by(AuditLog.id.desc()).limit(4)
        ).scalars().all()
        assert len(rows) >= 4
        for row in rows:
            assert row.action == "permission.denied"
            assert row.detail["endpoint"] in (
                "/api/admin/users", "/api/admin/roles",
                "/api/admin/permissions", "/api/admin/audit-logs",
            )
            assert sorted(row.detail["required"]) == (
                ["audit.view"] if row.detail["endpoint"].endswith("audit-logs")
                else ["user.manage"]
            )


# ---------------------------------------------------------------------------
# T-C5-5 — create_platform đăng ký CẢ HAI blueprint đúng một lần
# ---------------------------------------------------------------------------
def test_t_c5_5_both_blueprints_registered_exactly_once(admin_app):
    # app fixture đã boot qua create_platform — kiểm url_map của nó
    endpoints = {rule.endpoint for rule in admin_app.url_map.iter_rules()}
    assert "admin_api.list_users" in endpoints
    assert "admin_api.list_roles" in endpoints
    assert "admin_api.list_permissions" in endpoints
    assert "admin_api.list_audit_logs" in endpoints
    assert "admin_page.admin_page" in endpoints

    # boot lần 2 (app riêng) — không nhân đôi/trùng registry toàn cục
    app2 = Flask("admin-read-test-2")
    create_platform(app2)
    endpoints2 = [rule.endpoint for rule in app2.url_map.iter_rules()]
    assert endpoints2.count("admin_api.list_users") == 1
    assert endpoints2.count("admin_page.admin_page") == 1

    # không cookie: 4 API GET → 401; trang /admin → 302 /login (bất biến 10)
    fresh = _client(admin_app)
    for path in ("/api/admin/users", "/api/admin/roles",
                 "/api/admin/permissions", "/api/admin/audit-logs"):
        rv = fresh.get(path)
        assert rv.status_code == 401, path
        assert rv.get_json()["code"] == "unauthenticated"
    rv = fresh.get("/admin")
    assert rv.status_code == 302
    assert rv.headers["Location"].endswith("/login")


# ---------------------------------------------------------------------------
# T-C5-6 — grep MODEL_STATE_LOCK trong admin_routes.py = 0
# ---------------------------------------------------------------------------
def test_t_c5_6_no_model_state_lock_in_admin_routes():
    source = (Path(__file__).resolve().parents[1] / "admin_routes.py").read_text(
        encoding="utf-8")
    assert "MODEL_STATE_LOCK" not in source
    assert "synchronized_model_state" not in source


# ---------------------------------------------------------------------------
# T-C5-7 — url_map: 4 rule GET /api/admin/* + 1 rule /admin, không trùng
# ---------------------------------------------------------------------------
def test_t_c5_7_url_map_shape(admin_app):
    """C6 cập nhật: url_map giờ có cả mutation routes — test kiểm (a) đúng 4
    rule GET đọc, (b) 1 rule page /admin, (c) không URL/method trùng; tổng
    11 rule API + 1 page khẳng định lại ở T-C10-4 sau C7."""
    api_rules = []
    page_rules = []
    for rule in admin_app.url_map.iter_rules():
        if rule.endpoint.startswith("admin_api."):
            api_rules.append(rule)
        if rule.endpoint.startswith("admin_page."):
            page_rules.append(rule)

    # 4 rule GET đọc phải tồn tại và là GET
    get_read = {str(r) for r in api_rules if "GET" in r.methods}
    assert {"/api/admin/users", "/api/admin/roles", "/api/admin/permissions",
            "/api/admin/audit-logs"} <= get_read

    # đúng 1 rule page /admin — admin_page_bp KHÔNG tạo prefix /api/admin
    assert len(page_rules) == 1
    assert str(page_rules[0]) == "/admin"

    # không cặp (method, path) trùng giữa các rule admin (không đăng ký lặp)
    pairs = []
    for r in api_rules + page_rules:
        for m in r.methods - {"HEAD", "OPTIONS"}:
            pairs.append((m, str(r)))
    assert len(pairs) == len(set(pairs))

    with admin_app.test_request_context():
        from flask import url_for
        assert url_for("admin_api.list_users") == "/api/admin/users"
        assert url_for("admin_page.admin_page") == "/admin"
