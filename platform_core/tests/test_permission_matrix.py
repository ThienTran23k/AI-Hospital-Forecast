# -*- coding: utf-8 -*-
"""T-C2-1..T-C2-5 — ma trận 5 role × 12 endpoint + bất biến + D-45 (C2).

T-C2-1 nằm trong `test_release_invariant.py` (registry/ma trận tĩnh).
File này bổ sung:
- T-C2-2: parametrize 5 role × 12 endpoint (60 case).
- T-C2-3: decorator trong suốt về body (8 GET view) — kèm quy trình
  byte-compare thủ công với baseline `phase2-auth-done` ghi trong báo cáo.
- T-C2-4: không cookie → 12 API 401, `/` 302, health 200 (bất biến 10).
- T-C2-5: action audit denial theo bảng §5.1 (gồm retrain 3 tập thiếu).
"""
import sys
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import sqlalchemy as sa
from flask import g

import app as app_module
from platform_core import db, rbac, rbac_seed, security
from platform_core.auth_routes import csrf_token_for
from platform_core.models import AuditLog, AuthSession, User, UserRole
from platform_core.rbac import COOKIE_NAME, Identity

sys.stdout.reconfigure(encoding="utf-8")

ROLES = ("system_admin", "data_operator", "model_approver", "analyst_manager", "viewer")

# 12 endpoint tĩnh (activate_model là view động — kiểm ở C3)
ENDPOINTS = [
    ("index", "GET", "/", None),
    ("get_forecast", "GET", "/api/forecast?horizon=0", None),
    ("list_forecast_runs", "GET", "/api/forecast-runs", None),
    ("create_forecast_run", "POST", "/api/forecast-runs", {}),
    ("export_forecast_run_csv", "GET",
     "/api/forecast-runs/phase3_missing/export.csv", None),
    ("list_models", "GET", "/api/models", None),
    ("retrain_model", "POST", "/api/retrain", None),
    ("delete_model", "POST", "/api/delete_model", {}),
    ("get_import_logs", "GET", "/api/import-logs", None),
    ("get_import_log_detail", "GET", "/api/import-logs/phase3_missing", None),
    ("validate_actual_upload", "POST", "/api/validate-upload", None),
    ("get_analytics_data", "GET", "/api/analytics/data", None),
]

REQUIRED = {
    "index": {"forecast.view"},
    "get_forecast": {"forecast.view"},
    "list_forecast_runs": {"forecast.view"},
    "create_forecast_run": {"forecast.run.create"},
    "export_forecast_run_csv": {"report.export"},
    "list_models": {"forecast.view"},
    "retrain_model": {"data.upload", "model.retrain"},
    "delete_model": {"model.delete"},
    "get_import_logs": {"importlog.view"},
    "get_import_log_detail": {"importlog.view"},
    "validate_actual_upload": {"data.validate"},
    "get_analytics_data": {"analytics.view"},
}

_created_users = []
_clients = {}


def _mk_user(role_name):
    user = User(
        username=f"matrix_{role_name[:6]}_{uuid4().hex[:10]}",
        password_hash=security.hash_password("TestPassword!123"),
        display_name=f"Matrix {role_name}",
        status="active",
        must_change_password=False,
    )
    db.session.add(user)
    db.session.flush()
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
    sess = AuthSession(
        user_id=user.id,
        token_hash=security.hash_token(token),
        kind="web_cookie",
        expires_at=now + timedelta(hours=12),
        absolute_expires_at=now + timedelta(hours=24),
    )
    db.session.add(sess)
    db.session.commit()
    return token, sess.id


def _cleanup():
    ids = list(_created_users)
    if ids:
        db.session.execute(sa.text(
            "DELETE FROM audit_logs WHERE actor_user_id = ANY(:ids)"), {"ids": ids})
        db.session.execute(sa.text(
            "DELETE FROM auth_sessions WHERE user_id = ANY(:ids)"), {"ids": ids})
        db.session.execute(sa.text(
            "DELETE FROM user_roles WHERE user_id = ANY(:ids)"), {"ids": ids})
        db.session.execute(sa.text(
            "DELETE FROM users WHERE id = ANY(:ids)"), {"ids": ids})
        db.session.commit()
    _created_users.clear()
    _clients.clear()


@pytest.fixture(scope="module", autouse=True)
def matrix_users():
    with app_module.app.app_context():
        for role_name in ROLES:
            user = _mk_user(role_name)
            token, sid = _mk_session(user)
            client = app_module.app.test_client()
            client.set_cookie(COOKIE_NAME, token)
            _clients[role_name] = (client, csrf_token_for(sid), user.id)
    yield
    with app_module.app.app_context():
        _cleanup()


def _request(role_name, method, path, json_body):
    client, csrf, _ = _clients[role_name]
    headers = {"X-CSRF-Token": csrf} if method != "GET" else {}
    if json_body is not None:
        return client.open(path, method=method, json=json_body, headers=headers)
    return client.open(path, method=method, headers=headers)


@pytest.mark.parametrize("role_name", ROLES)
@pytest.mark.parametrize(
    "endpoint,method,path,json_body", ENDPOINTS,
    ids=[item[0] for item in ENDPOINTS],
)
def test_t_c2_2_permission_matrix(role_name, endpoint, method, path, json_body):
    required = REQUIRED[endpoint]
    granted = set(rbac_seed.ROLE_MATRIX[role_name])
    allowed = required <= granted
    rv = _request(role_name, method, path, json_body)

    if allowed:
        assert rv.status_code != 403, (
            f"{role_name} PHẢI được phép {method} {path}, nhận 403: "
            f"{rv.get_data(as_text=True)[:200]}"
        )
        assert rv.status_code != 401
    else:
        assert rv.status_code == 403, (
            f"{role_name} PHẢI bị chặn {method} {path}, nhận {rv.status_code}"
        )
        if not path.startswith("/api/"):
            assert rv.headers["Content-Type"].startswith("text/html")
            return
        body = rv.get_json()
        assert body["code"] == "forbidden"
        assert body["missing"] == sorted(required - granted)


def test_t_c2_3_decorator_is_body_transparent_for_get_views():
    """Body qua decorator == body gọi thẳng view (8 GET).

    Quy trình T-C2-3 đầy đủ (byte-compare với tag `phase2-auth-done`) được
    chạy trước/sau khi swap decorator và ghi hash trong báo cáo C2; test này
    khẳng định decorator không thêm/bớt byte nào trên cùng process.
    """
    role_name = "system_admin"
    client, _csrf, _uid = _clients[role_name]
    get_views = [
        ("index", "/", {}),
        ("get_forecast", "/api/forecast", {}),
        ("list_forecast_runs", "/api/forecast-runs", {}),
        ("list_models", "/api/models", {}),
        ("get_import_logs", "/api/import-logs", {}),
        ("get_import_log_detail", "/api/import-logs/phase3_missing_id",
         {"import_id": "phase3_missing_id"}),
        ("export_forecast_run_csv",
         "/api/forecast-runs/phase3_missing_run/export.csv",
         {"run_id": "phase3_missing_run"}),
        ("get_analytics_data", "/api/analytics/data", {}),
    ]
    for endpoint, path, kwargs in get_views:
        wrapped = client.get(path)
        view = app_module.app.view_functions[endpoint]
        while hasattr(view, "__wrapped__"):
            view = view.__wrapped__
        with app_module.app.test_request_context(path):
            raw = app_module.app.make_response(view(**kwargs))
        assert wrapped.status_code == raw.status_code, (
            f"{endpoint}: status {wrapped.status_code} != {raw.status_code}"
        )
        assert wrapped.get_data() == raw.get_data(), (
            f"{endpoint}: body khác sau decorator"
        )


def test_t_c2_4_unauthenticated_unchanged():
    client = app_module.app.test_client()
    api_cases = [
        ("GET", "/api/forecast"),
        ("GET", "/api/forecast-runs"),
        ("POST", "/api/forecast-runs"),
        ("GET", "/api/forecast-runs/x/export.csv"),
        ("GET", "/api/models"),
        ("POST", "/api/retrain"),
        ("POST", "/api/delete_model"),
        ("GET", "/api/import-logs"),
        ("GET", "/api/import-logs/x"),
        ("POST", "/api/validate-upload"),
        ("GET", "/api/analytics/data"),
        ("POST", "/api/activate"),
    ]
    for method, path in api_cases:
        rv = client.open(path, method=method)
        assert rv.status_code == 401, f"{method} {path} -> {rv.status_code}"
        assert rv.get_json()["code"] == "unauthenticated"

    page = client.get("/")
    assert page.status_code == 302
    assert page.headers["Location"].endswith("/login")
    assert client.get("/api/health").status_code == 200


def _latest_denial(user_id, path):
    return db.session.execute(
        sa.select(AuditLog)
        .where(
            AuditLog.actor_user_id == user_id,
            AuditLog.object_id == path,
            AuditLog.result == "denied",
        )
        .order_by(AuditLog.id.desc())
    ).scalars().first()


def test_t_c2_5_denial_action_matrix():
    cases = [
        # role, method, path, body, expected_action, expected_missing
        ("viewer", "POST", "/api/forecast-runs", {},
         "permission.denied", ["forecast.run.create"]),
        ("viewer", "GET", "/api/forecast-runs/x/export.csv", None,
         "permission.denied", ["report.export"]),
        ("model_approver", "POST", "/api/retrain", None,
         "model.retrain", ["data.upload", "model.retrain"]),
        ("data_operator", "POST", "/api/delete_model", {},
         "model.delete", ["model.delete"]),
        ("analyst_manager", "GET", "/api/import-logs", None,
         "permission.denied", ["importlog.view"]),
        ("viewer", "POST", "/api/validate-upload", None,
         "data.validate", ["data.validate"]),
    ]
    with app_module.app.app_context():
        for role_name, method, path, body, action, missing in cases:
            _client, _csrf, user_id = _clients[role_name]
            rv = _request(role_name, method, path, body)
            assert rv.status_code == 403, f"{role_name} {path}: {rv.status_code}"
            row = _latest_denial(user_id, path)
            assert row is not None, f"thiếu audit denial {role_name} {path}"
            assert row.action == action, f"{path}: {row.action} != {action}"
            assert row.result == "denied"
            assert row.detail["missing"] == missing, (
                f"{path}: missing {row.detail['missing']} != {missing}"
            )
            db.session.expire_all()

        # Retrain: 3 tập thiếu — action luôn model.retrain, missing độc lập.
        _client, _csrf, user_id = _clients["viewer"]
        user = db.session.get(User, user_id)

        @rbac.require_permission("data.upload", "model.retrain",
                                 deny_action="model.retrain")
        def _synthetic_retrain():
            return "allowed"

        subsets = [
            (["model.retrain"], ["data.upload"]),
            (["data.upload"], ["model.retrain"]),
            ([], ["data.upload", "model.retrain"]),
        ]
        for permissions, missing in subsets:
            with app_module.app.test_request_context("/api/_synthetic_retrain"):
                g.identity = Identity(user=user, auth_session=None,
                                      permissions=list(permissions))
                result = _synthetic_retrain()
                assert result[1] == 403
                assert result[0].get_json()["missing"] == missing
            row = _latest_denial(user_id, "/api/_synthetic_retrain")
            assert row.action == "model.retrain"
            assert row.detail["missing"] == missing
            db.session.expire_all()
