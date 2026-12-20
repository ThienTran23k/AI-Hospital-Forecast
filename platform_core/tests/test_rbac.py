# -*- coding: utf-8 -*-
"""T-7-1..T-7-8 + T-7-10 + T-7-11 — pytest test_rbac.py trên `hospital_forecast_test`
(Quy tắc 4 — conftest trỏ DB test trước import app).

- T-7-1..T-7-7: integration ([db]) — session/user thật trên DB test.
- T-7-8: DEBUG ± FLASK_DEBUG (unit).
- T-7-10: 503 fail-closed mapping (mock — D-33).
- T-7-11: SECRET_KEY fail-loud (unit — cô lập load_dotenv).

Tài khoản/session test: user tạm tạo trực tiếp qua ORM trên DB test (fixture
dọn sạch sau module — xóa audit_logs → auth_sessions → user_roles → users);
KHÔNG dùng init-admin (B8), KHÔNG đụng DB chính.
"""
import os
import sys
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import sqlalchemy as sa
from flask import Flask, g, jsonify

from platform_core import audit, create_platform, db, rbac, rbac_seed, security
from platform_core.models import AuditLog, AuthSession, Role, User, UserRole
from platform_core.rbac import COOKIE_NAME

sys.stdout.reconfigure(encoding="utf-8")

# ---------------------------------------------------------------------------
# Helpers + fixture
# ---------------------------------------------------------------------------

_created_users = []
_created_audit_ids = []


def _mk_user(username=None, status="active", roles=()):
    """Tạo user tạm trên DB test (app context đang mở) + gán role nếu có."""
    username = username or f"rbactest_{uuid4().hex[:12]}"
    user = User(
        username=username,
        password_hash=security.hash_password("TestPassword!123"),
        display_name="RBAC Test",
        status=status,
        must_change_password=False,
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


def _mk_session(user, slide_hours=12, absolute_hours=24, revoked=False,
                last_seen_override=None):
    """Tạo auth_sessions cho user; trả token gốc (chỉ lưu sha256 vào DB)."""
    token = security.generate_token()
    now = datetime.now(timezone.utc)
    sess = AuthSession(
        user_id=user.id,
        token_hash=security.hash_token(token),
        kind="web_cookie",
        expires_at=now + timedelta(hours=slide_hours),
        absolute_expires_at=now + timedelta(hours=absolute_hours),
        revoked_at=now if revoked else None,
    )
    if last_seen_override is not None:
        sess.created_at = last_seen_override
        sess.last_seen_at = last_seen_override
    db.session.add(sess)
    db.session.commit()
    return token


def _cleanup():
    """Dọn dữ liệu test trên DB test (đúng thứ tự FK RESTRICT)."""
    for uid in _created_users:
        db.session.execute(sa.text("DELETE FROM audit_logs WHERE actor_user_id = :i"),
                           {"i": uid})
        db.session.execute(sa.text("DELETE FROM auth_sessions WHERE user_id = :i"),
                           {"i": uid})
        db.session.execute(sa.text("DELETE FROM user_roles WHERE user_id = :i"),
                           {"i": uid})
        db.session.execute(sa.text("DELETE FROM users WHERE id = :i"), {"i": uid})
    for aid in _created_audit_ids:
        db.session.execute(sa.text("DELETE FROM audit_logs WHERE id = :i"), {"i": aid})
    db.session.commit()
    _created_users.clear()
    _created_audit_ids.clear()


@pytest.fixture(scope="module")
def platform_app():
    """Flask app test với wiring platform đầy đủ + 2 endpoint bảo vệ để kiểm."""
    app = Flask("platform-core-test")
    create_platform(app)

    @app.route("/api/whoami")
    @rbac.require_login
    def api_whoami():
        return jsonify({
            "username": g.identity.user.username,
            "permissions": list(g.identity.permissions),
        })

    @app.route("/private-page")
    @rbac.require_login
    def private_page():
        return "secret page"

    yield app
    with app.app_context():
        _cleanup()


@pytest.fixture()
def client(platform_app):
    return platform_app.test_client()


def _login(client, token):
    """Đặt cookie hf_session trên test client rồi trả client.

    Werkzeug/Flask 3.1: header 'Cookie' truyền qua headers= bị test client BỎ QUA
    và kwarg per-request `cookies=` không còn được hỗ trợ — API chuẩn là
    set_cookie(). Production đọc request.cookies bình thường (browser thật)."""
    client.set_cookie(COOKIE_NAME, token)
    return client


# ---------------------------------------------------------------------------
# T-7-1: không cookie — API 401 JSON unauthenticated; trang 302 /login (D-28)
# ---------------------------------------------------------------------------
def test_t7_1_no_cookie_api_401_page_302(platform_app):
    client = platform_app.test_client()
    rv = client.get("/api/whoami")
    assert rv.status_code == 401
    body = rv.get_json()
    assert body["code"] == "unauthenticated", f"body sai: {body}"
    rv2 = client.get("/private-page")
    assert rv2.status_code == 302
    assert rv2.headers["Location"].endswith("/login")


# ---------------------------------------------------------------------------
# T-7-2: session hợp lệ → 200 + identity đúng (user + permissions từ seed B5)
# ---------------------------------------------------------------------------
def test_t7_2_valid_session_identity_and_permissions(platform_app):
    with platform_app.app_context():
        user = _mk_user(roles=("data_operator",))
        token = _mk_session(user)
        username = user.username  # chép plain — ORM instance detach khi context đóng
    rv = _login(platform_app.test_client(), token).get("/api/whoami")
    assert rv.status_code == 200
    data = rv.get_json()
    assert data["username"] == username
    assert set(data["permissions"]) == set(rbac_seed.ROLE_MATRIX["data_operator"]), (
        f"permissions sai: {data['permissions']}"
    )


# ---------------------------------------------------------------------------
# T-7-3: hai hạn — hạn trượt hết → 401; trần tuyệt đối quá → 401
# ---------------------------------------------------------------------------
def test_t7_3_expired_sliding_and_absolute(platform_app):
    with platform_app.app_context():
        user = _mk_user()
        tok_sliding = _mk_session(user, slide_hours=-1)     # trượt quá khứ
        tok_absolute = _mk_session(user, slide_hours=12, absolute_hours=-1)  # trần quá
    c = platform_app.test_client()
    assert _login(c, tok_sliding).get("/api/whoami").status_code == 401
    assert _login(c, tok_absolute).get("/api/whoami").status_code == 401


# ---------------------------------------------------------------------------
# T-7-4: revocation có hiệu lực tức thì; user disabled → 401
# ---------------------------------------------------------------------------
def test_t7_4_revoked_immediately_and_disabled_user(platform_app):
    with platform_app.app_context():
        user = _mk_user()
        token = _mk_session(user)
        sess_row = db.session.execute(
            sa.text("SELECT id FROM auth_sessions WHERE user_id = :i"), {"i": user.id}
        ).scalar()
    c = platform_app.test_client()
    assert _login(c, token).get("/api/whoami").status_code == 200
    # revoke giữa chừng → request tiếp theo 401 ngay (không cần gì khác)
    with platform_app.app_context():
        db.session.execute(sa.text(
            "UPDATE auth_sessions SET revoked_at = now(), "
            "revoked_reason = 'test_revoked' WHERE id = :i"), {"i": sess_row})
        db.session.commit()
    assert _login(c, token).get("/api/whoami").status_code == 401
    # user disabled → session còn hạn nhưng status không active → 401
    with platform_app.app_context():
        user2 = _mk_user(status="disabled")
        token2 = _mk_session(user2)
    assert _login(c, token2).get("/api/whoami").status_code == 401


# ---------------------------------------------------------------------------
# T-7-5: last_seen_at cập nhật mỗi request (touch) + HẠN TRƯỢT 12h được nới
# rộng theo hoạt động, cap bởi trần tuyệt đối (§6/D-06 — B8-remediation)
# ---------------------------------------------------------------------------
def test_t7_5_last_seen_updated_per_request(platform_app):
    past = datetime.now(timezone.utc) - timedelta(hours=2)
    with platform_app.app_context():
        user = _mk_user()
        # expires_at ngắn (30 phút) — nếu middleware KHÔNG nới hạn trượt thì
        # sau request expires_at vẫn ~30 phút; nới rộng đúng thì ~12h.
        token = _mk_session(user, last_seen_override=past, slide_hours=0.5)
        user_id = user.id  # chép plain — ORM detach khi context đóng
    rv = _login(platform_app.test_client(), token).get("/api/whoami")
    assert rv.status_code == 200
    with platform_app.app_context():
        row = db.session.execute(
            sa.text("SELECT last_seen_at, expires_at FROM auth_sessions "
                    "WHERE user_id = :i"),
            {"i": user_id},
        ).first()
        absolute = db.session.execute(
            sa.text("SELECT absolute_expires_at FROM auth_sessions "
                    "WHERE user_id = :i"),
            {"i": user_id},
        ).scalar()
    assert row.last_seen_at > past, f"last_seen_at không được touch: {row.last_seen_at} vs {past}"
    # Hạn trượt được nới về ~now+12h (nếu không nới sẽ chỉ còn ~30 phút)
    expires_in = (row.expires_at - datetime.now(timezone.utc)).total_seconds() / 3600
    assert 11 <= expires_in <= 12.5, (
        f"hạn trượt phải ~12h sau hoạt động, thấy còn {expires_in:.2f}h"
    )
    # Trần tuyệt đối không bị đụng
    assert absolute >= row.expires_at, "trần tuyệt đối phải >= hạn trượt"


# ---------------------------------------------------------------------------
# T-7-6: audit.write() — actor_type semantics (D-35) + ghi DB thật
# ---------------------------------------------------------------------------
def test_t7_6_write_audit_actor_semantics(platform_app):
    with platform_app.app_context():
        user = _mk_user()
        # (a) actor=user → actor_type 'user', id điền
        assert audit.write_audit(user, "data.validate", object_type="upload",
                                 object_id=42, result="success",
                                 detail={"rows": 1}) is True
        # (b) CLI/system → actor_user_id NULL hợp lệ
        assert audit.write_audit(None, "t7.test.system", result="success") is True
        # (c) anonymous tường minh
        assert audit.write_audit(None, "auth.login.failure", result="failure",
                                 actor_type="anonymous") is True
        # (d) assert semantics vi phạm → AssertionError
        with pytest.raises(AssertionError):
            audit.write_audit(None, "t7.test.bad", actor_type="user")
        with pytest.raises(AssertionError):
            audit.write_audit(user, "t7.test.bad", actor_type="system")
        with pytest.raises(ValueError):
            audit.write_audit(None, "t7.test.bad", result="weird")
        # verify DB
        rows = db.session.execute(
            sa.text("SELECT actor_type, actor_user_id, action, result, object_id "
                    "FROM audit_logs WHERE action IN ('data.validate', "
                    "'t7.test.system', 'auth.login.failure') ORDER BY id")
        ).all()
        by_action = {r.action: r for r in rows}
        assert by_action["data.validate"].actor_type == "user"
        assert by_action["data.validate"].actor_user_id == user.id
        assert by_action["data.validate"].object_id == "42"
        assert by_action["t7.test.system"].actor_type == "system"
        assert by_action["t7.test.system"].actor_user_id is None
        assert by_action["auth.login.failure"].actor_type == "anonymous"
        assert by_action["auth.login.failure"].result == "failure"
        # đăng ký id dọn sạch (dòng system/anonymous có actor_user_id NULL)
        ids = db.session.execute(sa.text(
            "SELECT id FROM audit_logs WHERE action IN ('t7.test.system', "
            "'auth.login.failure')")).scalars().all()
        _created_audit_ids.extend(ids)


# ---------------------------------------------------------------------------
# T-7-7: @require_login tự đăng ký endpoint vào PROTECTED_ENDPOINTS khi wiring
# ---------------------------------------------------------------------------
def test_t7_7_protected_endpoints_registry(platform_app):
    assert "api_whoami" in rbac.PROTECTED_ENDPOINTS
    assert "private_page" in rbac.PROTECTED_ENDPOINTS


# ---------------------------------------------------------------------------
# T-7-8: DEBUG theo FLASK_DEBUG — OFF mặc định; ON khi FLASK_DEBUG=1
# ---------------------------------------------------------------------------
def test_t7_8_debug_config(monkeypatch):
    monkeypatch.delenv("FLASK_DEBUG", raising=False)
    app_off = Flask("t7-8-off")
    create_platform(app_off)
    assert app_off.config["DEBUG"] is False
    assert app_off.debug is False

    monkeypatch.setenv("FLASK_DEBUG", "1")
    app_on = Flask("t7-8-on")
    create_platform(app_on)
    assert app_on.config["DEBUG"] is True
    assert app_on.debug is True


# ---------------------------------------------------------------------------
# T-7-10: disconnect → 503 + rollback; non-disconnect → KHÔNG 503 (500)
# ---------------------------------------------------------------------------
def _raise(exc):
    def _inner(token):
        raise exc
    return _inner


class _FakeOrig:
    """Thay psycopg2 exception cho mock: pgcode là readonly trên DBAPI thật."""

    def __init__(self, pgcode, message):
        self.pgcode = pgcode
        self._message = message

    def __str__(self):
        return self._message


def test_t7_10_disconnect_503_rollback_vs_other_error(platform_app, monkeypatch):
    client = platform_app.test_client()

    class SpySession:
        def __init__(self):
            self.rollbacks = 0

        def rollback(self):
            self.rollbacks += 1

        def commit(self):
            pass

        def remove(self):
            pass

    spy = SpySession()
    monkeypatch.setattr(rbac.db, "session", spy)

    # (1) disconnect thực sự — message "server closed the connection" → 503
    disc = sa.exc.OperationalError(
        "SELECT 1", {},
        _FakeOrig(None, "server closed the connection unexpectedly"),
    )
    monkeypatch.setattr(rbac, "_load_identity", _raise(disc))
    rv = _login(client, "dummy-token").get("/api/whoami")
    assert rv.status_code == 503, f"disconnect phải 503, nhận {rv.status_code}"
    assert rv.get_json()["error"] == "Platform database unavailable"
    assert spy.rollbacks == 1, "phải rollback cleanup session"

    # SQLSTATE 08xxx (connection_exception) cũng là disconnect
    disc08 = sa.exc.OperationalError("SELECT 1", {}, _FakeOrig("08006", "connection failure"))
    monkeypatch.setattr(rbac, "_load_identity", _raise(disc08))
    rv = _login(client, "dummy-token").get("/api/whoami")
    assert rv.status_code == 503
    assert spy.rollbacks == 2

    # Cửa sổ startup PG (phát hiện bởi T-OUT-1): FATAL "database system is
    # starting up" / SQLSTATE 57P03 → 503 fail-closed, KHÔNG 500
    starting = sa.exc.OperationalError(
        "SELECT 1", {},
        _FakeOrig("57P03", 'connection to server failed: FATAL:  the database system is starting up'),
    )
    monkeypatch.setattr(rbac, "_load_identity", _raise(starting))
    rv = _login(client, "dummy-token").get("/api/whoami")
    assert rv.status_code == 503, f"startup window phải 503, nhận {rv.status_code}"
    assert spy.rollbacks == 3

    # (2) OperationalError không phải disconnect (42P01) → KHÔNG 503 → 500
    other = sa.exc.OperationalError(
        "SELECT 1", {},
        _FakeOrig("42P01", 'relation "missing_tbl" does not exist'),
    )
    monkeypatch.setattr(rbac, "_load_identity", _raise(other))
    rv2 = _login(client, "dummy-token").get("/api/whoami")
    assert rv2.status_code == 500, f"lỗi SQL khác phải 500, nhận {rv2.status_code}"
    assert rv2.status_code != 503
    assert spy.rollbacks == 3, "non-disconnect không được rollback theo đường 503"


# ---------------------------------------------------------------------------
# T-7-11: thiếu/rỗng SECRET_KEY → create_platform RuntimeError (D-32)
# ---------------------------------------------------------------------------
def test_t7_11_secret_key_fail_loud(monkeypatch):
    # Cô lập load_dotenv để .env không nạp SECRET_KEY — kiểm chính đường fail-loud
    monkeypatch.setattr("platform_core.load_dotenv", lambda *a, **k: None)
    monkeypatch.delenv("SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_platform(Flask("t7-11-missing"))
    monkeypatch.setenv("SECRET_KEY", "")
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_platform(Flask("t7-11-empty"))
