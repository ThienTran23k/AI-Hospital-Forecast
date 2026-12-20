# -*- coding: utf-8 -*-
"""T-8-0/0b/1..8 — pytest test_auth_routes.py trên `hospital_forecast_test`
(Quy tắc 4 — conftest trỏ DB test).

- T-8-0: init-admin tạo admin_test trên DB test (subprocess CLI, stdin cred
  file ngoài repo — password không vào command line); DB chính users=0.
- T-8-0b: 2 tiến trình init-admin đồng thời → đúng 1 thành công (advisory
  lock + kiểm SAU khi có khóa, §7.4).
- T-8-1..T-8-8: login protection (D-36 chính sách duyệt 18/11/2026), CSRF,
  logout/me/change-password/my-sessions, lockout 1→5→15 + Flask-Limiter 429.

Login protection chỉ áp dụng luồng browser web (GĐ4 mobile có cơ chế riêng).
"""
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import sqlalchemy as sa
from flask import Flask

from platform_core import create_platform, db, rbac, security
from platform_core.models import AuditLog, AuthSession, Role, User, UserRole
from platform_core.rbac_seed import ROLE_MATRIX

sys.stdout.reconfigure(encoding="utf-8")

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PY_EXE = sys.executable  # venv python đang chạy pytest
TMP_DIR = r"E:\Code\tmp_phase2_check"  # ngoài repo — cred file không vào git

ALLOWED_ORIGINS = ["http://localhost:5000", "http://127.0.0.1:5000"]
ADMIN_TEST_USERNAME = "admin_test"

_module_start = datetime.now(timezone.utc)
_created_users = []


def _mk_user(roles=("system_admin",), status="active"):
    username = f"authtest_{uuid4().hex[:12]}"
    user = User(
        username=username,
        password_hash=security.hash_password("TestPassword!123"),
        display_name="Auth Test",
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
    db.session.add(AuthSession(
        user_id=user.id, token_hash=security.hash_token(token), kind="web_cookie",
        expires_at=now + timedelta(hours=12), absolute_expires_at=now + timedelta(hours=24),
    ))
    db.session.commit()
    return token


def _cleanup():
    for uid in _created_users:
        db.session.execute(sa.text(
            "DELETE FROM audit_logs WHERE actor_user_id = :i "
            "OR (actor_user_id IS NULL AND object_id = :s)"), {"i": uid, "s": str(uid)})
        db.session.execute(sa.text("DELETE FROM auth_sessions WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text("DELETE FROM user_roles WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text("DELETE FROM users WHERE id = :i"), {"i": uid})
    db.session.commit()
    _created_users.clear()


def _make_app(name, rate_limit_enabled):
    app = Flask(name)
    create_platform(app)
    app.config["RATELIMIT_ENABLED"] = rate_limit_enabled
    app.config["WEB_ALLOWED_ORIGINS"] = ALLOWED_ORIGINS
    return app


@pytest.fixture(scope="module")
def auth_app():
    app = _make_app("auth-test", rate_limit_enabled=False)
    yield app
    with app.app_context():
        _cleanup()


@pytest.fixture()
def client(auth_app):
    return auth_app.test_client()


def _login(client, username, password, origin="http://localhost:5000",
           referer=None, content_type="application/json", raw_data=None):
    headers = {"Origin": origin} if origin else {}
    if referer:
        headers["Referer"] = referer
    if raw_data is not None:
        headers["Content-Type"] = content_type
        return client.post("/api/auth/login", headers=headers, data=raw_data)
    headers["Content-Type"] = "application/json"
    return client.post("/api/auth/login", headers=headers,
                       json={"username": username, "password": password})


def _csrf_of(rv):
    return rv.get_json()["csrf_token"]


def _run_init_admin(env_extra, cred_path, timeout=90):
    """Chạy `flask init-admin` subprocess với env runtime (DATABASE_URL đã bị
    conftest đổi trỏ DB test). stdin = cred file ngoài repo."""
    env = os.environ.copy()
    env.update(env_extra)
    env.pop("FLASK_DEBUG", None)
    env.pop("DATABASE_URL_MIGRATE", None)
    with open(cred_path, "r", encoding="utf-8") as fh:
        cred = fh.read()
    return subprocess.run(
        [PY_EXE, "-m", "flask", "--app", "app.py", "init-admin"],
        input=cred, capture_output=True, text=True, timeout=timeout,
        cwd=BASE_DIR, env=env,
    )


# ---------------------------------------------------------------------------
# T-8-0: init-admin → admin_test trên DB test; DB chính users=0
# ---------------------------------------------------------------------------
def test_t8_0_init_admin_on_test_db(auth_app):
    cred_path = os.path.join(TMP_DIR, "admin_test.cred")
    if not os.path.isfile(cred_path):
        password = security.generate_token()[:16] + "!Aa1"
        with open(cred_path, "w", encoding="utf-8") as fh:
            fh.write(f"{ADMIN_TEST_USERNAME}\n{password}\n{password}\n")

    # Snapshot DB chính TRƯỚC khi test chạy (Admin thật đã bootstrap từ B13 —
    # assert này chỉ ràng buộc: test không TẠO/THAY ĐỔI gì trên DB chính).
    from sqlalchemy.engine import make_url
    main_uri = make_url(os.environ["DATABASE_URL"]).set(
        database="hospital_forecast").render_as_string(hide_password=False)
    main_engine = sa.create_engine(main_uri)
    with main_engine.connect() as conn:
        main_users_before = conn.execute(sa.text("SELECT COUNT(*) FROM users")).scalar()

    with auth_app.app_context():
        existing = db.session.execute(
            sa.text("SELECT id FROM users WHERE username = :u"),
            {"u": ADMIN_TEST_USERNAME}).scalar()

    if existing is None:
        rv = _run_init_admin({}, cred_path)
        assert rv.returncode == 0, f"init-admin FAIL: {rv.stdout}\n{rv.stderr}"

    with auth_app.app_context():
        row = db.session.execute(sa.text(
            "SELECT u.id, u.status, u.failed_login_attempts FROM users u "
            "WHERE u.username = :u"), {"u": ADMIN_TEST_USERNAME}).first()
        assert row is not None, "admin_test phải tồn tại trên DB test"
        assert row.status == "active"
        roles = [r[0] for r in db.session.execute(sa.text(
            "SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id "
            "WHERE ur.user_id = :i"), {"i": row.id})]
        assert roles == ["system_admin"]
        # granted_by NULL (actor=system, D-35/ERD) + audit user.create/role.granted
        grants = db.session.execute(sa.text(
            "SELECT granted_by FROM user_roles WHERE user_id = :i"),
            {"i": row.id}).scalars().all()
        assert all(g is None for g in grants)
        audits = db.session.execute(sa.text(
            "SELECT action, actor_type FROM audit_logs WHERE object_id = :s "
            "AND action IN ('user.create', 'user.role.granted')"),
            {"s": str(row.id)}).all()
        actions = {a for a, _ in audits}
        assert {"user.create", "user.role.granted"} <= actions
        assert all(at == "system" for _, at in audits)

    # DB chính không đụng: số user phải KHÔNG ĐỔI so với trước test (Admin thật
    # đã bootstrap riêng theo điều kiện chủ dự án; test này chỉ đụng DB test).
    with main_engine.connect() as conn:
        main_users_after = conn.execute(sa.text("SELECT COUNT(*) FROM users")).scalar()
    main_engine.dispose()
    assert main_users_after == main_users_before, (
        f"B8 test không được thay đổi user trên DB chính: "
        f"trước={main_users_before}, sau={main_users_after}"
    )


# ---------------------------------------------------------------------------
# T-8-0b: 2 tiến trình init-admin đồng thời → đúng 1 thành công
# ---------------------------------------------------------------------------
def test_t8_0b_concurrent_double_bootstrap_blocked(auth_app):
    race_username = f"admin_race_{uuid4().hex[:8]}"
    password = "RacePass!7x"
    env_extra = {"BOOTSTRAP_ADMIN_USER": race_username}
    cred2 = os.path.join(TMP_DIR, f"race_{uuid4().hex[:6]}.cred")
    with open(cred2, "w", encoding="utf-8") as fh:
        fh.write(f"{password}\n{password}\n")

    with auth_app.app_context():
        # Tạm disable admin_test để check "chưa có admin" đi qua cho race
        # (restore trong finally — D-41 giữ admin_test tái sử dụng B10/B12)
        db.session.execute(sa.text(
            "UPDATE users SET status='disabled' WHERE username = :u"),
            {"u": ADMIN_TEST_USERNAME})
        db.session.commit()
    try:
        env = os.environ.copy()
        env.update(env_extra)
        env.pop("FLASK_DEBUG", None)
        env.pop("DATABASE_URL_MIGRATE", None)

        procs = [
            subprocess.Popen(
                [PY_EXE, "-m", "flask", "--app", "app.py", "init-admin"],
                stdin=open(cred2, "r", encoding="utf-8"),
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                cwd=BASE_DIR, env=env,
            )
            for _ in range(2)
        ]
        outs = [p.communicate(timeout=180)[0] for p in procs]
        rcs = [p.returncode for p in procs]

        with auth_app.app_context():
            n = db.session.execute(sa.text(
                "SELECT COUNT(*) FROM users WHERE username = :u"),
                {"u": race_username}).scalar()
            row_id = db.session.execute(sa.text(
                "SELECT id FROM users WHERE username = :u"),
                {"u": race_username}).scalar()
            # dọn race user (DB test — không phải tài nguyên thật)
            db.session.execute(sa.text(
                "DELETE FROM audit_logs WHERE object_id = :s"), {"s": str(row_id)})
            db.session.execute(sa.text(
                "DELETE FROM user_roles WHERE user_id = :i"), {"i": row_id})
            db.session.execute(sa.text(
                "DELETE FROM users WHERE id = :i"), {"i": row_id})
            db.session.commit()
    finally:
        with auth_app.app_context():
            db.session.execute(sa.text(
                "UPDATE users SET status='active' WHERE username = :u"),
                {"u": ADMIN_TEST_USERNAME})
            db.session.commit()

    os.remove(cred2)
    assert n == 1, f"double-bootstrap phải cho đúng 1 admin, thấy {n} (rc={rcs}, out={outs})"
    assert rcs.count(0) == 1, f"đúng một tiến trình thành công: rc={rcs}, out={outs}"
    assert any(("tồn tại Admin" in o) or ("đã tồn tại" in o) for o in outs), \
        f"tiến trình thua phải fail loud: {outs}"


# ---------------------------------------------------------------------------
# T-8-1: login thành công — payload + cookie flags + audit + session DB
# ---------------------------------------------------------------------------
def test_t8_1_login_success(auth_app, client):
    user = None
    with auth_app.app_context():
        user = _mk_user()
        username = user.username
    rv = _login(client, username, "TestPassword!123")
    assert rv.status_code == 200, rv.get_data(as_text=True)
    body = rv.get_json()
    assert body["user"]["username"] == username
    assert set(body["permissions"]) == set(ROLE_MATRIX["system_admin"])
    assert body["csrf_token"], "csrf_token phải có cho cookie session"
    set_cookie = rv.headers.get("Set-Cookie", "")
    assert "hf_session=" in set_cookie
    assert "HttpOnly" in set_cookie and "SameSite=Lax" in set_cookie
    with auth_app.app_context():
        uid = user.id
        sess = db.session.execute(sa.text(
            "SELECT kind FROM auth_sessions WHERE user_id = :i"), {"i": uid}).first()
        assert sess is not None and sess[0] == "web_cookie"
        u = db.session.get(User, uid)
        assert u.last_login_at is not None
        audits = db.session.execute(sa.text(
            "SELECT result FROM audit_logs WHERE action='auth.login.success' "
            "AND actor_user_id = :i"), {"i": uid}).scalars().all()
        assert audits == ["success"]
        username = u.username


# ---------------------------------------------------------------------------
# T-8-2: login protection D-36 — Origin/Referer/Content-Type (chính sách duyệt)
# ---------------------------------------------------------------------------
def test_t8_2_login_protection_origin_referer_content_type(auth_app, client):
    with auth_app.app_context():
        user = _mk_user()
        username = user.username
        uid = user.id
    # (1) Content-Type không JSON → 403
    rv = client.post("/api/auth/login",
                     headers={"Origin": ALLOWED_ORIGINS[0],
                              "Content-Type": "application/x-www-form-urlencoded"},
                     data="username=x&password=y")
    assert rv.status_code == 403 and rv.get_json()["code"] == "invalid_content_type"
    # (2) Origin ngoài allowlist → 403 (exact, không wildcard)
    rv = _login(client, username, "TestPassword!123", origin="http://evil.example")
    assert rv.status_code == 403 and rv.get_json()["code"] == "origin_not_allowed"
    # (2b) Origin gần đúng (port khác) → 403
    rv = _login(client, username, "TestPassword!123", origin="http://localhost:8080")
    assert rv.status_code == 403
    # (3) thiếu cả Origin và Referer → 403
    rv = _login(client, username, "TestPassword!123", origin=None, referer=None)
    assert rv.status_code == 403 and rv.get_json()["code"] == "origin_not_allowed"
    # (2→fallback) thiếu Origin, Referer hợp lệ → đi qua (đúng password → 200)
    rv = _login(client, username, "TestPassword!123", origin=None,
                referer="http://localhost:5000/login")
    assert rv.status_code == 200, f"Referer fallback phải đi qua: {rv.get_json()}"
    # (2→fallback sai) Referer ngoài allowlist → 403
    rv = _login(client, username, "TestPassword!123", origin=None,
                referer="http://evil.example/login")
    assert rv.status_code == 403
    # (4) GET /login không áp dụng kiểm tra origin → 200 trang
    rv = client.get("/login")
    assert rv.status_code == 200 and b"login-form" in rv.data
    # Origin hợp lệ → 200 (đối chứng)
    rv = _login(client, username, "TestPassword!123",
                origin="http://127.0.0.1:5000")
    assert rv.status_code == 200
    with auth_app.app_context():
        db.session.execute(sa.text("DELETE FROM auth_sessions WHERE user_id = :i"),
                           {"i": uid})
        db.session.commit()


# ---------------------------------------------------------------------------
# T-8-3: sai mật khẩu / user không tồn tại — cùng thông điệp, không lộ user
# ---------------------------------------------------------------------------
def test_t8_3_wrong_password_and_unknown_user_no_enumeration(auth_app, client):
    with auth_app.app_context():
        user = _mk_user()
        username = user.username
        uid = user.id
    rv_known = _login(client, username, "SaiMatKhau!")
    rv_unknown = _login(client, "khong_ton_tai_xyz", "SaiMatKhau!")
    assert rv_known.status_code == 401 and rv_unknown.status_code == 401
    assert rv_known.get_json() == rv_unknown.get_json(), "không được tiết lộ user tồn tại"
    assert rv_known.get_json()["code"] == "invalid_credentials"
    with auth_app.app_context():
        u = db.session.get(User, uid)
        assert u.failed_login_attempts == 1
        rows = db.session.execute(sa.text(
            "SELECT actor_type FROM audit_logs WHERE action='auth.login.failure' "
            "AND created_at >= :t ORDER BY id"), {"t": _module_start}).all()
        types = [r[0] for r in rows]
        assert "user" in types and "anonymous" in types


# ---------------------------------------------------------------------------
# T-8-4: logout — revoke tức thì + cookie cleared + CSRF bắt buộc
# ---------------------------------------------------------------------------
def test_t8_4_logout_revokes_and_requires_csrf(auth_app, client):
    with auth_app.app_context():
        user = _mk_user()
        username = user.username
        uid = user.id
    rv = _login(client, username, "TestPassword!123")
    csrf = _csrf_of(rv)
    # thiếu CSRF → 403 csrf_invalid
    rv = client.post("/api/auth/logout")
    assert rv.status_code == 403 and rv.get_json()["code"] == "csrf_invalid"
    # đủ CSRF → 200
    rv = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
    assert rv.status_code == 200
    assert "hf_session=;" in rv.headers.get("Set-Cookie", "")
    # session revoked → me ngay sau đó 401 (revocation tức thì)
    rv = client.get("/api/auth/me")
    assert rv.status_code == 401
    with auth_app.app_context():
        n_revoked = db.session.execute(sa.text(
            "SELECT COUNT(*) FROM auth_sessions WHERE user_id = :i "
            "AND revoked_at IS NOT NULL"), {"i": uid}).scalar()
        assert n_revoked >= 1
        audits = db.session.execute(sa.text(
            "SELECT result FROM audit_logs WHERE action='auth.logout' "
            "AND actor_user_id = :i"), {"i": uid}).scalars().all()
        assert "success" in audits


# ---------------------------------------------------------------------------
# T-8-5: /api/auth/me — user + permissions + csrf_token ổn định
# ---------------------------------------------------------------------------
def test_t8_5_me_payload(auth_app, client):
    with auth_app.app_context():
        user = _mk_user(roles=("data_operator",))
        username = user.username
    rv = _login(client, username, "TestPassword!123")
    csrf1 = _csrf_of(rv)
    rv = client.get("/api/auth/me")
    assert rv.status_code == 200
    body = rv.get_json()
    assert body["user"]["username"] == username
    assert set(body["permissions"]) == set(ROLE_MATRIX["data_operator"])
    assert body["csrf_token"] == csrf1, "csrf ổn định trong cùng session"
    # không cookie → 401
    anon = auth_app.test_client()
    assert anon.get("/api/auth/me").status_code == 401


# ---------------------------------------------------------------------------
# T-8-6: change-password — verify hiện tại, revoke session khác
# ---------------------------------------------------------------------------
def test_t8_6_change_password(auth_app, client):
    with auth_app.app_context():
        user = _mk_user()
        username = user.username
        uid = user.id
        other_token = _mk_session(user)  # session thứ hai của cùng user
    rv = _login(client, username, "TestPassword!123")
    csrf = _csrf_of(rv)
    # sai mật khẩu hiện tại → 401
    rv = client.post("/api/auth/change-password",
                     headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
                     json={"current_password": "Sai!", "new_password": "NewPassword!456"})
    assert rv.status_code == 401 and rv.get_json()["code"] == "wrong_current_password"
    # đúng → 200
    rv = client.post("/api/auth/change-password",
                     headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
                     json={"current_password": "TestPassword!123",
                           "new_password": "NewPassword!456"})
    assert rv.status_code == 200
    # session khác bị revoke; session hiện tại còn
    with auth_app.app_context():
        revoked = db.session.execute(sa.text(
            "SELECT COUNT(*) FROM auth_sessions WHERE user_id = :i "
            "AND revoked_reason = 'password_changed'"), {"i": uid}).scalar()
        assert revoked == 1
    assert client.get("/api/auth/me").status_code == 200
    # mật khẩu cũ không đăng nhập được; mật khẩu mới được
    assert _login(auth_app.test_client(), username, "TestPassword!123").status_code == 401
    assert _login(auth_app.test_client(), username, "NewPassword!456").status_code == 200
    # session thứ hai (token) không còn hợp lệ
    other_client = auth_app.test_client()
    other_client.set_cookie(rbac.COOKIE_NAME, other_token)
    assert other_client.get("/api/auth/me").status_code == 401


# ---------------------------------------------------------------------------
# T-8-7: my-sessions — list + delete phiên của chính mình (chống IDOR)
# ---------------------------------------------------------------------------
def test_t8_7_my_sessions_list_and_delete(auth_app, client):
    with auth_app.app_context():
        user = _mk_user()
        username = user.username
        uid = user.id
        s_other_user = _mk_user()
        other_sess_id = None
        token = security.generate_token()
        now = datetime.now(timezone.utc)
        row = AuthSession(user_id=s_other_user.id,
                          token_hash=security.hash_token(token), kind="web_cookie",
                          expires_at=now + timedelta(hours=1),
                          absolute_expires_at=now + timedelta(hours=2))
        db.session.add(row)
        db.session.commit()
        other_sess_id = str(row.id)
        own_extra = None
        t2 = security.generate_token()
        r2 = AuthSession(user_id=uid, token_hash=security.hash_token(t2),
                         kind="web_cookie", expires_at=now + timedelta(hours=1),
                         absolute_expires_at=now + timedelta(hours=2))
        db.session.add(r2)
        db.session.commit()
        own_extra = str(r2.id)
    rv = _login(client, username, "TestPassword!123")
    csrf = _csrf_of(rv)
    rv = client.get("/api/auth/my-sessions")
    assert rv.status_code == 200
    sessions = rv.get_json()["sessions"]
    assert len(sessions) == 2, f"kỳ vọng 2 phiên của mình, thấy {len(sessions)}"
    assert any(s["current"] for s in sessions)
    # DELETE phiên của user khác → 404 (IDOR)
    rv = client.delete(f"/api/auth/my-sessions/{other_sess_id}",
                       headers={"X-CSRF-Token": csrf})
    assert rv.status_code == 404 and rv.get_json()["code"] == "session_not_found"
    # DELETE phiên của mình → 200 + revoked trong DB
    rv = client.delete(f"/api/auth/my-sessions/{own_extra}",
                       headers={"X-CSRF-Token": csrf})
    assert rv.status_code == 200
    with auth_app.app_context():
        r = db.session.execute(sa.text(
            "SELECT revoked_reason FROM auth_sessions WHERE id::text = :s"),
            {"s": own_extra}).scalar()
        assert r == "user_revoked"


# ---------------------------------------------------------------------------
# T-8-8: lockout tăng tiến 1→5→15 + Flask-Limiter 429
# ---------------------------------------------------------------------------
def test_t8_8_lockout_progressive_and_limiter_429(auth_app):
    c = auth_app.test_client()
    with auth_app.app_context():
        user = _mk_user()
        username = user.username
        uid = user.id
    # 5 lần sai → khóa 1 phút + status locked + revoke session
    for _ in range(5):
        rv = _login(c, username, "Sai!")
        assert rv.status_code == 401
    with auth_app.app_context():
        u = db.session.get(User, uid)
        assert u.failed_login_attempts == 5
        assert u.status == "locked"
        remaining = (u.locked_until - datetime.now(timezone.utc)).total_seconds()
        assert 55 <= remaining <= 70, f"khóa ~1 phút, còn {remaining:.0f}s"
    # đúng mật khẩu vẫn 401 khi đang khóa
    rv = _login(c, username, "TestPassword!123")
    assert rv.status_code == 401
    # hết khóa (đặt locked_until quá khứ) → đăng nhập đúng được, reset đếm
    with auth_app.app_context():
        db.session.execute(sa.text(
            "UPDATE users SET locked_until = now() - interval '1 minute', "
            "status = 'active' WHERE id = :i"), {"i": uid})
        db.session.commit()
    assert _login(c, username, "TestPassword!123").status_code == 200
    with auth_app.app_context():
        u = db.session.get(User, uid)
        assert u.failed_login_attempts == 0 and u.locked_until is None

    # bậc thang 10 → 5 phút; 15 → 15 phút
    for attempts_base, expect_minutes in ((9, 5), (14, 15)):
        with auth_app.app_context():
            db.session.execute(sa.text(
                "UPDATE users SET failed_login_attempts = :a, locked_until = NULL "
                "WHERE id = :i"), {"a": attempts_base, "i": uid})
            db.session.commit()
        rv = _login(c, username, "Sai!")
        assert rv.status_code == 401
        with auth_app.app_context():
            u = db.session.get(User, uid)
            minutes = (u.locked_until - datetime.now(timezone.utc)).total_seconds() / 60
            assert expect_minutes - 0.5 <= minutes <= expect_minutes + 1.5, \
                f"attempts={attempts_base + 1} kỳ vọng ~{expect_minutes} phút, thấy {minutes:.1f}"
            db.session.execute(sa.text(
                "UPDATE users SET locked_until = NULL, status='active' WHERE id = :i"),
                {"i": uid})
            db.session.commit()

    # Flask-Limiter: app riêng bật limiter — lần thứ 6 cùng (IP, username) → 429
    lim_app = _make_app("limiter-test", rate_limit_enabled=True)
    lc = lim_app.test_client()
    with lim_app.app_context():
        lu = _mk_user()
        lim_username = lu.username
        lim_uid = lu.id
    for i in range(5):
        rv = _login(lc, lim_username, "Sai!")
        assert rv.status_code == 401, f"lần {i + 1} phải là 401 (chưa chạm limit)"
    rv = _login(lc, lim_username, "Sai!")
    assert rv.status_code == 429, f"lần 6 phải 429 do limiter, thấy {rv.status_code}"
    with lim_app.app_context():
        db.session.execute(sa.text(
            "DELETE FROM audit_logs WHERE actor_user_id = :i OR "
            "(actor_user_id IS NULL AND object_id = :s)"), {"i": lim_uid, "s": str(lim_uid)})
        db.session.execute(sa.text("DELETE FROM auth_sessions WHERE user_id = :i"), {"i": lim_uid})
        db.session.execute(sa.text("DELETE FROM user_roles WHERE user_id = :i"), {"i": lim_uid})
        db.session.execute(sa.text("DELETE FROM users WHERE id = :i"), {"i": lim_uid})
        db.session.commit()
