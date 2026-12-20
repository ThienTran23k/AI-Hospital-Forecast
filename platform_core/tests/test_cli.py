# -*- coding: utf-8 -*-
"""T-12-1/T-12-2 — B12: CLI `recover-admin` trên `hospital_forecast_test`.

Quy tắc 4 (Plan §2): conftest đã trỏ `DATABASE_URL` sang `hospital_forecast_test`
cho MỌI test; subprocess CLI thừa hưởng env đó nên chỉ chạm DB test. DB chính
`hospital_forecast` được kiểm trong T-12-1 là 0 user/audit/session/reset.

- T-12-1: admin_test bị disable/lock qua SQL (có audit `user.lock`) → chạy CLI
  → xác minh active/lock sạch/role/session revoke/audit; user tạm kiểm tra
  "đảm bảo role" + idempotency + cleanup an toàn.
- T-12-2: login lại sau recovery (integration qua blueprint auth).
- T-12-4: báo cáo — B12 dùng `enforce_last_admin` ở mức helper/lock; chưa có
  API quản trị để kiểm 409, T-LA-3 đồng thời thuộc B13.
"""
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import sqlalchemy as sa
from flask import Flask

from platform_core import create_platform, db, security
from platform_core.models import AuditLog, AuthSession, User, UserRole
from platform_core.rbac_seed import PERMISSION_CATALOG

sys.stdout.reconfigure(encoding="utf-8")

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PY_EXE = sys.executable
TMP_DIR = r"E:\Code\tmp_phase2_check"  # ngoài repo — cred file không vào git
ADMIN_TEST_USERNAME = "admin_test"
ALLOWED_ORIGINS = ["http://localhost:5000", "http://127.0.0.1:5000"]

_throwaway_ids = []


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _make_app(name, rate_limit_enabled=False):
    app = Flask(name)
    create_platform(app)
    app.config["RATELIMIT_ENABLED"] = rate_limit_enabled
    app.config["WEB_ALLOWED_ORIGINS"] = ALLOWED_ORIGINS
    return app


@pytest.fixture(scope="module")
def cli_app():
    app = _make_app("cli-test")
    yield app
    with app.app_context():
        _cleanup_throwaways()


@pytest.fixture()
def client(cli_app):
    return cli_app.test_client()


def _run_cli(args, timeout=120, stdin_text=None):
    """Chạy `flask <args>` subprocess — env thừa hưởng DB test từ conftest."""
    env = os.environ.copy()
    env.pop("FLASK_DEBUG", None)
    env.pop("DATABASE_URL_MIGRATE", None)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [PY_EXE, "-m", "flask", "--app", "app.py", *args],
        input=stdin_text, capture_output=True, text=True, timeout=timeout,
        cwd=BASE_DIR, env=env,
    )


def _admin_test_creds():
    cred_path = os.path.join(TMP_DIR, "admin_test.cred")
    if not os.path.isfile(cred_path):
        raise AssertionError(
            f"Thiếu {cred_path} (credential admin_test từ B8) — không tạo lại "
            "mật khẩu trong B12"
        )
    with open(cred_path, "r", encoding="utf-8-sig") as fh:
        lines = [ln.strip() for ln in fh.read().splitlines() if ln.strip()]
    assert len(lines) >= 2, "cred file phải có username + password"
    return lines[0], lines[1]


def _ensure_admin_test(app):
    """admin_test phải tồn tại trên DB test; nếu thiếu thì init-admin (B8)."""
    username, password = _admin_test_creds()
    with app.app_context():
        exists = db.session.execute(
            sa.text("SELECT id FROM users WHERE username = :u"), {"u": username}
        ).scalar()
    if exists is None:
        cred_path = os.path.join(TMP_DIR, "admin_test.cred")
        with open(cred_path, "r", encoding="utf-8-sig") as fh:
            cred = fh.read()
        rv = _run_cli(["init-admin"], stdin_text=cred)
        assert rv.returncode == 0, f"init-admin FAIL: {rv.stdout}\n{rv.stderr}"
    return username, password


def _main_db_counts():
    """Đếm 4 bảng nhạy cảm trên DB CHÍNH (cùng credential, khác database)."""
    from sqlalchemy.engine import make_url

    uri = make_url(os.environ["DATABASE_URL"]).set(
        database="hospital_forecast"
    ).render_as_string(hide_password=False)
    engine = sa.create_engine(uri)
    try:
        with engine.connect() as conn:
            return tuple(
                conn.execute(sa.text(f"SELECT COUNT(*) FROM {table}")).scalar()
                for table in ("users", "audit_logs", "auth_sessions",
                              "password_reset_tokens")
            )
    finally:
        engine.dispose()


def _count_audits(action, object_id):
    return db.session.execute(
        sa.text("SELECT COUNT(*) FROM audit_logs WHERE action = :a "
                "AND object_id = :o"),
        {"a": action, "o": str(object_id)},
    ).scalar_one()


def _cleanup_throwaways():
    for uid in _throwaway_ids:
        db.session.execute(sa.text(
            "DELETE FROM audit_logs WHERE actor_user_id = :i "
            "OR (actor_user_id IS NULL AND object_id = :s)"),
            {"i": uid, "s": str(uid)})
        db.session.execute(
            sa.text("DELETE FROM auth_sessions WHERE user_id = :i"), {"i": uid})
        db.session.execute(
            sa.text("DELETE FROM user_roles WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text("DELETE FROM users WHERE id = :i"), {"i": uid})
    db.session.commit()
    _throwaway_ids.clear()


def _revoke_all_sessions(user_id, reason):
    now = datetime.now(timezone.utc)
    db.session.execute(
        sa.update(AuthSession)
        .where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None))
        .values(revoked_at=now, revoked_reason=reason)
    )


# ---------------------------------------------------------------------------
# T-12-1: recover-admin trên DB test (disable → recover) + DB chính không đụng
# ---------------------------------------------------------------------------
def test_t12_1_recover_admin_on_test_db(cli_app):
    username, _password = _ensure_admin_test(cli_app)
    # Snapshot DB chính trước test (Admin thật đã bootstrap riêng — assert này
    # chỉ ràng buộc: test không TẠO/THAY ĐỔI gì trên DB chính, không phải =0)
    main_before = _main_db_counts()

    with cli_app.app_context():
        user = db.session.execute(
            sa.select(User).where(User.username == username)
        ).scalar_one()
        uid = user.id
        hash_before = user.password_hash
        now = datetime.now(timezone.utc)

        # Bảo đảm trạng thái test tất định: thu hồi session cũ, tạo đúng 1 session
        # đang hiệu lực để kiểm việc revoke.
        _revoke_all_sessions(uid, "test_setup")
        db.session.add(AuthSession(
            user_id=uid, token_hash=security.hash_token(security.generate_token()),
            kind="web_cookie",
            expires_at=now + timedelta(hours=12),
            absolute_expires_at=now + timedelta(hours=24),
        ))
        user.status = "disabled"
        user.locked_until = now + timedelta(minutes=15)
        user.failed_login_attempts = 4
        db.session.commit()

        # Plan: disable qua SQL "có audit" (actor=system).
        from platform_core import audit
        assert audit.write_audit(
            None, "user.lock", object_type="user", object_id=str(uid),
            result="success",
            detail={"username": username, "reason": "t12_1_setup"},
            actor_type="system",
        )
        recovery_before = _count_audits("user.recovery", uid)

    rv = _run_cli(["recover-admin", "--username", username])
    assert rv.returncode == 0, f"recover-admin FAIL: {rv.stdout}\n{rv.stderr}"
    assert "Đã phục hồi Admin" in rv.stdout
    assert "role_granted=False" in rv.stdout

    with cli_app.app_context():
        user = db.session.get(User, uid)
        assert user is not None
        assert user.status == "active"
        assert user.locked_until is None
        assert user.failed_login_attempts == 0
        assert user.password_hash == hash_before, "recover-admin KHÔNG được đổi mật khẩu"

        roles = db.session.execute(sa.text(
            "SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id "
            "WHERE ur.user_id = :i"), {"i": uid}).scalars().all()
        assert roles.count("system_admin") == 1, f"role admin sai: {roles}"

        active_sessions = db.session.execute(sa.text(
            "SELECT COUNT(*) FROM auth_sessions WHERE user_id = :i "
            "AND revoked_at IS NULL"), {"i": uid}).scalar_one()
        assert active_sessions == 0, "phải revoke toàn bộ session"
        reasons = db.session.execute(sa.text(
            "SELECT revoked_reason FROM auth_sessions WHERE user_id = :i "
            "AND revoked_reason = 'admin_recovery'"), {"i": uid}).scalars().all()
        assert reasons, "session phải có revoked_reason='admin_recovery'"

        assert _count_audits("user.recovery", uid) == recovery_before + 1
        row = db.session.execute(
            sa.select(AuditLog)
            .where(AuditLog.action == "user.recovery",
                   AuditLog.object_id == str(uid))
            .order_by(AuditLog.id.desc())
        ).scalars().first()
        assert row.actor_user_id is None and row.actor_type == "system"
        detail = row.detail
        assert detail["username"] == username
        assert detail["previous_status"] == "disabled"
        assert detail["locked_until_cleared"] is True
        assert detail["failed_login_attempts_reset"] == 4
        assert detail["role_granted"] is False
        assert detail["sessions_revoked"] >= 1
        raw = json.dumps(detail)
        assert hash_before not in raw
        assert "password" not in raw.lower()
        assert "token" not in raw.lower()

    # DB chính tuyệt đối không đụng.
    assert _main_db_counts() == main_before


def test_t12_1b_recover_grants_admin_role_idempotent(cli_app):
    uname = f"recoverytest_{uuid4().hex[:12]}"
    with cli_app.app_context():
        viewer_role = db.session.execute(
            sa.text("SELECT id FROM roles WHERE name = 'viewer'")
        ).scalar_one()
        user = User(
            username=uname,
            password_hash=security.hash_password("TestPassword!123"),
            display_name="Recovery Test",
            status="disabled",
            failed_login_attempts=3,
            # T5 — kịch bản "admin từng active bị disabled": activated_at phải
            # set, nếu không recover-admin guard sẽ từ chối đúng thiết kế
            activated_at=datetime.now(timezone.utc) - timedelta(days=1),
        )
        db.session.add(user)
        db.session.flush()
        db.session.add(UserRole(user_id=user.id, role_id=viewer_role,
                                granted_by=None))
        db.session.commit()
        uid = user.id
        _throwaway_ids.append(uid)
        hash_before = user.password_hash

    rv = _run_cli(["recover-admin", "--username", uname])
    assert rv.returncode == 0, f"recover FAIL: {rv.stdout}\n{rv.stderr}"
    assert "role_granted=True" in rv.stdout

    rv2 = _run_cli(["recover-admin", "--username", uname.upper()])
    assert rv2.returncode == 0, f"recover lần 2 FAIL: {rv2.stdout}\n{rv2.stderr}"
    assert "role_granted=False" in rv2.stdout, "lần 2 phải idempotent"

    with cli_app.app_context():
        user = db.session.get(User, uid)
        assert user.status == "active"
        assert user.failed_login_attempts == 0
        assert user.password_hash == hash_before
        roles = db.session.execute(sa.text(
            "SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id "
            "WHERE ur.user_id = :i"), {"i": uid}).scalars().all()
        assert roles.count("system_admin") == 1, f"admin role phải đúng 1: {roles}"
        assert "viewer" in roles, "không được thay thế role cũ"
        assert _count_audits("user.role.granted", uid) == 1
        assert _count_audits("user.recovery", uid) == 2

        details = [
            d for (d,) in db.session.execute(
                sa.select(AuditLog.detail)
                .where(AuditLog.action == "user.recovery",
                       AuditLog.object_id == str(uid))
                .order_by(AuditLog.id)
            ).all()
        ]
        assert [d["role_granted"] for d in details] == [True, False]
        assert all(d["sessions_revoked"] == 0 for d in details)


def test_t12_1_unknown_user_rejected(cli_app):
    main_before = _main_db_counts()
    with cli_app.app_context():
        before = db.session.execute(sa.text(
            "SELECT COUNT(*) FROM audit_logs WHERE action = 'user.recovery'"
        )).scalar_one()

    rv = _run_cli(["recover-admin", "--username", "no_such_user_b12"])
    assert rv.returncode != 0
    assert "Không tìm thấy user" in (rv.stdout + rv.stderr)

    with cli_app.app_context():
        after = db.session.execute(sa.text(
            "SELECT COUNT(*) FROM audit_logs WHERE action = 'user.recovery'"
        )).scalar_one()
        assert after == before, "thất bại không được ghi audit user.recovery"
    assert _main_db_counts() == main_before


# ---------------------------------------------------------------------------
# T-12-2: login lại sau recovery (integration qua blueprint auth)
# ---------------------------------------------------------------------------
def test_t12_2_login_after_recovery(cli_app, client):
    main_before = _main_db_counts()
    username, password = _admin_test_creds()
    rv = client.post(
        "/api/auth/login",
        headers={"Origin": ALLOWED_ORIGINS[0], "Content-Type": "application/json"},
        json={"username": username, "password": password},
    )
    assert rv.status_code == 200, f"login FAIL: {rv.status_code} {rv.get_json()}"
    body = rv.get_json()
    assert body.get("csrf_token"), "login web phải trả csrf_token"
    assert body["user"]["username"] == username

    me = client.get("/api/auth/me")
    assert me.status_code == 200
    payload = me.get_json()
    assert payload["user"]["username"] == username
    assert "audit.view" in payload["permissions"], "system_admin phải có audit.view"
    assert len(payload["permissions"]) == len(PERMISSION_CATALOG)

    # Cleanup: cắt session test + đưa admin_test về trạng thái sạch.
    with cli_app.app_context():
        uid = db.session.execute(
            sa.text("SELECT id FROM users WHERE username = :u"), {"u": username}
        ).scalar_one()
        _revoke_all_sessions(uid, "t12_2_cleanup")
        db.session.execute(sa.text(
            "UPDATE users SET status='active', failed_login_attempts=0, "
            "locked_until=NULL WHERE id = :i"), {"i": uid})
        db.session.commit()

    assert _main_db_counts() == main_before
