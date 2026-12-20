# -*- coding: utf-8 -*-
"""T4 — password policy (chính sách chủ dự án duyệt 21/11/2026).

Unit — `validate_password_policy` (không DB):
- Biên độ dài 14/15/16 và 63/64/65.
- Unicode tiếng Việt (NFC/NFD đều đạt nếu đủ dài — policy không normalize).
- Khoảng trắng/passphrase (có dấu cách ở giữa đạt); whitespace-only bị từ
  chối (duyệt bổ sung 21/11/2026); không trim, không truncate.
- Blocklist hit (exact, case-insensitive) / miss (chứa từ khóa nhưng khác
  nguyên văn → đạt); trùng username/email/display_name (context).
- Message không chứa nội dung mật khẩu; blocklist không chứa mật khẩu test.

Integration (`hospital_forecast_test` qua conftest):
- change-password: sai current → 401 như cũ; weak/blocked → 400 + code.
- reset-password: weak/blocked → 400, token KHÔNG tiêu hao, dùng lại được
  với mật khẩu hợp lệ (yêu cầu bắt buộc của chủ dự án cho T4).
- login + lockout không bị policy ảnh hưởng (policy chỉ áp đường đặt mật
  khẩu mới, không áp đường verify).
- Audit không chứa mật khẩu dạng rõ — chỉ `reason` = code.
"""
import json
import sys
import unicodedata
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import sqlalchemy as sa
from flask import Flask

from platform_core import create_platform, db, security
from platform_core.models import PasswordResetToken, User, UserRole
from platform_core.password_blocklist import BLOCKLIST

sys.stdout.reconfigure(encoding="utf-8")

ALLOWED_ORIGINS = ["http://localhost:5000", "http://127.0.0.1:5000"]
LOGIN_PASSWORD = "TestPassword!123"        # 16 ký tự — đạt policy
VALID_NEW_PASSWORD = "ResetPassword!456"   # 17 ký tự — đạt policy
WEAK_14 = "WeakPassword14"                 # 14 ký tự — password_too_short

_module_start = datetime.now(timezone.utc)
_created_users = []


# ---------------------------------------------------------------------------
# Unit — validate_password_policy (không cần DB)
# ---------------------------------------------------------------------------
def test_t4_len_boundary_14_15_16():
    assert security.validate_password_policy("A" * 14)[0] == "password_too_short"
    assert security.validate_password_policy("A" * 15) is None
    assert security.validate_password_policy("A" * 16) is None


def test_t4_len_boundary_63_64_65():
    assert security.validate_password_policy("B" * 63) is None
    assert security.validate_password_policy("B" * 64) is None
    assert security.validate_password_policy("B" * 65)[0] == "password_too_long"


def test_t4_unicode_vietnamese():
    pw = "Mật khẩu có dấu tiếng Việt"  # 25 code points
    assert len(pw) >= 15
    assert security.validate_password_policy(pw) is None
    # Policy KHÔNG normalize: NFD dài hơn NFC nhưng vẫn chỉ là kiểm độ dài —
    # cả hai form đạt; Argon2id sẽ coi chúng là hai mật khẩu khác nhau
    # (probe 21/11/2026 — encode UTF-8 nhất quán cả hash lẫn verify).
    nfd = unicodedata.normalize("NFD", pw)
    assert nfd != pw
    assert security.validate_password_policy(nfd) is None


def test_t4_spaces_and_passphrase_allowed():
    assert security.validate_password_policy("correct horse battery staple") is None
    assert security.validate_password_policy("a b c d e f g h i") is None
    # passphrase có dấu cách ở giữa + dấu tiếng Việt vẫn đạt
    assert security.validate_password_policy("Đây là passphrase dài 25 ký tự") is None


def test_t4_whitespace_only_rejected():
    """Duyệt bổ sung 21/11/2026: mật khẩu chỉ gồm khoảng trắng bị từ chối
    (entropy = 0) — code `password_blocked`, không tạo code mới."""
    assert security.validate_password_policy(" " * 15)[0] == "password_blocked"
    # thứ tự check: whitespace nằm SAU check độ dài
    assert security.validate_password_policy(" " * 14)[0] == "password_too_short"
    assert security.validate_password_policy(" " * 65)[0] == "password_too_long"
    # tab cũng là whitespace
    assert security.validate_password_policy("\t" * 15)[0] == "password_blocked"
    # space + tab lẫn lộn vẫn whitespace-only
    assert security.validate_password_policy(" \t " * 6)[0] == "password_blocked"


def test_t4_no_trim_no_truncate():
    # 14 ký tự + 2 dấu cách = 16 — không trim → đạt
    assert security.validate_password_policy("Abcdefghijklmn  ") is None
    # 13 ký tự + 2 dấu cách = 15 — dấu cách được đếm như ký tự → đạt
    assert security.validate_password_policy("Abcdefghijklm  ") is None
    # 63 + 2 = 65 — không truncate → quá dài
    assert security.validate_password_policy("C" * 63 + "  ")[0] == "password_too_long"


def test_t4_blocklist_hit_exact_casefold():
    # top-1000 SecLists không có mục nào ≥15 ký tự — các mục blocklist đủ dài
    # để chạm policy là thuật ngữ hệ thống (generator đã bổ sung)
    assert "hospitalforecasting" in BLOCKLIST
    assert security.validate_password_policy("hospitalforecasting")[0] == "password_blocked"
    assert security.validate_password_policy("AIHospitalForecasting")[0] == "password_blocked"
    assert security.validate_password_policy("HOSPITAL_FORECAST")[0] == "password_blocked"


def test_t4_blocklist_miss_contains_is_ok():
    # KHÔNG substring-match và KHÔNG xóa khoảng trắng: chứa từ khóa hệ thống
    # nhưng khác nguyên văn một mục blocklist → đạt (quyết định duyệt T4)
    assert security.validate_password_policy("Lam viec tai benh vien 2026") is None
    assert security.validate_password_policy("Du bao nhap vien 2026 ok") is None
    assert security.validate_password_policy("films+pic+galeriesX") is None


def test_t4_context_match_blocked():
    username = "nguyenvanan1960ab"          # 17 ký tự
    email = "longmailname@hospital.vn"      # 25 ký tự
    display = "Nguyễn Văn An Kỹ Sư"         # 19 code points
    assert security.validate_password_policy(username, username=username)[0] == "password_blocked"
    assert security.validate_password_policy(username.upper(), username=username)[0] == "password_blocked"
    assert security.validate_password_policy(email, email=email)[0] == "password_blocked"
    assert security.validate_password_policy(display, display_name=display)[0] == "password_blocked"
    # khác một ký tự → đạt; không truyền context → không chặn theo context
    assert security.validate_password_policy(username + "x", username=username) is None
    assert security.validate_password_policy(username) is None


def test_t4_error_codes_and_no_password_in_message():
    cases = [
        ("ngan", {}),
        ("X" * 65, {}),
        ("hospitalforecasting", {}),
        ("nguyenvanan1960ab", {"username": "nguyenvanan1960ab"}),
    ]
    for pw, ctx in cases:
        err = security.validate_password_policy(pw, **ctx)
        assert err is not None and err[0] in (
            "password_too_short", "password_too_long", "password_blocked")
        # message hiển thị được nhưng KHÔNG chứa nội dung mật khẩu
        assert pw.casefold() not in err[1].casefold()


def test_t4_blocklist_excludes_test_passwords():
    # vệ sinh: nếu blocklist bị mở rộng trùng literal của suite → test này
    # báo trước để không phá test hồi quy một cách khó hiểu
    for pw in (LOGIN_PASSWORD, VALID_NEW_PASSWORD, "NewPassword!456",
               "SecondUse!789", "Sai!", "ShortPass123"):
        assert pw.casefold() not in BLOCKLIST


# ---------------------------------------------------------------------------
# Integration — change-password / reset-password / login / lockout
# ---------------------------------------------------------------------------
def _mk_user(username=None, password_hash=None, display_name="Policy Test"):
    username = username or f"policytest_{uuid4().hex[:12]}"
    user = User(
        username=username,
        password_hash=password_hash or security.hash_password(LOGIN_PASSWORD),
        display_name=display_name,
        status="active",
    )
    db.session.add(user)
    db.session.flush()
    role_id = db.session.execute(
        sa.text("SELECT id FROM roles WHERE name = 'system_admin'")
    ).scalar()
    db.session.add(UserRole(user_id=user.id, role_id=role_id, granted_by=None))
    db.session.commit()
    _created_users.append(user.id)
    return user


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
    for uid in _created_users:
        db.session.execute(sa.text(
            "DELETE FROM password_reset_tokens WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM auth_sessions WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM audit_logs WHERE actor_user_id = :i "
            "OR (actor_user_id IS NULL AND object_id = :s)"),
            {"i": uid, "s": str(uid)})
        db.session.execute(sa.text(
            "DELETE FROM user_roles WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM users WHERE id = :i"), {"i": uid})
    # Audit nhánh token hết hạn có actor NULL/object_id NULL — dọn theo mốc
    # chạy module (pattern test_reset_flow)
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
def policy_app():
    app = _make_app("policy-test")
    yield app
    with app.app_context():
        _cleanup()


@pytest.fixture()
def client(policy_app):
    return policy_app.test_client()


def _login(cl, username, password):
    return cl.post("/api/auth/login",
                   headers={"Origin": "http://localhost:5000",
                            "Content-Type": "application/json"},
                   json={"username": username, "password": password})


def _csrf_of(rv):
    return rv.get_json()["csrf_token"]


def _change_password(cl, csrf, current, new):
    return cl.post("/api/auth/change-password",
                   headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
                   json={"current_password": current, "new_password": new})


def _post_reset(cl, token, new_password):
    return cl.post("/api/auth/reset-password",
                   headers={"Origin": "http://localhost:5000",
                            "Content-Type": "application/json"},
                   json={"token": token, "new_password": new_password})


def test_t4_change_password_wrong_current_untouched(policy_app, client):
    """Sai current_password → 401 như cũ — policy KHÔNG chạy trước verify."""
    with policy_app.app_context():
        user = _mk_user()
        username = user.username
    rv = _login(client, username, LOGIN_PASSWORD)
    csrf = _csrf_of(rv)
    rv = _change_password(client, csrf, "Sai!", WEAK_14)
    assert rv.status_code == 401
    assert rv.get_json()["code"] == "wrong_current_password"
    # mật khẩu cũ vẫn dùng được
    assert _login(policy_app.test_client(), username, LOGIN_PASSWORD).status_code == 200


def test_t4_change_password_short_rejected(policy_app, client):
    with policy_app.app_context():
        user = _mk_user()
        username = user.username
    rv = _login(client, username, LOGIN_PASSWORD)
    csrf = _csrf_of(rv)
    rv = _change_password(client, csrf, LOGIN_PASSWORD, WEAK_14)
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "password_too_short"
    # mật khẩu KHÔNG bị đổi — cũ vẫn login được
    assert _login(policy_app.test_client(), username, LOGIN_PASSWORD).status_code == 200


def test_t4_change_password_blocked_by_username(policy_app, client):
    with policy_app.app_context():
        user = _mk_user(username="policylongname16")  # 16 ký tự
        username = user.username
    rv = _login(client, username, LOGIN_PASSWORD)
    csrf = _csrf_of(rv)
    rv = _change_password(client, csrf, LOGIN_PASSWORD, username)
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "password_blocked"


def test_t4_change_password_valid_accepted(policy_app, client):
    with policy_app.app_context():
        user = _mk_user()
        username = user.username
    rv = _login(client, username, LOGIN_PASSWORD)
    csrf = _csrf_of(rv)
    rv = _change_password(client, csrf, LOGIN_PASSWORD, VALID_NEW_PASSWORD)
    assert rv.status_code == 200
    # mật khẩu mới login được; mật khẩu cũ bị từ chối
    assert _login(policy_app.test_client(), username, VALID_NEW_PASSWORD).status_code == 200
    assert _login(policy_app.test_client(), username, LOGIN_PASSWORD).status_code == 401


def test_t4_change_password_passphrase_with_spaces(policy_app, client):
    """Passphrase có dấu cách + tiếng Việt ≥15 ký tự được chấp nhận."""
    with policy_app.app_context():
        user = _mk_user()
        username = user.username
    rv = _login(client, username, LOGIN_PASSWORD)
    csrf = _csrf_of(rv)
    passphrase = "correct horse battery staple"
    rv = _change_password(client, csrf, LOGIN_PASSWORD, passphrase)
    assert rv.status_code == 200
    assert _login(policy_app.test_client(), username, passphrase).status_code == 200


def test_t4_reset_weak_token_not_consumed(policy_app, client):
    """YÊU CẦU BẮT BUỘC T4: password yếu → 400 và token KHÔNG bị tiêu hao —
    token còn dùng lại được với mật khẩu hợp lệ."""
    with policy_app.app_context():
        user = _mk_user()
        username, uid = user.username, user.id
        token, row_id = _issue_token(uid)
    # lần 1 — password 14 ký tự → 400, token chưa dùng
    rv = _post_reset(client, token, WEAK_14)
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "password_too_short"
    with policy_app.app_context():
        row = db.session.get(PasswordResetToken, row_id)
        assert row.used_at is None, "token phải KHÔNG bị tiêu khi policy fail"
    # lần 2 — cùng token, mật khẩu hợp lệ → 200
    rv2 = _post_reset(client, token, VALID_NEW_PASSWORD)
    assert rv2.status_code == 200, rv2.get_data(as_text=True)
    with policy_app.app_context():
        row = db.session.get(PasswordResetToken, row_id)
        assert row.used_at is not None
    assert _login(policy_app.test_client(), username, VALID_NEW_PASSWORD).status_code == 200
    assert _login(policy_app.test_client(), username, LOGIN_PASSWORD).status_code == 401


def test_t4_reset_blocked_token_not_consumed(policy_app, client):
    with policy_app.app_context():
        user = _mk_user()
        uid = user.id
        token, row_id = _issue_token(uid)
    rv = _post_reset(client, token, "hospitalforecasting")
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "password_blocked"
    with policy_app.app_context():
        assert db.session.get(PasswordResetToken, row_id).used_at is None
    # token vẫn dùng được với mật khẩu hợp lệ
    assert _post_reset(client, token, VALID_NEW_PASSWORD).status_code == 200


def test_t4_reset_expired_token_still_precedes_policy(policy_app, client):
    """Token hết hạn → invalid_or_expired_token NHƯ CŨ (policy chạy sau lock)."""
    with policy_app.app_context():
        user = _mk_user()
        token, _row_id = _issue_token(user.id, ttl_minutes=-1)
    rv = _post_reset(client, token, WEAK_14)
    assert rv.status_code == 400
    assert rv.get_json()["code"] == "invalid_or_expired_token"


def test_t4_login_not_affected_by_policy(policy_app, client):
    """Policy chỉ áp đường ĐẶT mật khẩu mới — login mật khẩu <15 ký tự vẫn
    hoạt động (tài khoản có hash mật khẩu ngắn tạo trước policy)."""
    with policy_app.app_context():
        user = _mk_user(password_hash=security.hash_password("ShortPass123"))
        username = user.username
    assert _login(client, username, "ShortPass123").status_code == 200


def test_t4_lockout_unaffected_by_policy(policy_app, client):
    """Lockout ladder 5→1 phút không đổi: 5 lần sai (mật khẩu ngắn 'Sai!') →
    status='locked' + locked_until set — đúng như trước khi có policy."""
    with policy_app.app_context():
        user = _mk_user()
        username, uid = user.username, user.id
    for _ in range(5):
        assert _login(client, username, "Sai!").status_code == 401
    with policy_app.app_context():
        u = db.session.get(User, uid)
        assert u.status == "locked"
        assert u.locked_until is not None


def test_t4_audit_never_contains_password(policy_app, client):
    """Audit của change/reset khi policy fail chỉ có reason=code — không chứa
    mật khẩu dạng rõ (§9, D-15)."""
    with policy_app.app_context():
        user = _mk_user()
        username, uid = user.username, user.id
        token, _row_id = _issue_token(uid)
    rv = _login(client, username, LOGIN_PASSWORD)
    csrf = _csrf_of(rv)
    _change_password(client, csrf, LOGIN_PASSWORD, WEAK_14)
    _post_reset(client, token, WEAK_14)
    _post_reset(client, token, "hospitalforecasting")
    with policy_app.app_context():
        details = db.session.execute(sa.text(
            "SELECT detail FROM audit_logs WHERE actor_user_id = :i "
            "AND action IN ('auth.password.change', 'auth.reset.complete')"),
            {"i": uid}).scalars().all()
        assert len(details) >= 3
        secrets_tried = (LOGIN_PASSWORD, WEAK_14, VALID_NEW_PASSWORD,
                         "hospitalforecasting")
        for detail in details:
            blob = json.dumps(detail, ensure_ascii=False).casefold()
            for pw in secrets_tried:
                assert pw.casefold() not in blob, f"leak trong audit: {blob}"
