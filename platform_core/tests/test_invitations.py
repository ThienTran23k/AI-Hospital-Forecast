# -*- coding: utf-8 -*-
"""T5 — invitations service tests (Proposal V3 đã duyệt).

Chạy trên `hospital_forecast_test` qua conftest. Phủ:
- issue: hash-only, TTL 24h, revoke cũ 'replaced' (kể cả token hết hạn),
  delivery_attempts cộng dồn, chỉ pending được issue, audit không chứa token.
- consume: happy path (active + activated_at + must_change_password=False),
  invalid/expired/revoked/reused generic, disabled user, already_active
  (revoke token, không used_at), policy fail KHÔNG tiêu token, fresh-context
  re-validation (C2 — ORM populate_existing).
- Concurrency: concurrent issue same user, concurrent consume same token,
  issue ↔ consume đồng thời (bất biến khóa User → Token).
"""
import json
import sys
import threading
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import sqlalchemy as sa
from flask import Flask

from platform_core import create_platform, db, invitations, security
from platform_core.invitations import InvitationNotPermittedError
from platform_core.models import AccountActivationToken, AuthSession, User

sys.stdout.reconfigure(encoding="utf-8")

ALLOWED_ORIGINS = ["http://localhost:5000", "http://127.0.0.1:5000"]
VALID_PASSWORD = "ActivatePassword!2026"   # 21 ký tự — đạt policy T4
LOGIN_PASSWORD = "TestPassword!123"        # 16 ký tự — đạt policy

_module_start = datetime.now(timezone.utc)
_created_users = []


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _mk_user(username=None, status="pending_activation", password=None,
             display_name="Invitation Test", email=None):
    username = username or f"invtest_{uuid4().hex[:12]}"
    user = User(
        username=username,
        password_hash=security.hash_password(password or LOGIN_PASSWORD),
        display_name=display_name,
        email=email,
        status=status,
        must_change_password=(status == "pending_activation"),
    )
    db.session.add(user)
    db.session.flush()
    role_id = db.session.execute(
        sa.text("SELECT id FROM roles WHERE name = 'system_admin'")).scalar()
    db.session.add(UserRole_row(user.id, role_id))
    db.session.commit()
    _created_users.append(user.id)
    return user


def UserRole_row(user_id, role_id):
    from platform_core.models import UserRole
    return UserRole(user_id=user_id, role_id=role_id, granted_by=None)


def _mk_session(user_id):
    token = security.generate_token()
    now = datetime.now(timezone.utc)
    db.session.add(AuthSession(
        user_id=user_id, token_hash=security.hash_token(token), kind="web_cookie",
        expires_at=now + timedelta(hours=12),
        absolute_expires_at=now + timedelta(hours=24)))
    db.session.commit()
    return token


def _cleanup():
    for uid in _created_users:
        db.session.execute(sa.text(
            "DELETE FROM account_activation_tokens WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM auth_sessions WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM audit_logs WHERE actor_user_id = :i "
            "OR (actor_user_id IS NULL AND object_id = :s)"), {"i": uid, "s": str(uid)})
        db.session.execute(sa.text(
            "DELETE FROM user_roles WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM users WHERE id = :i"), {"i": uid})
    # Audit anonymous (invalid token path) — dọn theo mốc chạy module
    db.session.execute(sa.text(
        "DELETE FROM audit_logs WHERE actor_user_id IS NULL "
        "AND action LIKE 'auth.activate%' AND created_at >= :t"),
        {"t": _module_start})
    db.session.commit()
    _created_users.clear()


def _make_app(name):
    app = Flask(name)
    create_platform(app)
    app.config["RATELIMIT_ENABLED"] = False
    app.config["WEB_ALLOWED_ORIGINS"] = ALLOWED_ORIGINS
    app.config["APP_BASE_URL"] = "http://127.0.0.1:5000"
    return app


@pytest.fixture(scope="module")
def inv_app():
    app = _make_app("invitations-test")
    yield app
    with app.app_context():
        _cleanup()


def _live_tokens(user_id):
    return db.session.execute(
        sa.select(AccountActivationToken)
        .where(AccountActivationToken.user_id == user_id,
               AccountActivationToken.used_at.is_(None),
               AccountActivationToken.revoked_at.is_(None))
    ).scalars().all()


def _all_tokens(user_id):
    return db.session.execute(
        sa.select(AccountActivationToken)
        .where(AccountActivationToken.user_id == user_id)
        .order_by(AccountActivationToken.created_at)
    ).scalars().all()


# ---------------------------------------------------------------------------
# issue_activation
# ---------------------------------------------------------------------------
def test_t5_issue_hash_only_ttl_audit(inv_app):
    with inv_app.app_context():
        user = _mk_user()
        row, raw = invitations.issue_activation(user)
        db.session.commit()
        assert raw and len(raw) >= 80
        assert row.token_hash != raw
        assert row.token_hash == security.hash_token(raw)
        ttl = row.expires_at - datetime.now(timezone.utc)
        assert timedelta(hours=23, minutes=59) < ttl <= timedelta(hours=24)
        assert row.delivery_attempts == 1 and row.delivery_result == "manual"
        # audit tồn tại (object_id = token row id) và KHÔNG chứa raw token
        detail_rows = db.session.execute(
            sa.select(sa.text("detail")).select_from(sa.text("audit_logs")).where(
                sa.text("action = 'user.invite.issued' AND object_id = :o")),
            {"o": str(row.id)}).scalars().all()
        assert detail_rows, "audit user.invite.issued phải tồn tại"
        blob = json.dumps(detail_rows, ensure_ascii=False, default=str)
        assert raw not in blob


def test_t5_issue_revokes_old_and_cumulative_attempts(inv_app):
    with inv_app.app_context():
        user = _mk_user()
        row1, raw1 = invitations.issue_activation(user)
        db.session.commit()
        row2, raw2 = invitations.resend_activation(user)
        db.session.commit()
        assert raw2 != raw1
        tokens = _all_tokens(user.id)
        assert len(tokens) == 2
        old = [t for t in tokens if t.id != row2.id][0]
        assert old.revoked_at is not None and old.revoked_reason == "replaced"
        assert old.used_at is None
        assert row2.revoked_at is None
        assert row2.delivery_attempts == 2, "delivery_attempts phải cộng dồn"
        assert len(_live_tokens(user.id)) == 1
        # build_activation_url dùng APP_BASE_URL đã cấu hình
        url = invitations.build_activation_url(raw2)
        assert url.startswith("http://127.0.0.1:5000/activate#token=")
        assert raw2 in url


def test_t5_issue_revokes_expired_live_token(inv_app):
    """Token hết hạn nhưng chưa revoked vẫn chiếm slot partial index —
    issue mới phải revoke nó (kể cả hết hạn) rồi insert thành công."""
    with inv_app.app_context():
        user = _mk_user()
        # Token "hết hạn" chưa revoked
        from platform_core.models import AccountActivationToken as T
        expired = T(user_id=user.id, token_hash=security.hash_token("expired-raw-x"),
                    expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
                    delivery_attempts=1, delivery_result="manual")
        db.session.add(expired)
        db.session.commit()
        # Issue mới — phải revoke expired rồi insert (không IntegrityError)
        row, raw = invitations.issue_activation(user)
        db.session.commit()
        tokens = _all_tokens(user.id)
        assert len(tokens) == 2
        assert expired.revoked_reason == "replaced" and expired.revoked_at is not None
        assert row.revoked_at is None
        assert len(_live_tokens(user.id)) == 1


def test_t5_issue_refuses_non_pending(inv_app):
    with inv_app.app_context():
        for status in ("active", "disabled", "locked"):
            user = _mk_user(status=status)
            before = db.session.execute(
                sa.text("SELECT COUNT(*) FROM account_activation_tokens")).scalar_one()
            with pytest.raises(InvitationNotPermittedError) as exc:
                invitations.issue_activation(user)
            assert exc.value.reason == "user_not_pending"
            db.session.commit()
            after = db.session.execute(
                sa.text("SELECT COUNT(*) FROM account_activation_tokens")).scalar_one()
            assert before == after, f"status={status}: không được tạo token"
            # user nguyên trạng
            u = db.session.get(User, user.id)
            assert u.status == status


def test_t5_pending_state_helper(inv_app):
    with inv_app.app_context():
        user = _mk_user()
        assert invitations.pending_state(user.id) is None
        row, raw = invitations.issue_activation(user)
        db.session.commit()
        state = invitations.pending_state(user.id)
        assert state is not None
        assert state["token_id"] == str(row.id)
        assert state["delivery_result"] == "manual"
        assert raw not in json.dumps(state)


# ---------------------------------------------------------------------------
# consume_activation
# ---------------------------------------------------------------------------
def test_t5_consume_happy(inv_app):
    with inv_app.app_context():
        user = _mk_user()
        uid = user.id
        old_session_token = _mk_session(uid)
        row, raw = invitations.issue_activation(user)
        db.session.commit()

        result = invitations.consume_activation(raw, VALID_PASSWORD)
        assert result.status == "ok" and result.user_id == uid
        u = db.session.get(User, uid)
        assert u.status == "active"
        assert u.activated_at is not None
        assert u.must_change_password is False
        assert security.verify_password(u.password_hash, VALID_PASSWORD)
        token = db.session.get(AccountActivationToken, row.id)
        assert token.used_at is not None
        # session cũ bị revoke 'account_activated'
        s = db.session.execute(sa.select(AuthSession)).scalars().all()
        revoked = [x for x in s if x.user_id == uid]
        assert all(x.revoked_reason == "account_activated" for x in revoked)
        # login bằng mật khẩu mới được (đường login thật)
        client = inv_app.test_client()
        rv = client.post("/api/auth/login",
                         headers={"Origin": "http://localhost:5000",
                                  "Content-Type": "application/json"},
                         json={"username": u.username,
                               "password": VALID_PASSWORD})
        assert rv.status_code == 200
        # audit user.activated
        rows = db.session.execute(
            sa.select(sa.text("detail")).select_from(sa.text("audit_logs")).where(
                sa.text("action = 'user.activated' AND object_id = :o")),
            {"o": str(row.id)}).scalars().all()
        blob = json.dumps(rows, ensure_ascii=False, default=str)
        assert raw not in blob and VALID_PASSWORD not in blob


def test_t5_consume_invalid_expired_revoked_reused(inv_app):
    with inv_app.app_context():
        user = _mk_user()
        # invalid (token chưa từng tồn tại)
        r1 = invitations.consume_activation("no-such-token", VALID_PASSWORD)
        assert r1.status == "invalid_or_expired_token"
        # expired
        row_e, raw_e = invitations.issue_activation(user, ttl_hours=-1)
        db.session.commit()
        r2 = invitations.consume_activation(raw_e, VALID_PASSWORD)
        assert r2.status == "invalid_or_expired_token"
        # revoked
        row_r, raw_r = invitations.issue_activation(user)
        db.session.commit()
        row_r.revoked_at = datetime.now(timezone.utc)
        row_r.revoked_reason = "admin_revoked"
        db.session.commit()
        r3 = invitations.consume_activation(raw_r, VALID_PASSWORD)
        assert r3.status == "invalid_or_expired_token"
        # reused — consume thật rồi dùng lại
        row_ok, raw_ok = invitations.issue_activation(user)
        db.session.commit()
        r4 = invitations.consume_activation(raw_ok, VALID_PASSWORD)
        assert r4.status == "ok"
        r5 = invitations.consume_activation(raw_ok, VALID_PASSWORD)
        assert r5.status == "invalid_or_expired_token"
        u = db.session.get(User, user.id)
        assert security.verify_password(u.password_hash, VALID_PASSWORD)


def test_t5_consume_disabled_user_generic(inv_app):
    with inv_app.app_context():
        user = _mk_user()
        row, raw = invitations.issue_activation(user)
        db.session.commit()
        user.status = "disabled"
        db.session.commit()
        r = invitations.consume_activation(raw, VALID_PASSWORD)
        assert r.status == "invalid_or_expired_token"
        # token KHÔNG bị tiêu
        token = db.session.get(AccountActivationToken, row.id)
        assert token.used_at is None and token.revoked_at is None
        # audit reason riêng
        details = db.session.execute(
            sa.select(sa.text("detail")).select_from(sa.text("audit_logs")).where(
                sa.text("action = 'auth.activate' AND result = 'failure' "
                        "AND actor_user_id = :u")),
            {"u": user.id}).scalars().all()
        assert any(d and d.get("reason") == "user_not_activatable" for d in details)


def test_t5_consume_already_active_revokes_token(inv_app):
    """User đã active + token còn sống → 200 already_active, token revoked
    'already_active', KHÔNG set used_at, user không đổi mật khẩu."""
    with inv_app.app_context():
        user = _mk_user()
        old_hash = user.password_hash
        row, raw = invitations.issue_activation(user)
        db.session.commit()
        # mô phỏng user đã active (consume diễn ra nơi khác / admin action)
        user.status = "active"
        user.activated_at = datetime.now(timezone.utc)
        db.session.commit()
        r = invitations.consume_activation(raw, VALID_PASSWORD)
        assert r.status == "already_active"
        token = db.session.get(AccountActivationToken, row.id)
        assert token.revoked_at is not None
        assert token.revoked_reason == "already_active"
        assert token.used_at is None, "already_active KHÔNG được set used_at"
        u = db.session.get(User, user.id)
        assert u.password_hash == old_hash, "already_active không được đổi mật khẩu"
        # audit outcome riêng — không nhầm user.activated
        details = db.session.execute(
            sa.select(sa.text("detail")).select_from(sa.text("audit_logs")).where(
                sa.text("action = 'auth.activate' AND object_id = :o")),
            {"o": str(row.id)}).scalars().all()
        assert any(d and d.get("outcome") == "already_active" for d in details)


def test_t5_policy_fail_token_not_consumed(inv_app):
    """YÊU CẦU T5: password không đạt policy → token còn, thử lại được."""
    with inv_app.app_context():
        user = _mk_user()
        row, raw = invitations.issue_activation(user)
        db.session.commit()
        r1 = invitations.consume_activation(raw, "Ngan14")
        assert r1.status == "policy_failed" and r1.code == "password_too_short"
        token = db.session.get(AccountActivationToken, row.id)
        assert token.used_at is None and token.revoked_at is None
        r2 = invitations.consume_activation(raw, "hospitalforecasting")
        assert r2.status == "policy_failed" and r2.code == "password_blocked"
        # retry hợp lệ bằng CÙNG token
        r3 = invitations.consume_activation(raw, VALID_PASSWORD)
        assert r3.status == "ok"
        # audit failure tồn tại sau rollback (transaction riêng)
        details = db.session.execute(
            sa.select(sa.text("detail")).select_from(sa.text("audit_logs")).where(
                sa.text("action = 'auth.activate' AND result = 'failure' "
                        "AND actor_user_id = :u")),
            {"u": user.id}).scalars().all()
        reasons = [d.get("reason") for d in details if d]
        assert "password_too_short" in reasons and "password_blocked" in reasons
        # audit không chứa mật khẩu đã thử
        blob = json.dumps(details, ensure_ascii=False, default=str)
        for pw in ("Ngan14", "hospitalforecasting", VALID_PASSWORD):
            assert pw not in blob


def test_t5_fresh_context_revalidation(inv_app):
    """C2 — re-validate dưới lock dùng context TƯƠI từ DB (populate_existing),
    không tin Identity Map: identity map giữ display_name cũ, DB đã đổi
    display_name = password → consume phải bị chặn."""
    with inv_app.app_context():
        user = _mk_user(display_name="Giá Trị Ban Đầu")
        uid = user.id
        # Warm identity map với display_name CŨ
        assert db.session.get(User, uid).display_name == "Giá Trị Ban Đầu"
        row, raw = invitations.issue_activation(user)
        db.session.commit()

        new_display = "Tổng Cục Thống Kê ABC"  # ≥15 ký tự, == mật khẩu sẽ gửi
        # Warm identity map SAU commit cuối (commit làm expire — get() sau
        # expire sẽ nạp giá trị mới và vô hiệu kịch bản stale). Không commit
        # thêm nữa từ đây tới consume.
        assert db.session.get(User, uid).display_name == "Giá Trị Ban Đầu"
        ext_engine = db.engine
        with ext_engine.begin() as ext:
            ext.execute(sa.text(
                "UPDATE users SET display_name = :d WHERE id = :i"),
                {"d": new_display, "i": uid})

        # Identity map VẪN giữ giá trị cũ (instance chưa expire, get() không
        # refresh) — session không thấy UPDATE ngoài; consume phải đọc TƯƠI
        # qua SELECT FOR UPDATE populate_existing.
        assert db.session.get(User, uid).display_name == "Giá Trị Ban Đầu"
        r = invitations.consume_activation(raw, new_display)
        assert r.status == "policy_failed" and r.code == "password_blocked"
        token = db.session.get(AccountActivationToken, row.id)
        assert token.used_at is None, "re-validation fail phải giữ token"
        # consume đã populate_existing → instance giờ phản ánh giá trị TƯƠI
        assert db.session.get(User, uid).display_name == new_display
        # context mới giữ nguyên → mật khẩu khác vẫn kích hoạt được
        r2 = invitations.consume_activation(raw, VALID_PASSWORD)
        assert r2.status == "ok"


def _run_in_threads(app, target_fn, n=2):
    """Chạy n thread, mỗi thread có app_context + session riêng (scoped)."""
    barrier = threading.Barrier(n)
    results = [None] * n

    def worker(i):
        with app.app_context():
            try:
                barrier.wait(timeout=15)
                results[i] = target_fn(i)
            except Exception as exc:  # noqa: BLE001 — test thu kết quả
                results[i] = exc

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    return results


def test_t5_concurrent_issue_same_user(inv_app):
    """2 Admin issue đồng thời cùng user pending → đúng MỘT token sống."""
    with inv_app.app_context():
        user = _mk_user()
        uid = user.id

        def issue_one(i):
            row, raw = invitations.issue_activation(
                db.session.get(User, uid))
            db.session.commit()
            return (str(row.id), raw)

        results = _run_in_threads(inv_app, issue_one, n=2)
        assert all(not isinstance(r, Exception) for r in results), results
        assert len({r[0] for r in results}) == 2, "hai token row khác nhau"
        live = _live_tokens(uid)
        assert len(live) == 1, f"phải đúng 1 token sống: {len(live)}"
        all_rows = _all_tokens(uid)
        assert len(all_rows) == 2
        revoked = [t for t in all_rows if t.revoked_at is not None]
        assert len(revoked) == 1 and revoked[0].revoked_reason == "replaced"


def test_t5_concurrent_consume_same_token(inv_app):
    """2 consumer dùng cùng raw token đồng thời → đúng MỘT thành công."""
    with inv_app.app_context():
        user = _mk_user()
        uid = user.id
        _row, raw = invitations.issue_activation(user)
        db.session.commit()

        def consume_one(i):
            return invitations.consume_activation(raw, VALID_PASSWORD)

        results = _run_in_threads(inv_app, consume_one, n=2)
        statuses = [r.status for r in results]
        assert statuses.count("ok") == 1, f"phải đúng 1 ok: {statuses}"
        assert statuses.count("invalid_or_expired_token") == 1
        u = db.session.get(User, uid)
        assert u.status == "active" and u.activated_at is not None
        assert security.verify_password(u.password_hash, VALID_PASSWORD)


def test_t5_issue_consume_race(inv_app):
    """Issue ↔ consume đồng thời: bất biến — user active ⇔ consume ok;
    tối đa 1 token sống; không crash, không double-activate."""
    with inv_app.app_context():
        user = _mk_user()
        uid = user.id
        row0, raw0 = invitations.issue_activation(user)
        db.session.commit()

        def consume_first(i):
            if i == 0:
                return invitations.consume_activation(raw0, VALID_PASSWORD)
            # thread 1: issue thêm trong khi consume đang chạy
            try:
                row, raw = invitations.issue_activation(db.session.get(User, uid))
                db.session.commit()
                return ("issued", str(row.id))
            except InvitationNotPermittedError as exc:
                db.session.commit()
                return ("refused", exc.reason)

        results = _run_in_threads(inv_app, consume_first, n=2)
        consume_res = results[0]
        issue_res = results[1]
        assert not isinstance(consume_res, Exception), consume_res
        assert not isinstance(issue_res, Exception), issue_res

        u = db.session.get(User, uid)
        if consume_res.status == "ok":
            assert issue_res[0] == "refused", "consume thắng → issue phải refuse"
            assert u.status == "active"
        else:
            # issue thắng: token bị revoke → consume generic; user vẫn pending
            assert issue_res[0] == "issued"
            assert u.status == "pending_activation"
        assert len(_live_tokens(uid)) <= 1
