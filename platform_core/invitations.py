# -*- coding: utf-8 -*-
"""platform_core.invitations — T5: Account Invitation & Activation (Manual Delivery).

Đặc tả Proposal V3 (chủ dự án duyệt 21/11/2026). Tách bạch tuyệt đối với
password reset flow: bảng riêng, route riêng, audit riêng — chỉ tái dụng
hàm/pattern (generate_token/hash_token, FOR UPDATE one-use, fragment).

BẤT BIẾN KHÓA (chống deadlock): mọi đường đụng user + token đều lấy khóa
**User row TRƯỚC Token rows**:
- issue_activation : User FOR UPDATE → token FOR UPDATE → insert.
- consume_activation : User FOR UPDATE → token FOR UPDATE.
Không có đường nào lấy khóa token trước user ⇒ không thể deadlock.

Bất biến tầng DB: partial unique index
`uq_account_activation_tokens_one_pending_per_user` — tối đa MỘT token
chưa used/chưa revoked mỗi user. Issue PHẢI revoke MỌI token sống (kể cả
đã hết hạn — index không biết TTL) trước khi insert token mới.

Manual Delivery: `delivery_result='manual'` chỉ có nghĩa "link đã sinh và
trao Admin để tự phân phối" — KHÔNG khẳng định người nhận đã nhận được.
T7 (SMTP) sẽ dùng 'sent'/'failed'.

Quy tắc trạng thái (đã duyệt):
- pending_activation → active: CHỈ qua consume_activation với token hợp lệ
  + password đạt policy T4. Không có đường PATCH/CLI nào khác.
- pending_activation → disabled: PATCH được phép; revoke token sống
  ('admin_revoked') — trong admin_routes.update_user.
- Token của user disabled/locked: consume trả lỗi chung, không tiêu token.
- User đã active + token còn sống: consume thu hồi token
  ('already_active'), không set used_at, trả 200 already_active=true.

Contract cho T6 (chưa triển khai trong T5 — ghi rõ để T6 làm đúng):
- T6 cung cấp UI Admin: tạo user pending + issue, hiển thị link một lần,
  resend (issue lại), revoke, disable, theo dõi delivery_attempts.
- "Mời lại" user disabled và CHƯA TỪNG active (activated_at IS NULL) là
  thao tác RIÊNG của T6: khóa User FOR UPDATE, chuyển status về
  'pending_activation', revoke token sống nếu có, issue token mới, audit —
  tất cả MỘT transaction. KHÔNG dùng PATCH thường để đưa user đó thành
  active (PATCH trả 409 activation_required — đã guard).
- issue_activation raise InvitationNotPermittedError('user_not_pending') —
  T6 map sang HTTP 409.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from flask import current_app
from sqlalchemy import func, select

from platform_core import audit, db, security
from platform_core.models import AccountActivationToken, AuthSession, User

ACTIVATION_TOKEN_TTL_HOURS = 24

REVOKE_REPLACE = "replaced"            # issue/resend thay token cũ
REVOKE_ALREADY_ACTIVE = "already_active"

GENERIC_INVALID_MESSAGE = "Liên kết kích hoạt không hợp lệ hoặc đã hết hạn. Vui lòng yêu cầu quản trị viên phát hành liên kết mới."


class InvitationNotPermittedError(RuntimeError):
    """issue_activation gọi cho user không còn `pending_activation`.

    `reason` = 'user_not_pending' (hiện tại chỉ có lý do này). T6 map sang
    HTTP 409; T5 chỉ dùng ở mức service (tests + đường T6 tương lai).
    """

    def __init__(self, reason: str, user: User | None = None):
        self.reason = reason
        self.user = user
        super().__init__(reason)


@dataclass(frozen=True)
class ConsumeResult:
    """Kết quả consume_activation — endpoint map sang HTTP response.

    status ∈ {'ok', 'invalid_or_expired_token', 'already_active',
    'policy_failed'}; `code`/`message` chỉ khác None khi policy_failed
    (code/message từ validate_password_policy — không chứa mật khẩu).
    """

    status: str
    code: str | None = None
    message: str | None = None
    user_id: int | None = None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _live_token_filter():
    """Điều kiện 'token còn sống' — khớp partial unique index (KHÔNG có
    điều kiện expires_at: token hết hạn nhưng chưa revoked vẫn chiếm slot
    index và phải được revoke khi issue mới)."""
    return (AccountActivationToken.used_at.is_(None),
            AccountActivationToken.revoked_at.is_(None))


def issue_activation(user: User, *, actor=None, created_by=None,
                     ttl_hours: int = ACTIVATION_TOKEN_TTL_HOURS):
    """Sinh token kích hoạt cho user **pending_activation**.

    Chạy TRONG transaction của caller (pattern commit=False) — caller
    commit user+role+token+audit cùng lúc (T6); tests commit thủ công.

    Trình tự (bất biến khóa User → Token):
      1. `SELECT user FOR UPDATE` (`populate_existing=True` — dữ liệu tươi,
         không tin Identity Map).
      2. Guard: `status != 'pending_activation'` → rollback +
         `InvitationNotPermittedError('user_not_pending')` — không tạo
         token, không revoke nhầm gì.
      3. Revoke MỌI token sống của user (kể cả hết hạn) reason 'replaced'.
      4. Token mới: raw 64-byte trả đúng 1 lần; DB chỉ lưu sha256;
         `delivery_attempts` = max(attempts) của user + 1 (chuỗi resend
         cộng dồn); `delivery_result='manual'`.
      5. Audit `user.invite.issued` (commit=False) — KHÔNG chứa raw token.

    Trả `(row, raw_token)`.
    """
    # 1) Khóa User row — dữ liệu tươi từ DB
    locked_user = db.session.execute(
        select(User).where(User.id == user.id).with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one()

    # 2) Guard trạng thái — chỉ pending được issue
    if locked_user.status != "pending_activation":
        db.session.rollback()
        raise InvitationNotPermittedError("user_not_pending", locked_user)

    now = _now()

    # 3) Revoke mọi token sống (kể cả đã hết hạn — giải phóng slot index)
    live_tokens = db.session.execute(
        select(AccountActivationToken)
        .where(AccountActivationToken.user_id == locked_user.id, *_live_token_filter())
        .with_for_update()
    ).scalars().all()
    for token in live_tokens:
        token.revoked_at = now
        token.revoked_reason = REVOKE_REPLACE

    # 4) Token mới — delivery_attempts cộng dồn theo chuỗi resend
    prev_attempts = db.session.execute(
        select(func.coalesce(func.max(AccountActivationToken.delivery_attempts), 0))
        .where(AccountActivationToken.user_id == locked_user.id)
    ).scalar_one()
    raw_token = security.generate_token()
    row = AccountActivationToken(
        user_id=locked_user.id,
        token_hash=security.hash_token(raw_token),
        expires_at=now + timedelta(hours=ttl_hours),
        delivery_attempts=int(prev_attempts) + 1,
        delivery_result="manual",
        created_by=created_by,
    )
    db.session.add(row)
    db.session.flush()  # row.id cho audit

    # 5) Audit cùng transaction — KHÔNG chứa raw token (D-15)
    audit.write_audit(
        actor, "user.invite.issued",
        object_type="account_activation_token", object_id=str(row.id),
        result="success",
        detail={"username": locked_user.username,
                "expires_at": row.expires_at.isoformat(),
                "delivery_result": row.delivery_result,
                "delivery_attempts": row.delivery_attempts},
        commit=False,
    )
    return row, raw_token


def resend_activation(user: User, *, actor=None, created_by=None,
                      ttl_hours: int = ACTIVATION_TOKEN_TTL_HOURS):
    """Gửi lại lời mời = issue lại: revoke token cũ ('replaced') + token mới.
    KHÔNG BAO GIỜ tái phát raw token cũ. Bao bọc issue_activation — cùng
    guard pending-only, cùng transaction của caller."""
    return issue_activation(user, actor=actor, created_by=created_by,
                            ttl_hours=ttl_hours)


def consume_activation(raw_token: str, new_password: str, *,
                       ip_address=None, user_agent=None) -> ConsumeResult:
    """Kích hoạt tài khoản: token hợp lệ + password đạt policy T4 → active.

    Tự quản transaction. Mọi failure: ROLLBACK transaction chính → audit
    failure bằng transaction RIÊNG (write_audit commit mặc định) — audit
    sống sau rollback; raw token/password không bao giờ vào detail/log.

    Trình tự (bất biến khóa User → Token):
      1. Đọc token theo hash (không khóa) — kiểm sơ bộ.
      2. Đọc user (không khóa) — context sơ bộ.
      3. Policy T4 (context sơ bộ) + **Argon2id hash MỘT lần** (CPU ~100ms
         không giữ khóa gì — khóa giữ ngắn nhất có thể).
      4. `SELECT user FOR UPDATE` + `populate_existing=True` — instance
         fresh từ DB (không tin Identity Map).
      5. Dưới lock: user.status tươi → nhánh active/disabled/locked;
         **re-validate policy với context TƯƠI** (admin có thể vừa đổi
         username/email/display_name trong lúc Argon2 hash — mật khẩu mới
         trùng context mới vẫn phải bị chặn); `SELECT token FOR UPDATE`
         + re-check used/revoked/expiry tươi.
      6. Mutation + audit `user.activated` (commit=False) + commit.
    """
    # 1) Token sơ bộ — không khóa
    row = db.session.execute(
        select(AccountActivationToken).where(
            AccountActivationToken.token_hash == security.hash_token(raw_token),
            AccountActivationToken.used_at.is_(None),
            AccountActivationToken.revoked_at.is_(None),
            AccountActivationToken.expires_at > _now(),
        )
    ).scalar_one_or_none()
    if row is None:
        db.session.rollback()
        audit.write_audit(
            None, "auth.activate", result="failure",
            object_type="account_activation_token",
            detail={"reason": "invalid_or_expired_token"},
            actor_type="anonymous", ip_address=ip_address, user_agent=user_agent)
        return ConsumeResult("invalid_or_expired_token", message=GENERIC_INVALID_MESSAGE)

    # 2) User sơ bộ — không khóa
    user = db.session.get(User, row.user_id)
    if user is None:  # FK RESTRICT — phòng thủ
        db.session.rollback()
        audit.write_audit(
            None, "auth.activate", result="failure",
            object_type="account_activation_token", object_id=str(row.id),
            detail={"reason": "invalid_or_expired_token"},
            actor_type="anonymous", ip_address=ip_address, user_agent=user_agent)
        return ConsumeResult("invalid_or_expired_token", message=GENERIC_INVALID_MESSAGE)

    # 3) Policy T4 (context sơ bộ) + hash MỘT lần — không giữ khóa nào
    policy_error = security.validate_password_policy(
        new_password, username=user.username, email=user.email,
        display_name=user.display_name)
    if policy_error is not None:
        code, message = policy_error
        db.session.rollback()
        audit.write_audit(
            user, "auth.activate", result="failure",
            object_type="account_activation_token", object_id=str(row.id),
            detail={"reason": code}, ip_address=ip_address, user_agent=user_agent)
        return ConsumeResult("policy_failed", code=code, message=message,
                             user_id=user.id)
    password_hash = security.hash_password(new_password)

    # 4) Khóa User FOR UPDATE — populate_existing: FRESH từ DB
    locked_user = db.session.execute(
        select(User).where(User.id == row.user_id).with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one()

    # 5a) user.status tươi dưới lock
    if locked_user.status == "active":
        # Đã kích hoạt trước đó (race issue↔consume hoặc dùng lại link) —
        # thu hồi token, KHÔNG set used_at, KHÔNG đổi gì user.
        locked_row = db.session.execute(
            select(AccountActivationToken)
            .where(AccountActivationToken.id == row.id).with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one()
        if locked_row is not None and (locked_row.used_at is None
                                       and locked_row.revoked_at is None):
            locked_row.revoked_at = _now()
            locked_row.revoked_reason = REVOKE_ALREADY_ACTIVE
            db.session.commit()
            audit.write_audit(
                locked_user, "auth.activate", result="success",
                object_type="account_activation_token",
                object_id=str(locked_row.id),
                detail={"outcome": "already_active"},
                ip_address=ip_address, user_agent=user_agent)
            return ConsumeResult("already_active", user_id=locked_user.id,
                                 message="Tài khoản đã được kích hoạt. Mời đăng nhập.")
        db.session.rollback()
        audit.write_audit(
            locked_user, "auth.activate", result="failure",
            object_type="account_activation_token", object_id=str(row.id),
            detail={"reason": "invalid_or_expired_token"},
            ip_address=ip_address, user_agent=user_agent)
        return ConsumeResult("invalid_or_expired_token", message=GENERIC_INVALID_MESSAGE,
                             user_id=locked_user.id)

    if locked_user.status in ("disabled", "locked"):
        # Token của user disabled/locked không được kích hoạt tài khoản —
        # lỗi chung chung (không tiết lộ lý do), không tiêu token.
        db.session.rollback()
        audit.write_audit(
            locked_user, "auth.activate", result="failure",
            object_type="account_activation_token", object_id=str(row.id),
            detail={"reason": "user_not_activatable"},
            ip_address=ip_address, user_agent=user_agent)
        return ConsumeResult("invalid_or_expired_token", message=GENERIC_INVALID_MESSAGE,
                             user_id=locked_user.id)

    # 5b) Re-validate policy với context TƯƠI dưới lock — username/email/
    #     display_name có thể vừa bị đổi trong lúc Argon2 hash (bước 3).
    policy_error2 = security.validate_password_policy(
        new_password, username=locked_user.username, email=locked_user.email,
        display_name=locked_user.display_name)
    if policy_error2 is not None:
        code, message = policy_error2
        db.session.rollback()
        audit.write_audit(
            locked_user, "auth.activate", result="failure",
            object_type="account_activation_token", object_id=str(row.id),
            detail={"reason": code}, ip_address=ip_address, user_agent=user_agent)
        return ConsumeResult("policy_failed", code=code, message=message,
                             user_id=locked_user.id)

    # 5c) Khóa token + re-check tươi (race với consume/issue khác)
    locked_row = db.session.execute(
        select(AccountActivationToken)
        .where(AccountActivationToken.id == row.id).with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one()
    now = _now()
    if (locked_row is None or locked_row.used_at is not None
            or locked_row.revoked_at is not None
            or locked_row.expires_at <= now):
        db.session.rollback()
        audit.write_audit(
            locked_user, "auth.activate", result="failure",
            object_type="account_activation_token", object_id=str(row.id),
            detail={"reason": "invalid_or_expired_token"},
            ip_address=ip_address, user_agent=user_agent)
        return ConsumeResult("invalid_or_expired_token", message=GENERIC_INVALID_MESSAGE,
                             user_id=locked_user.id)

    # 6) Mutation + audit cùng transaction + commit
    locked_row.used_at = now
    locked_user.password_hash = password_hash  # tái dụng hash bước 3 — không hash lần 2
    locked_user.status = "active"
    locked_user.activated_at = now
    locked_user.must_change_password = False
    sessions = db.session.execute(
        select(AuthSession).where(
            AuthSession.user_id == locked_user.id,
            AuthSession.revoked_at.is_(None))
    ).scalars().all()
    for sess in sessions:
        sess.revoked_at = now
        sess.revoked_reason = "account_activated"
    audit.write_audit(
        locked_user, "user.activated",
        object_type="account_activation_token", object_id=str(locked_row.id),
        result="success",
        detail={"username": locked_user.username,
                "sessions_revoked": len(sessions)},
        commit=False)
    db.session.commit()
    return ConsumeResult("ok", user_id=locked_user.id)


def pending_state(user_id: int) -> "dict | None":
    """Thông tin token sống của user (đọc cho UI T6). None = không có token
    sống. KHÔNG trả raw token (chỉ có hash trong DB)."""
    row = db.session.execute(
        select(AccountActivationToken).where(
            AccountActivationToken.user_id == user_id, *_live_token_filter())
    ).scalar_one_or_none()
    if row is None:
        return None
    return {
        "token_id": str(row.id),
        "expires_at": row.expires_at.isoformat(),
        "delivery_attempts": row.delivery_attempts,
        "delivery_result": row.delivery_result,
        "created_at": row.created_at.isoformat(),
    }


def build_activation_url(raw_token: str) -> str:
    """Activation URL từ APP_BASE_URL (config tường minh — fail-loud khi
    thiếu; KHÔNG fallback WEB_ALLOWED_ORIGINS[0], KHÔNG dùng request.host).
    create_platform đã validate APP_BASE_URL: origin ∈ WEB_ALLOWED_ORIGINS,
    không userinfo/query/fragment/path."""
    base = current_app.config.get("APP_BASE_URL")
    if not base:
        raise RuntimeError(
            "APP_BASE_URL chưa cấu hình — không sinh được activation URL "
            "(không fallback WEB_ALLOWED_ORIGINS)")
    return f"{base}/activate#token={raw_token}"
