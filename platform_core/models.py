# -*- coding: utf-8 -*-
"""8 ORM model nền tảng — ERD Architecture v2.0 §5.3 (B4).

Chỉ schema: chưa seed RBAC (B5), chưa tạo user/Admin (B8).
- Unique username thực thi bằng unique functional index LOWER(username)
  (`uq_users_username_lower`) — KHÔNG dùng unique constraint trên cột.
- Timestamps dùng TIMESTAMPTZ (DateTime(timezone=True)).
- AuditLog.actor_type NOT NULL, domain 'user'|'system'|'anonymous' (CheckConstraint).
- VARCHAR không cố định độ dài — đúng ERD (chỉ ghi `varchar`).
- Không định nghĩa relationship ngoài đặc tả (chỉ schema + constraint/index).
"""
import uuid

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID

from platform_core import db


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(BigInteger, primary_key=True, autoincrement=True)
    username = db.Column(String, nullable=False)
    email = db.Column(String, unique=True)  # nullable — unique chỉ áp cho giá trị có
    password_hash = db.Column(String, nullable=False)  # Argon2id
    display_name = db.Column(String)
    status = db.Column(String, nullable=False, default="active")
    failed_login_attempts = db.Column(Integer, nullable=False, default=0)
    locked_until = db.Column(DateTime(timezone=True))
    must_change_password = db.Column(Boolean, nullable=False, default=False)
    last_login_at = db.Column(DateTime(timezone=True))
    last_login_ip = db.Column(String)
    # T5: thời điểm user chuyển active (kích hoạt). NULL = chưa từng active
    # (pending_activation, hoặc disabled mà chưa từng active). Backfill 0003:
    # tài khoản pre-T5 đều được tạo active → activated_at = created_at.
    activated_at = db.Column(DateTime(timezone=True))
    created_by = db.Column(BigInteger, ForeignKey("users.id", ondelete="RESTRICT"))
    created_at = db.Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = db.Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (
        # Unique username case-insensitive — functional index (§5.2/§5.3).
        Index("uq_users_username_lower", text("lower(username)"), unique=True),
        CheckConstraint(
            "status IN ('active', 'disabled', 'locked', 'pending_activation')",
            name="ck_users_status"
        ),
    )


class Role(db.Model):
    __tablename__ = "roles"

    id = db.Column(Integer, primary_key=True, autoincrement=True)
    name = db.Column(String, nullable=False, unique=True)  # 5 role hệ thống seed ở B5
    description = db.Column(String)
    is_system = db.Column(Boolean, nullable=False, default=False)


class Permission(db.Model):
    __tablename__ = "permissions"

    id = db.Column(Integer, primary_key=True, autoincrement=True)
    code = db.Column(String, nullable=False, unique=True)
    description = db.Column(String)


class UserRole(db.Model):
    __tablename__ = "user_roles"

    user_id = db.Column(
        BigInteger, ForeignKey("users.id", ondelete="RESTRICT"), primary_key=True
    )
    role_id = db.Column(
        Integer, ForeignKey("roles.id", ondelete="RESTRICT"), primary_key=True
    )
    # nullable — Admin đầu tiên do bootstrap tạo với actor=system (§4.1/ERD)
    granted_by = db.Column(BigInteger, ForeignKey("users.id", ondelete="RESTRICT"))
    granted_at = db.Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class RolePermission(db.Model):
    __tablename__ = "role_permissions"

    role_id = db.Column(
        Integer, ForeignKey("roles.id", ondelete="RESTRICT"), primary_key=True
    )
    permission_id = db.Column(
        Integer, ForeignKey("permissions.id", ondelete="RESTRICT"), primary_key=True
    )


class AuthSession(db.Model):
    __tablename__ = "auth_sessions"

    id = db.Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = db.Column(
        BigInteger, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    token_hash = db.Column(String, nullable=False, unique=True)  # sha256(token) hex
    kind = db.Column(String, nullable=False)  # web_cookie | mobile_bearer
    user_agent = db.Column(String)
    ip_address = db.Column(INET)
    created_at = db.Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_seen_at = db.Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at = db.Column(DateTime(timezone=True), nullable=False)  # hạn trượt
    absolute_expires_at = db.Column(DateTime(timezone=True), nullable=False)  # trần tuyệt đối
    revoked_at = db.Column(DateTime(timezone=True))  # NULL = còn hiệu lực
    revoked_reason = db.Column(String)

    __table_args__ = (
        CheckConstraint(
            "kind IN ('web_cookie', 'mobile_bearer')", name="ck_auth_sessions_kind"
        ),
    )


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(BigInteger, primary_key=True, autoincrement=True)  # bigserial
    # nullable khi actor_type ∈ {system, anonymous} (assert logic nằm ở audit.write — B7)
    actor_user_id = db.Column(BigInteger, ForeignKey("users.id", ondelete="RESTRICT"))
    actor_type = db.Column(String, nullable=False)  # user | system | anonymous
    action = db.Column(String, nullable=False)
    object_type = db.Column(String)
    object_id = db.Column(String)
    result = db.Column(String, nullable=False)  # success | failure | denied
    detail = db.Column(JSONB)
    ip_address = db.Column(INET)
    user_agent = db.Column(String)
    created_at = db.Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )

    __table_args__ = (
        CheckConstraint(
            "actor_type IN ('user', 'system', 'anonymous')",
            name="ck_audit_logs_actor_type",
        ),
        CheckConstraint(
            "result IN ('success', 'failure', 'denied')", name="ck_audit_logs_result"
        ),
        Index("ix_audit_logs_actor_user_id", "actor_user_id"),
        Index("ix_audit_logs_action", "action"),
    )


class PasswordResetToken(db.Model):
    __tablename__ = "password_reset_tokens"

    id = db.Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = db.Column(
        BigInteger, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    token_hash = db.Column(String, nullable=False, unique=True)  # sha256 hex
    expires_at = db.Column(DateTime(timezone=True), nullable=False)  # hạn 30 phút
    used_at = db.Column(DateTime(timezone=True))
    # GĐ2: chỉ 'admin' (CLI phát hành) — 'self' chỉ khi có self-service (D-38)
    issued_by = db.Column(String, nullable=False, default="admin")
    # nullable — CLI phát hành với actor=system thì NULL; admin UI GĐ3 điền id admin
    created_by = db.Column(BigInteger, ForeignKey("users.id", ondelete="RESTRICT"))
    created_at = db.Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class AccountActivationToken(db.Model):
    """T5 — token kích hoạt tài khoản (luồng invitation, tách bạch reset flow).

    Chỉ lưu sha256(token) — raw token trả đúng 1 lần cho Admin (Manual
    Delivery: Admin tự trao link cho nhân viên; 'manual' KHÔNG khẳng định
    người nhận đã nhận được link). T7 (SMTP) dùng 'sent'/'failed'.
    Bất biến tầng DB: partial unique index
    `uq_account_activation_tokens_one_pending_per_user` — tối đa MỘT token
    chưa used/chưa revoked mỗi user.
    """

    __tablename__ = "account_activation_tokens"

    id = db.Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = db.Column(
        BigInteger, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    token_hash = db.Column(String, nullable=False, unique=True)  # sha256 hex
    expires_at = db.Column(DateTime(timezone=True), nullable=False)  # TTL 24 giờ
    used_at = db.Column(DateTime(timezone=True))
    revoked_at = db.Column(DateTime(timezone=True))
    # 'replaced' (issue lại) | 'admin_revoked' (disable user) | 'already_active'
    revoked_reason = db.Column(String)
    # Số lần sinh/phát lại link cho user (chuỗi resend cộng dồn: issue mới =
    # max(attempts) của user + 1)
    delivery_attempts = db.Column(Integer, nullable=False, default=0)
    delivery_result = db.Column(String, nullable=False, default="manual")
    created_by = db.Column(BigInteger, ForeignKey("users.id", ondelete="RESTRICT"))
    created_at = db.Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        CheckConstraint(
            "delivery_result IN ('manual', 'sent', 'failed')",
            name="ck_account_activation_tokens_delivery_result",
        ),
        Index("ix_account_activation_tokens_user_id", "user_id"),
        Index("ix_account_activation_tokens_created_at", "created_at"),
        Index(
            "uq_account_activation_tokens_one_pending_per_user",
            "user_id",
            unique=True,
            postgresql_where=text("used_at IS NULL AND revoked_at IS NULL"),
        ),
    )
