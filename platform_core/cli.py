# -*- coding: utf-8 -*-
"""platform_core.cli — CLI nền tảng (Architecture §4 module tree).

B5: `flask seed-rbac`. B8: `flask init-admin` — bootstrap Admin với advisory
lock (§7.4): BEGIN → lock → kiểm "chưa có admin" SAU khi có khóa → tạo user +
gán role + audit CÙNG transaction → COMMIT (chống double-bootstrap, T-8-0b).
B10: `flask issue-reset-token --username` — token reset một-lần 30 phút, DB chỉ
lưu sha256, URL fragment chỉ in ra MỘT LẦN (không vào log/audit).
B12: `flask recover-admin --username` — recovery Admin qua console, dùng lại
`enforce_last_admin()` để lấy ĐÚNG advisory lock §7.4 (không tự mở khóa thứ
hai); set active + xóa locked_until/failed_login_attempts, đảm bảo role
system_admin, revoke toàn bộ session (`admin_recovery`), audit `user.recovery`
CÙNG transaction. KHÔNG đặt/đổi mật khẩu — mất hoàn toàn dùng
`issue-reset-token`.

Mọi command chạy với actor=system (không phải user) — quy ước §9.
"""
import os
import sys
from datetime import datetime, timedelta, timezone

import click
from flask import current_app
from flask.cli import with_appcontext
from sqlalchemy import func, select, text

from platform_core import audit, db, rbac_seed, security
from platform_core.models import AuthSession, PasswordResetToken, Role, User, UserRole


@click.command("seed-rbac")
@with_appcontext
def seed_rbac():
    """Seed 5 role + 14 permission + ma trận quyền + SoD (idempotent) rồi validate.

    Idempotent: chạy lại không nhân đôi dữ liệu (ON CONFLICT DO NOTHING).
    validate_seed FAIL → exit ≠ 0, transaction chưa commit → DB nguyên vẹn.
    """
    with db.engine.connect() as conn:
        # Seed + validate trong cùng transaction; chỉ commit khi validate PASS.
        summary = rbac_seed.seed(conn)
        rbac_seed.validate_seed(conn)
        conn.commit()

    click.echo(f"current_user: {summary['current_user']}")
    click.echo(
        f"seed OK: roles={summary['roles']}, permissions={summary['permissions']}, "
        f"role_permissions={summary['role_permissions']} (ON CONFLICT DO NOTHING)"
    )
    click.echo("validate_seed: PASS")


def _count_admins(session) -> int:
    """Số user active giữ system_admin (đường CLI — trong transaction hiện hành)."""
    from platform_core.security import ACTIVE_STATUS, SYSTEM_ADMIN_ROLE

    return session.execute(
        text(
            "SELECT COUNT(*) FROM user_roles ur "
            "JOIN roles r ON r.id = ur.role_id "
            "JOIN users u ON u.id = ur.user_id "
            "WHERE r.name = :role_name AND u.status = :status"
        ),
        {"role_name": SYSTEM_ADMIN_ROLE, "status": ACTIVE_STATUS},
    ).scalar_one()


def _prompt_bootstrap_credentials() -> "tuple[str, str]":
    """Username + mật khẩu bootstrap. stdin pipe → đọc từng dòng (mật khẩu
    stdin theo Plan; click hide_input trên Windows đọc console qua getpass,
    KHÔNG đọc pipe — phải tự xử lý). tty → hidden prompt như thường."""
    env_user = os.environ.get("BOOTSTRAP_ADMIN_USER", "").strip()
    stdin_tty = hasattr(sys.stdin, "isatty") and sys.stdin.isatty()

    if stdin_tty:
        username = env_user or click.prompt("Tên đăng nhập Admin")
        password = click.prompt("Mật khẩu", hide_input=True,
                                confirmation_prompt=True)
        return username.strip().lower(), password

    lines = [ln for ln in sys.stdin.read().splitlines() if ln.strip()]
    if env_user:
        if len(lines) < 2:
            raise click.ClickException(
                "stdin cần 2 dòng: mật khẩu + xác nhận mật khẩu")
        password, confirm = lines[0], lines[1]
        username = env_user
    else:
        if len(lines) < 3:
            raise click.ClickException(
                "stdin cần 3 dòng: username + mật khẩu + xác nhận mật khẩu")
        username, password, confirm = lines[0], lines[1], lines[2]
    if password != confirm:
        raise click.ClickException("Mật khẩu xác nhận không khớp")
    return username.strip().lower(), password


@click.command("init-admin")
@with_appcontext
def init_admin():
    """Bootstrap 1 Admin đầu tiên (D-07) — advisory lock chống double-bootstrap.

    Trình tự §7.4: BEGIN → pg_advisory_xact_lock(ADMIN_SET_LOCK_KEY) → kiểm
    "chưa có admin" SAU khi có khóa → tạo user + gán system_admin + audit
    CÙNG transaction → COMMIT. Username chuẩn hóa strip().lower() (D-37).
    Mật khẩu: stdin khi không tty (một dòng mật khẩu, một dòng xác nhận) hoặc
    hidden prompt trên terminal; Argon2id — không vào log/history/source.
    """
    username, password = _prompt_bootstrap_credentials()
    if not username:
        raise click.ClickException("Username rỗng")
    if not password:
        raise click.ClickException("Mật khẩu rỗng")

    # BEGIN (autobegin) → advisory transaction lock — request sau block (§7.4)
    db.session.execute(
        text("SELECT pg_advisory_xact_lock(:key)"),
        {"key": security.ADMIN_SET_LOCK_KEY},
    )
    # Kiểm "chưa có admin" SAU khi có khóa — đọc trạng thái đã commit mới nhất
    # (READ COMMITTED — D-42; statement sau khóa tạo snapshot mới)
    if _count_admins(db.session) > 0:
        db.session.rollback()
        raise click.ClickException(
            "Đã tồn tại Admin active trên DB này — double-bootstrap bị chặn "
            "bởi advisory lock (§7.4). Recovery dùng `flask recover-admin` (B12)."
        )

    duplicate = db.session.execute(
        select(User.id).where(User.username == username)
    ).scalar_one_or_none()
    if duplicate is not None:
        db.session.rollback()
        raise click.ClickException(f"Username '{username}' đã tồn tại")

    user = User(
        username=username,
        password_hash=security.hash_password(password),
        display_name=username,
        status="active",
        must_change_password=False,
        activated_at=datetime.now(timezone.utc),  # T5: bootstrap tạo admin hợp lệ trực tiếp
    )
    db.session.add(user)
    db.session.flush()

    role_id = db.session.execute(
        select(Role.id).where(Role.name == "system_admin")
    ).scalar_one()
    db.session.add(UserRole(user_id=user.id, role_id=role_id, granted_by=None))
    db.session.flush()

    # Audit CÙNG transaction (§7.4 bước 6) — commit=False, commit bên dưới;
    # actor=system (CLI — actor_user_id NULL, D-35)
    audit.write_audit(None, "user.create", object_type="user",
                      object_id=str(user.id), result="success",
                      detail={"username": username, "bootstrap": True},
                      actor_type="system", commit=False)
    audit.write_audit(None, "user.role.granted", object_type="user",
                      object_id=str(user.id), result="success",
                      detail={"role": "system_admin", "granted_by": None},
                      actor_type="system", commit=False)

    db.session.commit()  # COMMIT — khóa advisory tự giải phóng
    click.echo(f"Đã tạo Admin '{username}' (id={user.id}) với role system_admin")


@click.command("issue-reset-token")
@click.option("--username", required=True,
              help="Tên đăng nhập cần phát hành token reset")
@with_appcontext
def issue_reset_token(username):
    """Phát hành token reset một-lần (30 phút) — GĐ2 chỉ qua CLI (D-03/D-38).

    - Token 64-byte (`secrets.token_urlsafe`); DB chỉ lưu sha256, hạn 30 phút,
      dùng một lần. URL fragment được in ra ĐÚNG MỘT LẦN cho người vận hành.
    - Token KHÔNG vào log/audit. Audit chỉ ghi user + hạn (`auth.reset.request`).
    - Base URL lấy từ origin đầu tiên trong `WEB_ALLOWED_ORIGINS` (allowlist
      D-36) — cùng origin mà trình duyệt sẽ dùng để POST reset.
    """
    normalized = username.strip().lower()
    user = db.session.execute(
        select(User).where(func.lower(User.username) == normalized)
    ).scalar_one_or_none()
    if user is None:
        raise click.ClickException(f"Không tìm thấy user '{normalized}'")

    # T6 — guard Account Activation: tài khoản chưa từng active (pending hoặc
    # disabled chưa từng active) không được phát reset token — reset không đổi
    # status; dùng luồng invitation/re-invite.
    if user.activated_at is None:
        raise click.ClickException(
            f"'{user.username}' chưa từng được kích hoạt — không phát reset "
            "token; dùng luồng invitation (tạo/resend/re-invite liên kết "
            "kích hoạt).")

    base_url = (current_app.config.get("WEB_ALLOWED_ORIGINS") or [None])[0]
    if not base_url:
        raise click.ClickException(
            "Thiếu WEB_ALLOWED_ORIGINS — không xác định được URL reset"
        )

    token = security.generate_token()
    expires_at = datetime.now(timezone.utc) + timedelta(
        minutes=security.RESET_TOKEN_TTL_MINUTES
    )
    row = PasswordResetToken(
        user_id=user.id,
        token_hash=security.hash_token(token),
        expires_at=expires_at,
        issued_by="admin",   # GĐ2 không có self-service (D-38)
        created_by=None,     # CLI actor=system → NULL (ERD)
    )
    db.session.add(row)
    db.session.flush()  # lấy row.id cho audit

    # Audit CÙNG transaction, actor=system (D-35) — detail KHÔNG chứa token (§9).
    audit.write_audit(None, "auth.reset.request",
                      object_type="password_reset_token",
                      object_id=str(row.id), result="success",
                      detail={"username": user.username, "issued_by": "admin",
                              "expires_at": expires_at.isoformat()},
                      actor_type="system", commit=False)
    db.session.commit()

    # URL fragment chỉ in MỘT LẦN — không ghi log, không lưu lại.
    click.echo(
        f"Reset URL (chỉ hiển thị một lần): "
        f"{base_url.rstrip('/')}/reset#token={token}"
    )


@click.command("recover-admin")
@click.option("--username", required=True,
              help="Tên đăng nhập Admin cần phục hồi")
@with_appcontext
def recover_admin(username):
    """Phục hồi Admin cuối cùng qua console (U8/§7.4) — không có endpoint HTTP.

    Trình tự §7.4 trong MỘT transaction:
        BEGIN → advisory lock (dùng lại `enforce_last_admin`) → đọc/mutate →
        audit CÙNG transaction → COMMIT (khóa tự giải phóng).

    - Set `status='active'`, xóa `locked_until`, reset `failed_login_attempts`.
    - Đảm bảo role `system_admin` (chỉ thêm khi thiếu → idempotent).
    - Revoke TOÀN BỘ session đang hiệu lực, reason `admin_recovery`.
    - Audit `user.recovery` (+ `user.role.granted` nếu thực sự cấp role) với
      actor=system; detail KHÔNG chứa mật khẩu/token/hash.
    - KHÔNG đặt/đổi mật khẩu. Mất mật khẩu hoàn toàn → `issue-reset-token`.

    Đường này chỉ THÊM quyền admin nên không thể làm mất Admin cuối; advisory
    lock ở đây để serialize với mọi đường đổi tập admin khác (init-admin,
    PATCH status/PUT roles tương lai).
    """
    normalized = username.strip().lower()
    if not normalized:
        raise click.ClickException("Username rỗng")

    # Advisory lock TRƯỚC khi đọc trạng thái admin-set (READ COMMITTED — D-42):
    # statement sau khóa tạo snapshot mới. Khóa giữ tới COMMIT/ROLLBACK.
    active_admins_before = security.enforce_last_admin(
        db.session, losing_user_ids=()
    )

    user = db.session.execute(
        select(User).where(func.lower(User.username) == normalized)
    ).scalar_one_or_none()
    if user is None:
        db.session.rollback()  # nhả advisory lock — không ghi gì
        raise click.ClickException(f"Không tìm thấy user '{normalized}'")

    # T5 — guard Account Activation: tài khoản CHƯA TỪNG active
    # (activated_at IS NULL — pending, hoặc disabled chưa từng active) không
    # được recover thành active; CLI không được trở thành đường bypass.
    # Tài khoản từng active giữ nguyên quy trình recovery hiện có.
    if user.activated_at is None:
        db.session.rollback()  # nhả advisory lock — không ghi gì
        raise click.ClickException(
            f"'{user.username}' chưa từng được kích hoạt (activated_at IS NULL) — "
            "không thể recover-admin; dùng luồng invitation/activation "
            "(gửi lại liên kết kích hoạt).")

    role_id = db.session.execute(
        select(Role.id).where(Role.name == security.SYSTEM_ADMIN_ROLE)
    ).scalar_one()

    previous_status = user.status
    previous_locked_until = user.locked_until
    previous_failed_attempts = user.failed_login_attempts

    # Đảm bảo role admin — chỉ thêm khi thiếu (PK user_id+role_id).
    existing_role = db.session.get(UserRole, (user.id, role_id))
    role_granted = existing_role is None
    if role_granted:
        db.session.add(
            UserRole(user_id=user.id, role_id=role_id, granted_by=None)
        )
        db.session.flush()

    user.status = security.ACTIVE_STATUS
    user.locked_until = None
    user.failed_login_attempts = 0
    db.session.flush()

    # Revoke mọi session còn hiệu lực — cắt phiên có thể đã bị xâm nhập.
    now = datetime.now(timezone.utc)
    sessions = db.session.execute(
        select(AuthSession).where(
            AuthSession.user_id == user.id,
            AuthSession.revoked_at.is_(None),
        )
    ).scalars().all()
    for sess in sessions:
        sess.revoked_at = now
        sess.revoked_reason = "admin_recovery"
    db.session.flush()
    sessions_revoked = len(sessions)

    was_active_admin = (
        previous_status == security.ACTIVE_STATUS and not role_granted
    )
    active_admins_after = active_admins_before + (0 if was_active_admin else 1)

    # Audit CÙNG transaction — actor=system (D-35), detail không chứa secret.
    audit.write_audit(
        None, "user.recovery",
        object_type="user", object_id=str(user.id), result="success",
        detail={
            "username": user.username,
            "previous_status": previous_status,
            "locked_until_cleared": previous_locked_until is not None,
            "failed_login_attempts_reset": previous_failed_attempts,
            "role_granted": role_granted,
            "sessions_revoked": sessions_revoked,
            "active_admins_after": active_admins_after,
        },
        actor_type="system", commit=False,
    )
    if role_granted:
        audit.write_audit(
            None, "user.role.granted",
            object_type="user", object_id=str(user.id), result="success",
            detail={"role": security.SYSTEM_ADMIN_ROLE, "granted_by": None,
                    "recovery": True},
            actor_type="system", commit=False,
        )

    db.session.commit()  # COMMIT — advisory lock tự giải phóng
    click.echo(
        f"Đã phục hồi Admin '{user.username}' (id={user.id}): "
        f"status={user.status}, role_granted={role_granted}, "
        f"sessions_revoked={sessions_revoked}, "
        f"active_admins={active_admins_after}. "
        f"Mật khẩu KHÔNG thay đổi — nếu cần, dùng `flask issue-reset-token`."
    )


def register_commands(app):
    """Đăng ký CLI platform — gọi đúng một lần từ create_platform (D-29)."""
    app.cli.add_command(seed_rbac)
    app.cli.add_command(init_admin)
    app.cli.add_command(issue_reset_token)
    app.cli.add_command(recover_admin)
