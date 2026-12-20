# -*- coding: utf-8 -*-
"""platform_core.admin_routes — GĐ3 C5/C6: blueprint quản trị.

Hai Blueprint tách biệt (Architecture §8, D-50, C0.1):

- `admin_api_bp` — prefix `/api/admin`: **4 GET handler đọc** (C5: users,
  roles, permissions, audit-logs) + **mutation** (C6: POST user · PATCH user ·
  GET/DELETE sessions · POST reset-token — D-53: DELETE collection = all,
  item = một) + **T8 import hàng loạt** (GET template · POST preview no-write ·
  POST confirm atomic — tái dụng T5 issue_activation, không đổi RBAC matrix).
- `admin_page_bp` — không prefix, **1 page route `GET /admin`** (khung
  `templates/admin.html` tối thiểu; C8 hoàn thiện UI).

Quy tắc:
- Mọi handler đòi đăng nhập (`@require_permission` giữ đúng hành vi GĐ2:
  chưa đăng nhập → API 401 JSON / trang 302 `/login` — bất biến 10).
- Thiếu quyền → 403 + audit denied, `deny_action` theo bảng D-45 §5.1
  (đọc → `permission.denied`; user.create / auth.password.reset.request /
  auth.session.revoked dùng action canonical).
- Payload **không bao giờ** chứa `password_hash`/token.
- Route GET **không audit success** (đọc — tránh nhiễu, §8).
- KHÔNG đụng khóa trạng thái model RAM/file (bất biến 9 — hai miền khóa
  không lồng; T-C5-6 grep = 0). Chỉ dùng DB qua ORM hiện hành.
- D-46: cấm user 0-role; disable **không xóa** `user_roles`.
- D-47: PATCH disable → revoke session ngay + last-admin guard; unlock →
  clear `locked_until` + reset attempts, không revoke; no-op → 200, không
  audit mutation.
- D-51(b) (chủ dự án duyệt): mật khẩu khởi tạo do backend tự sinh (Argon2id,
  KHÔNG trả cho admin); onboarding bằng reset-token tái dùng luồng GĐ2;
  `must_change_password=true` chỉ là tín hiệu UI — không phải cơ chế cưỡng
  chế backend.
- Denial guard (last-admin/SoD): mutation rollback, audit denial bằng
  transaction RIÊNG sau rollback (§7.4/§10).
"""
from datetime import datetime, time, timedelta, timezone

from flask import Blueprint, current_app, g, jsonify, render_template, request
from sqlalchemy import delete as sa_delete, func, or_, select

from platform_core import bulk_import
from platform_core import audit, db, invitations, rbac, rbac_seed, security
from platform_core.models import (
    AccountActivationToken,
    AuditLog,
    AuthSession,
    PasswordResetToken,
    Permission,
    Role,
    RolePermission,
    User,
    UserRole,
)
from platform_core.security import LastAdminViolation
from sqlalchemy.exc import IntegrityError

admin_api_bp = Blueprint("admin_api", __name__, url_prefix="/api/admin")
admin_page_bp = Blueprint("admin_page", __name__)

DEFAULT_LIMIT = 50
MAX_LIMIT = 200

VALID_RESULTS = ("success", "failure", "denied")
# T5: + 'pending_activation' — filter GET users chấp nhận trạng thái mới
VALID_STATUSES = ("active", "disabled", "locked", "pending_activation")


# ---------------------------------------------------------------------------
# Helpers — tham số truy vấn
# ---------------------------------------------------------------------------
def _pagination():
    """Parse `limit`/`offset` — limit ∈ [1, 200] (mặc định 50), offset ≥ 0.

    Trả `(limit, offset)` hoặc `None` khi sai tham số (caller → 400).
    """
    try:
        limit = int(request.args.get("limit", DEFAULT_LIMIT))
        offset = int(request.args.get("offset", 0))
    except (TypeError, ValueError):
        return None
    if not (1 <= limit <= MAX_LIMIT) or offset < 0:
        return None
    return limit, offset


def _bad_request(code: str, message: str):
    return jsonify({"error": message, "code": code}), 400


def _iso(dt) -> "str | None":
    return dt.isoformat() if dt is not None else None


def _parse_boundary(value: str, *, end: bool):
    """Parse `from`/`to` — ISO date (YYYY-MM-DD) hoặc ISO datetime.

    - `from` → đầu khoảng (≥); date-only → 00:00:00 UTC.
    - `to` → cuối khoảng (≤); date-only → 23:59:59.999999 UTC để bao trọn ngày.
    Trả datetime aware hoặc `None` khi sai định dạng.
    """
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    if end and len(value) == 10:  # date-only → cuối ngày
        parsed = datetime.combine(parsed.date(), time(23, 59, 59, 999999),
                                  tzinfo=timezone.utc)
    return parsed


def _user_row(user: User, roles: "list[str]") -> dict:
    """Payload user dùng chung cho GET/POST/PATCH — không password_hash/token.
    T6: + activated_at để UI phân biệt disabled-từng-active vs disabled-chưa-
    từng-active (chưa từng active chỉ có đường Re-invite)."""
    return {
        "id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "email": user.email,
        "status": user.status,
        "roles": sorted(roles),
        "last_login_at": _iso(user.last_login_at),
        "activated_at": _iso(user.activated_at),
        "created_at": _iso(user.created_at),
    }


def _invitation_payload(row: AccountActivationToken, raw_token: str) -> dict:
    """T6 — payload lời mời trả ĐÚNG MỘT LẦN sau issue/resend/reinvite.
    `activate_url` chứa raw token trong fragment — KHÔNG lưu lại ở đâu cả
    (DB/log/audit/localStorage); đóng dialog là không thể lấy lại (phải
    resend để sinh token mới)."""
    return {
        "activate_url": invitations.build_activation_url(raw_token),
        "expires_at": _iso(row.expires_at),
        "delivery_attempts": row.delivery_attempts,
        "delivery_result": row.delivery_result,
    }


def _roles_of(user_ids: "list[int]") -> dict:
    """user_id → list role name (một query thay N+1)."""
    if not user_ids:
        return {}
    role_map: dict = {}
    pairs = db.session.execute(
        select(UserRole.user_id, Role.name)
        .join(Role, Role.id == UserRole.role_id)
        .where(UserRole.user_id.in_(user_ids))
        .order_by(Role.name)
    ).all()
    for user_id, role_name in pairs:
        role_map.setdefault(user_id, []).append(role_name)
    return role_map


def _respond_user(user: User, status_code: int = 200):
    """Response user payload sau POST/PATCH — roles đọc từ DB hiện hành."""
    roles = _roles_of([user.id]).get(user.id, [])
    return jsonify({"user": _user_row(user, roles)}), status_code


def _validate_roles_payload(roles):
    """Validate tập role gửi lên (D-46) — trả `(names, None)` hoặc
    `(None, (code, message))`. Dùng chung cho POST user và PUT roles (C7)."""
    if not isinstance(roles, list) or not roles:
        return None, ("invalid_roles",
                      "roles phải là danh sách không rỗng — cấm user 0-role (D-46)")
    if not all(isinstance(r, str) and r.strip() for r in roles):
        return None, ("invalid_roles", "roles phải là danh sách tên role")
    names = sorted({r.strip() for r in roles})
    db_names = set(db.session.execute(select(Role.name)).scalars().all())
    unknown = [n for n in names if n not in db_names]
    if unknown:
        return None, ("unknown_role", f"Role không tồn tại: {unknown}")
    return names, None


def _denial_audit(action: str, reason: str, target: "User | None" = None,
                  extra: "dict | None" = None) -> None:
    """Audit denial bằng transaction RIÊNG sau rollback mutation (§7.4/§10).

    Caller đã `rollback()`; hàm ghi MỘT dòng audit result=denied rồi commit —
    vết denial còn lại dù mutation đã hủy. Best-effort: lỗi ghi không đổi 409.
    """
    detail = {"reason": reason}
    if target is not None:
        detail.update({"target_user": target.id, "username": target.username})
    if extra:
        detail.update(extra)
    try:
        audit.write_audit(
            g.identity.user, action,
            object_type="user",
            object_id=str(target.id) if target is not None else None,
            result="denied", detail=detail, commit=True,
        )
    except Exception:  # noqa: BLE001 — audit best-effort
        pass


def _revoke_active_sessions(user_id, reason: str) -> int:
    """Revoke toàn bộ session hiệu lực của user — trả số dòng đã revoke."""
    rows = db.session.execute(
        select(AuthSession).where(
            AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None))
    ).scalars().all()
    now = datetime.now(timezone.utc)
    for s in rows:
        s.revoked_at = now
        s.revoked_reason = reason
    return len(rows)


def _revoke_live_activation_tokens(user_id, reason: str = "admin_revoked") -> int:
    """T5 — revoke MỌI token kích hoạt còn sống của user (chưa used/chưa
    revoked, kể cả đã hết hạn — giải phóng slot partial unique index
    uq_account_activation_tokens_one_pending_per_user). Chạy trong
    transaction hiện hành của caller."""
    rows = db.session.execute(
        select(AccountActivationToken).where(
            AccountActivationToken.user_id == user_id,
            AccountActivationToken.used_at.is_(None),
            AccountActivationToken.revoked_at.is_(None))
    ).scalars().all()
    now = datetime.now(timezone.utc)
    for t in rows:
        t.revoked_at = now
        t.revoked_reason = reason
    return len(rows)


# ---------------------------------------------------------------------------
# GET /api/admin/users — danh sách người dùng (user.manage)
# ---------------------------------------------------------------------------
@admin_api_bp.route("/users", methods=["GET"])
@rbac.require_permission("user.manage")
def list_users():
    page = _pagination()
    if page is None:
        return _bad_request(
            "invalid_pagination",
            f"limit phải trong [1, {MAX_LIMIT}] (mặc định {DEFAULT_LIMIT}), offset ≥ 0",
        )
    limit, offset = page

    search = (request.args.get("search") or "").strip()
    status = (request.args.get("status") or "").strip()

    filters = []
    if search:
        pattern = f"%{search}%"
        filters.append(or_(
            User.username.ilike(pattern),
            User.display_name.ilike(pattern),
            User.email.ilike(pattern),
        ))
    if status:
        if status not in VALID_STATUSES:
            return _bad_request(
                "invalid_status",
                "status phải là một trong: active, disabled, locked, "
                "pending_activation",
            )
        filters.append(User.status == status)

    total = db.session.execute(
        select(func.count()).select_from(User).where(*filters)
    ).scalar_one()

    rows = db.session.execute(
        select(User).where(*filters).order_by(User.id).limit(limit).offset(offset)
    ).scalars().all()

    # roles[] cho trang hiện hành — một query thay N+1
    role_map = _roles_of([u.id for u in rows])

    return jsonify({
        "users": [_user_row(u, role_map.get(u.id, [])) for u in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    })


# ---------------------------------------------------------------------------
# POST /api/admin/users — tạo user (D-46/D-51(b)) · PATCH user (D-47)
# ---------------------------------------------------------------------------
@admin_api_bp.route("/users", methods=["POST"])
@rbac.require_permission("user.manage", deny_action="user.create")
def create_user():
    body = request.get_json(silent=True) or {}

    username = str(body.get("username", "")).strip().lower()  # chuẩn hóa D-37
    if not username:
        return _bad_request("invalid_username", "username rỗng")

    roles, err = _validate_roles_payload(body.get("roles"))
    if err:
        return _bad_request(*err)  # D-46: roles rỗng/lạ → 400

    display_name = body.get("display_name")
    if display_name is not None:
        display_name = str(display_name).strip() or None
    email = body.get("email")
    if email is not None:
        email = str(email).strip() or None
        if email and "@" not in email:
            return _bad_request("invalid_email", "email sai định dạng")

    # Trùng username case-insensitive (unique functional index LOWER(username))
    if db.session.execute(
        select(User.id).where(func.lower(User.username) == username)
    ).scalar_one_or_none() is not None:
        return jsonify({"error": "Username đã tồn tại",
                        "code": "username_exists"}), 409
    if email and db.session.execute(
        select(User.id).where(func.lower(User.email) == email.lower())
    ).scalar_one_or_none() is not None:
        return jsonify({"error": "Email đã tồn tại",
                        "code": "email_exists"}), 409

    # SoD trên tập role khởi tạo — cùng helper rbac_seed (§9, không logic mới)
    if rbac_seed.sod_violations([(username, set(roles))]):
        _denial_audit("user.create", "sod_conflict",
                      extra={"username": username, "roles": roles})
        return jsonify({"error": "Tập role vi phạm SoD",
                        "code": "sod_conflict"}), 409

    # T6 — tài khoản mới = pending_activation, mật khẩu backend tự sinh
    # (D-51(b) — không trả ai); onboarding qua invitation link (Manual
    # Delivery). activated_at giữ NULL cho tới khi user tự kích hoạt qua
    # /api/auth/activate.
    user = User(
        username=username,
        password_hash=security.hash_password(security.generate_token()),
        display_name=display_name,
        email=email,
        status="pending_activation",
        must_change_password=True,
        created_by=g.identity.user.id,
    )
    db.session.add(user)
    db.session.flush()

    role_ids = dict(db.session.execute(select(Role.name, Role.id)).all())
    for name in roles:
        db.session.add(UserRole(user_id=user.id, role_id=role_ids[name],
                                granted_by=g.identity.user.id))

    # Audit CÙNG transaction với mutation (§10 pattern commit=False)
    audit.write_audit(
        g.identity.user, "user.create", object_type="user",
        object_id=str(user.id), result="success",
        detail={"username": username, "roles": roles}, commit=False,
    )

    # T6 — invitation token trong CÙNG transaction (user+role+token+audit);
    # mọi bước trước thất bại → rollback toàn bộ, không có partial data.
    token_row, raw_token = invitations.issue_activation(
        user, actor=g.identity.user, created_by=g.identity.user.id)

    # URL build TRƯỚC commit — APP_BASE_URL thiếu/sai → 500 + rollback toàn
    # bộ (không trả URL cho tài khoản không tồn tại).
    invitation = _invitation_payload(token_row, raw_token)

    db.session.commit()
    response = jsonify({"user": _user_row(user, roles), "invitation": invitation})
    response.status_code = 201
    return response


@admin_api_bp.route("/users/<int:user_id>", methods=["PATCH"])
@rbac.require_permission("user.manage")
def update_user(user_id):
    target = db.session.get(User, user_id)
    if target is None:
        return jsonify({"error": "Không tìm thấy user",
                        "code": "user_not_found"}), 404

    body = request.get_json(silent=True) or {}
    known_fields = ("display_name", "email", "status")
    if not any(k in body for k in known_fields):
        return _bad_request("no_fields",
                            "PATCH cần ít nhất một trường: display_name, email, status")

    # ---- Validate giá trị ----
    status = body.get("status")
    if status is not None and status not in ("active", "disabled"):
        return _bad_request("invalid_status",
                            "status phải là 'active' hoặc 'disabled' (D-47)")

    # ---- T5 — guard Account Activation: không cho PATCH đưa tài khoản chưa
    # từng active bỏ qua quy trình kích hoạt (pending → active chỉ qua
    # consume token; disabled chưa từng active không được mở lại thành
    # active — phân biệt bằng activated_at) ----
    if status == "active" and (
            target.status == "pending_activation"
            or (target.status == "disabled" and target.activated_at is None)):
        _denial_audit("user.update", "activation_required", target=target)
        return jsonify({
            "error": "Tài khoản chưa từng được kích hoạt — chỉ có thể kích hoạt "
                     "qua liên kết invitation (Manual Delivery)",
            "code": "activation_required"}), 409
    email = body.get("email")
    email_val = None
    if email is not None:
        email_val = str(email).strip() or None
        if email_val and "@" not in email_val:
            return _bad_request("invalid_email", "email sai định dạng")
        if email_val and db.session.execute(
            select(User.id)
            .where(func.lower(User.email) == email_val.lower(),
                   User.id != user_id)
        ).scalar_one_or_none() is not None:
            return jsonify({"error": "Email đã tồn tại",
                            "code": "email_exists"}), 409
    display_name = body.get("display_name")
    display_val = None
    if display_name is not None:
        display_val = str(display_name).strip() or None

    # ---- Xác định thay đổi THỰC SỰ (D-47: no-op → 200, không audit) ----
    display_changed = display_name is not None and display_val != target.display_name
    email_changed = email is not None and email_val != target.email
    status_changed = status is not None and status != target.status

    if not (display_changed or email_changed or status_changed):
        return _respond_user(target)  # 200 no-op — không audit mutation

    # ---- Disable (active/disabled/locked → disabled): guard trước, mutation sau
    sessions_revoked = 0
    activation_tokens_revoked = 0
    if status_changed and status == "disabled":
        try:
            security.enforce_last_admin(db.session, losing_user_ids=[target.id])
        except LastAdminViolation:
            db.session.rollback()
            _denial_audit("user.lock", "last_admin_protection", target=target)
            return jsonify({"error": "Không thể vô hiệu hóa Admin cuối cùng",
                            "code": "last_admin_protection"}), 409
        sessions_revoked = _revoke_active_sessions(target.id, "user_disabled")
        # T5 — thu hồi token kích hoạt còn sống (pending → disabled; với user
        # đã active thì không còn token sống — không tác động gì)
        activation_tokens_revoked = _revoke_live_activation_tokens(target.id)

    # ---- Áp thay đổi ----
    update_fields = []
    if display_changed:
        target.display_name = display_val
        update_fields.append("display_name")
    if email_changed:
        target.email = email_val
        update_fields.append("email")
    if status_changed:
        target.status = status
        if status == "active":  # unlock: clear lock + reset attempts, KHÔNG revoke
            target.locked_until = None
            target.failed_login_attempts = 0

    # ---- Audit từng mutation thực sự — CÙNG transaction (commit=False) ----
    if update_fields:
        audit.write_audit(
            g.identity.user, "user.update", object_type="user",
            object_id=str(target.id), result="success",
            detail={"username": target.username, "fields": update_fields},
            commit=False,
        )
    if status_changed:
        action = "user.lock" if status == "disabled" else "user.unlock"
        if status == "disabled":
            detail = {"username": target.username,
                      "sessions_revoked": sessions_revoked,
                      "activation_tokens_revoked": activation_tokens_revoked}
        else:
            detail = {"username": target.username,
                      "locked_until_cleared": True,
                      "failed_login_attempts_reset": True}
        audit.write_audit(
            g.identity.user, action, object_type="user",
            object_id=str(target.id), result="success",
            detail=detail, commit=False,
        )
    db.session.commit()
    return _respond_user(target)


# ---------------------------------------------------------------------------
# PUT /api/admin/users/<id>/roles — thay nguyên khối (C7: SoD + last-admin §9/§10)
# ---------------------------------------------------------------------------
@admin_api_bp.route("/users/<int:user_id>/roles", methods=["PUT"])
@rbac.require_permission("user.manage")
def replace_user_roles(user_id):
    """Thay tập role NGUYÊN KHỐI trong MỘT transaction (READ COMMITTED — D-42):

    BEGIN → advisory lock (enforce_last_admin) → SoD trên tập MỚI (tái dùng
    `sod_violations()` — không viết logic SoD mới) → last-admin guard
    (enforce_last_admin với losing) → audit diff từng role → COMMIT.

    - Vi phạm SoD / last-admin → rollback → 409 nguyên khối (không partial
      grant, không partial audit) + audit denial bằng transaction RIÊNG.
    - D-46: `roles: []` → 400 kể cả target disabled.
    - Role không đổi → không audit thừa.
    """
    target = db.session.get(User, user_id)
    if target is None:
        return jsonify({"error": "Không tìm thấy user",
                        "code": "user_not_found"}), 404

    roles, err = _validate_roles_payload(
        (request.get_json(silent=True) or {}).get("roles"))
    if err:
        return _bad_request(*err)

    old_roles = set(_roles_of([target.id]).get(target.id, []))
    new_roles = set(roles)

    # §10 bước 1 — advisory lock mở trong transaction hiện hành
    security.enforce_last_admin(db.session)

    # §10 bước 2 — SoD trên tập MỚI (helper thuần rbac_seed, §9)
    if rbac_seed.sod_violations([(target.username, new_roles)]):
        db.session.rollback()
        _denial_audit("user.role.granted", "sod_conflict", target=target,
                      extra={"roles": sorted(new_roles)})
        return jsonify({"error": "Tập role vi phạm SoD",
                        "code": "sod_conflict"}), 409

    # §10 bước 3 — last-admin guard (guard tự đếm chỉ user ACTIVE — target
    # disabled bị rút admin không tính losing, kế thừa GĐ2)
    losing = [target.id] if ("system_admin" in old_roles
                             and "system_admin" not in new_roles) else []
    try:
        security.enforce_last_admin(db.session, losing_user_ids=losing)
    except LastAdminViolation:
        db.session.rollback()
        _denial_audit("user.role.revoked", "last_admin_protection", target=target,
                      extra={"roles": sorted(new_roles)})
        return jsonify({"error": "Không thể rút role system_admin khỏi Admin cuối cùng",
                        "code": "last_admin_protection"}), 409

    # §10 bước 4 — mutation + audit diff CÙNG transaction (commit=False)
    role_ids = dict(db.session.execute(select(Role.name, Role.id)).all())
    for removed in sorted(old_roles - new_roles):
        db.session.execute(
            sa_delete(UserRole).where(UserRole.user_id == target.id,
                                      UserRole.role_id == role_ids[removed]))
        audit.write_audit(
            g.identity.user, "user.role.revoked", object_type="user",
            object_id=str(target.id), result="success",
            detail={"username": target.username, "role": removed,
                    "revoked_by": g.identity.user.id},
            commit=False,
        )
    for added in sorted(new_roles - old_roles):
        db.session.add(UserRole(user_id=target.id, role_id=role_ids[added],
                                granted_by=g.identity.user.id))
        audit.write_audit(
            g.identity.user, "user.role.granted", object_type="user",
            object_id=str(target.id), result="success",
            detail={"username": target.username, "role": added,
                    "granted_by": g.identity.user.id},
            commit=False,
        )
    db.session.commit()  # COMMIT — advisory lock tự giải phóng
    return _respond_user(target)


# ---------------------------------------------------------------------------
# GET /api/admin/roles — 5 role + permissions[] + user_count (user.manage)
# ---------------------------------------------------------------------------
@admin_api_bp.route("/roles", methods=["GET"])
@rbac.require_permission("user.manage")
def list_roles():
    roles = db.session.execute(select(Role).order_by(Role.name)).scalars().all()

    perm_map: dict = {}
    for role_id, code in db.session.execute(
        select(RolePermission.role_id, Permission.code)
        .join(Permission, Permission.id == RolePermission.permission_id)
    ).all():
        perm_map.setdefault(role_id, []).append(code)

    count_map = dict(db.session.execute(
        select(UserRole.role_id, func.count()).group_by(UserRole.role_id)
    ).all())

    return jsonify({"roles": [{
        "name": r.name,
        "description": r.description,
        "permissions": sorted(perm_map.get(r.id, [])),
        "user_count": count_map.get(r.id, 0),
    } for r in roles]})


# ---------------------------------------------------------------------------
# GET /api/admin/permissions — catalog 14 permission (user.manage)
# ---------------------------------------------------------------------------
@admin_api_bp.route("/permissions", methods=["GET"])
@rbac.require_permission("user.manage")
def list_permissions():
    rows = db.session.execute(
        select(Permission).order_by(Permission.code)
    ).scalars().all()
    return jsonify({"permissions": [{
        "code": p.code,
        "description": p.description,
    } for p in rows]})


# ---------------------------------------------------------------------------
# GET /api/admin/audit-logs — audit truy vấn được (audit.view)
# ---------------------------------------------------------------------------
@admin_api_bp.route("/audit-logs", methods=["GET"])
@rbac.require_permission("audit.view")
def list_audit_logs():
    page = _pagination()
    if page is None:
        return _bad_request(
            "invalid_pagination",
            f"limit phải trong [1, {MAX_LIMIT}] (mặc định {DEFAULT_LIMIT}), offset ≥ 0",
        )
    limit, offset = page

    filters = []

    action = (request.args.get("action") or "").strip()
    if action:
        filters.append(AuditLog.action == action)

    result = (request.args.get("result") or "").strip()
    if result:
        if result not in VALID_RESULTS:
            return _bad_request(
                "invalid_result", "result phải là một trong: success, failure, denied",
            )
        filters.append(AuditLog.result == result)

    actor_id = (request.args.get("actor_id") or "").strip()
    if actor_id:
        try:
            filters.append(AuditLog.actor_user_id == int(actor_id))
        except ValueError:
            return _bad_request("invalid_actor_id", "actor_id phải là số nguyên")

    from_raw = (request.args.get("from") or "").strip()
    if from_raw:
        dt_from = _parse_boundary(from_raw, end=False)
        if dt_from is None:
            return _bad_request(
                "invalid_date_range", "from/to phải là ISO date hoặc ISO datetime",
            )
        filters.append(AuditLog.created_at >= dt_from)

    to_raw = (request.args.get("to") or "").strip()
    if to_raw:
        dt_to = _parse_boundary(to_raw, end=True)
        if dt_to is None:
            return _bad_request(
                "invalid_date_range", "from/to phải là ISO date hoặc ISO datetime",
            )
        filters.append(AuditLog.created_at <= dt_to)

    total = db.session.execute(
        select(func.count()).select_from(AuditLog).where(*filters)
    ).scalar_one()

    rows = db.session.execute(
        select(AuditLog, User.username)
        .join(User, User.id == AuditLog.actor_user_id, isouter=True)
        .where(*filters)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()

    return jsonify({
        "logs": [{
            "id": log.id,
            "created_at": _iso(log.created_at),
            "actor_type": log.actor_type,
            "actor_user_id": log.actor_user_id,
            "actor_username": username,
            "action": log.action,
            "object_type": log.object_type,
            "object_id": log.object_id,
            "result": log.result,
            "detail": log.detail,
            "ip_address": str(log.ip_address) if log.ip_address else None,
        } for log, username in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    })


# ---------------------------------------------------------------------------
# Sessions của target user (D-53) + reset-token (D-51(b)/D-38)
# ---------------------------------------------------------------------------
@admin_api_bp.route("/users/<int:user_id>/sessions", methods=["GET"])
@rbac.require_permission("user.manage")
def list_user_sessions(user_id):
    """Danh sách MỌI session của target (active = revoked_at IS NULL).
    Không bao giờ trả token gốc/token_hash."""
    target = db.session.get(User, user_id)
    if target is None:
        return jsonify({"error": "Không tìm thấy user",
                        "code": "user_not_found"}), 404
    rows = db.session.execute(
        select(AuthSession)
        .where(AuthSession.user_id == user_id)
        .order_by(AuthSession.created_at.desc())
    ).scalars().all()
    return jsonify({"sessions": [{
        "id": str(s.id),
        "kind": s.kind,
        "created_at": _iso(s.created_at),
        "last_seen_at": _iso(s.last_seen_at),
        "expires_at": _iso(s.expires_at),
        "ip_address": str(s.ip_address) if s.ip_address else None,
        "user_agent": s.user_agent,
        "revoked_at": _iso(s.revoked_at),
    } for s in rows]})


@admin_api_bp.route("/users/<int:user_id>/sessions", methods=["DELETE"])
@rbac.require_permission("user.manage", deny_action="auth.session.revoked")
def revoke_all_user_sessions(user_id):
    """D-53: DELETE collection = revoke TOÀN BỘ session hiệu lực của target.
    Audit `auth.session.revoked` detail (target_user, count) — chỉ khi có
    revoke thực sự (count > 0; 0 session = không mutation, không audit)."""
    target = db.session.get(User, user_id)
    if target is None:
        return jsonify({"error": "Không tìm thấy user",
                        "code": "user_not_found"}), 404
    count = _revoke_active_sessions(target.id, "admin_revoked")
    if count:
        db.session.commit()
        audit.write_audit(
            g.identity.user, "auth.session.revoked",
            object_type="user", object_id=str(target.id), result="success",
            detail={"target_user": target.id, "username": target.username,
                    "count": count, "scope": "all"},
            ip_address=request.remote_addr,
            user_agent=request.headers.get("User-Agent"),
        )
    return jsonify({"revoked": count})


@admin_api_bp.route("/users/<int:user_id>/sessions/<uuid:session_id>",
                    methods=["DELETE"])
@rbac.require_permission("user.manage", deny_action="auth.session.revoked")
def revoke_user_session(user_id, session_id):
    """D-53: DELETE item = revoke MỘT session của target. Session không thuộc
    target → 404 (chống IDOR)."""
    target = db.session.get(User, user_id)
    if target is None:
        return jsonify({"error": "Không tìm thấy user",
                        "code": "user_not_found"}), 404
    sess = db.session.execute(
        select(AuthSession).where(
            AuthSession.id == session_id, AuthSession.user_id == user_id)
    ).scalar_one_or_none()
    if sess is None:
        return jsonify({"error": "Không tìm thấy session",
                        "code": "session_not_found"}), 404
    revoked = 0
    if sess.revoked_at is None:
        sess.revoked_at = datetime.now(timezone.utc)
        sess.revoked_reason = "admin_revoked"
        db.session.commit()
        revoked = 1
        audit.write_audit(
            g.identity.user, "auth.session.revoked",
            object_type="auth_session", object_id=str(sess.id),
            result="success",
            detail={"target_user": target.id, "username": target.username,
                    "count": 1, "scope": "one"},
            ip_address=request.remote_addr,
            user_agent=request.headers.get("User-Agent"),
        )
    return jsonify({"revoked": revoked})


@admin_api_bp.route("/users/<int:user_id>/reset-token", methods=["POST"])
@rbac.require_permission("user.manage", deny_action="auth.password.reset.request")
def issue_user_reset_token(user_id):
    """Phát token reset một-lần (30 phút) từ UI admin (D-38 issued_by='admin').

    - `created_by` = id admin (khác CLI: actor=system, created_by=NULL).
    - Token gốc trả ĐÚNG MỘT LẦN trong `reset_url` (fragment); KHÔNG bao giờ
      vào log/audit — audit chỉ ghi user + hạn.
    - Cho phép phát cho user disabled (chuẩn bị trước khi enable); flow reset
      chỉ đổi mật khẩu + revoke session, KHÔNG đổi status.
    """
    target = db.session.get(User, user_id)
    if target is None:
        return jsonify({"error": "Không tìm thấy user",
                        "code": "user_not_found"}), 404

    # T6 — guard Account Activation: tài khoản CHƯA TỪNG active (pending, hoặc
    # disabled chưa từng active) không được phát reset token — reset không đổi
    # status nên không thể onboarding; dùng luồng invitation/re-invite.
    if target.activated_at is None:
        _denial_audit("auth.password.reset.request", "user_not_activated_no_reset",
                      target=target)
        return jsonify({
            "error": "Tài khoản chưa từng được kích hoạt — dùng luồng invitation "
                     "(tạo/resend/re-invite liên kết kích hoạt)",
            "code": "user_not_activated_no_reset"}), 409

    base_url = (current_app.config.get("WEB_ALLOWED_ORIGINS") or [None])[0]
    if not base_url:
        return jsonify({"error": "WEB_ALLOWED_ORIGINS chưa cấu hình — không xác định được URL reset",
                        "code": "reset_url_unconfigured"}), 500

    token = security.generate_token()
    expires_at = datetime.now(timezone.utc) + timedelta(
        minutes=security.RESET_TOKEN_TTL_MINUTES)
    row = PasswordResetToken(
        user_id=target.id,
        token_hash=security.hash_token(token),
        expires_at=expires_at,
        issued_by="admin",            # D-38 — 'self' chỉ khi có self-service
        created_by=g.identity.user.id,  # admin UI GĐ3 điền id admin (ERD)
    )
    db.session.add(row)
    db.session.flush()  # lấy row.id cho audit

    # Audit CÙNG transaction — detail KHÔNG chứa token (§9, D-15)
    audit.write_audit(
        g.identity.user, "auth.password.reset.request",
        object_type="password_reset_token", object_id=str(row.id),
        result="success",
        detail={"username": target.username, "issued_by": "admin",
                "expires_at": expires_at.isoformat()},
        commit=False,
    )
    db.session.commit()
    return jsonify({
        "reset_url": f"{base_url.rstrip('/')}/reset#token={token}",
        "expires_in_minutes": security.RESET_TOKEN_TTL_MINUTES,
    })


# ---------------------------------------------------------------------------
# T6 — Invitation management: resend / revoke / re-invite (Manual Delivery)
# ---------------------------------------------------------------------------
@admin_api_bp.route("/users/<int:user_id>/resend-invitation", methods=["POST"])
@rbac.require_permission("user.manage", deny_action="user.invite.resent")
def resend_invitation(user_id):
    """Gửi lại lời mời cho user `pending_activation` (T6).

    - Gọi `invitations.issue_activation` (lock User FOR UPDATE): token cũ còn
      sống bị revoke 'replaced', token mới TTL 24h, `delivery_attempts` cộng
      dồn. Raw token trả ĐÚNG MỘT LẦN qua `activate_url` — không lưu lại.
    - User không pending → 409 (resend chỉ áp dụng cho pending).
    - `APP_BASE_URL` thiếu/sai → 500 fail-loud (không sinh URL sai).
    """
    target = db.session.get(User, user_id)
    if target is None:
        return jsonify({"error": "Không tìm thấy user",
                        "code": "user_not_found"}), 404
    if target.status != "pending_activation":
        _denial_audit("user.invite.resent", "resend_not_applicable", target=target)
        return jsonify({
            "error": "Resend chỉ áp dụng cho tài khoản đang chờ kích hoạt "
                     "(pending_activation)",
            "code": "resend_not_applicable"}), 409
    try:
        token_row, raw_token = invitations.issue_activation(
            target, actor=g.identity.user, created_by=g.identity.user.id)
        invitation = _invitation_payload(token_row, raw_token)
        db.session.commit()
    except invitations.InvitationNotPermittedError as exc:
        # race: user vừa rời trạng thái pending giữa các bước
        db.session.rollback()
        _denial_audit("user.invite.resent", exc.reason, target=target)
        return jsonify({"error": "Resend chỉ áp dụng cho tài khoản đang chờ "
                        "kích hoạt (pending_activation)",
                        "code": "resend_not_applicable"}), 409
    return jsonify({"invitation": invitation})


@admin_api_bp.route("/users/<int:user_id>/revoke-invitation", methods=["POST"])
@rbac.require_permission("user.manage", deny_action="user.invite.revoked")
def revoke_invitation(user_id):
    """Thu hồi token invitation còn sống của user (T6).

    - User GIỮ nguyên `pending_activation` — Admin disable (PATCH) nếu muốn
      chặn hoàn toàn, hoặc gửi lại lời mời sau.
    - Không có token sống → `{"revoked": 0}` no-op, không audit mutation
      (D-47 pattern).
    - Token thu hồi với reason 'admin_revoked'; audit `user.invite.revoked`
      KHÔNG chứa raw token.
    """
    target = db.session.get(User, user_id)
    if target is None:
        return jsonify({"error": "Không tìm thấy user",
                        "code": "user_not_found"}), 404
    revoked = _revoke_live_activation_tokens(target.id)
    if not revoked:
        return jsonify({"revoked": 0})
    audit.write_audit(
        g.identity.user, "user.invite.revoked",
        object_type="user", object_id=str(target.id), result="success",
        detail={"username": target.username, "revoked": revoked,
                "reason": "admin_revoked"},
        commit=False,
    )
    db.session.commit()
    return jsonify({"revoked": revoked})


@admin_api_bp.route("/users/<int:user_id>/reinvite", methods=["POST"])
@rbac.require_permission("user.manage", deny_action="user.invite.reinvited")
def reinvite_disabled_user(user_id):
    """Mời lại user `disabled` CHƯA TỪNG active (`activated_at IS NULL`) — T6.

    MỘT transaction: lock User FOR UPDATE → kiểm `activated_at IS NULL` và
    `status='disabled'` → chuyển về `pending_activation` → revoke token sống
    (nếu có) → issue token mới → audit `user.invite.reinvited` + `user.invite.
    issued` (trong service) → commit. Raw token trả ĐÚNG MỘT LẦN.

    - Disabled ĐÃ từng active (`activated_at` NOT NULL) → 409: dùng quy trình
      "Kích hoạt lại" + reset password hiện có — KHÔNG qua invitation.
    - User active/pending → 409 (active không cần mời; pending dùng resend).
    - PATCH thường vẫn không thể đưa user này thành active (guard
      `activation_required` giữ nguyên).
    """
    target = db.session.get(User, user_id)
    if target is None:
        return jsonify({"error": "Không tìm thấy user",
                        "code": "user_not_found"}), 404

    # Lock User row FRESH — bất biến khóa User → Token (chống race với
    # consume/PATCH disable chạy đồng thời)
    locked = db.session.execute(
        select(User).where(User.id == user_id).with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one()

    if locked.activated_at is not None or locked.status != "disabled":
        _denial_audit("user.invite.reinvited", "reinvite_not_applicable",
                      target=locked)
        return jsonify({
            "error": "Re-invite chỉ áp dụng cho tài khoản disabled chưa từng "
                     "được kích hoạt",
            "code": "reinvite_not_applicable"}), 409

    previous_status = locked.status
    locked.status = "pending_activation"
    locked.must_change_password = True
    locked.locked_until = None
    locked.failed_login_attempts = 0

    try:
        token_row, raw_token = invitations.issue_activation(
            locked, actor=g.identity.user, created_by=g.identity.user.id)
    except invitations.InvitationNotPermittedError as exc:  # phòng thủ
        db.session.rollback()
        _denial_audit("user.invite.reinvited", exc.reason, target=locked)
        return jsonify({"error": "Không thể tạo lời mời cho tài khoản này",
                        "code": exc.reason}), 409

    audit.write_audit(
        g.identity.user, "user.invite.reinvited",
        object_type="user", object_id=str(locked.id), result="success",
        detail={"username": locked.username,
                "previous_status": previous_status},
        commit=False,
    )
    invitation = _invitation_payload(token_row, raw_token)
    db.session.commit()
    return jsonify({"user": _user_row(locked, _roles_of([locked.id]).get(locked.id, [])),
                    "invitation": invitation})


# ---------------------------------------------------------------------------
# T8 — Import hàng loạt tài khoản (CSV/XLSX → pending_activation + invitation)
# ---------------------------------------------------------------------------
def _bulk_import_file():
    """Lấy file multipart từ request → (blob, filename) hoặc (None, code).

    - Không nhận filename rỗng; KHÔNG dùng filename làm đường dẫn filesystem.
    - Giới hạn body: Content-Length > 5 MB + overhead → 413 sớm (chunked
      không có Content-Length chỉ được chặn sau-parse bằng blob cap — mạng
      nội bộ, chấp nhận; ghi rõ trong handover).
    """
    if request.content_length is not None:
        max_body = bulk_import.MAX_FILE_BYTES + bulk_import.CONTENT_LENGTH_OVERHEAD
        if request.content_length > max_body:
            return None, "file_too_large"
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        return None, "no_file"
    blob = upload.read()
    if len(blob) > bulk_import.MAX_FILE_BYTES:
        return None, "file_too_large"
    return (blob, upload.filename), None


def _bulk_db_snapshot():
    """Snapshot DB cho parser (so trùng + role tồn tại) — semantics đúng như
    create_user: username so func.lower, email so lower, role exact-case."""
    return {
        "db_usernames_lower": set(db.session.execute(
            select(func.lower(User.username))).scalars().all()),
        "db_emails_lower": set(db.session.execute(
            select(func.lower(User.email)).where(User.email.isnot(None))
        ).scalars().all()),
        "db_roles": set(db.session.execute(select(Role.name)).scalars().all()),
    }


def _import_failed_audit(actor, reason: str, *, report=None) -> None:
    """Audit `user.import` result=failure bằng transaction RIÊNG sau rollback
    (§7.4 pattern — mutation đã hủy, vết failure phải còn). Best-effort.
    KHÔNG chứa nội dung file hay giá trị dòng (chỉ thống kê)."""
    detail = {"reason": reason, "result": "failure"}
    if report is not None:
        detail.update({
            "total_rows": report.get("total_rows"),
            "valid_rows": report.get("valid_rows"),
            "error_rows": report.get("error_rows"),
            "empty_rows_skipped": report.get("empty_rows_skipped"),
        })
    try:
        audit.write_audit(actor, "user.import", object_type="user",
                          result="failure", detail=detail, commit=True)
    except Exception:  # noqa: BLE001 — audit best-effort
        pass


@admin_api_bp.route("/users/import/template", methods=["GET"])
@rbac.require_permission("user.manage")
def bulk_import_template():
    """File mẫu CSV 4 cột — UTF-8 BOM (Excel mở tiếng Việt đúng). Static nội
    dung backend-sinh, KHÔNG phản chiếu tham số client."""
    data = bulk_import.template_csv()
    response = current_app.response_class(
        data, mimetype="text/csv",
        headers={"Content-Disposition":
                 f'attachment; filename="{bulk_import.TEMPLATE_NAME}"'})
    return response


@admin_api_bp.route("/users/import/preview", methods=["POST"])
@rbac.require_permission("user.manage")
def bulk_import_preview():
    """Xem trước dữ liệu import — NO-WRITE tuyệt đối.

    Parse + validate với snapshot DB hiện hành; KHÔNG tạo User/Role/Token,
    KHÔNG audit mutation, KHÔNG lưu file. Lỗi cấu trúc → 400 kèm report;
    lỗi theo dòng → 200 kèm report (preview cho phép có lỗi — Admin sửa
    file rồi upload lại; chỉ confirm mới bắt buộc toàn bộ hợp lệ).
    """
    payload, err = _bulk_import_file()
    if err:
        code = {"no_file": ("no_file", "Thiếu file upload (field 'file')."),
                "file_too_large": ("file_too_large",
                                   f"File vượt quá giới hạn "
                                   f"{bulk_import.MAX_FILE_BYTES // (1024 * 1024)} MB.")}
        return _bad_request(*code[err])
    blob, filename = payload
    try:
        report = bulk_import.parse_and_validate(
            blob, filename, **_bulk_db_snapshot())
    except bulk_import.FileFormatError as exc:
        return jsonify({"error": str(exc), "code": exc.code,
                        "report": {"ok": False, "structural_error":
                                   {"code": exc.code, "message": str(exc)},
                                   "total_rows": 0, "empty_rows_skipped": 0,
                                   "valid_rows": 0, "error_rows": 0, "rows": []}}), 400
    if report.get("structural_error"):
        se = report["structural_error"]
        return jsonify({"error": se["message"], "code": se["code"],
                        "report": report}), 400
    return jsonify({"report": report})


@admin_api_bp.route("/users/import/confirm", methods=["POST"])
@rbac.require_permission("user.manage", deny_action="user.create")
def bulk_import_confirm():
    """Import hàng loạt — ATOMIC: toàn bộ users + user_roles + activation
    tokens + audit trong MỘT transaction; MỘT dòng lỗi → rollback toàn batch.

    - Re-parse + re-validate TOÀN BỘ file từ multipart (KHÔNG tin kết quả
      preview client gửi).
    - Snapshot DB lấy LẠI trong transaction (phát hiện trùng xuất hiện sau
      preview — D-42 READ COMMITTED thấy commit mới nhất).
    - Tài khoản mới: pending_activation, activated_at NULL, mật khẩu ngẫu
      nhiên backend tự sinh (D-51(b)) — onboarding qua invitation T5
      (issue_activation: token hash-only TTL 24h, audit user.invite.issued).
    - Raw activation URL trả ĐÚNG MỘT LẦN trong response — không log, không
      lưu, không vào audit.
    - system_admin bị chặn ở parser (role_not_allowed_bulk) — RBAC matrix
      không đổi; batch chỉ THÊM user (không rút quyền ai) → không cần
      last-admin guard (không có losing admin).
    """
    identity = g.identity
    payload, err = _bulk_import_file()
    if err:
        code = {"no_file": ("no_file", "Thiếu file upload (field 'file')."),
                "file_too_large": ("file_too_large",
                                   f"File vượt quá giới hạn "
                                   f"{bulk_import.MAX_FILE_BYTES // (1024 * 1024)} MB.")}
        return _bad_request(*code[err])
    blob, filename = payload

    # ---- Validate lần 1 (snapshot ngoài transaction — fail nhanh) ----
    try:
        report = bulk_import.parse_and_validate(
            blob, filename, **_bulk_db_snapshot())
    except bulk_import.FileFormatError as exc:
        # confirm với file không parse được = batch thất bại — audit failure
        # (transaction riêng, best-effort) để vết còn lại, KHÔNG giả vờ thành công.
        _import_failed_audit(identity.user, exc.code)
        return jsonify({"error": str(exc), "code": exc.code,
                        "report": {"ok": False, "structural_error":
                                   {"code": exc.code, "message": str(exc)},
                                   "total_rows": 0, "empty_rows_skipped": 0,
                                   "valid_rows": 0, "error_rows": 0, "rows": []}}), 400
    if report.get("structural_error"):
        # file sai cấu trúc (header/quá dòng) — không phải batch "có dòng lỗi"
        se = report["structural_error"]
        _import_failed_audit(identity.user, se["code"])
        return jsonify({"error": se["message"], "code": se["code"],
                        "report": report}), 400
    if not report["ok"]:
        _import_failed_audit(identity.user, "batch_invalid", report=report)
        return jsonify({"error": "File còn dòng lỗi — sửa file và upload lại "
                        "(import chỉ chạy khi toàn bộ dòng hợp lệ).",
                        "code": "batch_invalid", "report": report}), 409

    # ---- Transaction atomic ----
    created = []
    try:
        # Re-validate với snapshot FRESH trong transaction — phát hiện trùng
        # xuất hiện giữa preview và confirm (không tin kết quả trước đó).
        report = bulk_import.parse_and_validate(
            blob, filename, **_bulk_db_snapshot())
        if not report["ok"]:
            db.session.rollback()
            _import_failed_audit(identity.user, "batch_stale_duplicate", report=report)
            return jsonify({"error": "Dữ liệu vừa thay đổi (trùng username/email "
                            "xuất hiện) — batch bị từ chối nguyên khối, không có "
                            "dòng nào được tạo.", "code": "batch_stale_duplicate",
                            "report": report}), 409

        role_ids = dict(db.session.execute(select(Role.name, Role.id)).all())
        for row in report["rows"]:
            user = User(
                username=row["username"],
                password_hash=security.hash_password(security.generate_token()),
                display_name=row["display_name"],
                email=row["email"] or None,
                status="pending_activation",
                must_change_password=True,
                created_by=identity.user.id,
            )
            db.session.add(user)
            db.session.flush()

            db.session.add(UserRole(user_id=user.id, role_id=role_ids[row["role"]],
                                    granted_by=identity.user.id))

            audit.write_audit(
                identity.user, "user.create", object_type="user",
                object_id=str(user.id), result="success",
                detail={"username": row["username"], "roles": [row["role"]],
                        "source": "bulk_import"},
                commit=False,
            )
            # T5 service — lock User FOR UPDATE, revoke token sống (không có),
            # token hash-only TTL 24h, audit user.invite.issued (commit=False).
            token_row, raw_token = invitations.issue_activation(
                user, actor=identity.user, created_by=identity.user.id)
            created.append({
                "username": row["username"],
                "display_name": row["display_name"],
                "email": row["email"] or None,
                "role": row["role"],
                # URL build TRƯỚC commit — APP_BASE_URL thiếu → 500 + rollback
                "activate_url": invitations.build_activation_url(raw_token),
                "expires_at": _iso(token_row.expires_at),
                "delivery_attempts": token_row.delivery_attempts,
                "delivery_result": token_row.delivery_result,
            })

        audit.write_audit(
            identity.user, "user.import", object_type="user",
            result="success",
            detail={"created": len(created), "total_rows": report["total_rows"],
                    "empty_rows_skipped": report["empty_rows_skipped"],
                    "delivery": "manual"},
            commit=False,
        )
        # File phân phối XLSX build TRƯỚC commit (pattern như URL build của
        # T6) — openpyxl lỗi → rollback nguyên batch, không trả user mà thiếu
        # deliverable. Nội dung đi trong response ĐÚNG MỘT LẦN cùng raw URL;
        # server KHÔNG lưu file/token ở bất kỳ đâu.
        distribution = _build_distribution_xlsx(created)
        db.session.commit()
    except IntegrityError:
        # race: unique index LOWER(username)/email chặn insert đua — rollback
        # toàn batch (không còn partial user/token/audit nào).
        db.session.rollback()
        _import_failed_audit(identity.user, "db_duplicate_race")
        return jsonify({"error": "Phát hiện trùng dữ liệu ngay lúc ghi (race với "
                        "phiên khác) — batch bị rollback nguyên khối, không có "
                        "dòng nào được tạo. Vui lòng preview lại.",
                        "code": "db_duplicate_race"}), 409
    except invitations.InvitationNotPermittedError:
        db.session.rollback()
        _import_failed_audit(identity.user, "invitation_not_permitted")
        return jsonify({"error": "Không thể phát hành lời mời cho batch này.",
                        "code": "invitation_not_permitted"}), 409
    except Exception:  # noqa: BLE001 — mọi lỗi giữa transaction: rollback toàn bộ
        db.session.rollback()
        _import_failed_audit(identity.user, "internal_error")
        return jsonify({"error": "Lỗi hệ thống khi import — batch đã rollback "
                        "nguyên khối, không có dữ liệu nào được tạo.",
                        "code": "import_failed"}), 500

    return jsonify({
        "imported": len(created),
        "users": created,
        "summary": {"total_rows": report["total_rows"],
                    "empty_rows_skipped": report["empty_rows_skipped"]},
        "distribution_file": distribution,
    })


def _build_distribution_xlsx(created):
    """File phân phối XLSX cho trưởng phòng (T8 — theo yêu cầu chủ dự án).

    - XLSX thật (openpyxl đã pin) — Excel mở đúng cột trên MỌI cấu hình
      regional (CSV ';' hoặc ',' bị Excel VN/US tách khác nhau).
    - Sheet 1 'Phan phoi': username/display_name/role/activate_url/expires_at.
      Sheet 2 'Huong dan': quy tắc bảo mật khi phát.
    - Chỉ tồn tại trong response một-lần; KHÔNG lưu DB/file/log. base64 cho
      client decode thành Blob tải xuống.
    """
    import base64
    import io as _io

    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font

    wb = Workbook()
    ws = wb.active
    ws.title = "Phan phoi"
    headers = ("username", "display_name", "role", "activate_url", "expires_at")
    ws.append(headers)
    for cell in ws[1]:
        cell.font = Font(bold=True)
    for u in created:
        # expires_at → datetime THẬT của Excel, quy về giờ máy chủ (máy chủ
        # chạy tại bệnh viện = giờ VN) — người dùng thấy '22/11/2026 13:48'
        # thay vì ISO '2026-11-22T13:48:28.778663+00:00'; vẫn sort/filter được.
        # Excel không chấp nhận tzinfo → strip sau khi convert.
        expires_local = datetime.fromisoformat(u["expires_at"]).astimezone().replace(tzinfo=None)
        ws.append([u["username"], u["display_name"], u["role"],
                   u["activate_url"], expires_local])
    for row in ws.iter_rows(min_row=2, min_col=5, max_col=5):
        for cell in row:
            cell.number_format = "DD/MM/YYYY HH:MM"
    ws.column_dimensions["A"].width = 18
    ws.column_dimensions["B"].width = 26
    ws.column_dimensions["C"].width = 16
    ws.column_dimensions["D"].width = 90
    ws.column_dimensions["E"].width = 22

    guide = wb.create_sheet("Huong dan")
    guide.column_dimensions["A"].width = 110
    notes = (
        "HƯỚNG DẪN PHÂN PHỐI LIÊN KẾT KÍCH HOẠT",
        "1. MỖI liên kết cho phép người cầm nó ĐẶT MẬT KHẨU tài khoản tương ứng",
        "   — hãy coi file này như một túi mật khẩu.",
        "2. Chỉ gửi qua kênh nội bộ, gửi ĐÚNG người (mỗi người một dòng/link).",
        "3. Liên kết HẾT HẠN sau 24 giờ kể từ lúc import và chỉ dùng MỘT lần.",
        "4. Nhân viên mở link trong trình duyệt, tự đặt mật khẩu theo chính sách",
        "   (tối thiểu 15 ký tự) rồi đăng nhập bình thường.",
        "5. XÓA file này sau khi phát xong. Link mất/hết hạn: báo quản trị viên",
        "   dùng chức năng 'Gửi lại lời mời' để sinh liên kết mới.",
        "6. Hệ thống KHÔNG lưu lại liên kết — file này không thể tạo lại.",
    )
    for i, note in enumerate(notes, start=1):
        cell = guide.cell(row=i, column=1, value=note)
        cell.alignment = Alignment(wrap_text=False)
        if i == 1:
            cell.font = Font(bold=True, size=12)

    buf = _io.BytesIO()
    wb.save(buf)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return {
        "filename": f"phan-phoi-kich-hoat-{stamp}.xlsx",
        "mime": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "content_base64": base64.b64encode(buf.getvalue()).decode("ascii"),
        "count": len(created),
    }


@admin_api_bp.route("/users/import/export-log", methods=["POST"])
@rbac.require_permission("user.manage")
def bulk_import_export_log():
    """Vết audit cho hành động XUẤT FILE PHÂN PHỐI (T8 — theo yêu cầu chủ dự
    án: trưởng phòng làm trung gian phát link).

    - File phân phối do CLIENT sinh từ dữ liệu một-lần đang hiển thị —
      server KHÔNG nhận, KHÔNG lưu, KHÔNG trả lại link/token nào (chỉ nhận
      số lượng để ghi vết). Đóng dialog = dữ liệu mất, không tạo lại được.
    - Detail audit: {count, delivery} — KHÔNG chứa link/token/username.
    """
    body = request.get_json(silent=True) or {}
    count = body.get("count")
    if (not isinstance(count, int) or isinstance(count, bool)
            or not (1 <= count <= bulk_import.MAX_DATA_ROWS)):
        return _bad_request(
            "invalid_count",
            f"count phải là số nguyên trong [1, {bulk_import.MAX_DATA_ROWS}]")
    audit.write_audit(
        g.identity.user, "user.import.exported", object_type="user",
        result="success",
        detail={"count": count, "delivery": "manual"},
        ip_address=request.remote_addr,
        user_agent=request.headers.get("User-Agent"),
    )
    return jsonify({"logged": True})


# ---------------------------------------------------------------------------
# GET /admin — trang quản trị (D-50: page blueprint riêng, không prefix)
# ---------------------------------------------------------------------------
@admin_page_bp.route("/admin", methods=["GET"])
@rbac.require_permission("user.manage")
def admin_page():
    """Khung tối thiểu C5 — C8 hoàn thiện 3 tab + admin.js."""
    return render_template("admin.html")
