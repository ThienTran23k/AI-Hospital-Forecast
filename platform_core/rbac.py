# -*- coding: utf-8 -*-
"""platform_core.rbac — B7: identity middleware, @require_login, PROTECTED_ENDPOINTS.

- Opaque session (D-01): cookie `hf_session` → sha256 → tra cứu `auth_sessions`
  join `users` MỖI REQUEST — không cache identity vượt request (nguyên tắc §2).
  Revocation có hiệu lực tức thì (tiêu chí #6).
- GĐ2 chỉ đọc cookie (mobile Bearer là GĐ4 — không đọc token ngoài cookie).
- Hai hạn: `expires_at` (hạn trượt 12h — set khi login, middleware nới rộng
  theo hoạt động, cap bởi trần) và `absolute_expires_at` (trần tuyệt đối 24h).
- DB unavailable → 503 fail-closed do middleware xử lý (D-33): CHỈ lỗi
  disconnect thực sự (`DisconnectionError`/`connection_invalidated`, SQLSTATE
  `08xxx`, message disconnect) → rollback cleanup → 503; `OperationalError`
  không mang dấu hiệu disconnect (42P01/42601, constraint, permission) và mọi
  lỗi SQL/logic/lập trình khác KHÔNG thành 503 — đi qua error handler 500,
  KHÔNG trả 401 khi nguyên nhân là DB chết.
- GĐ2 chưa cưỡng chế 13 view nghiệp vụ — B11 bọc `@require_login` (D-09).
  Cưỡng chế hiện hành chỉ trên endpoint đã wiring decorator.
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import g, jsonify, redirect, render_template, request
from sqlalchemy import select
from sqlalchemy.exc import DisconnectionError, SQLAlchemyError

from platform_core import db
from platform_core.audit import write_audit
from platform_core.models import AuthSession, Permission, RolePermission, User, UserRole
from platform_core.security import hash_token

COOKIE_NAME = "hf_session"

# Hạn session web §6/D-06 — B8 tạo session với hai mốc này; middleware chỉ KIỂM.
SESSION_SLIDE_HOURS = 12
SESSION_ABSOLUTE_HOURS = 24

# Dấu hiệu disconnect thực sự (D-33 — khớp Plan B7/T-7-10).
# "database system is starting up" + SQLSTATE 57P03: cửa sổ startup của PG
# (service báo started nhưng chưa nhận kết nối) — phát hiện bởi T-OUT-1.
_DISCONNECT_MARKERS = (
    "server closed the connection",
    "could not connect to server",
    "connection refused",
    "terminating connection",
    "database system is starting up",
)
# SQLSTATE thuộc nhóm "không thể kết nối ngay" — xử lý như disconnect
_NON_DISCONNECT_CONNECT_CODES = ("57P03",)

# Registry cho release invariant (mục 10): decorator tự đăng ký endpoint khi
# wiring. B11 bọc 13 view → invariant đối chiếu url_map ∪ allowlist.
PROTECTED_ENDPOINTS: set = set()

# Registry GĐ3 (mục 5/6): endpoint → frozenset permission code mà decorator
# tĩnh yêu cầu. Test ma trận đối chiếu dict này thay vì hardcode route.
PERMISSION_REQUIREMENTS: dict = {}

# Thông điệp 403 thống nhất (Architecture §6 — D-44/D-45).
FORBIDDEN_ERROR = "Không có quyền thực hiện thao tác này"


@dataclass
class Identity:
    """Danh tính đã xác thực cho MỘT request — không cache vượt request."""

    user: User
    auth_session: AuthSession
    permissions: list = field(default_factory=list)


def _is_disconnect_error(exc: Exception) -> bool:
    """Phân loại lỗi DB — CHỈ disconnect thực sự mới được 503 (D-33)."""
    if isinstance(exc, DisconnectionError):
        return True
    if getattr(exc, "connection_invalidated", False):
        return True
    orig = getattr(exc, "orig", None)
    pgcode = getattr(orig, "pgcode", None) or getattr(exc, "pgcode", None)
    if pgcode and str(pgcode).startswith("08"):  # connection_exception
        return True
    if pgcode and str(pgcode) in _NON_DISCONNECT_CONNECT_CODES:
        return True
    message = str(orig if orig is not None else exc).lower()
    return any(marker in message for marker in _DISCONNECT_MARKERS)


def _load_permissions(user_id) -> list:
    """Permission codes của user qua user_roles → role_permissions (đã seed B5)."""
    codes = db.session.execute(
        select(Permission.code)
        .join(RolePermission, RolePermission.permission_id == Permission.id)
        .join(UserRole, UserRole.role_id == RolePermission.role_id)
        .where(UserRole.user_id == user_id)
    ).scalars().all()
    return sorted(set(codes))


def _load_identity(token) -> "Identity | None":
    """Cookie token → Identity hoặc None (mọi lý do từ chối đều None → 401)."""
    token_hash = hash_token(token)
    now = datetime.now(timezone.utc)
    row = db.session.execute(
        select(AuthSession, User)
        .join(User, User.id == AuthSession.user_id)
        .where(AuthSession.token_hash == token_hash)
    ).first()
    if row is None:
        return None
    auth_session, user = row
    if auth_session.revoked_at is not None:          # revoked → tức thì
        return None
    if auth_session.expires_at <= now:               # hạn trượt
        return None
    if auth_session.absolute_expires_at <= now:      # trần tuyệt đối
        return None
    if user.status != "active":                      # disabled/locked
        return None
    # Touch last_seen_at mỗi request; HẠN TRƯỢT 12h (§6/D-06): mỗi hoạt động
    # nới rộng expires_at về now+12h, KHÔNG bao giờ vượt trần tuyệt đối 24h.
    # (B8-remediation: lỗ hổng bị bỏ sót — expires_at trước đó chỉ set lúc tạo
    # session nên user hoạt động liên tục vẫn bị đá out đúng 12h sau login.)
    auth_session.last_seen_at = now
    sliding = now + timedelta(hours=SESSION_SLIDE_HOURS)
    if (sliding > auth_session.expires_at
            and sliding <= auth_session.absolute_expires_at):
        auth_session.expires_at = sliding
    db.session.commit()
    return Identity(user=user, auth_session=auth_session,
                    permissions=_load_permissions(user.id))


def _safe_rollback() -> None:
    try:
        db.session.rollback()
    except Exception:  # noqa: BLE001 — cleanup không được che 503
        pass


def resolve_identity():
    """before_request hook — resolve cookie mỗi request (Architecture §4.1.8).

    Không có token → g.identity=None (chưa đăng nhập; enforcement do decorator).
    Lỗi disconnect → 503 fail-closed; lỗi khác → raise (500 thông thường).
    """
    g.identity = None
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    try:
        g.identity = _load_identity(token)
    except SQLAlchemyError as exc:
        if _is_disconnect_error(exc):
            _safe_rollback()
            return (
                jsonify({"error": "Platform database unavailable",
                         "code": "db_unavailable"}),
                503,
            )
        raise
    return None


def register_identity_middleware(app) -> None:
    """Đăng ký before_request identity — gọi đúng một lần từ create_platform."""
    app.before_request(resolve_identity)


def require_login(view):
    """Cưỡng chế authentication (§8.4): route `/api/*` → 401 JSON; route trang →
    302 redirect /login. GĐ3 thay bằng permission decorator chi tiết.

    Tự đăng ký endpoint vào PROTECTED_ENDPOINTS khi wiring — release invariant
    (mục 10) duyệt url_map đối chiếu registry này.
    """

    @wraps(view)
    def wrapper(*args, **kwargs):
        identity = getattr(g, "identity", None)
        if identity is None:
            if request.path.startswith("/api/"):
                return (
                    jsonify({"error": "Yêu cầu đăng nhập",
                             "code": "unauthenticated"}),
                    401,
                )
            return redirect("/login")
        return view(*args, **kwargs)

    PROTECTED_ENDPOINTS.add(view.__name__)
    return wrapper


def _deny_permission(actor, required, missing, deny_action):
    """Ghi audit denial (best-effort) + trả 403 JSON/HTML theo loại route."""
    try:
        write_audit(
            actor,
            deny_action,
            object_type="endpoint",
            object_id=request.path,
            result="denied",
            detail={
                "missing": sorted(missing),
                "required": sorted(required),
                "endpoint": request.path,
            },
        )
    except Exception:  # noqa: BLE001 — audit best-effort không đổi 403 (§9 GĐ2)
        pass

    if request.path.startswith("/api/"):
        return (
            jsonify({
                "error": FORBIDDEN_ERROR,
                "code": "forbidden",
                "missing": sorted(missing),
            }),
            403,
        )
    return render_template("403.html", missing=sorted(missing)), 403


def require_permission(*codes, deny_action="permission.denied"):
    """Cưỡng chế permission tĩnh (§5/§6 GĐ3).

    - `codes`: 1 hoặc nhiều permission code — nhiều code = all-of.
    - `deny_action`: action audit khi thiếu quyền (mặc định
      `permission.denied`); endpoint có action canonical truyền action riêng
      theo bảng §5.1 (D-45).
    - Chưa đăng nhập → giữ đúng hành vi `require_login` GĐ2: API 401 JSON,
      trang 302 `/login` (bất biến 10).
    - Đã đăng nhập nhưng thiếu → 403 (API JSON / trang HTML D-44) + audit
      denied. `missing[]` chỉ chứa code còn thiếu, tách khỏi `action`.
    - Tự đăng ký cả `PROTECTED_ENDPOINTS` (invariant) và
      `PERMISSION_REQUIREMENTS` (ma trận test) khi wiring.
    """
    if not codes:
        raise ValueError("require_permission cần ít nhất một permission code")

    required = frozenset(codes)

    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            identity = getattr(g, "identity", None)
            if identity is None:
                if request.path.startswith("/api/"):
                    return (
                        jsonify({"error": "Yêu cầu đăng nhập",
                                 "code": "unauthenticated"}),
                        401,
                    )
                return redirect("/login")

            missing = required - set(identity.permissions)
            if missing:
                return _deny_permission(identity.user, required, missing,
                                        deny_action)
            return view(*args, **kwargs)

        PROTECTED_ENDPOINTS.add(view.__name__)
        PERMISSION_REQUIREMENTS[view.__name__] = required
        return wrapper

    return decorator


def require_permission_in_lock(user_id, code):
    """Kiểm quyền động **tươi từ DB** ngay trong lock (§7 GĐ3).

    Dùng cho `/api/activate` sau khi đã quyết nhánh activate/rollback. Không
    dùng `g.identity.permissions` (cache đầu request) để đóng TOCTOU: role có
    thể bị rút giữa middleware và lúc vào lock.

    - Đủ quyền → trả `None` để view tiếp tục.
    - Thiếu → audit `denied` với `action = code`, trả response 403 JSON/HTML
      y như decorator tĩnh; caller phải `return` ngay, không mutation nào chạy.
    """
    if code in set(_load_permissions(user_id)):
        return None
    identity = getattr(g, "identity", None)
    actor = identity.user if identity is not None else db.session.get(User, user_id)
    return _deny_permission(actor, frozenset({code}), {code}, code)
