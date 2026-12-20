# -*- coding: utf-8 -*-
"""platform_core.auth_routes — blueprint /api/auth/* + GET /login (B8) + GET /reset (B10).

B10 bổ sung GET /reset + POST /api/auth/reset-password VÀO blueprint này
(không blueprint mới, không đăng ký trùng — Arch §8.2/Quy tắc #7).

Login protection (D-36 theo chính sách chủ dự án duyệt 18/11/2026):
1. Allowlist origin CHÍNH XÁC (không wildcard) từ `WEB_ALLOWED_ORIGINS`.
2. Mutating public (login — B10 thêm reset-password): kiểm `Origin`; thiếu
   `Origin` → dùng `Referer` (chỉ phần scheme://host:port).
3. Thiếu cả hai → 403.
4. GET/HEAD/OPTIONS không áp dụng kiểm tra này.
5. `WEB_ALLOWED_ORIGINS` bắt buộc trong `.env` — thiếu/rỗng → mọi login POST
   403 (fail-closed, không default dev-only).

Chính sách này chỉ cho luồng xác thực TRÌNH DUYỆT WEB — mobile native (GĐ4)
dùng Bearer + Secure Storage, KHÔNG mặc định phải gửi Origin/Referer như
browser; cơ chế riêng sẽ đặc tả ở GĐ4.

CSRF (§6): token = HMAC-SHA256(SECRET_KEY, session_id) — sinh theo session,
JS giữ in-memory (không localStorage/sessionStorage); mọi POST/DELETE nhánh
cookie gắn X-CSRF-Token; sai/thiếu → 403 `csrf_invalid`. Bearer (GĐ4) miễn.

Brute force: Flask-Limiter 5/5phút theo (IP, username) + 20/5phút/IP; lockout
tăng tiến trong DB: failed_login_attempts 5→1phút, 10→5phút, 15→15phút
(`locked_until`) + audit. Mật khẩu Argon2id (B6). Không tiết lộ user tồn tại.
"""
import hashlib
import hmac
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (
    Blueprint,
    current_app,
    g,
    jsonify,
    make_response,
    render_template,
    request,
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from sqlalchemy import select

from platform_core import audit, db, invitations, rbac, security
from platform_core.models import AuthSession, PasswordResetToken, User

auth_bp = Blueprint("auth", __name__)

COOKIE_NAME = rbac.COOKIE_NAME

# Flask-Limiter — init_app trong create_platform (một nơi duy nhất, D-29).
limiter = Limiter(key_func=get_remote_address)

# Lockout tăng tiến (§6): ngưỡng attempts → phút
LOCKOUT_LADDER = ((15, 15), (10, 5), (5, 1))  # (ngưỡng >=, phút khóa)

# Biến kiểu request được coi là "thay đổi dữ liệu" (điểm 4 chính sách)
MUTATING_METHODS = ("POST", "PUT", "PATCH", "DELETE")

# Public POST bảo vệ riêng (JSON + Origin/Referer, D-36) — không dùng session
# CSRF vì caller chưa có/không cần phiên cookie. T5 thêm ĐÚNG MỘT endpoint
# `auth.activate` (public, caller chưa có session; bù bằng JSON-only +
# Origin allowlist + token một-lần + rate limit).
CSRF_EXEMPT_ENDPOINTS = frozenset({"auth.login", "auth.reset_password",
                                   "auth.activate"})


def _rate_limit_exempt() -> bool:
    """Exempt khi RATELIMIT_ENABLED=False (môi trường test) — đọc per-request
    vì config có thể đặt sau init_app (config với init_app thời điểm khác nhau)."""
    return current_app.config.get("RATELIMIT_ENABLED") is False


# ---------------------------------------------------------------------------
# CSRF theo session (§6)
# ---------------------------------------------------------------------------
def csrf_token_for(session_id) -> str:
    """CSRF token sinh theo session (session id + SECRET_KEY) — không lưu DB."""
    key = current_app.config["SECRET_KEY"].encode("utf-8")
    return hmac.new(key, str(session_id).encode("utf-8"), hashlib.sha256).hexdigest()


def _csrf_token_valid(identity) -> bool:
    """Kiểm token theo kind session — dùng CHUNG cho guard và decorator.

    - CHỈ miễn khi kind xác định chính xác là `mobile_bearer` (GĐ4).
    - `web_cookie` phải có `X-CSRF-Token` khớp.
    - Kind khác/không xác định → fail-closed (từ chối, không chỉ đòi token).
    """
    session = getattr(identity, "auth_session", None)
    kind = getattr(session, "kind", None)
    if kind == "mobile_bearer":
        return True
    if kind != "web_cookie":
        return False
    session_id = getattr(session, "id", None)
    if session_id is None:
        return False
    supplied = request.headers.get("X-CSRF-Token", "")
    expected = csrf_token_for(session_id)
    return bool(supplied) and hmac.compare_digest(supplied, expected)


def _csrf_denied(identity):
    """403 `csrf_invalid` + audit denied — tối đa MỘT audit cho mỗi request.

    Guard before_request và decorator defense-in-depth cùng dùng hàm này; cờ
    `g._csrf_denied_audited` chống ghi trùng nếu cả hai đường đều chạy.
    Token gửi lên/token kỳ vọng KHÔNG bao giờ vào detail/log (§9, D-15).
    `audit.write_audit` là best-effort: lỗi ghi audit không đổi response 403.
    """
    if not getattr(g, "_csrf_denied_audited", False):
        g._csrf_denied_audited = True
        audit.write_audit(
            identity.user, "auth.csrf.denied",
            object_type="http_request", result="denied",
            detail={"reason": "csrf_invalid", "method": request.method,
                    "endpoint": request.endpoint},
            ip_address=request.remote_addr,
            user_agent=request.headers.get("User-Agent"),
        )
    return jsonify({"error": "CSRF token không hợp lệ",
                    "code": "csrf_invalid"}), 403


def csrf_guard():
    """before_request — bảo vệ MỌI request cookie-mutating (§6).

    Thứ tự create_platform: resolve_identity → csrf_guard → view.
    - GET/HEAD/OPTIONS: bỏ qua.
    - endpoint None (404/405): bỏ qua để giữ nguyên mã lỗi routing.
    - login/reset public: bỏ qua (bảo vệ bằng JSON+Origin/token một-lần).
    - Chưa đăng nhập: bỏ qua — @require_login trả 401/302 đúng hợp đồng.
    - `mobile_bearer`: miễn CSRF; `web_cookie`/kind khác: bắt buộc token.
    """
    if request.method not in MUTATING_METHODS:
        return None
    if request.endpoint is None:
        return None
    if request.endpoint in CSRF_EXEMPT_ENDPOINTS:
        return None
    identity = getattr(g, "identity", None)
    if identity is None:
        return None
    if _csrf_token_valid(identity):
        return None
    return _csrf_denied(identity)


def register_csrf_guard(app) -> None:
    """Đăng ký CSRF guard — gọi đúng MỘT lần từ create_platform, NGAY SAU
    `rbac.register_identity_middleware` (guard cần `g.identity`)."""
    app.before_request(csrf_guard)


def _require_csrf(view):
    """Defense-in-depth cho route auth — dùng CÙNG logic với guard.

    Guard là lớp chính; decorator này giữ lại cho route auth hiện có và cho
    trường hợp blueprint được dùng ngoài `create_platform`.
    """

    @wraps(view)
    def wrapper(*args, **kwargs):
        identity = getattr(g, "identity", None)
        if (identity is not None and request.method in MUTATING_METHODS
                and not _csrf_token_valid(identity)):
            return _csrf_denied(identity)
        return view(*args, **kwargs)

    return wrapper


# ---------------------------------------------------------------------------
# Login protection — origin allowlist (D-36, chính sách đã duyệt)
# ---------------------------------------------------------------------------
def _origin_from_referer(referer: str) -> "str | None":
    """Referer → origin (scheme://host:port), bỏ path."""
    try:
        from urllib.parse import urlsplit
        parts = urlsplit(referer)
        if not parts.scheme or not parts.netloc:
            return None
        return f"{parts.scheme}://{parts.netloc}"
    except ValueError:
        return None


def _origin_allowed() -> bool:
    """Chính sách 5 điểm đã duyệt: mutating public request phải có Origin/Referer
    thuộc allowlist chính xác. Thiếu cả hai → False (403). Allowlist rỗng →
    luôn False (fail-closed — điểm 5). GET/HEAD/OPTIONS → True (điểm 4)."""
    if request.method not in MUTATING_METHODS:
        return True
    allowed = current_app.config.get("WEB_ALLOWED_ORIGINS") or []
    origin = request.headers.get("Origin") or None
    if not origin:
        referer = request.headers.get("Referer")
        if referer:
            origin = _origin_from_referer(referer)
    if not origin:  # điểm 3 — thiếu cả hai
        return False
    return origin in allowed  # điểm 1 — exact match, không wildcard


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _now() -> datetime:
    return datetime.now(timezone.utc)


def _user_payload(user: User) -> dict:
    return {"id": user.id, "username": user.username,
            "display_name": user.display_name}


def _auth_response(identity, status=200) -> "tuple | object":
    csrf = (csrf_token_for(identity.auth_session.id)
            if identity.auth_session.kind == "web_cookie" else None)
    return jsonify({
        "user": _user_payload(identity.user),
        "permissions": list(identity.permissions),
        "csrf_token": csrf,
    }), status


def _create_web_session(user: User) -> "tuple[AuthSession, str]":
    """Tạo session web 12h trượt + 24h trần (§6, D-06); trả (row, token gốc)."""
    token = security.generate_token()
    now = _now()
    sess = AuthSession(
        user_id=user.id,
        token_hash=security.hash_token(token),
        kind="web_cookie",
        user_agent=request.headers.get("User-Agent"),
        ip_address=request.remote_addr,
        expires_at=now + timedelta(hours=rbac.SESSION_SLIDE_HOURS),
        absolute_expires_at=now + timedelta(hours=rbac.SESSION_ABSOLUTE_HOURS),
    )
    db.session.add(sess)
    db.session.flush()
    return sess, token


def _set_session_cookie(response, token: str):
    """Cookie hf_session — HttpOnly, SameSite=Lax, Secure khi HTTPS (§6)."""
    response.set_cookie(
        COOKIE_NAME, token,
        max_age=rbac.SESSION_SLIDE_HOURS * 3600,
        httponly=True, samesite="Lax", secure=request.is_secure,
    )
    return response


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@auth_bp.route("/login", methods=["GET"])
def login_page():
    """Trang đăng nhập — public (auth.login_page trong allowlist đóng D-09)."""
    return render_template("login.html")


@auth_bp.route("/reset", methods=["GET"])
def reset_page():
    """Trang reset — public (auth.reset_page trong allowlist đóng D-09).

    Token nằm trong fragment nên KHÔNG bao giờ được server nhận/log; `no-store`
    để không lưu trang chứa link reset vào cache (Architecture §6, D-15).
    """
    resp = make_response(render_template("reset.html"))
    resp.headers["Cache-Control"] = "no-store"
    return resp


@auth_bp.route("/activate", methods=["GET"])
def activate_page():
    """Trang kích hoạt tài khoản — public (auth.activate_page trong allowlist
    đóng D-09; T5).

    Cùng flow an toàn với /reset: token trong fragment KHÔNG bao giờ tới
    server/log, trang xóa fragment bằng replaceState ngay khi load; `no-store`
    set TƯỜNG MINH trong route — after_request (__init__.py) chỉ phủ
    /login + /api/auth/*, giống /reset."""
    resp = make_response(render_template("activate.html"))
    resp.headers["Cache-Control"] = "no-store"
    return resp


@auth_bp.route("/api/auth/login", methods=["POST"])
@limiter.limit("20 per 5 minutes", key_func=lambda: request.remote_addr or "unknown",
               exempt_when=_rate_limit_exempt)
@limiter.limit("5 per 5 minutes", key_func=lambda: _login_key_ip_username(),
               exempt_when=_rate_limit_exempt)
def login():
    ip = request.remote_addr
    ua = request.headers.get("User-Agent")

    # D-36: chỉ nhận JSON + Origin/Referer trong allowlist (sai → 403)
    if not request.is_json:
        return jsonify({"error": "Login chỉ nhận Content-Type: application/json",
                        "code": "invalid_content_type"}), 403
    if not _origin_allowed():
        return jsonify({"error": "Origin/Referer không được phép",
                        "code": "origin_not_allowed"}), 403

    body = request.get_json(silent=True) or {}
    username = str(body.get("username", "")).strip().lower()  # chuẩn hóa D-37
    password = str(body.get("password", ""))
    if not username or not password:
        return jsonify({"error": "Thiếu username/password",
                        "code": "invalid_credentials"}), 401

    row = db.session.execute(
        select(User).where(User.username == username)
    ).scalar_one_or_none()

    generic = (jsonify({"error": "Thông tin đăng nhập không đúng hoặc tài khoản đang bị khóa",
                        "code": "invalid_credentials"}), 401)

    if row is None:
        audit.write_audit(None, "auth.login.failure", result="failure",
                          detail={"reason": "unknown_user", "username_sha": None},
                          actor_type="anonymous", ip_address=ip, user_agent=ua)
        return generic

    # Tài khoản disabled (admin khóa vĩnh viễn) — không cho đăng nhập
    if row.status == "disabled":
        audit.write_audit(row, "auth.login.failure", result="failure",
                          detail={"reason": "disabled"},
                          ip_address=ip, user_agent=ua)
        return generic

    # T5 — chưa kích hoạt (invitation chưa consume): chặn tường minh. Response
    # giống hệt thông tin sai (không lộ trạng thái tài khoản), audit reason
    # riêng để truy vết. rbac middleware cũng tự chặn (user.status != active).
    if row.status == "pending_activation":
        audit.write_audit(row, "auth.login.failure", result="failure",
                          detail={"reason": "pending_activation"},
                          ip_address=ip, user_agent=ua)
        return generic

    # Tài khoản bị khóa? (locked_until trong DB — Risk table §12)
    if row.locked_until is not None and row.locked_until > _now():
        audit.write_audit(row, "auth.login.failure", result="failure",
                          detail={"reason": "locked"},
                          ip_address=ip, user_agent=ua)
        return generic

    if not security.verify_password(row.password_hash, password):
        row.failed_login_attempts = (row.failed_login_attempts or 0) + 1
        for threshold, minutes in LOCKOUT_LADDER:  # tăng tiến 1→5→15 (§6)
            if row.failed_login_attempts >= threshold:
                row.locked_until = _now() + timedelta(minutes=minutes)
                break
        row.status = "locked" if row.locked_until is not None else row.status
        if row.locked_until is not None:
            _revoke_all_sessions(row.id, reason="account_locked")
        audit.write_audit(row, "auth.login.failure", result="failure",
                          detail={"reason": "wrong_password",
                                  "attempts": row.failed_login_attempts},
                          ip_address=ip, user_agent=ua)
        db.session.commit()
        return generic

    # Đăng nhập thành công — reset đếm, tạo session, audit, cookie
    row.failed_login_attempts = 0
    row.locked_until = None
    if row.status == "locked":
        row.status = "active"
    row.last_login_at = _now()
    row.last_login_ip = ip
    sess, token = _create_web_session(row)
    db.session.commit()

    audit.write_audit(row, "auth.login.success", result="success",
                      object_type="auth_session", object_id=str(sess.id),
                      ip_address=ip, user_agent=ua)

    identity = rbac.Identity(user=row, auth_session=sess,
                             permissions=rbac._load_permissions(row.id))
    resp, _ = _auth_response(identity)
    return _set_session_cookie(resp, token)


def _login_key_ip_username() -> str:
    body = request.get_json(silent=True) or {}
    username = str(body.get("username", "")).strip().lower()
    return f"{request.remote_addr or 'unknown'}:{username}"


@auth_bp.route("/api/auth/logout", methods=["POST"])
@rbac.require_login
@_require_csrf
def logout():
    identity = g.identity
    sess = identity.auth_session
    sess.revoked_at = _now()
    sess.revoked_reason = "logout"
    db.session.commit()
    audit.write_audit(identity.user, "auth.logout", result="success",
                      object_type="auth_session", object_id=str(sess.id),
                      ip_address=request.remote_addr,
                      user_agent=request.headers.get("User-Agent"))
    resp = jsonify({"success": True})
    resp.set_cookie(COOKIE_NAME, "", max_age=0, httponly=True,
                    samesite="Lax", secure=request.is_secure)
    return resp


@auth_bp.route("/api/auth/me", methods=["GET"])
@rbac.require_login
def me():
    return _auth_response(g.identity)


@auth_bp.route("/api/auth/change-password", methods=["POST"])
@rbac.require_login
@_require_csrf
def change_password():
    identity = g.identity
    user = identity.user
    body = request.get_json(silent=True) or {}
    current_password = str(body.get("current_password", ""))
    new_password = str(body.get("new_password", ""))
    if not current_password or not new_password:
        return jsonify({"error": "Thiếu current_password/new_password",
                        "code": "invalid_input"}), 400
    if not security.verify_password(user.password_hash, current_password):
        audit.write_audit(user, "auth.password.change", result="failure",
                          detail={"reason": "wrong_current_password"},
                          ip_address=request.remote_addr,
                          user_agent=request.headers.get("User-Agent"))
        return jsonify({"error": "Mật khẩu hiện tại không đúng",
                        "code": "wrong_current_password"}), 401

    # T4 — password policy (backend là nơi phán cuối; frontend chỉ hint).
    # Chỉ chạy SAU khi current_password đúng; chỉ audit `code`, không bao giờ
    # ghi nội dung mật khẩu vào audit/log (§9, D-15).
    policy_error = security.validate_password_policy(
        new_password, username=user.username, email=user.email,
        display_name=user.display_name,
    )
    if policy_error is not None:
        code, message = policy_error
        audit.write_audit(user, "auth.password.change", result="failure",
                          detail={"reason": code},
                          ip_address=request.remote_addr,
                          user_agent=request.headers.get("User-Agent"))
        return jsonify({"error": message, "code": code}), 400

    user.password_hash = security.hash_password(new_password)
    user.must_change_password = False
    # Revoke mọi session KHÁC (§6 — giữ session hiện tại)
    now = _now()
    others = db.session.execute(
        select(AuthSession).where(
            AuthSession.user_id == user.id,
            AuthSession.id != identity.auth_session.id,
            AuthSession.revoked_at.is_(None),
        )
    ).scalars().all()
    for s in others:
        s.revoked_at = now
        s.revoked_reason = "password_changed"
    db.session.commit()
    audit.write_audit(user, "auth.password.change", result="success",
                      object_type="user", object_id=str(user.id),
                      detail={"other_sessions_revoked": len(others)},
                      ip_address=request.remote_addr,
                      user_agent=request.headers.get("User-Agent"))
    return jsonify({"success": True,
                    "csrf_token": csrf_token_for(identity.auth_session.id)})


@auth_bp.route("/api/auth/my-sessions", methods=["GET"])
@rbac.require_login
def my_sessions():
    rows = db.session.execute(
        select(AuthSession)
        .where(AuthSession.user_id == g.identity.user.id)
        .order_by(AuthSession.created_at.desc())
    ).scalars().all()
    return jsonify({"sessions": [{
        "id": str(s.id),
        "kind": s.kind,
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "last_seen_at": s.last_seen_at.isoformat() if s.last_seen_at else None,
        "expires_at": s.expires_at.isoformat() if s.expires_at else None,
        "absolute_expires_at": (s.absolute_expires_at.isoformat()
                                if s.absolute_expires_at else None),
        "ip_address": str(s.ip_address) if s.ip_address else None,
        "user_agent": s.user_agent,
        "revoked": s.revoked_at is not None,
        "current": s.id == g.identity.auth_session.id,
    } for s in rows]})


@auth_bp.route("/api/auth/my-sessions/<uuid:session_id>", methods=["DELETE"])
@rbac.require_login
@_require_csrf
def delete_my_session(session_id):
    user = g.identity.user
    sess = db.session.execute(
        select(AuthSession).where(
            AuthSession.id == session_id, AuthSession.user_id == user.id)
    ).scalar_one_or_none()
    if sess is None:  # chống IDOR: chỉ phiên của chính mình
        return jsonify({"error": "Không tìm thấy phiên",
                        "code": "session_not_found"}), 404
    if sess.revoked_at is None:
        sess.revoked_at = _now()
        sess.revoked_reason = "user_revoked"
        db.session.commit()
    audit.write_audit(user, "auth.session.revoked", result="success",
                      object_type="auth_session", object_id=str(sess.id),
                      detail={"self_service": True},
                      ip_address=request.remote_addr,
                      user_agent=request.headers.get("User-Agent"))
    resp = jsonify({"success": True})
    if sess.id == g.identity.auth_session.id:  # tự revoke phiên hiện tại
        resp.set_cookie(COOKIE_NAME, "", max_age=0, httponly=True,
                        samesite="Lax", secure=request.is_secure)
    return resp


# ---------------------------------------------------------------------------
# B10 — reset password bằng token một-lần (Architecture §6.1)
# ---------------------------------------------------------------------------
@auth_bp.route("/api/auth/reset-password", methods=["POST"])
@limiter.limit("10 per hour", key_func=lambda: request.remote_addr or "unknown",
               exempt_when=_rate_limit_exempt)
def reset_password():
    """POST token + mật khẩu mới (JSON body — không bao giờ query string).

    - Token: tra sha256, còn hạn, chưa dùng; khóa dòng `FOR UPDATE` để hai
      request đồng thời không thể dùng cùng token hai lần.
    - Policy mật khẩu (T4) chỉ chạy SAU khi token hợp lệ trong lock; password
      yếu → rollback — token KHÔNG bị tiêu hao, còn dùng lại được.
    - Thành công: Argon2id mới → token.used_at → revoke MỌI session của user
      → audit `auth.reset.complete` (không chứa token) → 200.
    - Public endpoint nhưng vẫn kiểm Origin/Referer bằng allowlist (B8/D-36,
      áp dụng cho mọi mutating public request).
    """
    ip = request.remote_addr
    ua = request.headers.get("User-Agent")

    if not request.is_json:
        return jsonify({"error": "Chỉ nhận Content-Type: application/json",
                        "code": "invalid_content_type"}), 400
    if not _origin_allowed():
        return jsonify({"error": "Origin/Referer không được phép",
                        "code": "origin_not_allowed"}), 403

    body = request.get_json(silent=True) or {}
    token = str(body.get("token", ""))
    new_password = str(body.get("new_password", ""))
    if not token or not new_password:
        return jsonify({"error": "Thiếu token/new_password",
                        "code": "invalid_input"}), 400

    now = _now()
    row = db.session.execute(
        select(PasswordResetToken)
        .where(
            PasswordResetToken.token_hash == security.hash_token(token),
            PasswordResetToken.used_at.is_(None),
            PasswordResetToken.expires_at > now,
        )
        .with_for_update()
    ).scalar_one_or_none()

    if row is None:
        db.session.rollback()
        audit.write_audit(None, "auth.reset.complete",
                          object_type="password_reset_token", result="failure",
                          detail={"reason": "invalid_or_expired_token"},
                          actor_type="anonymous", ip_address=ip, user_agent=ua)
        return jsonify({"error": "Token không hợp lệ hoặc đã hết hạn",
                        "code": "invalid_or_expired_token"}), 400

    user = db.session.get(User, row.user_id)
    if user is None:  # FK RESTRICT — phòng thủ, không xảy ra bình thường
        db.session.rollback()
        return jsonify({"error": "Token không hợp lệ hoặc đã hết hạn",
                        "code": "invalid_or_expired_token"}), 400

    # T4 — password policy: chỉ kiểm SAU khi token đã xác thực + khóa FOR
    # UPDATE đúng transaction. Password không đạt → ROLLBACK để token CHƯA bị
    # tiêu hao (còn dùng lại được với mật khẩu hợp lệ — test hồi quy T4).
    # Audit chỉ ghi `code`, không chứa nội dung mật khẩu (§9, D-15).
    policy_error = security.validate_password_policy(
        new_password, username=user.username, email=user.email,
        display_name=user.display_name,
    )
    if policy_error is not None:
        code, message = policy_error
        token_row_id = str(row.id)  # chụp id trước khi rollback (expire)
        db.session.rollback()
        audit.write_audit(user, "auth.reset.complete", result="failure",
                          object_type="password_reset_token",
                          object_id=token_row_id, detail={"reason": code},
                          ip_address=ip, user_agent=ua)
        return jsonify({"error": message, "code": code}), 400

    row.used_at = now
    user.password_hash = security.hash_password(new_password)
    user.must_change_password = False

    sessions = db.session.execute(
        select(AuthSession).where(
            AuthSession.user_id == user.id,
            AuthSession.revoked_at.is_(None),
        )
    ).scalars().all()
    for sess in sessions:
        sess.revoked_at = now
        sess.revoked_reason = "password_reset"
    db.session.commit()

    # Audit best-effort SAU commit — token/mật khẩu không vào detail (§9, D-15).
    audit.write_audit(user, "auth.reset.complete", object_type="user",
                      object_id=str(user.id),
                      detail={"sessions_revoked": len(sessions)},
                      ip_address=ip, user_agent=ua)
    return jsonify({"success": True})


# ---------------------------------------------------------------------------
# T5 — kích hoạt tài khoản bằng invitation token một-lần (Manual Delivery)
# ---------------------------------------------------------------------------
@auth_bp.route("/api/auth/activate", methods=["POST"])
@limiter.limit("10 per hour", key_func=lambda: request.remote_addr or "unknown",
               exempt_when=_rate_limit_exempt)
def activate():
    """POST token + mật khẩu lần đầu (JSON body — không query string) — T5.

    - Public endpoint: Origin/Referer allowlist (D-36) + rate limit 10/h/IP
      như reset-password; CSRF-exempt (CSRF_EXEMPT_ENDPOINTS) vì caller
      chưa có session — bù bằng JSON-only + token một-lần + fragment không
      tới server.
    - 200 {"success": true} khi kích hoạt thành công; 200
      {"success": true, "already_active": true} khi tài khoản đã active
      (token bị thu hồi 'already_active', không set used_at).
    - Password không đạt policy T4 → 400 code T4 — token KHÔNG bị tiêu
      hao, được thử lại bằng cùng liên kết (consume rollback).
    - Token invalid/expired/revoked/user disabled → 400 chung chung.
    """
    ip = request.remote_addr
    ua = request.headers.get("User-Agent")

    if not request.is_json:
        return jsonify({"error": "Chỉ nhận Content-Type: application/json",
                        "code": "invalid_content_type"}), 400
    if not _origin_allowed():
        return jsonify({"error": "Origin/Referer không được phép",
                        "code": "origin_not_allowed"}), 403

    body = request.get_json(silent=True) or {}
    token = str(body.get("token", ""))
    new_password = str(body.get("new_password", ""))
    if not token or not new_password:
        return jsonify({"error": "Thiếu token/new_password",
                        "code": "invalid_input"}), 400

    result = invitations.consume_activation(token, new_password,
                                            ip_address=ip, user_agent=ua)
    if result.status == "ok":
        return jsonify({"success": True})
    if result.status == "already_active":
        return jsonify({"success": True, "already_active": True})
    if result.status == "policy_failed":
        return jsonify({"error": result.message, "code": result.code}), 400
    return jsonify({"error": result.message,
                    "code": "invalid_or_expired_token"}), 400


# ---------------------------------------------------------------------------
# Internal helper — revoke hàng loạt session của user (lockout, GĐ3 dùng lại)
# ---------------------------------------------------------------------------
def _revoke_all_sessions(user_id, reason: str) -> int:
    rows = db.session.execute(
        select(AuthSession).where(AuthSession.user_id == user_id,
                                  AuthSession.revoked_at.is_(None))
    ).scalars().all()
    now = _now()
    for s in rows:
        s.revoked_at = now
        s.revoked_reason = reason
    return len(rows)
