# -*- coding: utf-8 -*-
"""platform_core — nền tảng xác thực/RBAC cho AI Hospital Forecasting System.

B4: chỉ wiring DB (Flask-SQLAlchemy + Flask-Migrate) theo Architecture v2.0 §4.1.
Auth blueprint, identity middleware, RBAC, CLI sẽ được bổ sung ở B5/B7/B8/B10/B12.
"""
import os
from urllib.parse import urlsplit

from dotenv import load_dotenv
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()
migrate = Migrate()

# Project root (thư mục chứa app.py) — tính từ vị trí source, KHÔNG phụ thuộc cwd.
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def create_platform(app):
    """Wiring nền tảng vào Flask app — thứ tự Architecture v2.0 §4.1, không đảo."""
    # 1) Nạp .env từ BASE_DIR — đường dẫn tường minh, KHÔNG find_dotenv.
    #    override=False (mặc định dotenv): biến đã có trong tiến trình giữ nguyên.
    load_dotenv(os.path.join(BASE_DIR, ".env"))

    # 2) DATABASE_URL — bắt buộc; runtime dùng hospital_app, fail-loud khi thiếu.
    db_url = os.environ.get("DATABASE_URL", "")
    if not db_url:
        raise RuntimeError("Thiếu DATABASE_URL trong .env — runtime dùng hospital_app")
    app.config["SQLALCHEMY_DATABASE_URI"] = db_url

    # 3) Engine options — pool_pre_ping/pool_recycle chỉ kiểm tra/phục hồi connection
    #    pool; KHÔNG tự chuyển lỗi DB thành HTTP 503 (do identity middleware — B7).
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {"pool_pre_ping": True, "pool_recycle": 1800}

    # 4) DEBUG theo FLASK_DEBUG — mặc định OFF, đặt trước khi extension init (T-7-8).
    app.config["DEBUG"] = os.environ.get("FLASK_DEBUG") == "1"

    # 5) SECRET_KEY — bắt buộc từ env; không secret mặc định, không tự sinh.
    secret_key = os.environ.get("SECRET_KEY", "")
    if not secret_key:
        raise RuntimeError("Thiếu SECRET_KEY trong .env — không có secret mặc định, không tự sinh")
    app.config["SECRET_KEY"] = secret_key

    # 5b) WEB_ALLOWED_ORIGINS — allowlist login protection (§5.2, D-36, chính
    #     sách chủ dự án duyệt 18/11/2026): bắt buộc khai báo trong .env; thiếu
    #     /rỗng → list rỗng → mọi mutating public request 403 (fail-closed).
    origins = [o.strip() for o in os.environ.get("WEB_ALLOWED_ORIGINS", "").split(",")
               if o.strip()]
    app.config["WEB_ALLOWED_ORIGINS"] = origins

    # 5c) APP_BASE_URL — T5: base URL TƯỜNG MINH cho activation link
    #     (invitations.build_activation_url). Fail-loud: sai format hoặc
    #     origin không thuộc WEB_ALLOWED_ORIGINS → RuntimeError lúc startup.
    #     KHÔNG fallback WEB_ALLOWED_ORIGINS[0], KHÔNG dùng request.host.
    app_base_url = os.environ.get("APP_BASE_URL", "").strip().rstrip("/") or None
    if app_base_url is not None:
        parts = urlsplit(app_base_url)
        try:
            parts.port  # chỉ để validate — ValueError nếu port sai định dạng
            port_ok = True
        except ValueError:
            port_ok = False
        origin = None
        if (parts.scheme in ("http", "https") and parts.netloc and port_ok
                and not parts.username and not parts.password
                and not parts.query and not parts.fragment
                and parts.path in ("", "/")):
            origin = f"{parts.scheme}://{parts.netloc}"
        if origin is None or origin not in origins:
            raise RuntimeError(
                "APP_BASE_URL sai cấu hình: phải là origin "
                "(scheme://host[:port] — không có path/query/fragment/userinfo) "
                "và origin phải nằm trong WEB_ALLOWED_ORIGINS. "
                "Fail-loud — không fallback (T5, chính sách chủ dự án).")
    app.config["APP_BASE_URL"] = app_base_url

    # 6) Flask-SQLAlchemy init.
    db.init_app(app)

    # 7) Flask-Migrate init — phải đăng ký với app TRƯỚC mọi lệnh `db …`.
    migrate.init_app(app, db)

    # 8) limiter + identity middleware + auth_bp + after_request headers —
    #    đăng ký ĐÚNG MỘT LẦN, nơi duy nhất (D-29, §4.1 bước 8).
    from flask import request

    from platform_core import auth_routes, rbac

    auth_routes.limiter.init_app(app)
    rbac.register_identity_middleware(app)
    # B11 — CSRF guard PHẢI sau resolve_identity (cần g.identity/kind session).
    # Thứ tự before_request: resolve_identity → csrf_guard → view.
    auth_routes.register_csrf_guard(app)
    app.register_blueprint(auth_routes.auth_bp)  # /login + /api/auth/* (B8)

    # GĐ3 C5 — hai blueprint quản trị (D-50): admin_api_bp (prefix /api/admin)
    # + admin_page_bp (GET /admin, không prefix). Đăng ký ĐÚNG MỘT LẦN, nơi
    # duy nhất (D-29), TRƯỚC vòng mở rộng registry để endpoint admin_api.*/
    # admin_page.* được invariant nhìn thấy (Architecture §4 bước 8).
    from platform_core import admin_routes

    app.register_blueprint(admin_routes.admin_api_bp)
    app.register_blueprint(admin_routes.admin_page_bp)

    # B11 — registry invariant dùng endpoint ĐẦY ĐỦ. View trong blueprint có
    # endpoint "auth.<tên view>"; decorator @require_login chỉ biết tên hàm nên
    # bổ sung tên đầy đủ sau khi blueprint đã đăng ký (không đổi hành vi auth).
    for rule in app.url_map.iter_rules():
        short_name = rule.endpoint.rsplit(".", 1)[-1]
        if short_name in rbac.PROTECTED_ENDPOINTS:
            rbac.PROTECTED_ENDPOINTS.add(rule.endpoint)

    @app.after_request
    def _platform_security_headers(response):
        # §6: Referrer-Policy toàn app; no-store cho trang/route auth
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.path == "/login" or request.path.startswith("/api/auth/"):
            response.headers["Cache-Control"] = "no-store"
        elif response.mimetype == "text/html" and "Cache-Control" not in response.headers:
            # P2-8: trang HTML không có Cache-Control -> browser cache heuristic
            # và có thể ghép HTML cũ + JS mới khi asset version bump (lỗi
            # "Cannot set properties of null" khi đổi thẻ Analytics 22/11).
            # no-cache = browser luôn revalidate trang HTML; asset đã version
            # (?v=) vẫn giữ nguyên cơ chế cache dài hạn của nó.
            response.headers["Cache-Control"] = "no-cache"
        return response

    # 9) CLI platform (B5: seed-rbac; B8: init-admin) — đăng ký một nơi duy
    #    nhất (D-29); B10/B12 bổ sung issue-reset-token/recover-admin vào cli.py.
    from platform_core import cli
    cli.register_commands(app)

    return db
