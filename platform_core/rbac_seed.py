# -*- coding: utf-8 -*-
"""platform_core.rbac_seed — B5: catalog RBAC cố định của Giai đoạn 2 + seed idempotent.

Nguồn sự thật: Architecture v2.0 §7.1 (ma trận quyền), §7.2 (SoD), §5.5 (0002 seed
idempotent, downgrade delete đúng dòng theo catalog). Mọi giá trị role dùng **tên
canonical đầy đủ** (D-37) — nhãn tắt trong tài liệu không phải giá trị DB.

Hằng số cố định của GĐ2 (D-30): thêm/bớt permission tương lai phải cập nhật catalog
này + migrate mới; validate_seed() coi mọi lệch khỏi catalog là FAIL (không tự sửa).
"""
from sqlalchemy import text

# ---------------------------------------------------------------------------
# Catalog — hằng số cố định GĐ2 (Architecture §7.1/§7.2, D-30, D-37)
# ---------------------------------------------------------------------------

# 14 permission — (code, description). Thứ tự khớp bảng §7.1.
PERMISSION_CATALOG = (
    ("forecast.view", "Xem dự báo"),
    ("forecast.run.create", "Tạo Forecast Run"),
    ("analytics.view", "Xem Analytics/DSS"),
    ("report.export", "Xuất báo cáo CSV"),
    ("data.validate", "Kiểm tra dữ liệu actual"),
    ("data.upload", "Nạp dữ liệu actual"),
    ("model.retrain", "Huấn luyện lại mô hình"),
    ("model.activate", "Kích hoạt bundle mô hình"),
    ("model.rollback", "Rollback mô hình"),
    ("model.delete", "Xóa bundle mô hình"),
    ("user.manage", "Quản trị người dùng (chỉ Admin)"),
    ("audit.view", "Xem audit log (chỉ Admin)"),
    ("importlog.view", "Xem Import Log"),
    ("config.manage", "Quản lý cấu hình hệ thống"),
)

# 5 role hệ thống — tên canonical là giá trị DB (D-37)
ROLE_CATALOG = (
    ("system_admin", "Quản trị hệ thống — toàn quyền, miễn trừ SoD", True),
    ("data_operator", "Vận hành dữ liệu — nạp/kiểm tra dữ liệu, retrain", True),
    ("model_approver", "Duyệt mô hình — activate/rollback/delete", True),
    ("analyst_manager", "Quản lý phân tích — báo cáo, Forecast Run", True),
    ("viewer", "Chỉ xem — forecast và analytics", True),
)

# Ma trận quyền §7.1: role canonical → tập permission code.
# system_admin = đủ 14; viewer = 2; analyst_manager = 4; data_operator = 8;
# model_approver = 9. (Viewer ✖ report.export/forecast.run.create — D-04;
# audit.view chỉ Admin — D-05.)
ROLE_MATRIX = {
    "system_admin": frozenset(code for code, _ in PERMISSION_CATALOG),
    "data_operator": frozenset({
        "forecast.view",
        "forecast.run.create",
        "analytics.view",
        "report.export",
        "data.validate",
        "data.upload",
        "model.retrain",
        "importlog.view",
    }),
    "model_approver": frozenset({
        "forecast.view",
        "forecast.run.create",
        "analytics.view",
        "report.export",
        "data.validate",
        "model.activate",
        "model.rollback",
        "model.delete",
        "importlog.view",
    }),
    "analyst_manager": frozenset({
        "forecast.view",
        "forecast.run.create",
        "analytics.view",
        "report.export",
    }),
    "viewer": frozenset({
        "forecast.view",
        "analytics.view",
    }),
}

# SoD §7.2 (D-10): dữ liệu, không code cứng. Cấm ghép data_operator ×
# model_approver trên một user trừ khi user đó có system_admin.
SOD_RULES = (
    {
        "roles": ("data_operator", "model_approver"),
        "exception_role": "system_admin",
        "description": "data_operator × model_approver chỉ ghép được khi có system_admin",
    },
)


class SeedValidationError(RuntimeError):
    """DB lệch khỏi catalog/ma trận/SoD — fail loud, không tự sửa (§5.5)."""


# ---------------------------------------------------------------------------
# Seed / validate / unseed — làm việc trên sqlalchemy Connection đã mở
# (migration 0002 dùng op.get_bind() — hospital_migrate; CLI seed-rbac dùng
# db.engine.connect() — hospital_app). Caller quản lý commit/rollback.
# ---------------------------------------------------------------------------

def seed(conn):
    """Seed idempotent: ON CONFLICT DO NOTHING mọi cấp (§5.5). Trả về summary."""
    for name, description, is_system in ROLE_CATALOG:
        conn.execute(
            text(
                "INSERT INTO roles (name, description, is_system) "
                "VALUES (:name, :description, :is_system) "
                "ON CONFLICT (name) DO NOTHING"
            ),
            {"name": name, "description": description, "is_system": is_system},
        )

    for code, description in PERMISSION_CATALOG:
        conn.execute(
            text(
                "INSERT INTO permissions (code, description) "
                "VALUES (:code, :description) "
                "ON CONFLICT (code) DO NOTHING"
            ),
            {"code": code, "description": description},
        )

    role_ids = {
        row.name: row.id
        for row in conn.execute(text("SELECT id, name FROM roles"))
    }
    perm_ids = {
        row.code: row.id
        for row in conn.execute(text("SELECT id, code FROM permissions"))
    }

    granted = 0
    for role_name, perm_codes in ROLE_MATRIX.items():
        for code in sorted(perm_codes):
            conn.execute(
                text(
                    "INSERT INTO role_permissions (role_id, permission_id) "
                    "VALUES (:role_id, :permission_id) "
                    "ON CONFLICT DO NOTHING"
                ),
                {"role_id": role_ids[role_name], "permission_id": perm_ids[code]},
            )
            granted += 1

    return {
        "roles": len(ROLE_CATALOG),
        "permissions": len(PERMISSION_CATALOG),
        "role_permissions": granted,
        "current_user": conn.execute(text("SELECT current_user")).scalar(),
    }


def validate_seed(conn):
    """Kiểm DB khớp catalog/ma trận + quét SoD trên user_roles (§5.5, §7.2).

    Lệch → raise SeedValidationError liệt kêMismatch. Không tự sửa.
    """
    errors = []

    db_perm_codes = {row.code for row in conn.execute(text("SELECT code FROM permissions"))}
    catalog_perm_codes = {code for code, _ in PERMISSION_CATALOG}
    missing = catalog_perm_codes - db_perm_codes
    unknown = db_perm_codes - catalog_perm_codes
    if missing:
        errors.append(f"Thiếu permission trong DB: {sorted(missing)}")
    if unknown:
        errors.append(f"Code lạ trong permissions (không thuộc catalog GĐ2): {sorted(unknown)}")

    db_roles = {row.name: row for row in conn.execute(
        text("SELECT id, name, is_system FROM roles"))}
    catalog_role_names = {name for name, _, _ in ROLE_CATALOG}
    missing_roles = catalog_role_names - set(db_roles)
    unknown_roles = set(db_roles) - catalog_role_names
    if missing_roles:
        errors.append(f"Thiếu role trong DB: {sorted(missing_roles)}")
    if unknown_roles:
        errors.append(f"Role lạ trong roles (không thuộc catalog GĐ2): {sorted(unknown_roles)}")
    bad_system = [n for n, row in db_roles.items()
                  if n in catalog_role_names and not row.is_system]
    if bad_system:
        errors.append(f"Role hệ thống bị đánh dấu is_system=false: {sorted(bad_system)}")

    # Ma trận: từng role catalog phải có đúng tập permission theo ROLE_MATRIX;
    # không tồn tại role_permissions của role ngoài catalog (GĐ2 — D-30).
    rows = conn.execute(
        text(
            "SELECT r.name AS role_name, p.code AS perm_code "
            "FROM role_permissions rp "
            "JOIN roles r ON r.id = rp.role_id "
            "JOIN permissions p ON p.id = rp.permission_id"
        )
    )
    grants = {}
    for row in rows:
        grants.setdefault(row.role_name, set()).add(row.perm_code)

    outside = set(grants) - catalog_role_names
    if outside:
        errors.append(f"role_permissions tồn tại cho role ngoài catalog: {sorted(outside)}")

    for role_name in catalog_role_names:
        expected = set(ROLE_MATRIX.get(role_name, frozenset()))
        actual = grants.get(role_name, set())
        if actual != expected:
            errors.append(
                f"Ma trận lệch cho '{role_name}': thiếu={sorted(expected - actual)} "
                f"dư={sorted(actual - expected)}"
            )

    violations = assert_no_sod_violations(conn)
    for v in violations:
        errors.append(
            f"SoD vi phạm: user_id={v['user_id']} roles={sorted(v['roles'])} "
            f"rule={sorted(v['rule'])} (exception: {v['exception_role']})"
        )

    if errors:
        raise SeedValidationError(
            "validate_seed FAIL — DB lệch khỏi catalog GĐ2 (không tự sửa):\n- "
            + "\n- ".join(errors)
        )


def sod_violations(user_role_sets, sod_rules=SOD_RULES):
    """Hàm thuần — tìm vi phạm SoD trên tập (user_ref, set(role_names)).

    Dùng chung cho quét DB (assert_no_sod_violations) và unit test.
    """
    violations = []
    for user_ref, role_names in user_role_sets:
        for rule in sod_rules:
            pair = set(rule["roles"])
            exception = rule.get("exception_role")
            if pair <= role_names and not (exception and exception in role_names):
                violations.append({
                    "user": user_ref,
                    "roles": set(role_names),
                    "rule": pair,
                    "exception_role": exception,
                })
    return violations


def assert_no_sod_violations(conn):
    """Quét user_roles thật trong DB — trả về list vi phạm (rỗng = OK)."""
    rows = conn.execute(
        text(
            "SELECT ur.user_id, r.name AS role_name "
            "FROM user_roles ur JOIN roles r ON r.id = ur.role_id"
        )
    )
    by_user = {}
    for row in rows:
        by_user.setdefault(row.user_id, set()).add(row.role_name)
    return sod_violations(by_user.items())


def unseed(conn):
    """Downgrade 0002: delete đúng dòng theo catalog (§5.5).

    Guard: user_roles còn dòng (đã có user từ B8) → fail loud với hướng dẫn —
    KHÔNG tự xóa user. Caller (migration) quản lý transaction.
    """
    user_role_count = conn.execute(text("SELECT COUNT(*) FROM user_roles")).scalar()
    if user_role_count:
        raise RuntimeError(
            f"Downgrade 0002 bị chặn: user_roles còn {user_role_count} dòng (đã có user). "
            "Xóa user_roles/auth_sessions có audit trước, hoặc giữ DB và chỉ revert source. "
            "KHÔNG tự xóa user (Architecture §5.5)."
        )

    catalog_role_names = [name for name, _, _ in ROLE_CATALOG]
    catalog_perm_codes = [code for code, _ in PERMISSION_CATALOG]

    # 1) role_permissions thuộc role/permission catalog (mọi dòng liên kết catalog)
    conn.execute(
        text(
            "DELETE FROM role_permissions rp USING roles r, permissions p "
            "WHERE rp.role_id = r.id AND rp.permission_id = p.id "
            "AND r.name = ANY(:role_names)"
        ),
        {"role_names": catalog_role_names},
    )
    conn.execute(
        text(
            "DELETE FROM role_permissions rp USING permissions p "
            "WHERE rp.permission_id = p.id AND p.code = ANY(:perm_codes)"
        ),
        {"perm_codes": catalog_perm_codes},
    )
    # 2) roles catalog → 3) permissions catalog (FK RESTRICT chặn nếu còn rò rỉ)
    conn.execute(
        text("DELETE FROM roles WHERE name = ANY(:role_names)"),
        {"role_names": catalog_role_names},
    )
    conn.execute(
        text("DELETE FROM permissions WHERE code = ANY(:perm_codes)"),
        {"perm_codes": catalog_perm_codes},
    )
