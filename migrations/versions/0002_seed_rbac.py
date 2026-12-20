# -*- coding: utf-8 -*-
"""0002 seed rbac

Revision ID: 0002_seed_rbac
Revises: 0001_platform_schema
Create Date: 2026-11-17

Seed idempotent qua platform_core.rbac_seed (Architecture v2.0 §5.5, D-30):
- upgrade: seed() — ON CONFLICT DO NOTHING mọi cấp (5 role, 14 permission, ma trận).
  Dữ liệu seed là hằng số cố định catalog GĐ2, không phụ thuộc seed tương lai.
- downgrade: unseed() — guard user_roles còn dòng → fail loud với hướng dẫn
  (không tự xóa user); delete đúng dòng theo catalog.
"""
from alembic import op
from sqlalchemy import text


# revision identifiers, used by Alembic.
revision = '0002_seed_rbac'
down_revision = '0001_platform_schema'
branch_labels = None
depends_on = None


def upgrade():
    # Import trong hàm: revision file import được độc lập; platform_core đã sẵn
    # trong tiến trình migration (env.py import trước).
    from platform_core import rbac_seed

    conn = op.get_bind()
    current_user = conn.execute(text("SELECT current_user")).scalar()
    summary = rbac_seed.seed(conn)
    # Bằng chứng T-5-5: tiến trình migration chạy dưới credential hospital_migrate.
    print(
        f"[0002_seed_rbac] current_user={current_user} "
        f"(seed roles={summary['roles']}, permissions={summary['permissions']}, "
        f"role_permissions={summary['role_permissions']})"
    )


def downgrade():
    from platform_core import rbac_seed

    rbac_seed.unseed(op.get_bind())
