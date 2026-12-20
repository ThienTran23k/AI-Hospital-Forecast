"""Alembic environment cho platform migrations — Architecture v2.0 §5.4.

Bất biến bắt buộc:
- Chỉ dùng ``DATABASE_URL_MIGRATE`` (credential ``hospital_migrate``); thiếu/rỗng →
  fail-loud (SystemExit); **CẤM** fallback sang ``DATABASE_URL`` (runtime dùng
  ``hospital_app``).
- **CẤM** dùng runtime engine (``current_app.extensions['migrate'].db.engine``).
  Online mode tự dựng engine RIÊNG từ ``DATABASE_URL_MIGRATE`` và dispose sau khi chạy.
- Offline mode: ``context.configure(url=url_migrate, literal_binds=True)`` — KHÔNG đi
  qua ``config.set_main_option()``/ConfigParser (tránh interpolation '%' của password
  URL-encoded).
- ``target_metadata = db.metadata`` (Flask-SQLAlchemy — không tạo Base riêng); import
  ``platform_core.models`` TRƯỚC khi lấy metadata để mọi ORM model đăng ký đủ.
"""
import os
from logging.config import fileConfig

import sqlalchemy

from alembic import context

# Import platform_core trước (db object sẵn sàng), rồi import models để MỌI ORM
# model đăng ký đầy đủ vào db.metadata.
from platform_core import db
import platform_core.models  # noqa: F401

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Migration credential — fail-loud, không fallback (§5.4)
url_migrate = os.environ.get("DATABASE_URL_MIGRATE", "")
if not url_migrate:
    raise SystemExit(
        "Thiếu DATABASE_URL_MIGRATE trong môi trường — migration bắt buộc dùng credential "
        "hospital_migrate (--env-file .env.migrate hoặc .env.migrate.test). "
        "KHÔNG fallback sang DATABASE_URL (runtime dùng hospital_app)."
    )

target_metadata = db.metadata


def run_migrations_offline() -> None:
    """Offline: sinh SQL từ URL — không connect, không qua ConfigParser."""
    context.configure(
        url=url_migrate,
        literal_binds=True,
        target_metadata=target_metadata,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Online: engine RIÊNG từ credential migrate; dispose đúng cách."""
    connectable = sqlalchemy.create_engine(url_migrate, pool_pre_ping=True)
    try:
        with connectable.connect() as connection:
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
            )
            with context.begin_transaction():
                context.run_migrations()
    finally:
        connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
