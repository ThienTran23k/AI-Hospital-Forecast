# -*- coding: utf-8 -*-
"""conftest — Quy tắc 4 (Plan mục 2): mọi integration test ghi DB chạy trên
`hospital_forecast_test`. Clear-then-set env TRƯỚC khi import app vì
`load_dotenv` (override=False) không ghi đè biến đã có trong tiến trình.

- Xóa DATABASE_URL / DATABASE_URL_MIGRATE / FLASK_DEBUG khỏi tiến trình
  (T-DB-3: runtime không bao giờ chứa credential migrate).
- Nạp lại từ `.env` rồi ĐỔI tên DB → `hospital_forecast_test` (cùng user
  hospital_app, cùng password, chỉ khác database) — không hardcode credential.
- SECRET_KEY lấy từ `.env` — create_platform fail-loud nếu thiếu (T-7-11 kiểm
  đường fail-loud bằng cách cô lập load_dotenv, xem test_rbac.py).
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]

for _var in ("DATABASE_URL", "DATABASE_URL_MIGRATE", "FLASK_DEBUG"):
    os.environ.pop(_var, None)

from dotenv import load_dotenv  # noqa: E402

load_dotenv(BASE_DIR / ".env")

from sqlalchemy.engine import make_url  # noqa: E402

_url = make_url(os.environ["DATABASE_URL"])
if _url.database != "hospital_forecast":
    raise RuntimeError(
        f".env DATABASE_URL phải trỏ hospital_forecast (DB chính) — nhận '{_url.database}'"
    )
os.environ["DATABASE_URL"] = _url.set(database="hospital_forecast_test").render_as_string(
    hide_password=False
)
