# -*- coding: utf-8 -*-
"""Server thật cho T-LA-3-API (pattern B10 — dùng bởi test_last_admin_concurrency_api).

Boot app trên LA3_PORT (mặc định 5002), DATABASE_URL → hospital_forecast_test
khi chạy ngoài pytest, hoặc giữ DATABASE_URL của tiến trình pytest (đã là DB
test). SECRET_KEY giữ từ .env — khớp với csrf_token_for() của tiến trình
pytest (conftest load cùng .env) nên tiến trình test tính được CSRF cho
session tạo qua ORM.
"""
import os
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")

BASE_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(BASE_DIR))
from dotenv import load_dotenv

load_dotenv(BASE_DIR / ".env")

from sqlalchemy.engine import make_url

_url = make_url(os.environ["DATABASE_URL"])
assert _url.database in ("hospital_forecast", "hospital_forecast_test"), \
    _url.database  # pytest env đã trỏ sẵn DB test — giữ nguyên
os.environ["DATABASE_URL"] = _url.set(
    database="hospital_forecast_test").render_as_string(hide_password=False)
os.environ.pop("FLASK_DEBUG", None)
os.environ.pop("DATABASE_URL_MIGRATE", None)
os.environ.setdefault("WEB_ALLOWED_ORIGINS", "http://localhost:5000")

from app import app  # noqa: E402

app.run(port=int(os.environ.get("LA3_PORT", "5002")), debug=False, threaded=True)
