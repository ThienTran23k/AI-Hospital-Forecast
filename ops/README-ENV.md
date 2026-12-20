# ops/README-ENV.md — Quản lý file environment Giai đoạn 2

> File này **không chứa bất kỳ secret nào** (mật khẩu, SECRET_KEY, URI có credential).
> Ba file env thực tế nằm ở project root và nằm **ngoài Git** (đã bị `.gitignore` chặn).

## 1. Ba file environment

| File | Biến chứa | Kết nối tới | Được nạp bởi |
|---|---|---|---|
| `.env` | `DATABASE_URL`, `SECRET_KEY`, `FLASK_DEBUG`, `WEB_ALLOWED_ORIGINS` | role **`hospital_app`** → DB `hospital_forecast` | `create_platform()` trong tiến trình runtime (Flask app) |
| `.env.migrate` | `DATABASE_URL_MIGRATE` | role **`hospital_migrate`** → DB `hospital_forecast` | **CHỈ** tiến trình migration: `python -m flask --app app.py --env-file .env.migrate db …` |
| `.env.migrate.test` | `DATABASE_URL_MIGRATE` | role **`hospital_migrate`** → DB `hospital_forecast_test` | **CHỈ** tiến trình migration DB test: `--env-file .env.migrate.test` |

## 2. Runtime role vs migration role

| | `hospital_app` | `hospital_migrate` |
|---|---|---|
| Mục đích | Runtime DML của Flask app | DDL/migration (Alembic), **owner** của hai DB |
| Quyền | `CONNECT`; `USAGE` schema `public`; `SELECT, INSERT, UPDATE, DELETE` trên bảng; `USAGE, SELECT` trên sequence — tự áp cho bảng/sequence do `hospital_migrate` tạo sau này qua `ALTER DEFAULT PRIVILEGES` | Owner DB: CREATE/ALTER/DROP + DML |
| Bị cấm | CREATE/ALTER/DROP bảng — được PostgreSQL từ chối thực tế (đã kiểm B3) | n/a |
| Credential nằm ở | `.env` (biến `DATABASE_URL`) | `.env.migrate` / `.env.migrate.test` (biến `DATABASE_URL_MIGRATE`) |

## 3. Quy tắc sử dụng

- Runtime **không bao giờ** nạp `.env.migrate` / `.env.migrate.test`; credential migrate không vào tiến trình runtime (kể cả pytest sandbox). `DATABASE_URL_MIGRATE` chỉ được tham chiếu trong `migrations/env.py` (sẽ tạo ở B4; hiện B3: 0 file .py tham chiếu).
- Lệnh migration chuẩn (từ project root, shell Git Bash):
  - `python -m flask --app app.py --env-file .env.migrate db upgrade` → `hospital_forecast`
  - `python -m flask --app app.py --env-file .env.migrate.test db upgrade` → `hospital_forecast_test`
- Mật khẩu DB chứa ký tự đặc biệt phải **URL-encode** khi ghép URI (`urllib.parse.quote_plus`). Không ghi password vào command, source hay tài liệu.
- `FLASK_DEBUG` mặc định `0` — chỉ bật tường minh qua env khi dev (không bật cho phiên bản sử dụng thật).
- `WEB_ALLOWED_ORIGINS`: chính sách (giá trị default + hành vi khi request login thiếu cả `Origin`/`Referer`) **chờ chủ dự án chốt trước B8** (Plan v2.0 mục 8 #9). Hiện `.env` chỉ chứa dòng comment hướng dẫn, chưa đặt giá trị — không tự suy diễn.

## 4. Secret & Git

- `.env`, `.env.migrate`, `.env.migrate.test` bị `.gitignore` chặn (pattern `.env`, `.env.migrate*`) — **tuyệt đối không commit**, không copy nội dung vào commit message, issue hay báo cáo.
- Kiểm tra: `git check-ignore .env .env.migrate .env.migrate.test` — cả ba phải được ignore.
- Không hardcode password vào source; không dùng `CREATE ROLE … PASSWORD '…'` inline; mật khẩu role đặt bằng đường dẫn tương tác (psql `\password` hoặc ALTER ROLE parameterized trong script một-lần).

## 5. Backup/restore theo Plan

- Dump ghi **ngoài repo**: `E:\Code\backups\Hospital_forecasting_db\` (POSIX trong Git Bash: `/e/Code/backups/Hospital_forecasting_db/`); pattern `*.dump`, `*.backup`, `ops/*.dump`, `ops/*.backup` đã bị `.gitignore` chặn.
- Trước **mỗi** migration:
  1. `backupFile="E:/Code/backups/Hospital_forecasting_db/pre_<ten_rev>_<timestamp>.dump"`
  2. `"C:/Program Files/PostgreSQL/18/bin/pg_dump" -U postgres -h localhost -Fc -f "$backupFile" <ten_db>`
  3. Xác minh: `test -s "$backupFile"` (tồn tại, size > 0) **và** `pg_restore -l "$backupFile"` exit 0
  4. Chỉ khi cả điều kiện đạt mới chạy migration.
- Restore: dùng `ops/restore-db.cmd` (tạo ở B13) với tham số DB đích tường minh `--db <ten_db>`; đích là DB chính bắt buộc gõ tên DB để xác nhận.

## 6. Kiểm tra nhanh định kỳ

- `git status --short` không được thấy `.env*` hay dump.
- `grep -r "DATABASE_URL_MIGRATE" --include="*.py" .` → hiện tại (B3): **0 file**; từ B4 chỉ được phép có `migrations/env.py`.
