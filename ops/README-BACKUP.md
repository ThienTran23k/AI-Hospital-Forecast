# Runbook Backup / Restore — AI Hospital Forecasting (B13)

Quy trình vận hành PostgreSQL cho nền tảng xác thực (Giai đoạn 2).
Dựa trên D-19 (backup ngoài repo, xác minh trước migration) và D-20 (restore
đích tường minh + guard DB chính).

## 1. Nơi lưu dump

- Thư mục chuẩn: `E:\Code\backups\Hospital_forecasting_db\` — **ngoài repo**
  (`.gitignore` chặn `*.dump`, `*.backup`).
- Dump dùng định dạng custom `-Fc` (nén, có thể restore chọn lọc).

## 2. Backup

```cmd
:: Git Bash hoặc cmd đều chạy được:
ops\backup-db.cmd                       :: hospital_forecast → out_dir mặc định
ops\backup-db.cmd hospital_forecast_test
ops\backup-db.cmd hospital_forecast E:\Code\backups\Khac
```

- Tên file tự sinh: `backup_<db>_<YYYYmmdd_HHMMSS>.dump`.
- Script tự xác minh ngay bằng `pg_restore -l` (exit ≠ 0 = backup hỏng, không
  được dùng dump đó).
- Credential: đọc từ `.env.migrate` (role `hospital_migrate` — owner của cả 2
  DB) **tại runtime**; mật khẩu chỉ nằm trong bộ nhớ tiến trình, không bao giờ
  vào lệnh/source/log (D-23).

**Thời điểm backup bắt buộc** (D-19): trước MỌI migration (`db upgrade`/`db
downgrade`), trước restore, và định kỳ theo nhu cầu vận hành.

## 3. Restore

```cmd
ops\restore-db.cmd --db <ten_db> <file.dump>
:: ví dụ:
ops\restore-db.cmd --db hospital_forecast_test E:\Code\backups\Hospital_forecasting_db\backup_hospital_forecast_test_20260101_120000.dump
```

- `--db` là **bắt buộc** — không có đích ngầm định (D-20).
- **Guard DB chính:** nếu `--db hospital_forecast`, script yêu cầu gõ chính xác
  tên DB để xác nhận trước khi ghi đè.
- Script xác minh dump bằng `pg_restore -l` **trước** khi đụng đích; restore
  dùng `--clean --if-exists` (bảng đích bị drop rồi tạo lại từ dump).
- Sau restore, kiểm tra: `psql -d <ten_db> -c "\dt"` — phải thấy đúng 8 bảng
  platform + `alembic_version`.

## 4. Kiểm migration hai chiều trên DB tạm (T-DB-4 — không downgrade DB thật)

DB đang có Admin **cấm downgrade** (guard 0002 + FK RESTRICT đúng thiết kế).
Muốn kiểm `upgrade → downgrade → upgrade`:

1. `psql -U postgres` (interactive): `CREATE DATABASE hospital_forecast_migcheck OWNER hospital_migrate;`
2. Restore dump sạch: `ops\restore-db.cmd --db hospital_forecast_migcheck <dump_sach.dump>`
3. Soạn `.env.migrate.tmp` (pattern `.env.migrate*` đã trong `.gitignore`) với
   `DATABASE_URL_MIGRATE` trỏ `hospital_forecast_migcheck` — dùng editor, không
   ghi mật khẩu vào lệnh.
4. `python -m flask --app app.py --env-file .env.migrate.tmp db upgrade` →
   `db downgrade base` → `db upgrade` lại.
5. Dọn: `psql -U postgres` → `DROP DATABASE hospital_forecast_migcheck;` + xóa
   `.env.migrate.tmp`.

## 5. Quy ước an toàn

- Không bao giờ restore lên DB chính khi không có dump sạch xác minh trước.
- Dump chứa dữ liệu nhạy cảm (hash mật khẩu) — giữ trong máy local, không
  commit, không copy qua kênh không mã hóa.
- Trước khi restore lên DB chính: backup DB chính hiện tại TRƯỚC (để có điểm
  quay lại), gõ tên DB xác nhận, kiểm `\dt` sau restore.
