# AI Hospital Forecasting System

Hệ thống dự báo nhu cầu khám bệnh tại bệnh viện — mô hình **XGBoost Regressor** kết hợp
**Dashboard trực quan** trên nền tảng Flask, kèm nền tảng phân quyền & quản trị hoàn chỉnh.

> ⚠️ **Lưu ý quan trọng:** Đây là **mô hình dự báo**, kết quả chỉ mang tính hỗ trợ ra quyết
> định và **không đảm bảo chính xác tuyệt đối**. Sai số có thể phát sinh do biến động bất
> thường của lượt khám, sự kiện đặc biệt ngoài dữ liệu huấn luyện, hoặc thay đổi chính
> sách khám chữa bệnh. Kết quả dự báo nên được dùng làm công cụ lập kế hoạch/điều phối,
> không thay thế quyết định chuyên môn của nhân viên y tế.

---

## 1. Tính năng chính

### Dự báo & Dashboard
- Dự báo lượt khám **theo ngày** (horizon 30/60/90/180 ngày) và **trọn tháng lịch** — danh
  sách tháng tự cuộn 2 năm (năm hoạt động + năm kế tiếp)
- Biểu đồ Actual vs Forecast kèm dải biên dưới/trên; heatmap lịch tháng nhóm theo năm
- **KPI động**: tổng lượt, ngày đỉnh, MAE, WAPE; **Stress Gauge** theo ngưỡng P75/P90/P95
  thích ứng từ 90 ngày gần nhất
- **DSS (Decision Support System)**: cảnh báo đa tầng + gợi ý điều phối vận hành
- **Analytics**: tổng hợp theo nhóm chuyên khoa / ca khám / loại khám / phòng khám,
  bộ lọc khoảng ngày, xuất tổng hợp ra **Excel 6 sheet** (`/api/analytics/export.xlsx`)
- Xuất CSV biểu đồ, lưu & tải **Forecast Run** (kèm backtest online so với actual khi dữ liệu đến)

### Model Registry (vòng đời mô hình)
- Retrain tạo **Challenger** — không bao giờ đụng model Active cho tới khi kích hoạt
- Đánh giá holdout 30 ngày (MAE/WAPE) trước khi kích hoạt; kích hoạt có dry-run kiểm tra
  feature subset; phân quyền động `model.activate` / `model.rollback`; xóa được chặn với
  model đang Active; ghi đè file atomic + fingerprint chống race
- Registry hiển thị MAE/WAPE + khoảng huấn luyện từng bundle

### Quản trị & bảo mật (`platform_core/`)
- **RBAC 5 vai trò × 14 quyền** (system_admin, model_approver, data_operator,
  analyst_manager, viewer) — phân tách nhiệm vụ (SoD), last-admin guard bằng advisory lock
- Đăng nhập: Argon2id, CSRF fail-closed (HMAC per-session), rate limit, khóa lũy tiến,
  danh sách Origin cho phép (fail-closed), chính sách mật khẩu 15+ ký tự + blocklist
- Kích hoạt tài khoản qua **link một-lần** (invitation), reset mật khẩu qua URL fragment
- **Audit log** Postgres + Import Log JSON bất biến (sha256 dữ liệu trước/sau, danh tính operator)
- Import user hàng loạt CSV/XLSX (chặn formula injection, xử lý Excel-VN)
- CLI: `seed-rbac`, `init-admin`, `issue-reset-token`, `recover-admin`

---

## 2. Công nghệ sử dụng

| Thành phần | Phiên bản (pin trong `requirements.txt`) |
|---|---|
| Python | 3.12 |
| Flask | 3.1.1 |
| XGBoost | 3.2.0 |
| pandas / numpy | 2.3.0 / 2.3.0 |
| scikit-learn | 1.8.0 |
| holidays (nghỉ lễ VN) | 0.97 |
| SQLAlchemy / Flask-SQLAlchemy | 2.1.8 / 3.1.1 |
| Flask-Migrate (Alembic) | 4.1.0 |
| PostgreSQL (driver psycopg2-binary) | 2.9.13 |
| Argon2 (argon2-cffi) | 25.1.0 |
| Flask-Limiter | 4.1.1 |
| openpyxl (xuất Excel) | 3.1.5 |
| python-dotenv | 1.2.4 |

Frontend: ApexCharts (vendor cục bộ `static/js/`, chạy offline) + Lucide Icons, HTML/CSS/JS thuần.

---

## 3. Yêu cầu môi trường

- **Python 3.12+**
- **PostgreSQL 14+** đang chạy ở máy cài đặt (khuyến nghị 15/16/18)
- Hệ điều hành: Windows / Linux / macOS (script `.cmd` trong `ops/` dành cho Windows)

---

## 4. Cài đặt & chạy (5 bước)

> Khuyến nghị dùng **cmd** trên Windows; mở cmd tại thư mục đã giải nén (thư mục chứa `app.py`).
> Cần có sẵn: **Python 3.12** (tải từ python.org, tick "Add to PATH") và **PostgreSQL 14+**
> (khuyến nghị 15/16/18) đang chạy.

```bash
# (1) Tạo môi trường ảo + cài thư viện
python -m venv .venv
.venv\Scripts\activate            # Windows  (Linux/macOS: source .venv/bin/activate)
python -m pip install -r requirements.txt
```

- Sau khi activate, dòng nhắc có prefix `(.venv)` → thành công. `pip install` mất
  2–5 phút (numpy/pandas/xgboost là wheel nặng) — hoàn toàn bình thường.
- Nếu gõ `python` mà Windows mở Microsoft Store → dùng `py -3.12` thay thế.

```bash
# (2) Tạo database trong PostgreSQL (khởi tạo 1 lần)
#     Ví dụ bằng psql:
#     CREATE DATABASE hospital_forecast;
```

- Cách mở psql: Start menu → **SQL Shell (psql)** → Enter, Enter, Enter, gõ mật khẩu
  user postgres (đặt lúc cài PostgreSQL) → gõ lệnh trên.
- Mật khẩu DB nên chỉ dùng **chữ + số** (tránh `@ : / #`): mật khẩu được nhúng thẳng
  vào `DATABASE_URL`, ký tự đặc biệt làm hỏng URL kết nối.

```bash
# (3) Cấu hình môi trường
#     Copy .env.example -> .env rồi điền:
#     - DATABASE_URL / DATABASE_URL_MIGRATE (dùng chung 1 user sở hữu DB thì đặt giống nhau)
#     - SECRET_KEY (chuỗi ngẫu nhiên >= 32 ký tự)
#     - WEB_ALLOWED_ORIGINS (origin truy cập app, ví dụ http://127.0.0.1:5000)
```

- Sinh SECRET_KEY nhanh: `python -c "import secrets; print(secrets.token_urlsafe(48))"`.
- Cấu hình đơn giản nhất cho máy cá nhân: dùng user `postgres` cho cả hai URL, ví dụ
  `DATABASE_URL=postgresql+psycopg2://postgres:MAT_KHAU@localhost:5432/hospital_forecast`
  rồi dán **giống hệt** cho `DATABASE_URL_MIGRATE`.
- `WEB_ALLOWED_ORIGINS` giữ nguyên mặc định trong `.env.example` (đã có sẵn cả
  `http://127.0.0.1:5000` lẫn `http://localhost:5000`).

```bash
# (4) Khởi tạo schema + phân quyền + tài khoản admin đầu tiên
#     Chạy đúng thứ tự (db upgrade -> seed-rbac -> init-admin):
python -m flask --app app.py --env-file .env db upgrade
python -m flask --app app.py --env-file .env seed-rbac
python -m flask --app app.py --env-file .env init-admin    # nhập username + mật khẩu admin
```

- Kết quả mong đợi: `db upgrade` in log migration 0001→0003; `seed-rbac` in
  `seed OK ... validate_seed: PASS`; `init-admin` in `Đã tạo Admin '<username>' (id=1)`.
- Mật khẩu admin **tối thiểu 15 ký tự** và không nằm trong danh sách mật khẩu phổ
  biến (blocklist) — chuẩn bị sẵn một mật khẩu dài ngẫu nhiên.

```bash
# (5) Chạy ứng dụng
python app.py
# -> Mở http://127.0.0.1:5000 và đăng nhập bằng tài khoản admin vừa tạo
```

- Dashboard mở lên đã kèm sẵn dữ liệu + model (mục 5) — không cần nạp thêm gì.

### Lỗi thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| Gõ `python` mở Microsoft Store | Dùng `py -3.12`, hoặc Settings → App execution aliases → tắt alias |
| PowerShell báo chặn script khi activate | Dùng cmd, hoặc chạy `Set-ExecutionPolicy RemoteSigned -Scope CurrentUser` |
| `CREATE DATABASE` báo already exists | DB đã có trên máy → đổi tên DB khác, hoặc `DROP DATABASE <tên>;` rồi tạo lại |
| `db upgrade` lỗi kết nối DB | PostgreSQL chưa chạy, hoặc sai mật khẩu/user trong `DATABASE_URL_MIGRATE` |
| `init-admin` từ chối mật khẩu | Mật khẩu < 15 ký tự hoặc có trong blocklist → dùng mật khẩu dài hơn |
| App không mở được port 5000 | Đang có tiến trình khác chiếm port (thường là bản app cũ) → tắt trước |

> Xem `.env.example` để biết đầy đủ biến môi trường, và `ops/README-ENV.md` để hiểu chiến
> lược phân vai DB (runtime `hospital_app` / migration `hospital_migrate`) khi triển khai thật.

---

## 5. Dữ liệu & mô hình kèm sẵn

Gói bàn giao đã kèm dữ liệu vận hành để mở lên là chạy được ngay:

| File | Nội dung |
|---|---|
| `model/historical_data.csv` | Chuỗi lượt khám theo ngày: **882 ngày, 01/01/2024 → 31/05/2026** |
| `model/active_model.json` + bundle `.pkl` | Mô hình đang kích hoạt — huấn luyện trên trọn bộ dữ liệu trên |
| `model/xgb_to_*.pkl` | Lịch sử các phiên bản mô hình (Model Registry) |
| `data/analytics_detail.csv` | Chi tiết lượt khám cho module Analytics (01/2024 → 12/2025) |
| `data/clinic_mapping.csv` | Ánh xạ phòng khám → nhóm chuyên khoa |

**Độ chính xác tham chiếu** (đánh giá holdout 30 ngày cuối, one-step):
**MAE ≈ 804.6 lượt/ngày · WAPE ≈ 16.95%** (tương đương độ chính xác ~83%) — chỉ tiêu phù hợp
với đặc thù dữ liệu khám bệnh (biến động ngày thường/cuối tuần/nghỉ lễ rất lớn). Số liệu hiển
thị trên dashboard luôn theo model đang kích hoạt; chỉ số này cần được đánh giá lại sau mỗi
lần retrain trên dữ liệu mới.

---

## 6. Luồng nghiệp vụ chính

1. **Cập nhật dữ liệu thực tế**: chuẩn bị CSV 2 cột `date,actual` → nạp qua ô *Cập nhật dữ
   liệu mới* → bấm **Kiểm tra dữ liệu** (hệ thống báo gap/trùng/âm/xung đột) → xác nhận →
   dữ liệu được ghi kèm Import Log (sha256 trước/sau).
2. **Retrain**: sau khi xác nhận, hệ thống tự huấn luyện Challenger + đánh giá holdout
   30 ngày — hiển thị MAE/WAPE của Challenger cạnh model Active.
3. **Kích hoạt/hoàn tác**: so sánh metric trên bảng Registry → *Kích hoạt* (nếu mới hơn) hoặc
   *Rollback* (nếu cũ hơn) — thao tác có audit, phân quyền riêng `model.activate`/`model.rollback`.
4. **Dự báo & điều phối**: chọn kỳ dự báo (ngày/trọn tháng) → theo dõi KPI, heatmap, Stress
   Gauge, cảnh báo DSS → lưu Forecast Run để đối chiếu actual khi dữ liệu đến.
5. **Phân tích**: module Analytics lọc theo nhóm chuyên khoa/ca/loại khám → xuất Excel tổng hợp.

---

## 7. Cấu trúc thư mục

```
app.py                  # Engine dự báo + API nghiệp vụ (forecast, retrain, registry,
                        #  upload/validate, analytics, forecast runs, exports)
platform_core/          # Auth/RBAC/admin/CLI/bulk-import + 331 test tự động
templates/ static/      # Dashboard + trang login/reset/activate/admin (JS/CSS vendor offline)
migrations/versions/    # Alembic schema: 8 bảng nền tảng (users, roles, audit, tokens...)
model/                  # historical_data.csv + các bundle .pkl + active_model.json
                        # + forecast_runs/ + import_logs/ (audit vận hành)
data/                   # analytics_detail.csv + clinic_mapping.csv (module Analytics)
ops/                    # pg_tool.py + backup-db.cmd/restore-db.cmd + README-BACKUP/ENV
docs/                   # Ghi chú thiết kế/kế hoạch phát triển (không bắt buộc khi chạy)
```

---

## 8. Kiểm thử tự động

```bash
python -m pytest platform_core/tests -q
```

- 331 test bao phủ RBAC, CSRF, auth/activation, admin API, bulk import, chính sách mật khẩu,
  CLI, last-admin concurrency, path traversal, pg_restore fail-loud, analytics export…
- Integration test chạy trên PostgreSQL thật: cần database `hospital_forecast_test`
  (xem `platform_core/tests/conftest.py`).

---

## 9. Vận hành & khuyến nghị

- **Sao lưu trước mọi thao tác migration/restore**: `ops\backup-db.cmd` (xem `ops/README-BACKUP.md`).
- **Data Drift**: dữ liệu khám bệnh thay đổi theo thời gian — hãy retrain định kỳ (ví dụ mỗi
  tháng) sau khi có dữ liệu mới, đánh giá MAE/WAPE của Challenger trước khi kích hoạt, ưu tiên
  phiên bản model huấn luyện từ dữ liệu mới nhất.
- **Sao lưu thư mục `model/`** định kỳ (chứa toàn bộ registry + dữ liệu lịch sử).
- Các thư mục `model/` và `data/` **không nằm trong git** (chứa dữ liệu vận hành) — khi bàn
  giao/di chuyển máy, copy thủ công theo bảng ở mục 5.

---

## 10. Lịch sử phát triển & giới thiệu

Dự án được **khởi đầu trong thời kỳ thực tập** như một sản phẩm nghiên cứu thử nghiệm
(mô hình XGBoost + dashboard cơ bản), sau đó được **nâng cấp và phát triển mở rộng
thành đồ án** với nhiều hạng mục mới, đáng chú ý nhất:

- **Nền tảng phân quyền & bảo mật hoàn chỉnh** (`platform_core/`): RBAC 5 vai trò ×
  14 quyền, Argon2id, CSRF fail-closed, quản lý phiên, audit log, kích hoạt tài khoản
  qua link một-lần, chính sách mật khẩu, import user hàng loạt CSV/XLSX — kèm
  **331 test tự động** và schema migration Alembic
- **Trang quản trị** `/admin` (người dùng / vai trò / audit log) và công cụ
  sao lưu – phục hồi PostgreSQL (`ops/`)
- **Loạt cải tiến giao diện & tính năng gần đây**: xuất tổng hợp Analytics ra Excel
  nhiều sheet, kỳ dự báo tự cuộn 2 năm (dropdown + heatmap tabs nhóm theo năm),
  dashboard hoạt động offline (thư viện vendor cục bộ), KPI "Nhóm đông nhất",
  sửa cơ chế cache HTML

Kết quả dự báo nhằm hỗ trợ công tác lập kế hoạch và ra quyết định; do dựa trên dữ liệu
lịch sử, sai số có thể xảy ra và không nên xem là giá trị tuyệt đối. Hệ thống được xây
dựng để hỗ trợ công tác lập kế hoạch và điều phối nguồn lực, không thay thế quyết định
chuyên môn của nhân viên y tế.

⭐ Dự án phục vụ mục đích học tập / nghiên cứu — thoải mái tham khảo để học hỏi và phát triển thêm.
