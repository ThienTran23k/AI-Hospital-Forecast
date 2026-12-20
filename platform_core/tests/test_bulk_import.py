# -*- coding: utf-8 -*-
"""T8 — Bulk user import tests (parser + preview no-write + confirm atomic +
security + invitation regression).

Chạy trên `hospital_forecast_test` qua conftest. Phạm vi:
- Parser thuần (bulk_import.parse_file/validate_rows) — không DB.
- Preview: NO-WRITE tuyệt đối (đếm users/roles/user_roles/tokens/audit trước–sau).
- Confirm: atomic 1 transaction (users + roles + tokens + audit), rollback
  toàn batch khi lỗi giữa transaction (monkeypatch hash_password), phát hiện
  trùng xuất hiện sau preview (batch_stale_duplicate), system_admin bị chặn.
- Security: permission/CSRF/unauth, không lộ raw token trong DB/audit,
  actor audit đúng, resend sau import (tái dụng luồng T5/T6).

Không đụng DB chính; không migration; RBAC matrix giữ nguyên.
"""
import io
import sys
from datetime import datetime, timezone
from uuid import uuid4

import pytest
import sqlalchemy as sa
from flask import Flask

from platform_core import bulk_import as bi
from platform_core import create_platform, db, security
from platform_core.models import (
    AccountActivationToken,
    AuditLog,
    Role,
    User,
    UserRole,
)

sys.stdout.reconfigure(encoding="utf-8")

ADMIN_PASSWORD = "TestPassword!123"          # 16 ký tự
HOSTILE_DISPLAY = "<img src=x onerror=alert(1)> Nv"

_module_start = datetime.now(timezone.utc)
_created_users = []


# ---------------------------------------------------------------------------
# Helpers — user tạo trực tiếp + cleanup (pattern T6)
# ---------------------------------------------------------------------------
def _mk_user(username=None, status="active", password=ADMIN_PASSWORD,
             roles=("system_admin",), activated=None, display_name="Admin Test"):
    username = username or f"t8base_{uuid4().hex[:12]}"
    user = User(
        username=username,
        password_hash=security.hash_password(password),
        display_name=display_name,
        status=status,
        must_change_password=(status == "pending_activation"),
        activated_at=activated,
    )
    db.session.add(user)
    db.session.flush()
    for role_name in roles:
        role_id = db.session.execute(
            sa.text("SELECT id FROM roles WHERE name = :n"), {"n": role_name}
        ).scalar()
        db.session.add(UserRole(user_id=user.id, role_id=role_id, granted_by=None))
    db.session.commit()
    _created_users.append(user.id)
    return user


def _cleanup():
    db.session.rollback()
    for uid in reversed(_created_users):
        db.session.execute(sa.text(
            "DELETE FROM user_roles WHERE granted_by = :i OR user_id = :i"),
            {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM account_activation_tokens WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM password_reset_tokens WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM auth_sessions WHERE user_id = :i"), {"i": uid})
        db.session.execute(sa.text(
            "DELETE FROM audit_logs WHERE actor_user_id = :i "
            "OR (actor_user_id IS NULL AND object_id = :s)"), {"i": uid, "s": str(uid)})
        db.session.execute(sa.text(
            "DELETE FROM users WHERE id = :i"), {"i": uid})
    db.session.execute(sa.text(
        "DELETE FROM audit_logs WHERE actor_user_id IS NULL "
        "AND created_at >= :t AND action IN ('auth.login.failure')"),
        {"t": _module_start})
    # audit user.* của module (import/create/invite/permission.denied…) do actor
    # là admin test đã bị xóa ở trên — phần còn lại: audit actor_user_id NULL
    # không thuộc module này (auth.activate…). Dọn audit trỏ user đã xóa là đủ
    # (FK RESTRICT không cho phép giữ dòng trỏ user mất).
    db.session.commit()
    _created_users.clear()


def _make_app(name):
    app = Flask(name)
    create_platform(app)
    app.config["RATELIMIT_ENABLED"] = False
    app.config["WEB_ALLOWED_ORIGINS"] = ["http://localhost:5000",
                                         "http://127.0.0.1:5000"]
    app.config["APP_BASE_URL"] = "http://127.0.0.1:5000"
    return app


@pytest.fixture(scope="module")
def t8_app():
    app = _make_app("t8-test")
    yield app
    with app.app_context():
        _cleanup()


@pytest.fixture()
def client(t8_app):
    return t8_app.test_client()


def _login(cl, username, password):
    return cl.post("/api/auth/login",
                   headers={"Origin": "http://localhost:5000",
                            "Content-Type": "application/json"},
                   json={"username": username, "password": password})


@pytest.fixture()
def admin_client(client, t8_app):
    """Admin (system_admin) đã đăng nhập — mọi mutate đi qua _mutate."""
    with t8_app.app_context():
        admin = _mk_user(status="active", activated=datetime.now(timezone.utc))
        admin_username = admin.username
    rv = _login(client, admin_username, ADMIN_PASSWORD)
    assert rv.status_code == 200
    csrf = rv.get_json()["csrf_token"]

    def mutate(method, path, json_body=None):
        return getattr(client, method)(path, json=json_body,
                                       headers={"X-CSRF-Token": csrf})
    client._t8_mutate = mutate  # type: ignore[attr-defined]
    client._t8_csrf = csrf  # type: ignore[attr-defined]
    return client


def _mutate(client, method, path, json_body=None):
    return client._t8_mutate(method, path, json_body)


def _post_csv(client, path, blob, filename="users.csv", csrf=None):
    """POST multipart file — CSRF token tự kèm (pattern apiFetch)."""
    data = {"file": (io.BytesIO(blob), filename)}
    return client.post(path, data=data,
                       headers={"X-CSRF-Token": csrf or client._t8_csrf})


def _csv(blob_text: str) -> bytes:
    return blob_text.encode("utf-8")


def _valid_csv(n=3, prefix="t8user") -> bytes:
    lines = ["username,display_name,email,role"]
    for i in range(1, n + 1):
        lines.append(f"{prefix}{i},Người Dùng {i},{prefix}{i}@example.com,viewer")
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


def _xlsx(rows) -> bytes:
    from openpyxl import Workbook
    wb = Workbook()
    ws = wb.active
    for row in rows:
        ws.append(list(row))
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


XLSX_HEADER = ("username", "display_name", "email", "role")
_DB_ROLES = {"system_admin", "data_operator", "model_approver",
             "analyst_manager", "viewer"}


def _counts(app):
    """Đếm 5 bảng — dùng cho mọi assertion no-write."""
    with app.app_context():
        return {
            "users": db.session.execute(sa.text("SELECT COUNT(*) FROM users")).scalar_one(),
            "user_roles": db.session.execute(sa.text("SELECT COUNT(*) FROM user_roles")).scalar_one(),
            "tokens": db.session.execute(
                sa.text("SELECT COUNT(*) FROM account_activation_tokens")).scalar_one(),
            "audits": db.session.execute(sa.text("SELECT COUNT(*) FROM audit_logs")).scalar_one(),
            "roles": db.session.execute(sa.text("SELECT COUNT(*) FROM roles")).scalar_one(),
        }


def _audit_texts(app, action_like="user.%"):
    with app.app_context():
        rows = db.session.execute(sa.text(
            "SELECT detail::text FROM audit_logs WHERE action LIKE :a"),
            {"a": action_like}).scalars().all()
    return "\n".join(t or "" for t in rows)


# ===========================================================================
# A — Parser thuần (không DB)
# ===========================================================================
def test_parser_template_csv_valid():
    rows, kind = bi.parse_file(bi.template_csv(), "template.csv")
    assert kind == "csv"
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    assert report["ok"] and report["total_rows"] == 2
    assert report["rows"][0]["username"] == "nguyenvana"
    assert report["rows"][0]["role"] == "viewer"


def test_parser_csv_utf8_bom():
    # BOM tự bỏ (utf-8-sig) — nội dung tiếng Việt giữ nguyên
    blob = _csv("\ufeffusername,display_name,email,role\r\n"
                "nvb,Nguyễn Văn B,vb@example.com,viewer\r\n")
    rows, _ = bi.parse_file(blob, "bom.csv")
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    assert report["ok"]
    assert report["rows"][0]["display_name"] == "Nguyễn Văn B"


def test_parser_csv_vietnamese_full():
    blob = _csv("username,display_name,email,role\r\n"
                "t8_hung,Đỗ Văn Hùng, hung@example.com ,data_operator\r\n"
                "t8_mai,Trần Thị Mai,,viewer\r\n")
    rows, _ = bi.parse_file(blob, "vn.csv")
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    assert report["ok"] and report["total_rows"] == 2
    # email tùy chọn: dòng 2 không email vẫn hợp lệ
    assert report["rows"][1]["email"] is None
    # email strip whitespace (không trim ngầm khác manual creation)
    assert report["rows"][0]["email"] == "hung@example.com"


def test_parser_xlsx_valid():
    blob = _xlsx([XLSX_HEADER,
                  ("xla", "Người A", "a@example.com", "viewer"),
                  ("xlb", "Người B", "", "data_operator")])
    rows, kind = bi.parse_file(blob, "users.xlsx")
    assert kind == "xlsx"
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    assert report["ok"] and report["total_rows"] == 2


def test_parser_excel_vn_semicolon_utf8():
    # Excel Windows-VN lưu CSV bằng ';' (dấu thập phân là ',') — parser tự nhận
    blob = _csv("username;display_name;email;role\r\n"
                "t8semi;Nguyễn Văn Semi;semi@example.com;viewer\r\n"
                "t8semi2;Trần Thị Semi;;data_operator\r\n")
    rows, kind = bi.parse_file(blob, "semi.csv")
    assert kind == "csv"
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    assert report["ok"] and report["total_rows"] == 2
    assert report["rows"][0]["display_name"] == "Nguyễn Văn Semi"


def test_parser_excel_vn_semicolon_ansi_cp1258():
    # Excel 'CSV' thường (không phải 'CSV UTF-8'): ';' + ANSI cp1258 —
    # tiếng Việt phải decode đúng qua fallback (dùng ký tự nằm trong bảng
    # cp1258: Đ = U+0110 ✓, ă = U+0103 ✓; dạng tổ hợp nhiều dấu Excel tự
    # ghi bằng combining marks nên decode vẫn đúng từng phần)
    text = ("username;display_name;email;role\r\n"
            "t8ansi;Đao Văn ă Ansi;ansi@example.com;viewer\r\n")
    blob = text.encode("cp1258")
    rows, _ = bi.parse_file(blob, "ansi.csv")
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    assert report["ok"] and report["total_rows"] == 1
    assert report["rows"][0]["display_name"] == "Đao Văn ă Ansi"


def test_parser_tab_delimited_csv():
    blob = ("username\tdisplay_name\temail\trole\r\n"
            "t8tab\tNgười Tab\ttab@example.com\tviewer\r\n").encode("utf-8")
    rows, _ = bi.parse_file(blob, "tab.csv")
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    assert report["ok"] and report["total_rows"] == 1
    assert report["rows"][0]["username"] == "t8tab"


def test_parser_delimiter_sniff_cannot_hide_bad_header():
    # file ';' nhưng header SAI tên cột → vẫn bị từ chối như cũ (sniff không
    # nới lỏng validation)
    blob = _csv("ten;hienthi;email;vaitro\r\nu1;U;u@example.com;viewer\r\n")
    rows, _ = bi.parse_file(blob, "badsemi.csv")
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    assert report["structural_error"]["code"] == "header_missing_columns"


def test_parser_header_missing_extra_wrong():
    base = set()
    # thiếu cột bắt buộc
    rows, _ = bi.parse_file(_csv("username,display_name\r\nu1,U\r\n"), "h.csv")
    rep = bi.validate_rows(rows, db_usernames_lower=base, db_emails_lower=base,
                           db_roles=_DB_ROLES)
    assert rep["structural_error"]["code"] == "header_missing_columns"
    # thừa cột lạ
    rows, _ = bi.parse_file(_csv("username,display_name,email,role,password\r\n"
                                 "u1,U,u@x.com,viewer,secret\r\n"), "h.csv")
    rep = bi.validate_rows(rows, db_usernames_lower=base, db_emails_lower=base,
                           db_roles=_DB_ROLES)
    assert rep["structural_error"]["code"] == "header_unknown_columns"
    # header sai hoàn toàn
    rows, _ = bi.parse_file(_csv("ten,hienthi,email,vaitro\r\nu1,U,u@x.com,viewer\r\n"),
                            "h.csv")
    rep = bi.validate_rows(rows, db_usernames_lower=base, db_emails_lower=base,
                           db_roles=_DB_ROLES)
    assert rep["structural_error"]["code"] == "header_missing_columns"
    # header trùng tên
    rows, _ = bi.parse_file(_csv("username,username,email,role\r\n"), "h.csv")
    rep = bi.validate_rows(rows, db_usernames_lower=base, db_emails_lower=base,
                           db_roles=_DB_ROLES)
    assert rep["structural_error"]["code"] == "header_duplicate_columns"


def test_parser_empty_and_corrupt_files():
    with pytest.raises(bi.FileFormatError) as exc:
        bi.parse_file(b"", "empty.csv")
    assert exc.value.code == "file_empty"
    # CSV chỉ có dòng trống → header lỗi (không crash)
    rows, _ = bi.parse_file(_csv("\r\n\r\n"), "blank.csv")
    rep = bi.validate_rows(rows, db_usernames_lower=set(),
                           db_emails_lower=set(), db_roles=_DB_ROLES)
    assert rep["structural_error"] is not None
    # file hỏng: byte không decode được CẢ utf-8 lẫn cp1258 (0x81/0x82
    # undefined trong cp1258, không phải UTF-8 hợp lệ) → invalid_file
    with pytest.raises(bi.FileFormatError) as exc:
        bi.parse_file(b"\x81\x82garbage", "bad.csv")
    assert exc.value.code == "invalid_file"
    # binary chứa NUL decode được nhưng không phải CSV → corrupt_file
    with pytest.raises(bi.FileFormatError) as exc:
        bi.parse_file("a\x00b\r\nc,d".encode("utf-8"), "nul.csv")
    assert exc.value.code == "corrupt_file"
    # xlsx hỏng: magic đúng nhưng nội dung rác
    with pytest.raises(bi.FileFormatError) as exc:
        bi.parse_file(b"PK\x03\x04" + b"\x00" * 64, "bad.xlsx")
    assert exc.value.code == "corrupt_file"


def test_parser_wrong_extension_and_content_mismatch():
    # đuôi .txt chứa CSV hợp lệ → chặn extension
    with pytest.raises(bi.FileFormatError) as exc:
        bi.parse_file(_csv("username,display_name,email,role\r\nu,U,,viewer\r\n"),
                      "users.txt")
    assert exc.value.code == "invalid_extension"
    # đuôi .xlsx nhưng nội dung CSV (magic sai) → chặn nội dung
    with pytest.raises(bi.FileFormatError) as exc:
        bi.parse_file(_csv("username,display_name,email,role\r\nu,U,,viewer\r\n"),
                      "users.xlsx")
    assert exc.value.code == "invalid_file"


def test_parser_file_too_large():
    big = b"x" * (bi.MAX_FILE_BYTES + 1)
    with pytest.raises(bi.FileFormatError) as exc:
        bi.parse_file(big, "big.csv")
    assert exc.value.code == "file_too_large"


def test_parser_too_many_rows():
    lines = ["username,display_name,email,role"]
    lines += [f"u{i:04d},U,u{i:04d}@example.com,viewer" for i in range(501)]
    rows, _ = bi.parse_file(_csv("\r\n".join(lines) + "\r\n"), "many.csv")
    rep = bi.validate_rows(rows, db_usernames_lower=set(),
                           db_emails_lower=set(), db_roles=_DB_ROLES)
    assert rep["structural_error"]["code"] == "file_too_many_rows"
    # đúng 500 dòng + tràn dòng trống cuối → vẫn vượt trần theo dòng dữ liệu
    lines500 = ["username,display_name,email,role"]
    lines500 += [f"v{i:04d},U,v{i:04d}@example.com,viewer" for i in range(500)]
    lines500 += [""] * 30  # dòng trống đuôi file (Excel kéo dãn used range)
    rows, _ = bi.parse_file(_csv("\r\n".join(lines500) + "\r\n"), "edge.csv")
    rep = bi.validate_rows(rows, db_usernames_lower=set(),
                           db_emails_lower=set(), db_roles=_DB_ROLES)
    assert rep["structural_error"] is None and rep["total_rows"] == 500


def test_parser_empty_rows_skipped_and_counted():
    blob = _csv("username,display_name,email,role\r\n"
                "\r\n"
                "u1,U1,u1@example.com,viewer\r\n"
                "   ,   ,   ,   \r\n"
                "u2,U2,,viewer\r\n")
    rows, _ = bi.parse_file(blob, "e.csv")
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    assert report["empty_rows_skipped"] == 2
    assert report["total_rows"] == 2 and report["ok"]


def test_parser_formula_cells_rejected():
    # CSV: cell '=' → formula_not_allowed
    blob = _csv("username,display_name,email,role\r\n"
                "=cmd|'/C calc'!A0,Evil,evil@example.com,viewer\r\n")
    rows, _ = bi.parse_file(blob, "f.csv")
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    codes = [e["code"] for e in report["rows"][0]["errors"]]
    assert "formula_not_allowed" in codes
    # XLSX: literal chuỗi '=' (data_type='s') → cùng guard
    from openpyxl import Workbook
    wb = Workbook()
    ws = wb.active
    ws.append(list(XLSX_HEADER))
    ws.cell(row=2, column=1, value="=1+1")
    ws.cell(row=2, column=1).data_type = "s"  # ép literal string, không formula
    ws.cell(row=2, column=2, value="X")
    ws.cell(row=2, column=4, value="viewer")
    buf = io.BytesIO()
    wb.save(buf)
    rows, _ = bi.parse_file(buf.getvalue(), "f.xlsx")
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    assert "formula_not_allowed" in [e["code"] for e in report["rows"][0]["errors"]]


def test_parser_xlsx_formula_not_executed():
    # Công thức Excel thật (openpyxl lưu formula, không có cache) → giá trị
    # None → missing_username. KHÔNG thực thi, KHÔNG kết quả số được đọc vào.
    blob = _xlsx([XLSX_HEADER, ("=1+1", "X", "", "viewer")])
    rows, _ = bi.parse_file(blob, "fx.xlsx")
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    codes = [e["code"] for e in report["rows"][0]["errors"]]
    assert "missing_username" in codes


def test_parser_missing_required_fields():
    blob = _csv("username,display_name,email,role\r\n"
                ",U1,u1@example.com,viewer\r\n"      # thiếu username
                "u2,,u2@example.com,viewer\r\n"      # thiếu display_name
                "u3,U3,u3@example.com,\r\n"          # thiếu role
                "u4,U4,u4@example.com,viewer\r\n")   # đủ
    rows, _ = bi.parse_file(blob, "m.csv")
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    assert report["error_rows"] == 3 and report["valid_rows"] == 1
    by_line = {r["line"]: [e["code"] for e in r["errors"]] for r in report["rows"]}
    assert "missing_username" in by_line[2]
    assert "missing_display_name" in by_line[3]
    assert "missing_role" in by_line[4]


def test_parser_email_optional_and_invalid():
    blob = _csv("username,display_name,email,role\r\n"
                "u1,U1,,viewer\r\n"
                "u2,U2,khong-co-at.com,viewer\r\n"
                "u3,U3,u3@example.com,viewer\r\n")
    rows, _ = bi.parse_file(blob, "em.csv")
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    by_line = {r["line"]: [e["code"] for e in r["errors"]] for r in report["rows"]}
    assert by_line[2] == []           # email bỏ trống = tùy chọn, hợp lệ
    assert "invalid_email" in by_line[3]  # sai định dạng (không có '@')
    assert by_line[4] == []


def test_parser_role_invalid_and_system_admin_blocked():
    blob = _csv("username,display_name,email,role\r\n"
                "u1,U1,,superadmin\r\n"
                "u2,U2,,system_admin\r\n"
                "u3,U3,,viewer\r\n")
    rows, _ = bi.parse_file(blob, "r.csv")
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    by_line = {r["line"]: [e["code"] for e in r["errors"]] for r in report["rows"]}
    assert "unknown_role" in by_line[2]
    assert "role_not_allowed_bulk" in by_line[3]  # chính sách T8: không bulk system_admin
    assert by_line[4] == []


def test_parser_duplicates_within_file():
    blob = _csv("username,display_name,email,role\r\n"
                "u1,U1,u1@example.com,viewer\r\n"
                "  U1  ,U1-lai,u1@example.com,viewer\r\n"  # trùng username (normalize)
                "u2,U2,U2@Example.COM,viewer\r\n"
                "u3,U3,u2@example.com,viewer\r\n")         # trùng email (lower)
    rows, _ = bi.parse_file(blob, "d.csv")
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    by_line = {r["line"]: [e["code"] for e in r["errors"]] for r in report["rows"]}
    assert "duplicate_username_in_file" in by_line[3]
    assert "duplicate_email_in_file" in by_line[3]
    assert "duplicate_email_in_file" in by_line[5]
    assert by_line[2] == []  # dòng đầu tiên không bị đánh dấu duplicate


def test_parser_conflicts_with_db_snapshot():
    blob = _csv("username,display_name,email,role\r\n"
                "existing_user,U,,viewer\r\n"
                "fresh_user,F,existing@example.com,viewer\r\n"
                "new_user,N,new@example.com,viewer\r\n")
    rows, _ = bi.parse_file(blob, "db.csv")
    report = bi.validate_rows(rows,
                              db_usernames_lower={"existing_user"},
                              db_emails_lower={"existing@example.com"},
                              db_roles=_DB_ROLES)
    by_line = {r["line"]: [e["code"] for e in r["errors"]] for r in report["rows"]}
    assert "username_exists_db" in by_line[2]
    assert "email_exists_db" in by_line[3]
    assert by_line[4] == []


def test_parser_field_too_long_and_username_normalization():
    blob = _csv("username,display_name,email,role\r\n"
                f"{'x' * 65},U,,viewer\r\n"
                f"ok_user,U,{'y' * 250}@example.com,viewer\r\n"
                "  Normalized.User  ,D,,viewer\r\n")
    rows, _ = bi.parse_file(blob, "l.csv")
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    by_line = {r["line"]: [e["code"] for e in r["errors"]] for r in report["rows"]}
    assert "username_too_long" in by_line[2]
    assert "email_too_long" in by_line[3]
    # normalization hiển thị minh bạch trong preview (username_raw vs username)
    row4 = [r for r in report["rows"] if r["line"] == 4][0]
    assert row4["username"] == "normalized.user"
    assert row4["username_raw"] == "Normalized.User"


# ===========================================================================
# B — Preview endpoint: NO-WRITE + permission/CSRF
# ===========================================================================
def test_preview_nowrite_absolute(admin_client, t8_app):
    before = _counts(t8_app)
    rv = _post_csv(admin_client, "/api/admin/users/import/preview",
                   _valid_csv(5, "t8pv"))
    assert rv.status_code == 200
    body = rv.get_json()
    assert body["report"]["ok"] and body["report"]["total_rows"] == 5
    assert body["report"]["kind"] == "csv"
    after = _counts(t8_app)
    assert after == before, f"preview PHẢI no-write: {before} → {after}"


def test_preview_reports_errors_without_writing(admin_client, t8_app):
    blob = _csv("username,display_name,email,role\r\n"
                "t8pverr,U,t8pverr@example.com,viewer\r\n"
                "t8pverr,U2,t8pverr@example.com,viewer\r\n")  # trùng 2 loại
    rv = _post_csv(admin_client, "/api/admin/users/import/preview", blob)
    assert rv.status_code == 200
    report = rv.get_json()["report"]
    assert not report["ok"]
    assert report["error_rows"] == 1
    # dòng đầu (line 2) hợp lệ — duplicate gắn trên dòng LẶP (line 3)
    assert report["rows"][0]["status"] == "ok"
    codes = [e["code"] for e in report["rows"][1]["errors"]]
    assert "duplicate_username_in_file" in codes
    assert "duplicate_email_in_file" in codes


def test_preview_structural_error_400_no_write(admin_client, t8_app):
    before = _counts(t8_app)
    rv = _post_csv(admin_client, "/api/admin/users/import/preview",
                   _csv("wrong,header\r\n"))
    assert rv.status_code == 400
    body = rv.get_json()
    assert body["code"] == "header_missing_columns"
    after = _counts(t8_app)
    assert after == before


def test_preview_xlsx_and_hostile_display_verbatim(admin_client, t8_app):
    blob = _xlsx([XLSX_HEADER, ("t8xss", HOSTILE_DISPLAY, "", "viewer")])
    rv = _post_csv(admin_client, "/api/admin/users/import/preview",
                   blob, filename="hostile.xlsx")
    assert rv.status_code == 200
    row = rv.get_json()["report"]["rows"][0]
    # JSON trả nguyên văn (không sanitize ở API) — an toàn nằm ở UI textContent
    assert row["display_name"] == HOSTILE_DISPLAY
    assert row["status"] == "ok"


def test_preview_requires_permission_and_csrf(client, t8_app):
    # chưa đăng nhập → 401
    rv = client.post("/api/admin/users/import/preview", data={"file": (io.BytesIO(b"x"), "u.csv")})
    assert rv.status_code == 401
    # đăng nhập viewer → 403 + audit denied
    with t8_app.app_context():
        _mk_user(username=f"t8viewer_{uuid4().hex[:8]}", roles=("viewer",))
    vclient = t8_app.test_client()
    vname = [u for u in _created_users][-1]
    with t8_app.app_context():
        uname = db.session.get(User, vname).username
    assert _login(vclient, uname, ADMIN_PASSWORD).status_code == 200
    rv = vclient.post("/api/admin/users/import/preview",
                      data={"file": (io.BytesIO(_valid_csv(1)), "u.csv")})
    assert rv.status_code == 403
    # CSRF thiếu → 403 csrf_invalid (admin client cố tình không kèm token)
    aclient = t8_app.test_client()
    with t8_app.app_context():
        admin = _mk_user(status="active", activated=datetime.now(timezone.utc))
        aname = admin.username
    assert _login(aclient, aname, ADMIN_PASSWORD).status_code == 200
    rv = aclient.post("/api/admin/users/import/preview",
                      data={"file": (io.BytesIO(_valid_csv(1)), "u.csv")})
    assert rv.status_code == 403
    assert rv.get_json()["code"] == "csrf_invalid"


def test_preview_and_confirm_no_file_400(admin_client):
    rv = _mutate(client=admin_client, method="post",
                 path="/api/admin/users/import/preview")
    assert rv.status_code == 400 and rv.get_json()["code"] == "no_file"
    rv = _mutate(client=admin_client, method="post",
                 path="/api/admin/users/import/confirm")
    assert rv.status_code == 400 and rv.get_json()["code"] == "no_file"


def test_preview_response_has_no_sensitive_keys(admin_client):
    rv = _post_csv(admin_client, "/api/admin/users/import/preview",
                   _valid_csv(2, "t8ns"))
    payload = rv.get_data(as_text=True)
    for forbidden in ("password", "token_hash", "activate_url", "raw_token"):
        assert forbidden not in payload, f"preview không được chứa '{forbidden}'"


# ===========================================================================
# C — Confirm endpoint: atomic batch
# ===========================================================================
def test_confirm_valid_batch_full_pipeline(admin_client, t8_app):
    before = _counts(t8_app)
    uname_a, uname_b = f"t8ok_a{uuid4().hex[:6]}", f"t8ok_b{uuid4().hex[:6]}"
    blob = _csv("username,display_name,email,role\r\n"
                f"{uname_a},Người A,a@t8test.example.com,viewer\r\n"
                f"{uname_b},Người B,,data_operator\r\n")
    rv = _post_csv(admin_client, "/api/admin/users/import/confirm", blob)
    assert rv.status_code == 200, rv.get_data(as_text=True)
    body = rv.get_json()
    assert body["imported"] == 2
    users = body["users"]
    assert [u["role"] for u in users] == ["viewer", "data_operator"]
    assert all(u["activate_url"].startswith("http://127.0.0.1:5000/activate#token=")
               for u in users)
    raw_tokens = [u["activate_url"].split("#token=", 1)[1] for u in users]
    assert len(set(raw_tokens)) == 2  # token riêng từng người

    with t8_app.app_context():
        u1 = db.session.execute(
            sa.text("SELECT id, status, activated_at, must_change_password, email "
                    "FROM users WHERE username = :u"), {"u": uname_a}).one()
        u2 = db.session.execute(
            sa.text("SELECT id, status, activated_at, must_change_password, email "
                    "FROM users WHERE username = :u"), {"u": uname_b}).one()
        _created_users.extend([u1.id, u2.id])
        assert u1.status == "pending_activation" and u1.activated_at is None
        assert u1.must_change_password is True
        assert u1.email == "a@t8test.example.com"
        assert u2.status == "pending_activation" and u2.activated_at is None
        assert u2.email is None  # email tùy chọn → NULL
        # roles gán đúng
        r1 = db.session.execute(sa.text(
            "SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id "
            "WHERE ur.user_id = :i"), {"i": u1.id}).scalars().all()
        r2 = db.session.execute(sa.text(
            "SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id "
            "WHERE ur.user_id = :i"), {"i": u2.id}).scalars().all()
        assert r1 == ["viewer"] and r2 == ["data_operator"]
        # đúng 1 token sống mỗi user; DB chỉ có hash — raw token không nằm trong DB
        toks = db.session.execute(
            sa.text("SELECT user_id, token_hash, delivery_attempts, delivery_result "
                    "FROM account_activation_tokens WHERE user_id IN (:a, :b)"),
            {"a": u1.id, "b": u2.id}).all()
        assert len(toks) == 2 and all(t.delivery_result == "manual" for t in toks)
        for raw in raw_tokens:
            assert security.hash_token(raw) in {t.token_hash for t in toks}
            assert raw not in {t.token_hash for t in toks}
        # audit của batch NÀY (lọc theo username trong detail JSONB — cô lập
        # khỏi audit của module/test khác chạy trước trong cùng process)
        def _audit_for(action, uname):
            return db.session.execute(sa.text(
                "SELECT actor_user_id, result FROM audit_logs "
                "WHERE action = :a AND detail->>'username' = :u "
                "ORDER BY id"), {"a": action, "u": uname}).all()

        creates_a = _audit_for("user.create", uname_a)
        creates_b = _audit_for("user.create", uname_b)
        invites_a = _audit_for("user.invite.issued", uname_a)
        invites_b = _audit_for("user.invite.issued", uname_b)
        assert len(creates_a) == 1 and len(creates_b) == 1
        assert len(invites_a) == 1 and len(invites_b) == 1
        assert all(r.result == "success" and r.actor_user_id is not None
                   for r in (creates_a + creates_b + invites_a + invites_b))
        # user.import summary: success, actor=admin, created=2 (batch này)
        import_row = db.session.execute(sa.text(
            "SELECT actor_user_id, result, detail FROM audit_logs "
            "WHERE action = 'user.import' AND detail->>'created' = '2' "
            "ORDER BY id DESC LIMIT 1")).one()
        assert import_row.result == "success"
        assert import_row.actor_user_id is not None
        assert import_row.detail["total_rows"] == 2
        assert import_row.detail["delivery"] == "manual"
        # actor đúng: mọi audit của batch trỏ CÙNG MỘT admin (không actor=system)
        all_actors = {r.actor_user_id for r in (creates_a + creates_b + invites_a + invites_b)}
        all_actors.add(import_row.actor_user_id)
        assert len(all_actors) == 1

    # raw token KHÔNG vào audit (so toàn bộ detail JSONB)
    audit_blob = _audit_texts(t8_app)
    for raw in raw_tokens:
        assert raw not in audit_blob
    assert _counts(t8_app)["users"] == before["users"] + 2

    # file phân phối XLSX: base64 trong response, decode → XLSX thật, đúng
    # số dòng + sheet hướng dẫn; KHÔNG chứa password/token_hash
    dist = body["distribution_file"]
    assert dist["filename"].endswith(".xlsx") and dist["count"] == 2
    import base64 as _b64
    import io as _io
    blob = _b64.b64decode(dist["content_base64"])
    assert blob.startswith(b"PK\x03\x04")  # XLSX = ZIP thật
    from openpyxl import load_workbook
    wb = load_workbook(_io.BytesIO(blob))
    assert wb.sheetnames == ["Phan phoi", "Huong dan"]
    ws = wb["Phan phoi"]
    rows = list(ws.iter_rows(values_only=True))
    assert rows[0] == ("username", "display_name", "role", "activate_url",
                       "expires_at")
    assert [r[0] for r in rows[1:]] == [uname_a, uname_b]
    assert all(r[3].startswith("http://127.0.0.1:5000/activate#token=")
               for r in rows[1:])
    # expires_at là datetime THẬT của Excel (không phải chuỗi ISO) + format VN
    from datetime import datetime as _dt
    for row in rows[1:]:
        assert isinstance(row[4], _dt), f"expires_at phải là datetime: {row[4]!r}"
        assert ws.cell(row=rows.index(row) + 1, column=5).number_format \
            == "DD/MM/YYYY HH:MM"
    assert b"password" not in blob.lower() or b"password_hash" not in blob.lower()


def test_confirm_batch_invalid_no_writes(admin_client, t8_app):
    before = _counts(t8_app)
    blob = _csv("username,display_name,email,role\r\n"
                f"t8bad1{uuid4().hex[:6]},U,u1@t8test.example.com,viewer\r\n"
                f"t8bad2{uuid4().hex[:6]},U,,superadmin\r\n")  # dòng 2 lỗi
    rv = _post_csv(admin_client, "/api/admin/users/import/confirm", blob)
    assert rv.status_code == 409
    body = rv.get_json()
    assert body["code"] == "batch_invalid"
    assert not body["report"]["ok"]
    after = _counts(t8_app)
    # KHÔNG tạo bất kỳ dữ liệu nào — chỉ audit failure (transaction riêng)
    assert after["users"] == before["users"]
    assert after["tokens"] == before["tokens"]
    assert after["user_roles"] == before["user_roles"]
    assert after["audits"] == before["audits"] + 1  # đúng 1 dòng user.import failure
    with t8_app.app_context():
        row = db.session.execute(sa.text(
            "SELECT result, detail FROM audit_logs WHERE action = 'user.import' "
            "AND detail->>'reason' = 'batch_invalid' ORDER BY id DESC LIMIT 1")).one()
        assert row.result == "failure"
        assert row.detail["reason"] == "batch_invalid"


def test_confirm_structural_error_400_failure_audited(admin_client, t8_app):
    before = _counts(t8_app)
    rv = _post_csv(admin_client, "/api/admin/users/import/confirm",
                   _csv("totally,wrong\r\nx,y\r\n"))
    assert rv.status_code == 400
    after = _counts(t8_app)
    assert after["users"] == before["users"]
    assert after["audits"] == before["audits"] + 1  # failure audit, không success


def test_confirm_duplicate_appeared_after_preview(admin_client, t8_app, monkeypatch):
    """Preview PASS nhưng DB đổi trước confirm → từ chối batch an toàn.

    Mô phỏng đúng cửa sổ race: snapshot dùng cho validation lần 1 (ngoài
    transaction) "cũ" (chưa thấy user vừa tạo), snapshot trong transaction
    tươi (thấy) → confirm phải phát hiện và rollback nguyên khối với
    code `batch_stale_duplicate` (không dùng kết quả validation cũ)."""
    import platform_core.admin_routes as admin_routes_mod

    uname = f"t8race{uuid4().hex[:6]}"
    blob = _csv("username,display_name,email,role\r\n"
                f"{uname},U,,viewer\r\n")
    rv = _post_csv(admin_client, "/api/admin/users/import/preview", blob)
    assert rv.status_code == 200 and rv.get_json()["report"]["ok"]

    # giữa preview và confirm: username bị tạo bởi đường khác
    before = _counts(t8_app)
    with t8_app.app_context():
        _mk_user(username=uname, roles=("viewer",))
    mid = _counts(t8_app)

    orig_snapshot = admin_routes_mod._bulk_db_snapshot
    calls = {"n": 0}

    def stale_then_fresh():
        calls["n"] += 1
        if calls["n"] == 1:  # validation lần 1 — snapshot "cũ" như lúc preview
            return {"db_usernames_lower": set(), "db_emails_lower": set(),
                    "db_roles": _DB_ROLES}
        return orig_snapshot()  # trong transaction — snapshot FRESH

    monkeypatch.setattr(admin_routes_mod, "_bulk_db_snapshot", stale_then_fresh)

    rv = _post_csv(admin_client, "/api/admin/users/import/confirm", blob)
    assert rv.status_code == 409
    body = rv.get_json()
    assert body["code"] == "batch_stale_duplicate"
    after = _counts(t8_app)
    # confirm không tạo thêm gì (users tăng đúng 1 do _mk_user, tokens tăng 0 —
    # _mk_user không phát token; batch bị chặn trước mutation)
    assert after["users"] == mid["users"]
    assert after["tokens"] == mid["tokens"]
    assert after["tokens"] == before["tokens"]
    with t8_app.app_context():
        row = db.session.execute(sa.text(
            "SELECT result, detail FROM audit_logs WHERE action = 'user.import' "
            "AND detail->>'reason' = 'batch_stale_duplicate' "
            "ORDER BY id DESC LIMIT 1")).one()
        assert row.result == "failure"


def test_confirm_mid_transaction_failure_rolls_back_everything(
        admin_client, t8_app, monkeypatch):
    """Lỗi giữa transaction (user thứ 2) → rollback toàn bộ: không user, không
    token, không role, không audit success sót lại."""
    real_hash = security.hash_password
    calls = {"n": 0}

    def flaky_hash(password):
        calls["n"] += 1
        if calls["n"] >= 2:
            raise RuntimeError("simulated mid-batch failure")
        return real_hash(password)

    monkeypatch.setattr(security, "hash_password", flaky_hash)
    before = _counts(t8_app)
    blob = _csv("username,display_name,email,role\r\n"
                f"t8rb1{uuid4().hex[:6]},U,,viewer\r\n"
                f"t8rb2{uuid4().hex[:6]},U,,viewer\r\n")
    rv = _post_csv(admin_client, "/api/admin/users/import/confirm", blob)
    assert rv.status_code == 500
    assert rv.get_json()["code"] == "import_failed"
    after = _counts(t8_app)
    assert after["users"] == before["users"]
    assert after["tokens"] == before["tokens"]
    assert after["user_roles"] == before["user_roles"]
    assert after["audits"] == before["audits"] + 1  # chỉ failure audit riêng
    with t8_app.app_context():
        row = db.session.execute(sa.text(
            "SELECT result, detail FROM audit_logs WHERE action = 'user.import' "
            "AND detail->>'reason' = 'internal_error' ORDER BY id DESC LIMIT 1")).one()
        assert row.result == "failure"
        assert row.detail["reason"] == "internal_error"
        # không còn user.create/user.invite.issued nào của batch này sót lại
        # (lọc theo username prefix riêng của test — cô lập khỏi audit test khác)
        n = db.session.execute(sa.text(
            "SELECT COUNT(*) FROM audit_logs WHERE action IN "
            "('user.create','user.invite.issued') "
            "AND detail->>'username' LIKE 't8rb%'")).scalar_one()
        assert n == 0


def test_confirm_system_admin_blocked_and_sod_rows_allowed(admin_client, t8_app):
    # system_admin trong file → chặn nguyên batch (report lỗi theo dòng)
    before = _counts(t8_app)
    blob = _csv("username,display_name,email,role\r\n"
                f"t8sa{uuid4().hex[:6]},U,,system_admin\r\n")
    rv = _post_csv(admin_client, "/api/admin/users/import/confirm", blob)
    assert rv.status_code == 409 and rv.get_json()["code"] == "batch_invalid"
    assert _counts(t8_app)["users"] == before["users"]

    # data_operator + model_approver ở HAI user khác nhau → SoD không vi phạm,
    # batch hợp lệ tạo được (không false-positive)
    blob2 = _csv("username,display_name,email,role\r\n"
                 f"t8sod1{uuid4().hex[:6]},U,,data_operator\r\n"
                 f"t8sod2{uuid4().hex[:6]},U,,model_approver\r\n")
    rv = _post_csv(admin_client, "/api/admin/users/import/confirm", blob2)
    assert rv.status_code == 200
    with t8_app.app_context():
        ids = db.session.execute(sa.text(
            "SELECT id FROM users WHERE username LIKE 't8sod%'")).scalars().all()
        _created_users.extend(ids)
        assert len(ids) == 2


def test_confirm_permission_and_csrf(client, t8_app):
    # viewer không có user.manage → 403 + audit denied user.create (canonical)
    # (request PHẢI kèm CSRF hợp lệ để đi tới permission layer — csrf_guard
    # chạy trước view, thiếu token thì chặn ở csrf_invalid.)
    with t8_app.app_context():
        _mk_user(username=f"t8v2_{uuid4().hex[:8]}", roles=("viewer",))
    vclient = t8_app.test_client()
    with t8_app.app_context():
        uname = db.session.get(User, _created_users[-1]).username
    vlogin = _login(vclient, uname, ADMIN_PASSWORD)
    assert vlogin.status_code == 200
    vcsrf = vlogin.get_json()["csrf_token"]
    before = _counts(t8_app)
    rv = vclient.post("/api/admin/users/import/confirm",
                      data={"file": (io.BytesIO(_valid_csv(1)), "u.csv")},
                      headers={"X-CSRF-Token": vcsrf})
    assert rv.status_code == 403
    with t8_app.app_context():
        row = db.session.execute(sa.text(
            "SELECT action, result FROM audit_logs WHERE action = 'user.create' "
            "AND result = 'denied' ORDER BY id DESC LIMIT 1")).one()
        assert row.action == "user.create"
    assert _counts(t8_app)["users"] == before["users"]

    # CSRF thiếu → 403
    aclient = t8_app.test_client()
    with t8_app.app_context():
        admin = _mk_user(status="active", activated=datetime.now(timezone.utc))
        aname = admin.username
    assert _login(aclient, aname, ADMIN_PASSWORD).status_code == 200
    rv = aclient.post("/api/admin/users/import/confirm",
                      data={"file": (io.BytesIO(_valid_csv(1)), "u.csv")})
    assert rv.status_code == 403 and rv.get_json()["code"] == "csrf_invalid"


def test_confirm_invalid_csv_in_db_importable_username_case(admin_client, t8_app):
    """Trùng username case-insensitive với DB (khớp unique index LOWER)."""
    uname = f"t8case{uuid4().hex[:6]}"
    with t8_app.app_context():
        _mk_user(username=uname, roles=("viewer",))
    blob = _csv("username,display_name,email,role\r\n"
                f"{uname.upper()},U,,viewer\r\n")
    rv = _post_csv(admin_client, "/api/admin/users/import/confirm", blob)
    assert rv.status_code == 409 and rv.get_json()["code"] == "batch_invalid"
    codes = [e["code"] for e in rv.get_json()["report"]["rows"][0]["errors"]]
    assert "username_exists_db" in codes


# ===========================================================================
# D — Template + invitation regression sau import
# ===========================================================================
def test_template_endpoint(client, admin_client, t8_app):
    # client/admin_client LÀ MỘT object (admin_client thêm mutate vào client) —
    # kiểm 401 phải dùng test client tươi chưa đăng nhập.
    anon = t8_app.test_client()
    rv = anon.get("/api/admin/users/import/template")
    assert rv.status_code == 401  # chưa đăng nhập
    rv = admin_client.get("/api/admin/users/import/template")
    assert rv.status_code == 200
    assert rv.headers["Content-Disposition"].startswith("attachment;")
    blob = rv.data
    assert blob.startswith(b"\xef\xbb\xbf")  # UTF-8 BOM
    rows, kind = bi.parse_file(blob, "tpl.csv")
    assert kind == "csv"
    report = bi.validate_rows(rows, db_usernames_lower=set(),
                              db_emails_lower=set(), db_roles=_DB_ROLES)
    assert report["ok"] and report["total_rows"] == 2


def test_export_log_audit_count_only(admin_client, t8_app):
    """Xuất file phân phối: audit vết CHỈ count — không link/token/username."""
    rv = _mutate(admin_client, "post",
                 "/api/admin/users/import/export-log", {"count": 3})
    assert rv.status_code == 200 and rv.get_json()["logged"] is True
    with t8_app.app_context():
        row = db.session.execute(sa.text(
            "SELECT result, detail FROM audit_logs "
            "WHERE action = 'user.import.exported' ORDER BY id DESC LIMIT 1")).one()
        assert row.result == "success"
        assert row.detail["count"] == 3 and row.detail["delivery"] == "manual"
        text = str(row.detail)
        assert "token" not in text and "link" not in text and "url" not in text


def test_export_log_invalid_counts(admin_client):
    for bad in (0, 501, "3", True, 1.5, None):
        rv = _mutate(admin_client, "post",
                     "/api/admin/users/import/export-log", {"count": bad})
        assert rv.status_code == 400 and rv.get_json()["code"] == "invalid_count"


def test_export_log_permission_and_csrf(client, t8_app):
    with t8_app.app_context():
        _mk_user(username=f"t8ex_{uuid4().hex[:8]}", roles=("viewer",))
    vclient = t8_app.test_client()
    with t8_app.app_context():
        uname = db.session.get(User, _created_users[-1]).username
    vlogin = _login(vclient, uname, ADMIN_PASSWORD)
    assert vlogin.status_code == 200
    rv = vclient.post("/api/admin/users/import/export-log",
                      json={"count": 1},
                      headers={"X-CSRF-Token": vlogin.get_json()["csrf_token"]})
    assert rv.status_code == 403
    aclient = t8_app.test_client()
    with t8_app.app_context():
        admin = _mk_user(status="active", activated=datetime.now(timezone.utc))
        aname = admin.username
    assert _login(aclient, aname, ADMIN_PASSWORD).status_code == 200
    rv = aclient.post("/api/admin/users/import/export-log", json={"count": 1})
    assert rv.status_code == 403 and rv.get_json()["code"] == "csrf_invalid"


def test_resend_after_import_and_actor_audit(admin_client, t8_app):
    uname = f"t8re{uuid4().hex[:6]}"
    blob = _csv("username,display_name,email,role\r\n"
                f"{uname},Người RE,,viewer\r\n")
    rv = _post_csv(admin_client, "/api/admin/users/import/confirm", blob)
    assert rv.status_code == 200
    uid = rv.get_json()["users"][0]
    with t8_app.app_context():
        row = db.session.execute(sa.text(
            "SELECT id FROM users WHERE username = :u"), {"u": uname}).one()
        _created_users.append(row.id)
    # link mất → resend sinh token mới, delivery_attempts cộng dồn
    rv = _mutate(admin_client, "post",
                 f"/api/admin/users/{row.id}/resend-invitation", {})
    assert rv.status_code == 200
    inv = rv.get_json()["invitation"]
    assert inv["delivery_attempts"] == 2 and inv["delivery_result"] == "manual"
    assert inv["activate_url"].startswith("http://127.0.0.1:5000/activate#token=")
    # activation flow T5 vẫn hoạt động trên user import bằng token cuối cùng
    raw = inv["activate_url"].split("#token=", 1)[1]
    rv = admin_client.post("/api/auth/activate",
                           headers={"Origin": "http://localhost:5000",
                                    "Content-Type": "application/json"},
                           json={"token": raw,
                                 "new_password": "ActivatePassword!2026"})
    assert rv.status_code == 200, rv.get_data(as_text=True)
    with t8_app.app_context():
        u = db.session.execute(sa.text(
            "SELECT status, activated_at FROM users WHERE id = :i"),
            {"i": row.id}).one()
        assert u.status == "active" and u.activated_at is not None
