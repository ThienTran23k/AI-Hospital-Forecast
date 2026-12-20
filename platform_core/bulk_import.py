# -*- coding: utf-8 -*-
"""platform_core.bulk_import — T8: Import hàng loạt tài khoản (CSV/XLSX).

Phạm vi T8 (chính sách chủ dự án — PLAN-UI-ACCOUNT-ONBOARDING):
- File mẫu 4 cột: `username,display_name,email,role` — CSV UTF-8/UTF-8-BOM
  hoặc XLSX (openpyxl đã pin — KHÔNG thêm dependency). Tương thích Excel
  Windows-VN: delimiter ';' hoặc tab tự nhận biết qua header line, encoding
  fallback cp1258 khi không decode được UTF-8 (header validation vẫn là
  cổng chặn — file sai cột/cấu trúc bị từ chối như cũ).
- KHÔNG có cột mật khẩu/token: tài khoản tạo ở `pending_activation`,
  onboarding qua luồng invitation T5 (Manual Delivery).
- Validation tái dụng đúng semantics Admin create-user (admin_routes.create_user):
  username strip+lower (D-37), email tùy chọn phải chứa '@', so khớp trùng
  case-insensitive (khớp unique functional index LOWER(username) / lower(email)),
  role strip + exact-case match với roles DB.
- Lệch duy nhất so với manual creation (đã duyệt trong đặc tả T8 V.5.3
  "kiểm tra field quá dài" + V.1 "file không được phép tạo system_admin"):
  * Giới hạn độ dài field rộng rãi để chặn rác vô hạn từ file
    (username ≤ 64, display_name ≤ 128, email ≤ 254 — RFC 5321).
  * `system_admin` bị TỪ CHỐI trên đường bulk (`role_not_allowed_bulk`) —
    manual creation vẫn là đường duy nhất tạo system_admin.
- Parse THUẦN (không đụng DB): routes truyền snapshot DB vào
  `validate_rows()` — unit test được mà không cần DB; routes vẫn tự
  re-check fresh trong transaction confirm (không tin preview).
- Formula/CSV-injection: cell có giá trị chuỗi bắt đầu bằng '=' bị từ chối
  (`formula_not_allowed`) trên MỌI field. openpyxl chạy `read_only=True,
  data_only=True` — chỉ ĐỌC giá trị cache, KHÔNG bao giờ thực thi công thức
  hay macro (xlsm bị chặn ở extension).
- Giới hạn upload: 5 MB, ≤ 500 dòng dữ liệu, không lưu file, không dùng
  filename làm đường dẫn filesystem.
- Preview = no-write tuyệt đối: module này không import db, không ghi gì.
"""
import csv
import io
import re

MAX_FILE_BYTES = 5 * 1024 * 1024          # 5 MB — tổng dung lượng file
MAX_DATA_ROWS = 500                        # tối đa 500 dòng dữ liệu
MAX_ROW_SCAN = MAX_DATA_ROWS + 100         # trần dòng vật lý khi đọc (dư cho dòng trống)
MAX_HEADER_COLUMNS = 16                    # chặn dòng header quái dị
CONTENT_LENGTH_OVERHEAD = 1 * 1024 * 1024  # cho phép multipart overhead

COLUMNS = ("username", "display_name", "email", "role")
REQUIRED_COLUMNS = ("username", "display_name", "role")
OPTIONAL_COLUMNS = ("email",)

USERNAME_MAX = 64
DISPLAY_NAME_MAX = 128
EMAIL_MAX = 254

# Role bị cấm trên đường bulk — tạo system_admin chỉ qua manual creation.
BULK_BLOCKED_ROLES = frozenset({"system_admin"})

# Cell "nguy hiểm" khi giá trị chuỗi bắt đầu bằng các ký tự này (= là công
# thức/CSV-injection; các ký tự còn lại dùng chung quy tắc hiển thị).
FORMULA_PREFIXES = ("=",)

# Email "sai định dạng" theo đúng rule manual creation: phải chứa '@'
# (không thêm regex chặt hơn manual — chỉ kiểm '@' như create_user).
EMAIL_MINIMAL_RE = re.compile(r"@")

XLSX_MAGIC = b"PK\x03\x04"
TEMPLATE_NAME = "user-import-template.csv"

TEMPLATE_HEADER = "username,display_name,email,role"
TEMPLATE_ROWS = (
    "nguyenvana,Nguyen Van A,nguyenvana@example.com,viewer",
    "tranthib,Tran Thi B,tranthib@example.com,data_operator",
)


# ---------------------------------------------------------------------------
# Lỗi cấu trúc file (không theo dòng)
# ---------------------------------------------------------------------------
class FileFormatError(ValueError):
    """File sai cấu trúc không thể parse — `code` để route map message."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


def template_csv() -> bytes:
    """Nội dung file mẫu CSV — UTF-8 BOM để Excel mở tiếng Việt đúng."""
    lines = [TEMPLATE_HEADER, *TEMPLATE_ROWS]
    return ("\ufeff" + "\r\n".join(lines) + "\r\n").encode("utf-8")


def _cell_to_str(value) -> str:
    """Chuyển giá trị cell thô thành chuỗi (không normalize — normalize là
    phần validation hiển thị trong preview)."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _decode_csv_text(blob: bytes) -> str:
    """Decode CSV: UTF-8/UTF-8-BOM trước (định dạng chuẩn của template); fallback
    cp1258 (ANSI tiếng Việt) cho file Excel lưu dạng 'CSV' thường trên Windows
    Việt Nam — header validation phía sau là cổng chặn thật, decode sai chỉ
    tạo garbage không bao giờ khớp header 4 cột nên không bỏ qua lỗi nào."""
    try:
        return blob.decode("utf-8-sig")
    except UnicodeDecodeError:
        pass
    try:
        return blob.decode("cp1258")
    except UnicodeDecodeError as exc:
        raise FileFormatError(
            "invalid_file",
            f"File không phải UTF-8 hợp lệ ({exc}) — lưu file dạng "
            "'CSV UTF-8' trong Excel hoặc giữ nguyên file mẫu.") from exc


def _sniff_delimiter(first_line: str) -> str:
    """Chọn delimiter cho dòng header: ',' (template chuẩn) — nhưng Excel trên
    Windows locale dùng ',' làm dấu thập phân (Việt Nam...) lưu CSV bằng ';'
    hoặc tab. Chọn delimiter xuất hiện nhiều hơn trong header line; header sai
    sau đó vẫn bị _parse_header từ chối như thường."""
    counts = {",": first_line.count(","), ";": first_line.count(";"),
              "\t": first_line.count("\t")}
    best = max(counts, key=lambda d: counts[d])
    return best if counts[best] > 0 and counts[best] >= counts[","] else ","


def _read_csv_rows(blob: bytes) -> "list[tuple[int, list[str]]]":
    """CSV bytes → [(số dòng vật lý theo file, [cell])]. utf-8-sig tự bỏ BOM."""
    text = _decode_csv_text(blob)
    if "\x00" in text:
        raise FileFormatError("corrupt_file", "File chứa ký tự NUL — không phải CSV hợp lệ.")
    first_line = next((ln for ln in text.splitlines() if ln.strip() != ""), "")
    delimiter = _sniff_delimiter(first_line)
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
    rows = []
    for row in reader:
        rows.append((reader.line_num, row))
        if len(rows) > MAX_ROW_SCAN:
            raise FileFormatError(
                "file_too_many_rows",
                f"File có nhiều hơn {MAX_DATA_ROWS} dòng dữ liệu (giới hạn T8).")
        if len(row) > MAX_HEADER_COLUMNS + 8:
            raise FileFormatError("corrupt_file", "Dòng có quá nhiều cột — kiểm tra lại file.")
    return rows


def _read_xlsx_rows(blob: bytes) -> "list[tuple[int, list[str]]]":
    """XLSX bytes → [(số dòng theo Excel (1-based), [cell])].

    openpyxl read_only=True (stream, không nạp cả workbook vào RAM) +
    data_only=True (chỉ giá trị cache — KHÔNG thực thi công thức). Chỉ sheet
    đầu tiên; dừng cứng sau MAX_DATA_ROWS + 2 dòng (chặn file bloat).
    """
    from openpyxl import load_workbook  # import cục bộ — parser CSV không cần

    if not blob.startswith(XLSX_MAGIC):
        raise FileFormatError("invalid_file", "File .xlsx phải là file ZIP/XLSX thật (magic PK).")
    try:
        wb = load_workbook(io.BytesIO(blob), read_only=True, data_only=True)
    except Exception as exc:  # noqa: BLE001 — openpyxl ném nhiều loại lỗi file hỏng
        raise FileFormatError("corrupt_file", f"File XLSX hỏng hoặc không đọc được ({exc}).") from exc
    try:
        ws = wb.worksheets[0] if wb.worksheets else None
        if ws is None:
            raise FileFormatError("no_sheet", "File XLSX không có worksheet nào.")
        rows = []
        for row_idx, row in enumerate(ws.iter_rows(values_only=True), start=1):
            cells = [_cell_to_str(v) for v in row]
            if len(cells) > MAX_HEADER_COLUMNS + 8:
                raise FileFormatError("corrupt_file", "Dòng có quá nhiều cột — kiểm tra lại file.")
            rows.append((row_idx, cells))
            if row_idx > MAX_ROW_SCAN:
                raise FileFormatError(
                    "file_too_many_rows",
                    f"File có nhiều hơn {MAX_DATA_ROWS} dòng dữ liệu (giới hạn T8).")
        return rows
    finally:
        wb.close()


def parse_file(blob: bytes, filename: str) -> "tuple[list[tuple[int, list[str]]], str]":
    """Chọn parser theo extension + kiểm dung lượng. Trả (rows, kind).

    - Extension cho phép: .csv, .xlsx (không phân biệt hoa/thường).
    - Dung lượng > MAX_FILE_BYTES → FileFormatError('file_too_large').
    - .xlsx phải có magic ZIP thật; CSV phải decode UTF-8 được.
    filename KHÔNG bao giờ dùng làm đường dẫn filesystem — chỉ để đoán format.
    """
    if blob is None or len(blob) == 0:
        raise FileFormatError("file_empty", "File rỗng — không có nội dung để import.")
    if len(blob) > MAX_FILE_BYTES:
        raise FileFormatError("file_too_large",
                              f"File vượt quá giới hạn {MAX_FILE_BYTES // (1024 * 1024)} MB.")
    ext = (filename or "").rsplit(".", 1)[-1].lower() if "." in (filename or "") else ""
    if ext == "csv":
        return _read_csv_rows(blob), "csv"
    if ext == "xlsx":
        return _read_xlsx_rows(blob), "xlsx"
    raise FileFormatError("invalid_extension",
                          "Chỉ nhận file .csv (UTF-8) hoặc .xlsx — nhận được "
                          f"'{ext or 'không rõ phần mở rộng'}'.")


# ---------------------------------------------------------------------------
# Header + per-row validation
# ---------------------------------------------------------------------------
def _parse_header(header_cells):
    """Header → (col_index_map, error | None). Header phải đúng 4 cột known
    (thiếu cột bắt buộc / thừa cột lạ / trùng tên đều là lỗi cấu trúc)."""
    names = [c.strip() for c in header_cells if c.strip() != ""]
    seen, dupes = set(), set()
    for n in names:
        if n in seen:
            dupes.add(n)
        seen.add(n)
    if dupes:
        return None, ("header_duplicate_columns",
                      f"Header có cột trùng tên: {sorted(dupes)}.")
    missing = [c for c in REQUIRED_COLUMNS if c not in seen]
    unknown = [n for n in seen if n not in COLUMNS]
    if missing:
        return None, ("header_missing_columns",
                      f"Header thiếu cột bắt buộc: {missing}. "
                      f"Header đúng: {','.join(COLUMNS)}.")
    if unknown:
        return None, ("header_unknown_columns",
                      f"Header có cột không thuộc mẫu: {unknown}. "
                      f"Header đúng: {','.join(COLUMNS)}.")
    return {name: idx for idx, name in enumerate(header_cells)
            if name.strip() in COLUMNS}, None


def _field_errors(value: str, *, required: bool, max_len: int, field: str,
                  email: bool = False):
    """Validate 1 cell → list[{field, code, message}]. KHÔNG normalize ở đây —
    trả cả giá trị đã normalize để caller hiển thị/ghi DB nhất quán."""
    errors = []
    stripped = value.strip()
    if stripped == "":
        if required:
            errors.append({"field": field, "code": f"missing_{field}",
                           "message": f"{field} bắt buộc nhưng dòng này để trống."})
        return errors, None
    if any(stripped.startswith(p) for p in FORMULA_PREFIXES):
        errors.append({"field": field, "code": "formula_not_allowed",
                       "message": f"{field} bắt đầu bằng '=' — công thức/câu lệnh "
                                  "không được phép trong dữ liệu import."})
        return errors, None
    if len(stripped) > max_len:
        errors.append({"field": field, "code": f"{field}_too_long",
                       "message": f"{field} dài {len(stripped)} ký tự — vượt giới hạn "
                                  f"{max_len}."})
        return errors, None
    if email and EMAIL_MINIMAL_RE.search(stripped) is None:
        errors.append({"field": field, "code": "invalid_email",
                       "message": "email sai định dạng (phải chứa '@') — đúng rule "
                                  "tạo-user thủ công."})
        return errors, None
    return errors, stripped


def validate_rows(parsed_rows, *, db_usernames_lower: "set[str]",
                  db_emails_lower: "set[str]", db_roles: "set[str]") -> dict:
    """Validate toàn bộ dòng đã parse — THUẦN (không đụng DB).

    Normalization đúng như manual creation (create_user):
    - username: strip().lower() (D-37)
    - display_name: strip()
    - email: strip() — so trùng theo lower (manual so func.lower(email))
    - role: strip() — exact-case match (manual so tên role nguyên văn)

    Snapshot DB truyền vào từ routes: tập username lower, email lower,
    tên role. Duplicates trong file phát hiện trên giá trị đã normalize.

    Trả report dict — bao gồm CẢ giá trị normalize (để preview hiển thị
    đúng những gì sẽ được ghi, thỏa "không sửa ngầm không báo cho Admin").
    """
    if not parsed_rows:
        raise FileFormatError("file_empty", "File không có dòng nào (kể cả header).")

    header_idx, header_err = _parse_header(parsed_rows[0][1])
    if header_err is None:
        # trần dòng dữ liệu đếm trên dòng KHÔNG trống — dòng trống đuôi file
        # (Excel thường kéo dãn used range) không bị tính oan.
        data_rows_scan = sum(
            1 for _line, cells in parsed_rows[1:]
            if not all(cells[i].strip() == "" if i < len(cells) else True
                       for i in header_idx.values()))
        if data_rows_scan > MAX_DATA_ROWS:
            return {
                "ok": False,
                "structural_error": {
                    "code": "file_too_many_rows",
                    "message": f"File có {data_rows_scan} dòng dữ liệu — vượt giới hạn "
                               f"{MAX_DATA_ROWS} dòng (T8). Sửa file và upload lại."},
                "total_rows": 0, "empty_rows_skipped": 0,
                "valid_rows": 0, "error_rows": 0, "rows": [],
            }
    if header_err is not None:
        return {
            "ok": False,
            "structural_error": {"code": header_err[0], "message": header_err[1]},
            "total_rows": 0, "empty_rows_skipped": 0,
            "valid_rows": 0, "error_rows": 0, "rows": [],
        }

    rows = []
    seen_usernames: dict = {}   # normalized -> line đầu tiên
    seen_emails: dict = {}
    empty_skipped = 0
    error_rows = 0

    for line_no, cells in parsed_rows[1:]:
        # dòng hoàn toàn trống (mọi cột known đều rỗng) → bỏ qua, đếm thống kê
        if all(cells[i].strip() == "" if i < len(cells) else True
               for i in header_idx.values()):
            empty_skipped += 1
            continue
        errors = []

        def cell(col):
            idx = header_idx.get(col)
            return cells[idx] if idx is not None and idx < len(cells) else ""

        e_username, stripped_username = _field_errors(
            cell("username"), required=True, max_len=USERNAME_MAX, field="username")
        errors.extend(e_username)
        e_display, norm_display = _field_errors(
            cell("display_name"), required=True, max_len=DISPLAY_NAME_MAX,
            field="display_name")
        errors.extend(e_display)
        e_email, norm_email = _field_errors(
            cell("email"), required=False, max_len=EMAIL_MAX, field="email",
            email=True)
        errors.extend(e_email)
        e_role, norm_role = _field_errors(
            cell("role"), required=True, max_len=64, field="role")
        errors.extend(e_role)

        # username — normalize lower (giống manual) + duplicate checks
        norm_username = (stripped_username or "").strip().lower()
        if norm_username:
            if norm_username in seen_usernames:
                errors.append({
                    "field": "username", "code": "duplicate_username_in_file",
                    "message": f"username trùng với dòng {seen_usernames[norm_username]} "
                               "trong cùng file (so khớp chữ thường)."})
            else:
                seen_usernames[norm_username] = line_no
            if norm_username in db_usernames_lower:
                errors.append({
                    "field": "username", "code": "username_exists_db",
                    "message": "username đã tồn tại trong hệ thống (so khớp "
                               "không phân biệt hoa/thường)."})

        # email — tùy chọn; so trùng lower (giống manual func.lower(email))
        if norm_email:
            email_lower = norm_email.lower()
            if email_lower in seen_emails:
                errors.append({
                    "field": "email", "code": "duplicate_email_in_file",
                    "message": f"email trùng với dòng {seen_emails[email_lower]} "
                               "trong cùng file."})
            else:
                seen_emails[email_lower] = line_no
            if email_lower in db_emails_lower:
                errors.append({
                    "field": "email", "code": "email_exists_db",
                    "message": "email đã tồn tại trong hệ thống."})

        # role — exact-case với DB (giống manual), chặn system_admin trên bulk
        if norm_role:
            if norm_role not in db_roles:
                errors.append({
                    "field": "role", "code": "unknown_role",
                    "message": f"role '{norm_role}' không tồn tại trong hệ thống."})
            elif norm_role in BULK_BLOCKED_ROLES:
                errors.append({
                    "field": "role", "code": "role_not_allowed_bulk",
                    "message": "system_admin không được tạo qua import hàng loạt "
                               "— dùng chức năng tạo người dùng thủ công."})

        if errors:
            error_rows += 1
        rows.append({
            "line": line_no,
            "status": "error" if errors else "ok",
            "username": norm_username,
            "username_raw": stripped_username or "",
            "display_name": norm_display,
            "email": norm_email,
            "role": norm_role,
            "errors": errors,
        })

    valid_rows = len(rows) - error_rows
    return {
        "ok": valid_rows == len(rows),
        "structural_error": None,
        "total_rows": len(rows),
        "empty_rows_skipped": empty_skipped,
        "valid_rows": valid_rows,
        "error_rows": error_rows,
        "rows": rows,
    }


def parse_and_validate(blob: bytes, filename: str, *, db_usernames_lower,
                       db_emails_lower, db_roles) -> dict:
    """Parser + validation một bước cho routes — raise FileFormatError với
    lỗi cấu trúc không thể parse (route map sang HTTP 400/413)."""
    rows, kind = parse_file(blob, filename)
    report = validate_rows(rows, db_usernames_lower=db_usernames_lower,
                           db_emails_lower=db_emails_lower, db_roles=db_roles)
    report["kind"] = kind
    return report
