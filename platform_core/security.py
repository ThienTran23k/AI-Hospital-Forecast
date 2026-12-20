# -*- coding: utf-8 -*-
"""platform_core.security — B6: mật khẩu, token, last-admin guard.

- Password: Argon2id (argon2-cffi) đúng tham số Architecture §6 — memory 64MB,
  time 3, parallelism 4. KHÔNG pbkdf2/werkzeug cho password.
- Token: 64-byte (`secrets.token_urlsafe`) — server chỉ lưu `sha256(token)`
  hex; token gốc trả đúng 1 lần, không bao giờ log (§6, §9).
- Last-admin guard: `enforce_last_admin()` theo §7.4 — advisory transaction
  lock `pg_advisory_xact_lock(ADMIN_SET_LOCK_KEY)`; caller mở transaction,
  gọi hàm này BÊN TRONG, rồi mutation + audit cùng transaction, COMMIT (khóa
  tự giải phóng). Isolation READ COMMITTED mặc định — không REPEATABLE READ
  (D-42): statement sau khi có khóa tạo snapshot mới, thấy commit mới nhất.

Hai miền khóa khác nhau: ADMIN_SET_LOCK_KEY (DB admin-set) ≠ MODEL_STATE_LOCK
(RAM/file model — app.py). Không khóa lồng (§7.4).
"""
import hashlib
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from sqlalchemy import text

from platform_core.password_blocklist import BLOCKLIST

# Khóa cố định cho pg_advisory_xact_lock bảo vệ System Admin cuối cùng
# (Architecture v2.0 §7.4 — Decision D-11).
ADMIN_SET_LOCK_KEY = 7411000001

# Tham số Argon2id §6 (memory_cost đơn vị KiB — 65536 KiB = 64MB).
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536  # 64MB
ARGON2_PARALLELISM = 4
TOKEN_BYTES = 64

# Reset password (Architecture §6.1/D-03): token một-lần, hạn 30 phút.
RESET_TOKEN_TTL_MINUTES = 30

# Password policy (T4 — chính sách chủ dự án duyệt 21/11/2026):
# - Min 15 / max 64 ký tự (len() đếm code points Unicode — khớp đúng chuỗi
#   được UTF-8 encode ở hash/verify bên dưới).
# - KHÔNG bắt buộc tổ hợp chữ hoa/thường/số/đặc biệt; cho phép khoảng trắng
#   và Unicode; KHÔNG trim, KHÔNG truncate — validate trên chuỗi gốc nguyên vẹn.
#   NGOẠI LỆ (duyệt bổ sung 21/11/2026): mật khẩu chỉ gồm khoảng trắng
#   (whitespace-only) bị từ chối — entropy = 0.
# - KHÔNG có Unicode normalization: argon2-cffi encode str → UTF-8 nguyên bản
#   ở CẢ hash và verify (probe 21/11/2026: NFC ≠ NFD là hai mật khẩu khác
#   nhau, nhất quán hai phía). Thêm normalize sẽ phá hash của tài khoản hiện
#   có — vì vậy giữ nguyên hành vi encode, chỉ thêm kiểm tra mới bên trên.
# - Không bắt buộc đổi mật khẩu định kỳ (không có trường expiry nào).
PASSWORD_MIN_LENGTH = 15
PASSWORD_MAX_LENGTH = 64

# Tên role/status dùng trong đếm admin — canonical per D-37.
SYSTEM_ADMIN_ROLE = "system_admin"
ACTIVE_STATUS = "active"

_hasher = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_COST,
    parallelism=ARGON2_PARALLELISM,
)


class LastAdminViolation(RuntimeError):
    """(hiện hành − mất) < 1 admin active — caller phải rollback; API GĐ3 → 409
    `last_admin_protection` + audit denied bằng transaction riêng (§7.4)."""


def hash_password(password: str) -> str:
    """Argon2id — đúng tham số §6. Salt ngẫu nhiên mỗi lần gọi."""
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify Argon2id — sai mật khẩu/hash hỏng/sai format → False, không raise.

    Fail-closed: mọi trường hợp không verify được tích cực (mật khẩu sai, hash
    hỏng/không parse được — kể cả hash rác chứa ký tự non-ASCII khiến argon2
    ném UnicodeEncodeError/ValueError trước khi parse) đều trả False.
    """
    try:
        _hasher.verify(password_hash, password)
        return True
    except (VerifyMismatchError, VerificationError, InvalidHashError, ValueError):
        return False


def generate_token(nbytes: int = TOKEN_BYTES) -> str:
    """Token opaque 64-byte entropy, URL-safe — trả đúng 1 lần cho client."""
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    """sha256(token) hex — giá trị duy nhất lưu vào auth_sessions/
    password_reset_tokens.token_hash (§6: không lưu token gốc)."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def validate_password_policy(password: str, *, username=None, email=None,
                             display_name=None):
    """T4 — chính sách mật khẩu dùng chung (change-password, reset-password,
    và chuẩn bị sẵn cho `/api/auth/activate` ở T5).

    Chính sách chủ dự án duyệt 21/11/2026 — chỉ chặn bằng ĐỘ DÀI + blocklist
    exact-match + trùng thông tin tài khoản; KHÔNG có luật tổ hợp ký tự.

    - Min `PASSWORD_MIN_LENGTH` (15) / max `PASSWORD_MAX_LENGTH` (64) ký tự,
      đếm bằng `len()` (code points — đúng chuỗi sẽ được Argon2id UTF-8
      encode nhất quán ở cả hash và verify, không normalize).
    - Cho phép khoảng trắng và mọi ký tự Unicode; KHÔNG trim, KHÔNG truncate —
      validate trên chuỗi gốc đúng như client gửi. NGOẠI LỆ (duyệt bổ sung
      21/11/2026): mật khẩu không rỗng nhưng chỉ gồm khoảng trắng/tab
      (`password.isspace()`) bị từ chối với code `password_blocked` —
      passphrase có khoảng trắng ở giữa vẫn hợp lệ.
    - Blocklist: `password_blocklist.BLOCKLIST` — 1000 mật khẩu phổ biến nhất
      (SecLists `10k-most-common.txt`, top-1000, fetch 21/11/2026) + thuật ngữ
      riêng hệ thống. So khớp **casefold equality TOÀN BỘ mật khẩu** — KHÔNG
      substring, KHÔNG xóa khoảng trắng trước khi so (mật khẩu chứa
      "hospital"/"forecast" hợp lệ nếu không bằng nguyên văn một mục).
      Đây là danh sách cục bộ nhỏ — KHÔNG phải kiểm tra toàn bộ mật khẩu bị
      lộ (không HIBP); giới hạn ghi rõ trong docstring blocklist.
    - Trùng thông tin tài khoản: từ chối khi mật khẩu casefold-bằng
      username/email/display_name (nếu caller truyền context; so TOÀN BỘ
      chuỗi, không substring).
    - Không bắt buộc đổi mật khẩu định kỳ.

    Trả về:
        None                     — mật khẩu đạt policy.
        (code, message)          — vi phạm; code ∈ {
            "password_too_short", "password_too_long", "password_blocked"}.
        message là thông báo hiển thị được cho người dùng và KHÔNG chứa nội
        dung mật khẩu; caller ghi audit chỉ với `code`, không bao giờ ghi
        mật khẩu vào audit/log (§9, D-15).
    """
    if len(password) < PASSWORD_MIN_LENGTH:
        return ("password_too_short",
                f"Mật khẩu phải có ít nhất {PASSWORD_MIN_LENGTH} ký tự "
                f"(hiện {len(password)} ký tự).")
    if len(password) > PASSWORD_MAX_LENGTH:
        return ("password_too_long",
                f"Mật khẩu không được vượt quá {PASSWORD_MAX_LENGTH} ký tự.")

    # Whitespace-only (duyệt bổ sung 21/11/2026): không rỗng nhưng chỉ gồm
    # khoảng trắng/tab → entropy = 0. ĐẶT SAU các check độ dài — 14 dấu cách
    # vẫn password_too_short, 65 dấu cách vẫn password_too_long; passphrase
    # có khoảng trắng ở giữa vẫn đạt. `"".isspace()` là False nhưng chuỗi
    # rỗng không bao giờ tới đây (bị min length chặn trước).
    if password.isspace():
        return ("password_blocked",
                "Mật khẩu chỉ gồm khoảng trắng — không hợp lệ. "
                "Vui lòng chọn mật khẩu khác.")

    folded = password.casefold()
    if folded in BLOCKLIST:
        return ("password_blocked",
                "Mật khẩu nằm trong danh sách bị từ chối (phổ biến, dễ đoán "
                "hoặc trùng thông tin tài khoản). Vui lòng chọn mật khẩu khác.")
    for value in (username, email, display_name):
        if value and folded == str(value).casefold():
            return ("password_blocked",
                    "Mật khẩu nằm trong danh sách bị từ chối (phổ biến, dễ đoán "
                    "hoặc trùng thông tin tài khoản). Vui lòng chọn mật khẩu khác.")
    return None


_COUNT_ACTIVE_ADMINS_SQL = text(
    "SELECT COUNT(*) FROM user_roles ur "
    "JOIN roles r ON r.id = ur.role_id "
    "JOIN users u ON u.id = ur.user_id "
    "WHERE r.name = :role_name AND u.status = :status"
)

_COUNT_ACTIVE_ADMINS_AMONG_SQL = text(
    "SELECT COUNT(*) FROM user_roles ur "
    "JOIN roles r ON r.id = ur.role_id "
    "JOIN users u ON u.id = ur.user_id "
    "WHERE r.name = :role_name AND u.status = :status "
    "AND ur.user_id = ANY(:user_ids)"
)


def _count_active_admins(session) -> int:
    """Số user active đang giữ system_admin — trong transaction hiện hành."""
    return session.execute(
        _COUNT_ACTIVE_ADMINS_SQL,
        {"role_name": SYSTEM_ADMIN_ROLE, "status": ACTIVE_STATUS},
    ).scalar_one()


def _count_active_admins_among(session, user_ids) -> int:
    """Số user trong `user_ids` hiện đang là admin active."""
    ids = sorted(set(user_ids))
    if not ids:
        return 0
    return session.execute(
        _COUNT_ACTIVE_ADMINS_AMONG_SQL,
        {"role_name": SYSTEM_ADMIN_ROLE, "status": ACTIVE_STATUS, "user_ids": ids},
    ).scalar_one()


def enforce_last_admin(session, losing_user_ids=()) -> int:
    """Guard last-admin (§7.4) — gọi BÊN TRƯƠNG transaction đang mở.

    Trình tự đúng của caller (mọi đường đi đổi tập admin):
        BEGIN (mặc định READ COMMITTED — D-42)
        → enforce_last_admin(session, ids_sắp_mất_admin)   [hàm này]
        → mutation + audit CÙNG transaction
        → COMMIT (khóa advisory tự giải phóng)

    Hàm: (1) `pg_advisory_xact_lock(ADMIN_SET_LOCK_KEY)` — request sau block
    đến khi transaction này kết thúc; (2) đếm admin active hiện hành (statement
    sau khóa → thấy commit mới nhất); (3) nếu số admin active sau khi các user
    trong `losing_user_ids` mất quyền < 1 → raise LastAdminViolation — caller
    rollback; API GĐ3 trả 409 last_admin_protection + audit denied (transaction
    riêng). KHÔNG commit/rollback bên trong hàm.

    Đếm chỉ tính `users.status = 'active'` — admin locked/disabled không giữ
    bất biến "luôn có ≥1 admin active".

    Trả về số admin active hiện hành (tiện log/audit).
    """
    session.execute(
        text("SELECT pg_advisory_xact_lock(:key)"), {"key": ADMIN_SET_LOCK_KEY}
    )
    current = _count_active_admins(session)
    losing_ids = set(losing_user_ids)
    if not losing_ids:
        return current
    losing = _count_active_admins_among(session, losing_ids)
    if current - losing < 1:
        raise LastAdminViolation(
            f"last_admin_protection: chỉ còn {current} admin active và tất cả "
            f"{losing} user sắp mất quyền trong {sorted(losing_ids)} — "
            "từ chối để đảm bảo luôn có ≥1 user active giữ system_admin (§7.4)"
        )
    return current
