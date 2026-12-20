# -*- coding: utf-8 -*-
"""Unit test platform_core.security — B6 (T-6-1..T-6-5) + static T-6-6.

KHÔNG đụng DB (T-6 là test Unit — Registry không đánh dấu [db]): enforce_last_admin
được kiểm bằng FakeSession ghi lại lệnh execute + monkeypatch các hàm đếm.

Quy ước PASS trung thực (§2.8): mỗi test chỉ PASS khi chạy thật.
"""
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from platform_core import security
from platform_core.security import (
    ADMIN_SET_LOCK_KEY,
    ARGON2_MEMORY_COST,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    LastAdminViolation,
    enforce_last_admin,
    generate_token,
    hash_password,
    hash_token,
    verify_password,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"


class FakeSession:
    """Ghi lại mọi lệnh execute (statement, params) — không đụng DB thật."""

    def __init__(self):
        self.executed = []

    def execute(self, statement, params=None):
        self.executed.append((str(statement), dict(params or {})))
        return SimpleNamespace(scalar_one=lambda: 0)


# ---------------------------------------------------------------------------
# T-6-1: Argon2id đúng tham số §6 + verify đúng/sai/hash hỏng
# ---------------------------------------------------------------------------
def test_t6_1_argon2id_params_and_verify():
    h = hash_password("MậtKhẩu@Đúng123")
    assert h.startswith("$argon2id$"), f"Không phải argon2id: {h[:16]}…"
    m = re.match(r"\$argon2id\$v=(\d+)\$m=(\d+),t=(\d+),p=(\d+)\$", h)
    assert m, "Format Argon2 không nhận diện được"
    assert int(m.group(2)) == ARGON2_MEMORY_COST == 65536, "memory phải 64MB"
    assert int(m.group(3)) == ARGON2_TIME_COST == 3, "time_cost phải 3"
    assert int(m.group(4)) == ARGON2_PARALLELISM == 4, "parallelism phải 4"
    assert verify_password(h, "MậtKhẩu@Đúng123") is True
    assert verify_password(h, "sai rồi") is False
    assert verify_password(h, "") is False
    # Hash hỏng / sai thuật toán → False, không raise (fail-closed)
    assert verify_password("not-a-hash", "MậtKhẩu@Đúng123") is False
    assert verify_password("không-phải-hash", "MậtKhẩu@Đúng123") is False  # non-ASCII rác
    pbkdf2_like = "pbkdf2:sha256:600000$abc$def"
    assert verify_password(pbkdf2_like, "MậtKhẩu@Đúng123") is False


# ---------------------------------------------------------------------------
# T-6-2: salt ngẫu nhiên — cùng mật khẩu → hash khác nhau, verify đều đúng
# ---------------------------------------------------------------------------
def test_t6_2_hash_random_salt_unique():
    h1 = hash_password("CùngMậtKhẩu")
    h2 = hash_password("CùngMậtKhẩu")
    assert h1 != h2, "Hai lần hash cùng mật khẩu phải khác nhau (salt ngẫu nhiên)"
    assert verify_password(h1, "CùngMậtKhẩu") is True
    assert verify_password(h2, "CùngMậtKhẩu") is True


# ---------------------------------------------------------------------------
# T-6-3: token 64-byte + hash_token sha256 hex
# ---------------------------------------------------------------------------
def test_t6_3_token_and_hash_token():
    tokens = [generate_token() for _ in range(200)]
    assert all(len(t) == 86 for t in tokens), "token_urlsafe(64) phải 86 ký tự"
    assert all(re.fullmatch(r"[A-Za-z0-9_\-]+", t) for t in tokens), "phải URL-safe"
    assert len(set(tokens)) == 200, "token phải duy nhất qua 200 mẫu"
    t = tokens[0]
    digest = hash_token(t)
    assert re.fullmatch(r"[0-9a-f]{64}", digest), "phải sha256 hex lowercase 64 ký tự"
    assert hash_token(t) == digest, "hash_token phải deterministic"
    assert hash_token(t) != hash_token(tokens[1]), "input khác → hash khác"


# ---------------------------------------------------------------------------
# T-6-4: enforce_last_admin — advisory lock đúng key + vi phạm/cho qua
# ---------------------------------------------------------------------------
def test_t6_4_enforce_last_admin_lock_and_decision(monkeypatch):
    monkeypatch.setattr(security, "_count_active_admins", lambda s: 1)
    monkeypatch.setattr(security, "_count_active_admins_among", lambda s, ids: 1)
    fake = FakeSession()
    with pytest.raises(LastAdminViolation):
        enforce_last_admin(fake, losing_user_ids=[5])
    # Advisory lock được gọi đúng key, TRƯỚC khi đếm
    lock_calls = [p for st, p in fake.executed if "pg_advisory_xact_lock" in st]
    assert lock_calls == [{"key": ADMIN_SET_LOCK_KEY}], f"lock sai: {lock_calls}"
    assert fake.executed[0][1] == {"key": 7411000001}, "lock phải là lệnh đầu tiên"

    fake2 = FakeSession()
    monkeypatch.setattr(security, "_count_active_admins", lambda s: 2)
    monkeypatch.setattr(security, "_count_active_admins_among", lambda s, ids: 1)
    result = enforce_last_admin(fake2, losing_user_ids=[5])
    assert result == 2, "còn ≥1 admin active sau mutation → cho qua, trả current"
    assert not any("LastAdminViolation" in st for st, _ in fake2.executed)


# ---------------------------------------------------------------------------
# T-6-5: enforce_last_admin — chỉ đếm admin ACTIVE; user không phải admin
#        bị mất quyền khác không chặn (losing=0 → cho qua)
# ---------------------------------------------------------------------------
def test_t6_5_enforce_last_admin_active_only(monkeypatch):
    # 2 dòng user_roles admin trong DB nhưng 1 user đã disabled → active=1;
    # mất đúng user active duy nhất → vi phạm (dù "2 dòng" tồn tại).
    monkeypatch.setattr(security, "_count_active_admins", lambda s: 1)
    monkeypatch.setattr(security, "_count_active_admins_among", lambda s, ids: 1)
    fake = FakeSession()
    with pytest.raises(LastAdminViolation):
        enforce_last_admin(fake, losing_user_ids=[1])
    # User bị thu hồi role khác (không phải admin active) → losing=0 → cho qua
    monkeypatch.setattr(security, "_count_active_admins", lambda s: 1)
    monkeypatch.setattr(security, "_count_active_admins_among", lambda s, ids: 0)
    fake2 = FakeSession()
    assert enforce_last_admin(fake2, losing_user_ids=[7, 9]) == 1
    # Không có user nào mất quyền (đường đi chỉ thêm quyền) → trả current
    fake3 = FakeSession()
    assert enforce_last_admin(fake3, losing_user_ids=[]) == 1


# ---------------------------------------------------------------------------
# T-6-6 (static): 2 fixture tồn tại, nội dung đúng, không bị git ignore
# ---------------------------------------------------------------------------
def test_t6_6_fixtures_exist_and_not_ignored():
    empty_csv = FIXTURES / "empty.csv"
    retrain_csv = FIXTURES / "retrain_sample.csv"
    assert empty_csv.is_file(), "Thiếu platform_core/tests/fixtures/empty.csv"
    assert retrain_csv.is_file(), "Thiếu platform_core/tests/fixtures/retrain_sample.csv"
    # Không đặt vào data//model/ (B6 'Không được phép') — chỉ nằm trong fixtures
    rel = empty_csv.resolve().as_posix().lower()
    assert "platform_core/tests/fixtures" in rel, f"fixture sai vị trí: {rel}"

    empty_lines = empty_csv.read_text(encoding="utf-8").strip().splitlines()
    assert empty_lines[0] == "date,actual"
    assert len(empty_lines) <= 2, "empty.csv chỉ header + ≤1 dòng placeholder"

    retrain_lines = retrain_csv.read_text(encoding="utf-8").strip().splitlines()
    assert retrain_lines[0] == "date,actual"
    assert len(retrain_lines) == 31, "30 ngày + header"
    dates = [line.split(",")[0] for line in retrain_lines[1:]]
    assert dates[0] == "2026-06-01" and dates[-1] == "2026-06-30", "sai dải ngày"
    # Không gap — 30 ngày liên tục
    from datetime import date, timedelta

    expected = [(date(2026, 6, 1) + timedelta(days=i)).isoformat() for i in range(30)]
    assert dates == expected, "retrain_sample.csv phải liên tục không gap"

    r = subprocess.run(
        ["git", "-C", str(PROJECT_ROOT), "check-ignore", "--",
         "platform_core/tests/fixtures/empty.csv",
         "platform_core/tests/fixtures/retrain_sample.csv"],
        capture_output=True, text=True,
    )
    assert r.returncode == 1, (
        f"Fixture bị .gitignore chặn: rc={r.returncode}, stdout={r.stdout!r}"
    )
