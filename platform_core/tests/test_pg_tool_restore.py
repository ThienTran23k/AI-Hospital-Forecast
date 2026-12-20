# -*- coding: utf-8 -*-
"""T-P1-2-* — pg_tool.restore fail-loud (P1-2, review 19/11/2026).

Lỗi gốc: exit≠0 của pg_restore chỉ bị coi là thất bại khi stderr chứa marker
(FATAL / could not connect / permission denied) → COPY failed/constraint rơi
xuống nhánh "restore OK" (exit 0) dù DB restore nửa vời — phá D-19/D-20.
Fix: mọi rc≠0 là thất bại fail-loud.

Unit test với pg_restore GIẢ (monkeypatch pg_tool._run / _credential / fail) —
KHÔNG gọi pg_restore thật, KHÔNG kết nối DB, dump giả nằm trong tmp_path.
Credential giả qua monkeypatch để test không đọc .env.migrate (D-23).
"""
import sys
import types
from pathlib import Path

import pytest

sys.stdout.reconfigure(encoding="utf-8")

_OPS_DIR = Path(__file__).resolve().parents[2] / "ops"
sys.path.insert(0, str(_OPS_DIR))
import pg_tool  # noqa: E402


def _fake_run(verify_rc=0, restore_rc=0, restore_stderr="", restore_stdout=""):
    """pg_restore giả: call chứa '-l' = bước pg_restore -l (xác minh dump),
    call còn lại = lệnh restore chính vào DB đích."""
    def fake_run(cmd, password, **kwargs):
        if "-l" in [str(part) for part in cmd]:
            return types.SimpleNamespace(returncode=verify_rc, stderr="",
                                         stdout="")
        return types.SimpleNamespace(returncode=restore_rc,
                                     stderr=restore_stderr,
                                     stdout=restore_stdout)
    return fake_run


@pytest.fixture()
def restore_env(monkeypatch, tmp_path):
    """Credential giả (không đọc .env.migrate) + dump giả trong tmp_path."""
    monkeypatch.setattr(pg_tool, "_credential",
                        lambda db: ("mig_user", "pw", "127.0.0.1", 5432))
    dump = tmp_path / "fake.dump"
    dump.write_bytes(b"PGDMP-FAKE")
    return dump


def _run_restore(monkeypatch, dump, verify_rc=0, restore_rc=0,
                 restore_stderr="", restore_stdout=""):
    """Chạy restore() với pg_restore giả.

    Trả về None nếu restore báo OK; trả (message, code) nếu fail() được gọi.
    """
    seen = {}

    def fake_fail(msg, code=1):
        seen["fail"] = (msg, code)
        raise SystemExit(code)

    monkeypatch.setattr(pg_tool, "_run",
                        _fake_run(verify_rc, restore_rc, restore_stderr,
                                  restore_stdout))
    monkeypatch.setattr(pg_tool, "fail", fake_fail)
    try:
        pg_tool.restore("hospital_forecast_test", str(dump))
    except SystemExit as exc:
        assert exc.code == seen["fail"][1]
        return seen["fail"]
    return None


# ---------------------------------------------------------------------------
# T-P1-2-1 — rc=0: báo OK bình thường (hành vi tốt cũ giữ nguyên)
# ---------------------------------------------------------------------------
def test_t_p1_2_1_rc0_reports_ok(restore_env, monkeypatch, capsys):
    result = _run_restore(monkeypatch, restore_env, restore_rc=0)
    assert result is None, "rc=0 bị fail oan!"
    out = capsys.readouterr().out
    assert "restore OK" in out
    assert "hospital_forecast_test" in out


# ---------------------------------------------------------------------------
# T-P1-2-2 — hồi quy lõi: MỌI rc≠0 phải fail-loud, kể cả stderr KHÔNG chứa
# marker cũ (COPY failed / constraint trước đây bị nuốt thành exit 0)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("restore_rc,stderr", [
    (1, "pg_restore: error: COPY failed for table users"),
    (1, "pg_restore: error: permission denied for table patients"),
    (1, "pg_restore: error: could not connect to server"),
    (1, "pg_restore: error: constraint violation during restore"),
    (2, "pg_restore: processing was canceled... unexpected termination"),
    (255, "pg_restore: connection to server lost"),
], ids=["copy_failed", "permission_denied", "connection_failure",
        "constraint", "internal_rc2", "dropped_rc255"])
def test_t_p1_2_2_any_nonzero_rc_fails_loud(restore_env, monkeypatch,
                                            restore_rc, stderr):
    result = _run_restore(monkeypatch, restore_env, restore_rc=restore_rc,
                          restore_stderr=stderr)
    assert result is not None, \
        f"rc={restore_rc} stderr={stderr!r}: VẪN BÁO OK (exit 0)!"
    msg, code = result
    assert code != 0
    assert "pg_restore thất bại" in msg
    assert f"rc={restore_rc}" in msg
    assert stderr in msg          # stderr gốc được in ra để chẩn đoán


# ---------------------------------------------------------------------------
# T-P1-2-3 — dump xác minh thất bại → fail TRƯỚC khi đụng đích (D-19, giữ nguyên)
# ---------------------------------------------------------------------------
def test_t_p1_2_3_verify_failure_fails_before_target(restore_env, monkeypatch):
    result = _run_restore(monkeypatch, restore_env, verify_rc=1,
                          restore_stderr="không bao giờ tới được bước này")
    assert result is not None
    msg, _code = result
    assert "pg_restore -l" in msg       # fail ở bước xác minh
    assert "không bao giờ tới được bước này" not in msg


# ---------------------------------------------------------------------------
# T-P1-2-4 — dump không tồn tại → fail sớm (hành vi giữ nguyên)
# ---------------------------------------------------------------------------
def test_t_p1_2_4_missing_dump_fails(restore_env, monkeypatch, tmp_path):
    result = _run_restore(monkeypatch, tmp_path / "khong_ton_tai.dump")
    assert result is not None
    msg, _code = result
    assert "Không tìm thấy file dump" in msg
