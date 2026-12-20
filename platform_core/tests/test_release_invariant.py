# -*- coding: utf-8 -*-
"""Release invariant test (Architecture mục 10, D-09).

- B7: cờ REQUIRE_LOGIN_WIRED=False → tự-skip CÓ LÝ DO (T-7-9) — invariant
  không "hack" PASS khi chưa wiring.
- B11: chuyển cờ = True (cùng commit 13 decorator) → test chạy thật:
  mọi rule trong url_map ∈ PROTECTED_ENDPOINTS ∪ ALLOWLIST; còn lại FAIL.
  Invariant phải PASS TRƯỚC KHI COMMIT B11.
"""
import pytest

# B7 = chưa wiring 13 view → False. B11 sửa thành True cùng commit decorator.
REQUIRE_LOGIN_WIRED = True

# Allowlist ĐÓNG (D-09) — đúng 6 endpoint. `/` KHÔNG thuộc allowlist.
ALLOWLIST = {
    "static",
    "health_check",
    "auth.login",        # endpoint /api/auth/login (B8)
    "auth.login_page",   # GET /login (B8)
    "auth.reset_page",   # GET /reset (B10)
    "auth.reset_password",  # POST /api/auth/reset-password (B10)
    "auth.activate_page",   # GET /activate (T5)
    "auth.activate",        # POST /api/auth/activate (T5)
}


def test_t7_9_release_invariant():
    if not REQUIRE_LOGIN_WIRED:
        pytest.skip(
            "T-7-9: B7 chưa bọc 13 view @require_login (wiring ở B11) — "
            "invariant chỉ chạy khi REQUIRE_LOGIN_WIRED=True; không hack PASS "
            "khi chưa wiring (Plan B7 'Không được phép')"
        )
    from platform_core import rbac
    import app as app_module

    failures = []
    for rule in app_module.app.url_map.iter_rules():
        # bỏ HEAD/OPTIONS tự sinh: mỗi rule chỉ duyệt theo endpoint
        if rule.endpoint in ALLOWLIST:
            continue
        if rule.endpoint in rbac.PROTECTED_ENDPOINTS:
            continue
        failures.append(
            f"'{rule}' (endpoint '{rule.endpoint}') chưa được bảo vệ và "
            "không thuộc allowlist đóng (6)"
        )
    assert not failures, "Release invariant FAIL — route còn public:\n- " + "\n- ".join(failures)
    # `/` bắt buộc bảo vệ — không thuộc allowlist
    assert "index" in rbac.PROTECTED_ENDPOINTS
    # `/reset` bắt buộc tồn tại trong url_map + được khai báo (mục 10)
    rules_str = str(app_module.app.url_map)
    assert "/reset" in rules_str
    assert "auth.reset_page" in rbac.PROTECTED_ENDPOINTS | ALLOWLIST
    # C2 — ma trận tĩnh: 12 view nghiệp vụ khớp đúng bảng §5 (D-43 đã duyệt).
    expected = {
        "index": {"forecast.view"},
        "get_forecast": {"forecast.view"},
        "list_forecast_runs": {"forecast.view"},
        "create_forecast_run": {"forecast.run.create"},
        "export_forecast_run_csv": {"report.export"},
        "list_models": {"forecast.view"},
        "retrain_model": {"data.upload", "model.retrain"},
        "delete_model": {"model.delete"},
        "get_import_logs": {"importlog.view"},
        "get_import_log_detail": {"importlog.view"},
        "validate_actual_upload": {"data.validate"},
        "get_analytics_data": {"analytics.view"},
    }
    for endpoint, codes in expected.items():
        assert rbac.PERMISSION_REQUIREMENTS.get(endpoint) == frozenset(codes), (
            f"mapping sai cho {endpoint}: "
            f"{rbac.PERMISSION_REQUIREMENTS.get(endpoint)} != {frozenset(codes)}"
        )
    # activate_model giữ @require_login (quyền động kiểm trong lock — C3)
    assert "activate_model" in rbac.PROTECTED_ENDPOINTS
    assert "activate_model" not in rbac.PERMISSION_REQUIREMENTS
    # C4 — health vẫn public đúng allowlist, không bị permission gate (D-52)
    assert "health_check" in ALLOWLIST
    assert "health_check" not in rbac.PROTECTED_ENDPOINTS
    assert "health_check" not in rbac.PERMISSION_REQUIREMENTS
