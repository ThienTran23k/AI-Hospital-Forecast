# -*- coding: utf-8 -*-
"""T-P1-1-* — hồi quy path traversal /api/delete_model + /api/activate (P1-1).

Lỗi gốc (review 19/11/2026): delete_model nối filename từ JSON thẳng vào
bundle_folder mà không validate như /api/activate → "../app.py" hoặc đường
dẫn tuyệt đối (os.path.join bỏ prefix) xóa được file ngoài model/.

Fix: helper `_is_valid_model_filename()` dùng chung cho activate + delete;
delete_model dùng biến toàn cục bundle_folder (cùng nguồn với activate).

Sandbox: bundle_folder + active_config_path monkeypatch vào `tmp_path` —
KHÔNG chạm model/ thật, không xóa file thật ngoài sandbox. DB là
`hospital_forecast_test` qua conftest. Pattern kế thừa
test_activate_dynamic.py (C3): mk_client tạo user+session+CSRF thật.
"""
import json
import sys
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import sqlalchemy as sa

import app as app_module
from platform_core import db, security
from platform_core.auth_routes import csrf_token_for
from platform_core.models import AuthSession, User, UserRole
from platform_core.rbac import COOKIE_NAME

sys.stdout.reconfigure(encoding="utf-8")

VALID_NAMES = [
    "hospital_xgb_bundle.pkl",
    "xgb_to_31-05-2026_18h3355.pkl",
]

# Mọi hình dạng tên từng dùng để tấn công traversal/ghi đè ngoài model/
INVALID_NAMES = [
    "../secret.txt",        # đi lên khỏi bundle
    "..\\secret.txt",       # đi lên khỏi bundle (Windows separator)
    "C:/tmp/evil.pkl",      # đường dẫn tuyệt đối (forward slash)
    "C:\\tmp\\evil.pkl",    # tuyệt đối (backslash) — os.path.join bỏ prefix
    ".hidden.pkl",          # file ẩn
    "sub/nested.pkl",       # phân cấp bên trong bundle
    "sub\\nested.pkl",
    "..",                   # chính thư mục cha
    "model.pkl.txt",        # sai phần mở rộng
    "",                     # rỗng
    None,                   # sai kiểu
    123,                    # sai kiểu
]


# ---------------------------------------------------------------------------
# T-P1-1-1 — bảng kiểm validator thuần (không đụng filesystem)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("name", VALID_NAMES)
def test_t_p1_1_1_validator_accepts_flat_pkl(name):
    assert app_module._is_valid_model_filename(name) is True


@pytest.mark.parametrize("name", INVALID_NAMES)
def test_t_p1_1_1_validator_rejects_traversal(name):
    assert app_module._is_valid_model_filename(name) is False, repr(name)


# ---------------------------------------------------------------------------
# Sandbox route-level — monkeypatch bundle_folder/active_config_path
# ---------------------------------------------------------------------------
@pytest.fixture()
def sandbox(monkeypatch, tmp_path):
    bundle_dir = tmp_path / "bundle"
    bundle_dir.mkdir()
    (bundle_dir / "challenger.pkl").write_bytes(b"stub-challenger")
    (bundle_dir / "active.pkl").write_bytes(b"stub-active")
    active_config = bundle_dir / "active_model.json"
    active_config.write_text(json.dumps({"active_model": "active.pkl"}),
                             encoding="utf-8")
    # File NGOÀI bundle — đích giả định của ../secret.txt và đường dẫn tuyệt đối
    secret = tmp_path / "secret.txt"
    secret.write_bytes(b"SECRET-KEEP-ME")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "nested.pkl").write_bytes(b"stub-nested")

    monkeypatch.setattr(app_module, "bundle_folder", str(bundle_dir))
    monkeypatch.setattr(app_module, "active_config_path", str(active_config))

    created_users = []

    def mk_client(role_name):
        user = User(
            username=f"del_{role_name[:6]}_{uuid4().hex[:10]}",
            password_hash=security.hash_password("TestPassword!123"),
            display_name=f"Delete {role_name}",
            status="active",
            must_change_password=False,
        )
        db.session.add(user)
        db.session.flush()
        role_id = db.session.execute(
            sa.text("SELECT id FROM roles WHERE name = :n"), {"n": role_name}
        ).scalar_one()
        db.session.add(UserRole(user_id=user.id, role_id=role_id,
                                granted_by=None))
        db.session.commit()
        created_users.append(user.id)

        token = security.generate_token()
        now = datetime.now(timezone.utc)
        sess = AuthSession(
            user_id=user.id,
            token_hash=security.hash_token(token),
            kind="web_cookie",
            expires_at=now + timedelta(hours=12),
            absolute_expires_at=now + timedelta(hours=24),
        )
        db.session.add(sess)
        db.session.commit()

        client = app_module.app.test_client()
        client.set_cookie(COOKIE_NAME, token)
        return client, csrf_token_for(sess.id), user.id

    with app_module.app.app_context():
        yield {
            "tmp": tmp_path,
            "bundle_dir": bundle_dir,
            "secret": secret,
            "active_config": active_config,
            "mk_client": mk_client,
            "created": created_users,
        }
        for uid in list(created_users):
            db.session.execute(sa.text(
                "DELETE FROM audit_logs WHERE actor_user_id = :i"), {"i": uid})
            db.session.execute(sa.text(
                "DELETE FROM auth_sessions WHERE user_id = :i"), {"i": uid})
            db.session.execute(sa.text(
                "DELETE FROM user_roles WHERE user_id = :i"), {"i": uid})
            db.session.execute(sa.text(
                "DELETE FROM users WHERE id = :i"), {"i": uid})
        db.session.commit()


def _delete(client, csrf, filename):
    return client.post("/api/delete_model", json={"filename": filename},
                       headers={"X-CSRF-Token": csrf})


# ---------------------------------------------------------------------------
# T-P1-1-2 — tên hợp lệ trong sandbox: xóa đúng file giả lập
# ---------------------------------------------------------------------------
def test_t_p1_1_2_valid_challenger_deleted_in_sandbox(sandbox):
    client, csrf, _uid = sandbox["mk_client"]("model_approver")
    target = sandbox["bundle_dir"] / "challenger.pkl"
    assert target.exists()
    rv = _delete(client, csrf, "challenger.pkl")
    assert rv.status_code == 200, rv.get_data(as_text=True)
    assert not target.exists()
    # active.pkl không bị đụng
    assert (sandbox["bundle_dir"] / "active.pkl").exists()


# ---------------------------------------------------------------------------
# T-P1-1-3 — hồi quy lõi: mọi tên malicious → 400, KHÔNG có file nào đổi
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("name", [
    "../secret.txt",
    "..\\secret.txt",
    "C:/tmp/evil.pkl",
    "C:\\tmp\\evil.pkl",
    ".hidden.pkl",
    "sub/nested.pkl",
    "..",
])
def test_t_p1_1_3_malicious_rejected_no_filesystem_change(sandbox, name):
    client, csrf, _uid = sandbox["mk_client"]("model_approver")
    secret = sandbox["secret"]
    secret_before = secret.read_bytes()
    bundle_listing_before = sorted(p.name for p in sandbox["bundle_dir"].iterdir())

    rv = _delete(client, csrf, name)

    assert rv.status_code == 400, f"{name!r}: {rv.get_data(as_text=True)}"
    body = rv.get_json()
    assert "không hợp lệ" in body["error"]
    # File ngoài bundle còn nguyên vẹn byte-for-byte
    assert secret.read_bytes() == secret_before
    # Bundle directory không mất/add file nào
    assert sorted(p.name for p in sandbox["bundle_dir"].iterdir()) \
        == bundle_listing_before
    # Challenger không bị xóa trá hình
    assert (sandbox["bundle_dir"] / "challenger.pkl").exists()


# ---------------------------------------------------------------------------
# T-P1-1-4 — guard nghiệp vụ giữ nguyên: bundle mặc định + model active
# ---------------------------------------------------------------------------
def test_t_p1_1_4_default_and_active_guarded(sandbox):
    client, csrf, _uid = sandbox["mk_client"]("model_approver")

    rv = _delete(client, csrf, "hospital_xgb_bundle.pkl")
    assert rv.status_code == 400
    assert "mặc định" in rv.get_json()["error"]

    rv = _delete(client, csrf, "active.pkl")
    assert rv.status_code == 400
    assert "Hoạt động" in rv.get_json()["error"]
    assert (sandbox["bundle_dir"] / "active.pkl").exists()


# ---------------------------------------------------------------------------
# T-P1-1-5/6 — enforcement phân quyền không thay đổi: 403 viewer / 401 nặc danh
# ---------------------------------------------------------------------------
def test_t_p1_1_5_viewer_403_and_file_untouched(sandbox):
    client, csrf, _uid = sandbox["mk_client"]("viewer")
    rv = _delete(client, csrf, "challenger.pkl")
    assert rv.status_code == 403
    assert rv.get_json()["missing"] == ["model.delete"]
    assert (sandbox["bundle_dir"] / "challenger.pkl").exists()


def test_t_p1_1_6_unauthenticated_401_and_file_untouched(sandbox):
    client = app_module.app.test_client()
    rv = client.post("/api/delete_model", json={"filename": "challenger.pkl"})
    assert rv.status_code == 401
    assert rv.get_json()["code"] == "unauthenticated"
    assert (sandbox["bundle_dir"] / "challenger.pkl").exists()


# ---------------------------------------------------------------------------
# T-P1-1-7 — /api/activate vẫn chặn tên malicious qua CÙNG helper
# ---------------------------------------------------------------------------
def test_t_p1_1_7_activate_still_rejects_malicious_name(sandbox):
    client, csrf, _uid = sandbox["mk_client"]("model_approver")
    pointer_before = sandbox["active_config"].read_bytes()

    rv = client.post("/api/activate", json={"filename": "../secret.txt"},
                     headers={"X-CSRF-Token": csrf})
    assert rv.status_code == 400
    assert "không hợp lệ" in rv.get_json()["error"]
    # Pointer active_model.json nguyên vẹn — denial không mutation
    assert sandbox["active_config"].read_bytes() == pointer_before
    assert sandbox["secret"].read_bytes() == b"SECRET-KEEP-ME"
