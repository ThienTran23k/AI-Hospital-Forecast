# -*- coding: utf-8 -*-
"""T-P2-1-* — Import Audit ghi danh tính đã xác thực từ principal backend
(P2-1 trong docs/REVIEW-2026-11-19.md).

Lỗi gốc: `_build_import_audit_record` ghi operator là tên TỰ KHAI BÁO với
`identity_verified=False`, kèm note "chưa có đăng nhập/phân quyền" — sai hiện
trạng sau khi /api/retrain bắt buộc auth (C2).

Fix: builder nhận `identity` (g.identity — Identity do middleware RBAC resolve)
→ operator.user_id/username lấy từ `identity.user`, identification_method từ
`identity.auth_session.kind`; identity_verified=True CHỈ khi backend xác minh.
Client không thể ghi đè danh tính/vai trò/verified; thiếu principal →
fail-closed 401, không audit, không retrain. Record cũ (self_declared) giữ
nguyên, đọc được, không bị hiểu thành verified.

Sandbox: hist_path/IMPORT_LOGS_DIR/bundle_folder/active_config_path monkeypatch
vào tmp_path — không chạm model/, data/, DB thật (DB test = hospital_forecast_test).
"""
import io
import json
import hashlib
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import numpy as np
import pandas as pd
import pytest
import sqlalchemy as sa

import app as app_module
from platform_core import db, security
from platform_core.auth_routes import csrf_token_for
from platform_core.models import AuthSession, User, UserRole
from platform_core.rbac import COOKIE_NAME, Identity

sys.stdout.reconfigure(encoding="utf-8")

FIXTURES = Path(__file__).resolve().parent / "fixtures"
LEGACY_NOTE = ("Ứng dụng hiện chưa có đăng nhập/phân quyền; tên người thực hiện "
               "(nếu có) là thông tin tự khai báo, chưa xác thực tài khoản.")


class _FakeUpload:
    """Đủ mặt FileStorage cho _read_actual_upload (filename + stream + read())."""

    def __init__(self, data, filename="upload.csv"):
        self.filename = filename
        self.stream = io.BytesIO(data)

    def read(self, *args, **kwargs):
        return self.stream.read(*args, **kwargs)


def _upload_fingerprint(csv_bytes):
    df_new, _stats = app_module._read_actual_upload(_FakeUpload(csv_bytes))
    return app_module._canonical_actual_fingerprint(df_new)


@pytest.fixture()
def audit_sandbox(monkeypatch, tmp_path):
    # History giả: 2026-01-01..2026-05-31 — 151 ngày, không gap/trùng/âm,
    # kết thúc ĐÚNG trước fixture retrain_sample.csv (2026-06-01..30).
    dates = pd.date_range("2026-01-01", "2026-05-31", freq="D")
    vals = (3500 + 500 * np.sin(np.arange(len(dates)) / 9.0)
            + dates.dayofweek * 45).round().astype(int)
    hist = tmp_path / "historical_data.csv"
    hist.write_text(
        "date,actual\n"
        + "\n".join(f"{d.date():%Y-%m-%d},{int(v)}" for d, v in zip(dates, vals))
        + "\n",
        encoding="utf-8",
    )

    import_logs = tmp_path / "import_logs"
    import_logs.mkdir()
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    active_cfg = bundle / "active_model.json"
    active_cfg.write_text(json.dumps({"active_model": "active.pkl"}),
                          encoding="utf-8")

    monkeypatch.setattr(app_module, "hist_path", str(hist))
    monkeypatch.setattr(app_module, "IMPORT_LOGS_DIR", str(import_logs))
    monkeypatch.setattr(app_module, "bundle_folder", str(bundle))
    monkeypatch.setattr(app_module, "active_config_path", str(active_cfg))

    df_hist_saved = app_module.df_hist
    created_users = []

    def mk_client(role_name):
        user = User(
            username=f"aud_{role_name[:6]}_{uuid4().hex[:10]}",
            password_hash=security.hash_password("TestPassword!123"),
            display_name=f"Audit {role_name}",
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
        return client, csrf_token_for(sess.id), user

    with app_module.app.app_context():
        yield {
            "tmp": tmp_path,
            "hist": hist,
            "import_logs": import_logs,
            "bundle": bundle,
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

    # retrain gán lại global df_hist trên đường applied → khôi phục trạng thái
    app_module.df_hist = df_hist_saved


def _retrain_post(client, csrf, csv_bytes, extra_form=None):
    form = {
        "conflict_policy": "",
        "history_fingerprint": app_module._sha256_file(str(app_module.hist_path)),
        "upload_fingerprint": _upload_fingerprint(csv_bytes),
        "operator_name": "",
    }
    if extra_form:
        form.update(extra_form)
    return client.post(
        "/api/retrain",
        data={**form, "file": (io.BytesIO(csv_bytes), "retrain_sample.csv")},
        headers={"X-CSRF-Token": csrf},
        content_type="multipart/form-data",
    )


def _read_single_audit_record(import_logs):
    files = sorted(import_logs.glob("import_*.json"))
    assert len(files) == 1, f"Mong 1 import log, có {len(files)}"
    return json.loads(files[0].read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# T-P2-1-1 — builder fail-closed khi thiếu principal (yêu cầu 5)
# ---------------------------------------------------------------------------
def test_t_p2_1_1_builder_fail_closed_without_identity():
    with pytest.raises(ValueError):
        app_module._build_import_audit_record(
            upload_report={}, conflict_policy="keep_existing", identity=None,
            operator_name=None, history_before_sha256="a",
            history_after_sha256="a", status="no_changes",
            active_model_before="active.pkl",
        )


# ---------------------------------------------------------------------------
# T-P2-1-2 — builder ghi đúng principal + nguồn xác thực (yêu cầu 1/4)
# ---------------------------------------------------------------------------
def test_t_p2_1_2_builder_records_authenticated_principal():
    with app_module.app.app_context():
        user = User(
            username=f"aud_unit_{uuid4().hex[:10]}",
            password_hash=security.hash_password("TestPassword!123"),
            display_name="Unit Actor",
            status="active",
        )
        db.session.add(user)
        db.session.flush()
        sess = AuthSession(
            user_id=user.id, token_hash="x" * 64, kind="web_cookie",
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            absolute_expires_at=datetime.now(timezone.utc) + timedelta(hours=2),
        )
        identity = Identity(user=user, auth_session=sess,
                            permissions=["data.upload", "model.retrain"])
        try:
            rec = app_module._build_import_audit_record(
                upload_report={}, conflict_policy="keep_existing",
                identity=identity, operator_name="Ghi chú tự khai",
                history_before_sha256="a", history_after_sha256="b",
                status="applied", active_model_before="active.pkl",
            )
        finally:
            db.session.rollback()
            db.session.execute(sa.text(
                "DELETE FROM users WHERE id = :i"), {"i": user.id})
            db.session.commit()

    op = rec["operator"]
    assert op["user_id"] is not None
    assert op["username"] == op["username"].strip().lower()
    assert op["display_name"] == "Unit Actor"
    assert op["identity_verified"] is True
    assert op["identification_method"] == "authenticated_web_cookie"
    assert op["self_declared_name"] == "Ghi chú tự khai"
    assert "chưa có đăng nhập" not in op["note"]
    assert rec["created_by_authenticated_user"] is True


def test_t_p2_1_2_builder_method_without_session_kind():
    """Identity không kèm session (như đường C3) → nguồn xác thực vẫn ghi nhận."""
    with app_module.app.app_context():
        user = User(
            username=f"aud_unit2_{uuid4().hex[:10]}",
            password_hash=security.hash_password("TestPassword!123"),
            status="active",
        )
        db.session.add(user)
        db.session.flush()
        identity = Identity(user=user, auth_session=None, permissions=[])
        try:
            rec = app_module._build_import_audit_record(
                upload_report={}, conflict_policy="keep_existing",
                identity=identity, operator_name=None,
                history_before_sha256="a", history_after_sha256="a",
                status="no_changes", active_model_before="active.pkl",
            )
        finally:
            db.session.rollback()
            db.session.execute(sa.text(
                "DELETE FROM users WHERE id = :i"), {"i": user.id})
            db.session.commit()
    assert rec["operator"]["identification_method"] == "authenticated_session"


# ---------------------------------------------------------------------------
# T-P2-1-3 — data_operator retrain thật (applied): audit ghi đúng danh tính
# ---------------------------------------------------------------------------
def test_t_p2_1_3_operator_retrain_records_authenticated_identity(audit_sandbox):
    client, csrf, user = audit_sandbox["mk_client"]("data_operator")
    csv_bytes = (FIXTURES / "retrain_sample.csv").read_bytes()

    rv = _retrain_post(client, csrf, csv_bytes)
    assert rv.status_code == 200, rv.get_data(as_text=True)
    body = rv.get_json()
    assert body["success"] is True and body.get("no_changes") is None

    rec = _read_single_audit_record(audit_sandbox["import_logs"])
    op = rec["operator"]
    assert op["user_id"] == user.id                      # danh tính từ backend
    assert op["username"] == user.username
    assert op["identity_verified"] is True
    assert op["identification_method"] == "authenticated_web_cookie"
    assert rec["created_by_authenticated_user"] is True
    assert rec["status"] == "applied"
    # Applied path thật: history đã được commit trong sandbox (151 + 30 dòng)
    assert len(pd.read_csv(audit_sandbox["hist"])) == 181


# ---------------------------------------------------------------------------
# T-P2-1-4 — Admin retrain: audit ghi đúng tài khoản Admin đang đăng nhập
# ---------------------------------------------------------------------------
def test_t_p2_1_4_admin_retrain_records_admin_identity(audit_sandbox):
    client, csrf, admin = audit_sandbox["mk_client"]("system_admin")
    csv_bytes = (FIXTURES / "retrain_sample.csv").read_bytes()

    rv = _retrain_post(client, csrf, csv_bytes)
    assert rv.status_code == 200, rv.get_data(as_text=True)

    rec = _read_single_audit_record(audit_sandbox["import_logs"])
    op = rec["operator"]
    assert op["user_id"] == admin.id
    assert op["username"] == admin.username
    assert op["display_name"] == (admin.display_name or admin.username)
    assert op["identity_verified"] is True
    # Không bao giờ ghi thành Operator mặc định hay tên tự khai
    assert op["username"] != "operator"
    assert op["identification_method"].startswith("authenticated_")


# ---------------------------------------------------------------------------
# T-P2-1-5 — client gửi tên/actor/role/verified giả: KHÔNG ghi đè được
# ---------------------------------------------------------------------------
def test_t_p2_1_5_client_fake_identity_cannot_override(audit_sandbox):
    client, csrf, user = audit_sandbox["mk_client"]("data_operator")
    csv_bytes = (FIXTURES / "retrain_sample.csv").read_bytes()

    rv = _retrain_post(client, csrf, csv_bytes, extra_form={
        "operator_name": "Fake Operator",
        "user_id": "99999",
        "username": "fake_admin",
        "actor_user_id": "99999",
        "identity_verified": "true",
        "roles": "system_admin",
    })
    assert rv.status_code == 200, rv.get_data(as_text=True)

    rec = _read_single_audit_record(audit_sandbox["import_logs"])
    op = rec["operator"]
    assert op["user_id"] == user.id                      # không phải 99999
    assert op["username"] == user.username               # không phải fake_admin
    assert op["identity_verified"] is True               # do backend quyết
    assert "roles" not in op                             # client không bơm role
    # Tên tự khai báo nằm riêng, chỉ là ghi chú
    assert op["self_declared_name"] == "Fake Operator"
    assert op["display_name"] != "Fake Operator"


# ---------------------------------------------------------------------------
# T-P2-1-6 — no-op path (không thay đổi dữ liệu) cũng ghi đúng danh tính
# ---------------------------------------------------------------------------
def test_t_p2_1_6_noop_records_authenticated_identity(audit_sandbox):
    client, csrf, user = audit_sandbox["mk_client"]("data_operator")
    # Upload chính xác các dòng đã có trong history với cùng giá trị → no_changes
    hist_df = pd.read_csv(audit_sandbox["hist"])
    subset = hist_df.head(5)
    buf = io.StringIO()
    subset.to_csv(buf, index=False)
    csv_bytes = buf.getvalue().encode("utf-8")

    rv = _retrain_post(client, csrf, csv_bytes)
    assert rv.status_code == 200, rv.get_data(as_text=True)
    body = rv.get_json()
    assert body["no_changes"] is True

    rec = _read_single_audit_record(audit_sandbox["import_logs"])
    assert rec["status"] == "no_changes"
    op = rec["operator"]
    assert op["user_id"] == user.id
    assert op["username"] == user.username
    assert op["identity_verified"] is True


# ---------------------------------------------------------------------------
# T-P2-1-7 — không có danh tính hợp lệ: fail-closed 401, không audit, không retrain
# ---------------------------------------------------------------------------
def test_t_p2_1_7_unauthenticated_rejected_no_audit(audit_sandbox):
    client = app_module.app.test_client()
    csv_bytes = (FIXTURES / "retrain_sample.csv").read_bytes()
    hist_sha_before = hashlib.sha256(
        audit_sandbox["hist"].read_bytes()).hexdigest()

    rv = client.post(
        "/api/retrain",
        data={
            "conflict_policy": "",
            "history_fingerprint": app_module._sha256_file(str(app_module.hist_path)),
            "upload_fingerprint": _upload_fingerprint(csv_bytes),
            "file": (io.BytesIO(csv_bytes), "retrain_sample.csv"),
        },
        content_type="multipart/form-data",
    )
    assert rv.status_code == 401
    assert rv.get_json()["code"] == "unauthenticated"
    assert list(audit_sandbox["import_logs"].glob("import_*.json")) == []
    assert hashlib.sha256(audit_sandbox["hist"].read_bytes()).hexdigest() \
        == hist_sha_before                      # không retrain, không đổi history
    assert list(audit_sandbox["bundle"].glob("*.pkl")) == []


# ---------------------------------------------------------------------------
# T-P2-1-8 — không có quyền retrain: RBAC từ chối như hiện tại, không audit
# ---------------------------------------------------------------------------
def test_t_p2_1_8_viewer_403_no_audit(audit_sandbox):
    client, csrf, _user = audit_sandbox["mk_client"]("viewer")
    csv_bytes = (FIXTURES / "retrain_sample.csv").read_bytes()

    rv = _retrain_post(client, csrf, csv_bytes)
    assert rv.status_code == 403
    body = rv.get_json()
    assert body["code"] == "forbidden"
    assert set(body["missing"]) == {"data.upload", "model.retrain"}
    assert list(audit_sandbox["import_logs"].glob("import_*.json")) == []


# ---------------------------------------------------------------------------
# T-P2-1-9 — record CŨ (self_declared) đọc được, không bị diễn giải thành verified
# ---------------------------------------------------------------------------
def test_t_p2_1_9_legacy_records_readable_and_stay_unverified(audit_sandbox):
    client, csrf, _user = audit_sandbox["mk_client"]("system_admin")
    legacy = {
        "schema_version": 1,
        "import_id": uuid4().hex,
        "status": "applied",
        "imported_at_utc": "2026-11-01T00:00:00Z",
        "source": {"filename": "old.csv", "format": "csv",
                   "source_file_sha256": None,
                   "canonical_upload_sha256": None},
        "operator": {
            "display_name": "Nguoi tu khai bao",
            "identity_verified": False,
            "identification_method": "self_declared",
            "note": LEGACY_NOTE,
        },
        "date_range": {"start": "2026-06-01", "end": "2026-06-30"},
        "upload_summary": {"rows_uploaded": 30, "empty_rows_skipped": 0,
                           "actual_sum": 33000.0, "zero_actual_days": 0,
                           "non_integer_actual_days": 0, "upload_gap_count": 0,
                           "upload_gap_sample": []},
        "comparison": {"new_days_count": 30, "unchanged_days_count": 0,
                       "conflict_days_count": 0, "conflicts_applied_count": 0,
                       "conflicts_kept_count": 0,
                       "conflict_policy": "keep_existing"},
        "history": {"rows_before": 151, "rows_after": 181,
                    "sha256_before": "a", "sha256_after": "b"},
        "model": None,
        "active_model_before": "active.pkl",
        "active_model_after": "active.pkl",
        "created_by_authenticated_user": False,
    }
    app_module._write_import_audit_log(legacy)
    legacy_bytes = (audit_sandbox["import_logs"]
                    / f"import_{legacy['import_id']}.json").read_bytes()

    # GET list — đọc được, operator_name giữ nguyên, verified=False
    rv = client.get("/api/import-logs")
    assert rv.status_code == 200
    entry = next(x for x in rv.get_json()["logs"]
                 if x["import_id"] == legacy["import_id"])
    assert entry["operator_name"] == "Nguoi tu khai bao"
    assert entry["operator_verified"] is False

    # GET detail — record nguyên trạng, không có user_id (cũ), không bị "nâng cấp"
    rv = client.get(f"/api/import-logs/{legacy['import_id']}")
    assert rv.status_code == 200
    log = rv.get_json()["log"]
    assert log["operator"]["identity_verified"] is False
    assert log["operator"]["identification_method"] == "self_declared"
    assert "user_id" not in log["operator"]
    assert log["operator"]["note"] == LEGACY_NOTE

    # Đọc KHÔNG ghi đè file legacy — byte-for-byte
    assert (audit_sandbox["import_logs"]
            / f"import_{legacy['import_id']}.json").read_bytes() == legacy_bytes
