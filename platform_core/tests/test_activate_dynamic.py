# -*- coding: utf-8 -*-
"""T-C3-1..T-C3-6 — quyền động `/api/activate` trong lock (§7 GĐ3).

Sandbox: bundle giả (stub model) trong `tmp_path`, pointer riêng và trạng thái
RAM được monkeypatch — KHÔNG chạm `model/` thật. DB là `hospital_forecast_test`.
"""
import datetime
import hashlib
import json
import os
import pickle
import sys
from datetime import timedelta, timezone
from uuid import uuid4

import numpy as np
import pytest
import sqlalchemy as sa

import app as app_module
from platform_core import db, security
from platform_core.auth_routes import csrf_token_for
from platform_core.models import AuditLog, AuthSession, User, UserRole
from platform_core.rbac import COOKIE_NAME, Identity

sys.stdout.reconfigure(encoding="utf-8")

FEATURES = [
    "dayofweek", "month", "day", "is_weekend",
    "lag_1", "lag_7", "lag_30", "rolling_mean_7",
]


class _StubModel:
    """Model tối thiểu: predict() trả đúng 1 giá trị hữu hạn (qua dry-run)."""

    def predict(self, frame):
        assert len(frame) == 1
        return np.asarray([1.0], dtype=float)


def _write_bundle(path, train_date):
    payload = {
        "model": _StubModel(),
        "features": list(FEATURES),
        "mae": 100.0,
        "wape": 0.10,
        "train_date": train_date,
        "version": "v-test",
        "model_name": "Stub_XGBoost",
    }
    with open(path, "wb") as fh:
        pickle.dump(payload, fh)
    return path


def _sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


@pytest.fixture()
def sandbox(monkeypatch, tmp_path):
    older = _write_bundle(str(tmp_path / "older.pkl"),
                          datetime.datetime(2024, 1, 1, 8, 0))
    newer = _write_bundle(str(tmp_path / "newer.pkl"),
                          datetime.datetime(2026, 1, 1, 8, 0))
    active = _write_bundle(str(tmp_path / "active.pkl"),
                           datetime.datetime(2025, 6, 1, 8, 0))

    active_config = tmp_path / "active_model.json"
    active_config.write_text(json.dumps({"active_model": "active.pkl"}),
                             encoding="utf-8")

    cache = {"sentinel": 1}
    monkeypatch.setattr(app_module, "bundle_folder", str(tmp_path))
    monkeypatch.setattr(app_module, "active_config_path", str(active_config))
    monkeypatch.setattr(app_module, "model_xgb", _StubModel())
    monkeypatch.setattr(app_module, "train_date_xgb",
                        datetime.datetime(2025, 6, 1, 8, 0))
    monkeypatch.setattr(app_module, "mae_xgb", 100.0)
    monkeypatch.setattr(app_module, "mape_xgb", 0.10)
    monkeypatch.setattr(app_module, "metric_name_xgb", "WAPE")
    monkeypatch.setattr(app_module, "version_xgb", "v-active")
    monkeypatch.setattr(app_module, "model_name_xgb", "Stub_XGBoost")
    monkeypatch.setattr(app_module, "features_xgb", list(FEATURES))
    monkeypatch.setattr(app_module, "_forecast_cache", cache)

    created_users = []

    def mk_client(role_name):
        user = User(
            username=f"act_{role_name[:6]}_{uuid4().hex[:10]}",
            password_hash=security.hash_password("TestPassword!123"),
            display_name=f"Activate {role_name}",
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
        now = datetime.datetime.now(timezone.utc)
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
            "active": active,
            "newer": newer,
            "older": older,
            "active_config": active_config,
            "cache": cache,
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
            db.session.execute(sa.text("DELETE FROM users WHERE id = :i"),
                               {"i": uid})
        db.session.commit()


def _activate(client, csrf, filename):
    return client.post("/api/activate", json={"filename": filename},
                       headers={"X-CSRF-Token": csrf})


def test_t_c3_1_approver_newer_bundle_activates(sandbox):
    client, csrf, _uid = sandbox["mk_client"]("model_approver")
    rv = _activate(client, csrf, "newer.pkl")
    assert rv.status_code == 200, rv.get_data(as_text=True)
    assert rv.get_json()["filename"] == "newer.pkl"
    pointer = json.loads(sandbox["active_config"].read_text(encoding="utf-8"))
    assert pointer["active_model"] == "newer.pkl"
    assert app_module.train_date_xgb == datetime.datetime(2026, 1, 1, 8, 0)


def test_t_c3_2_approver_older_bundle_rolls_back(sandbox):
    client, csrf, _uid = sandbox["mk_client"]("model_approver")
    rv = _activate(client, csrf, "older.pkl")
    assert rv.status_code == 200, rv.get_data(as_text=True)
    pointer = json.loads(sandbox["active_config"].read_text(encoding="utf-8"))
    assert pointer["active_model"] == "older.pkl"
    assert app_module.train_date_xgb == datetime.datetime(2024, 1, 1, 8, 0)


@pytest.mark.parametrize(
    "filename,expected_action",
    [("newer.pkl", "model.activate"), ("older.pkl", "model.rollback")],
)
def test_t_c3_3_operator_both_branches_403_with_audit(sandbox, filename,
                                                      expected_action):
    client, csrf, user_id = sandbox["mk_client"]("data_operator")
    rv = _activate(client, csrf, filename)
    assert rv.status_code == 403, rv.get_data(as_text=True)
    body = rv.get_json()
    assert body["code"] == "forbidden"
    assert body["missing"] == [expected_action]

    row = db.session.execute(
        sa.select(AuditLog)
        .where(AuditLog.actor_user_id == user_id,
               AuditLog.object_id == "/api/activate",
               AuditLog.result == "denied")
        .order_by(AuditLog.id.desc())
    ).scalars().first()
    assert row is not None
    assert row.action == expected_action
    assert row.result == "denied"
    assert row.detail["missing"] == [expected_action]


@pytest.mark.parametrize("filename", ["newer.pkl", "older.pkl"])
def test_t_c3_4_admin_both_branches_succeed(sandbox, filename):
    client, csrf, _uid = sandbox["mk_client"]("system_admin")
    rv = _activate(client, csrf, filename)
    assert rv.status_code == 200, rv.get_data(as_text=True)
    pointer = json.loads(sandbox["active_config"].read_text(encoding="utf-8"))
    assert pointer["active_model"] == filename


def test_t_c3_5_denial_has_no_side_effects(sandbox):
    client, csrf, _uid = sandbox["mk_client"]("data_operator")
    pointer_before = sandbox["active_config"].read_bytes()
    pointer_sha = hashlib.sha256(pointer_before).hexdigest()
    bundle_sha_before = {name: _sha256(sandbox[name])
                         for name in ("active", "newer", "older")}
    ram_model_before = app_module.model_xgb
    ram_train_before = app_module.train_date_xgb
    cache_before = dict(sandbox["cache"])
    cache_identity = id(sandbox["cache"])

    for filename in ("newer.pkl", "older.pkl"):
        rv = _activate(client, csrf, filename)
        assert rv.status_code == 403

    assert hashlib.sha256(sandbox["active_config"].read_bytes()).hexdigest() \
        == pointer_sha
    assert sandbox["active_config"].read_bytes() == pointer_before
    for name, digest in bundle_sha_before.items():
        assert _sha256(sandbox[name]) == digest, f"{name} bị sửa"
    assert app_module.model_xgb is ram_model_before
    assert app_module.train_date_xgb == ram_train_before
    assert app_module._forecast_cache is sandbox["cache"]
    assert id(app_module._forecast_cache) == cache_identity
    assert dict(app_module._forecast_cache) == cache_before


def test_t_c3_6_role_revoked_between_middleware_and_lock_403(sandbox):
    """Identity đầu request còn quyền (cache), DB đã bị rút → re-query phải chặn."""
    with app_module.app.app_context():
        client, _csrf, user_id = sandbox["mk_client"]("model_approver")
        user = db.session.get(User, user_id)
        pointer_before = sandbox["active_config"].read_bytes()

        # Rút role SAU khi middleware đã load identity (mô phỏng cửa sổ TOCTOU).
        db.session.execute(sa.text(
            "DELETE FROM user_roles WHERE user_id = :i"), {"i": user_id})
        db.session.commit()

        with app_module.app.test_request_context(
            "/api/activate", method="POST", json={"filename": "newer.pkl"}
        ):
            from flask import g
            g.identity = Identity(
                user=user, auth_session=None,
                permissions=["model.activate", "model.rollback"],
            )
            result = app_module.activate_model()

        assert result[1] == 403
        assert result[0].get_json()["missing"] == ["model.activate"]
        assert sandbox["active_config"].read_bytes() == pointer_before

        row = db.session.execute(
            sa.select(AuditLog)
            .where(AuditLog.actor_user_id == user_id,
                   AuditLog.object_id == "/api/activate",
                   AuditLog.result == "denied")
            .order_by(AuditLog.id.desc())
        ).scalars().first()
        assert row is not None and row.action == "model.activate"
