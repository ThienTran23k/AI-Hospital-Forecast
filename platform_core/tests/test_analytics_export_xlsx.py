# -*- coding: utf-8 -*-
"""T-AE-* — Regression test cho /api/analytics/export.xlsx (XLSX nhiều sheet)
và cấu trúc JSON của /api/analytics/data sau refactor tách helper
_analytics_filtered_bundle (dùng chung cho xem + xuất — logic lọc/tổng hợp
chỉ tồn tại một nơi).

Sandbox: ANALYTICS_DETAIL_PATH + _ANALYTICS_CACHE monkeypatch vào tmp_path —
không chạm data/ thật. DB test = hospital_forecast_test (theo conftest).
Client auth theo đúng pattern test_import_audit_identity (viewer có
analytics.view theo rbac_seed).
"""
import io
import sys
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import sqlalchemy as sa
from openpyxl import load_workbook

import app as app_module
from platform_core import db, security
from platform_core.models import AuthSession, User, UserRole
from platform_core.rbac import COOKIE_NAME

sys.stdout.reconfigure(encoding="utf-8")

CSV_CONTENT = "\n".join([
    "NgayKham,SoLuongDangKyKham,TenPhongKham,CaKham,LoaiKham,"
    "NhomChuyenKhoa,TrangThaiPhanLoai,NhomAnalytics",
    "2025-01-05,10,PK A,Sáng,Bảo hiểm,Mắt,Dự kiến,Mắt",
    "2025-01-05,20,PK A,Chiều,Dịch vụ,Mắt,Dự kiến,Mắt",
    "2025-02-10,30,PK B,Sáng,Bảo hiểm,Nội Tim Mạch,Dự kiến,Nội Tim Mạch",
    "2025-03-15,40,PK B,Sáng,Bảo hiểm,,,Chưa phân loại",
]) + "\n"

EXPECTED_SHEETS = [
    "Thông tin",
    "Nhóm chuyên khoa",
    "Xu hướng tháng",
    "Theo ca",
    "Theo loại khám",
    "Chi tiết phòng khám",
]


@pytest.fixture()
def analytics_client(monkeypatch, tmp_path):
    csv_path = tmp_path / "analytics_detail.csv"
    csv_path.write_text(CSV_CONTENT, encoding="utf-8")
    monkeypatch.setattr(app_module, "ANALYTICS_DETAIL_PATH", str(csv_path))
    monkeypatch.setattr(
        app_module, "_ANALYTICS_CACHE", {"data": None, "mtime": None}
    )

    created = []

    def mk_client(role_name="viewer"):
        user = User(
            username=f"ae_{uuid4().hex[:10]}",
            password_hash=security.hash_password("TestPassword!123"),
            display_name="Analytics Export",
            status="active",
            must_change_password=False,
        )
        db.session.add(user)
        db.session.flush()
        role_id = db.session.execute(
            sa.text("SELECT id FROM roles WHERE name = :n"), {"n": role_name}
        ).scalar_one()
        db.session.add(
            UserRole(user_id=user.id, role_id=role_id, granted_by=None)
        )
        db.session.commit()
        created.append(user.id)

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
        return client

    with app_module.app.app_context():
        yield mk_client

        for uid in list(created):
            db.session.execute(
                sa.text("DELETE FROM audit_logs WHERE actor_user_id = :i"),
                {"i": uid},
            )
            db.session.execute(
                sa.text("DELETE FROM auth_sessions WHERE user_id = :i"),
                {"i": uid},
            )
            db.session.execute(
                sa.text("DELETE FROM user_roles WHERE user_id = :i"),
                {"i": uid},
            )
            db.session.execute(
                sa.text("DELETE FROM users WHERE id = :i"), {"i": uid}
            )
        db.session.commit()


def test_t_ae_1_export_xlsx_ok_and_sheets(analytics_client):
    client = analytics_client("data_operator")
    rv = client.get("/api/analytics/export.xlsx")
    assert rv.status_code == 200
    assert rv.mimetype == (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )
    assert "Bao_cao_Analytics_2025-01-05_den_2025-03-15.xlsx" in (
        rv.headers.get("Content-Disposition", "")
    )

    wb = load_workbook(io.BytesIO(rv.data))
    assert wb.sheetnames == EXPECTED_SHEETS

    ws = wb["Nhóm chuyên khoa"]
    assert [c.value for c in ws[1]] == [
        "Nhóm", "Tổng lượt", "Số phòng", "Số ngày", "Tỷ trọng (%)"
    ]
    data = {row[0]: row for row in ws.iter_rows(min_row=2, values_only=True)}
    assert data["Mắt"][1] == 30
    assert data["Nội Tim Mạch"][1] == 30
    assert data["Chưa phân loại"][1] == 40
    assert data["Mắt"][4] == 30.0

    ws_shift = wb["Theo ca"]
    by_key = {
        (row[0], row[1]): row[2]
        for row in ws_shift.iter_rows(min_row=2, values_only=True)
    }
    assert by_key[("Mắt", "Sáng")] == 10
    assert by_key[("Mắt", "Chiều")] == 20

    ws_info = wb["Thông tin"]
    labels = [row[0] for row in ws_info.iter_rows(values_only=True)]
    assert "Người xuất" in labels
    assert "Thời điểm xuất" in labels


def test_t_ae_2_data_json_structure_unchanged(analytics_client):
    """Refactor helper không được đổi cấu trúc JSON mà frontend phụ thuộc."""
    client = analytics_client()
    rv = client.get("/api/analytics/data")
    assert rv.status_code == 200
    data = rv.get_json()
    assert data["success"] is True
    for key in (
        "meta", "options", "specialty_summary", "monthly_trend",
        "shift_summary", "type_summary", "room_summary",
    ):
        assert key in data

    assert data["meta"]["rows"] == 4
    assert data["meta"]["total_visits"] == 100
    assert data["meta"]["date_min"] == "2025-01-05"
    assert data["meta"]["date_max"] == "2025-03-15"

    by_name = {r["NhomAnalytics"]: r for r in data["specialty_summary"]}
    assert by_name["Mắt"]["tong_luot"] == 30
    assert by_name["Mắt"]["ty_trong_pct"] == 30.0
    assert by_name["Nội Tim Mạch"]["tong_luot"] == 30


def test_t_ae_3_export_filter_propagates(analytics_client):
    client = analytics_client("data_operator")
    rv = client.get("/api/analytics/export.xlsx?shift=Sáng")
    assert rv.status_code == 200

    wb = load_workbook(io.BytesIO(rv.data))
    ws = wb["Nhóm chuyên khoa"]
    data = {row[0]: row for row in ws.iter_rows(min_row=2, values_only=True)}
    # Chỉ tính ca Sáng: Mắt 10, Nội Tim Mạch 30, Chưa phân loại 40
    assert data["Mắt"][1] == 10
    assert data["Nội Tim Mạch"][1] == 30
    assert data["Chưa phân loại"][1] == 40

    info = {
        row[0]: row[1]
        for row in wb["Thông tin"].iter_rows(values_only=True)
    }
    assert info["Ca khám"] == "Sáng"
    assert info["Tổng lượt khám"] == 80


def test_t_ae_4_export_empty_range_400(analytics_client):
    client = analytics_client("data_operator")
    rv = client.get("/api/analytics/export.xlsx?start=2030-01-01&end=2030-12-31")
    assert rv.status_code == 400
    body = rv.get_json()
    assert body["success"] is False
    assert "Không có dữ liệu" in body["error"]


def test_t_ae_5_export_requires_permission():
    """Không đăng nhập → fail-closed 401 (không leak dữ liệu)."""
    client = app_module.app.test_client()
    rv = client.get("/api/analytics/export.xlsx")
    assert rv.status_code == 401


def test_t_ae_6_viewer_can_view_but_not_export(analytics_client):
    """D-04: viewer có analytics.view (xem dashboard) nhưng KHÔNG có
    report.export — view ≠ export (xuất file là egress chính thức).
    """
    client = analytics_client("viewer")

    # Xem được bình thường
    rv_view = client.get("/api/analytics/data")
    assert rv_view.status_code == 200
    assert rv_view.get_json()["success"] is True

    # Xuất bị từ chối 403
    rv_export = client.get("/api/analytics/export.xlsx")
    assert rv_export.status_code == 403
