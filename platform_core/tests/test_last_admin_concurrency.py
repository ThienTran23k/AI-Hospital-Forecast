# -*- coding: utf-8 -*-
"""T-LA-3 — last-admin guard với 2 transaction PostgreSQL THẬT song song.

Scenario §7.4 (Plan Registry): 2 admin active cuối cùng (admin_test + user tạm);
2 transaction đồng thời, mỗi transaction: enforce_last_admin() (advisory lock)
+ mutation (disable target) CÙNG transaction. Vì pg_advisory_xact_lock serialize,
đúng MỘT transaction COMMIT (disable thành công — còn 1 admin) và MỘT
ROLLBACK (LastAdminViolation — không được đụng admin cuối). Lặp ≥20 lần.

Mức HELPER (D-25) — API quản trị 409 là GĐ3. Chạy trên `hospital_forecast_test`
(Quy tắc 4); dọn user tạm sau module; admin_test trở về active.
"""
import threading

import pytest
import sqlalchemy as sa

from platform_core import create_platform, db, security
from platform_core.security import LastAdminViolation, enforce_last_admin
from platform_core.models import User

ITERATIONS = 20
TEMP_ADMIN_USERNAME = "admin_la3_tmp"


def _active_admins(conn):
    return conn.execute(sa.text(
        "SELECT u.username FROM users u "
        "JOIN user_roles ur ON ur.user_id = u.id "
        "JOIN roles r ON r.id = ur.role_id "
        "WHERE r.name = 'system_admin' AND u.status = 'active'"
    )).scalars().all()


def _set_active(conn, username):
    conn.execute(sa.text(
        "UPDATE users SET status='active', locked_until=NULL "
        "WHERE username = :u"), {"u": username})
    conn.commit()


def _worker(engine, target_username, results, barrier):
    """1 transaction PostgreSQL thật: guard + mutation CÙNG transaction."""
    barrier.wait(timeout=30)
    with engine.connect() as conn:
        try:
            # id chỉ đọc (không ảnh hưởng quyết định guard) — guard nhận user id
            target_id = conn.execute(sa.text(
                "SELECT id FROM users WHERE username = :u"),
                {"u": target_username}).scalar_one()
            # Advisory lock + đếm admin active — trong transaction này
            enforce_last_admin(conn, losing_user_ids=[target_id])
            conn.execute(sa.text(
                "UPDATE users SET status='disabled' WHERE id = :i"), {"i": target_id})
            conn.commit()
            results.append("COMMIT")
        except LastAdminViolation:
            conn.rollback()
            results.append("ROLLBACK")


@pytest.fixture(scope="module")
def la3_app():
    from flask import Flask

    app = Flask("la3-test")
    create_platform(app)
    with app.app_context():
        # Đảm bảo đúng 2 admin active: admin_test + user tạm
        db.session.execute(sa.text(
            "UPDATE users SET status='active', locked_until=NULL "
            "WHERE username = 'admin_test'"))
        exists = db.session.execute(sa.text(
            "SELECT id FROM users WHERE username = :u"),
            {"u": TEMP_ADMIN_USERNAME}).scalar()
        if exists is None:
            temp = User(
                username=TEMP_ADMIN_USERNAME,
                password_hash=security.hash_password("La3Temp!Pass1"),
                display_name="T-LA-3 temp admin",
                status="active",
            )
            db.session.add(temp)
            db.session.flush()
            role_id = db.session.execute(sa.text(
                "SELECT id FROM roles WHERE name = 'system_admin'")).scalar_one()
            db.session.execute(sa.text(
                "INSERT INTO user_roles (user_id, role_id, granted_by) "
                "VALUES (:u, :r, NULL)"), {"u": temp.id, "r": role_id})
        db.session.commit()
        admins = _active_admins(db.session.connection())
        assert sorted(admins) == ["admin_la3_tmp", "admin_test"], \
            f"phải đúng 2 admin active, thấy {admins}"
    yield app
    # Cleanup: dọn user tạm + đảm bảo admin_test active
    with app.app_context():
        db.session.execute(sa.text(
            "UPDATE users SET status='active', locked_until=NULL "
            "WHERE username = 'admin_test'"))
        tid = db.session.execute(sa.text(
            "SELECT id FROM users WHERE username = :u"), {"u": TEMP_ADMIN_USERNAME}).scalar()
        if tid is not None:
            db.session.execute(sa.text(
                "DELETE FROM audit_logs WHERE actor_user_id = :i "
                "OR (actor_user_id IS NULL AND object_id = :s)"),
                {"i": tid, "s": str(tid)})
            db.session.execute(sa.text(
                "DELETE FROM auth_sessions WHERE user_id = :i"), {"i": tid})
            db.session.execute(sa.text(
                "DELETE FROM user_roles WHERE user_id = :i"), {"i": tid})
            db.session.execute(sa.text(
                "DELETE FROM users WHERE id = :i"), {"i": tid})
        db.session.commit()


def test_t_la_3_two_real_transactions_last_two_admins(la3_app):
    # db.engine cần app context để truy cập lần đầu; worker threads chỉ cần
    # engine object (connect() không đòi context).
    with la3_app.app_context():
        engine = db.engine
    commits, rollbacks = 0, 0
    for iteration in range(ITERATIONS):
        # Trạng thái đầu mỗi vòng: đúng 2 admin active
        with la3_app.app_context():
            conn = db.engine.connect()
            try:
                _set_active(conn, "admin_test")
                _set_active(conn, TEMP_ADMIN_USERNAME)
                admins = _active_admins(conn)
                assert sorted(admins) == ["admin_la3_tmp", "admin_test"]
            finally:
                conn.close()

        results = []
        barrier = threading.Barrier(2)
        t1 = threading.Thread(target=_worker,
                              args=(engine, "admin_test", results, barrier))
        t2 = threading.Thread(target=_worker,
                              args=(engine, TEMP_ADMIN_USERNAME, results, barrier))
        t1.start()
        t2.start()
        t1.join(timeout=60)
        t2.join(timeout=60)
        assert not (t1.is_alive() or t2.is_alive()), f"vòng {iteration}: thread treo"

        # Đúng MỘT COMMIT / MỘT ROLLBACK
        assert results.count("COMMIT") == 1 and results.count("ROLLBACK") == 1, \
            f"vòng {iteration}: {results}"
        commits += results.count("COMMIT")
        rollbacks += results.count("ROLLBACK")

        # Cuối vòng: đúng 1 admin active còn lại (target của winner bị disable)
        with la3_app.app_context():
            conn = db.engine.connect()
            try:
                admins = _active_admins(conn)
                assert len(admins) == 1, \
                    f"vòng {iteration}: phải còn đúng 1 admin active, thấy {admins}"
            finally:
                conn.close()

    assert commits == ITERATIONS and rollbacks == ITERATIONS
    # Trạng thái cuối sau vòng cuối: winner đã disable target của nó — còn đúng
    # 1 admin active (guard bảo đảm KHÔNG BAO GIỜ 0). Fixture cleanup khôi phục
    # admin_test về active + dọn user tạm.
    with la3_app.app_context():
        conn = db.engine.connect()
        try:
            admins = _active_admins(conn)
            assert len(admins) == 1, \
                f"sau vòng cuối phải còn đúng 1 admin active, thấy {admins}"
        finally:
            conn.close()
