# -*- coding: utf-8 -*-
"""T-LA-3-API-1..3 — guard last-admin ở MỨC API (C9).

3 kịch bản concurrency, mỗi kịch bản lặp ITERATIONS = 20 vòng (≥60 vòng
tổng — vòng lặp KHÔNG cộng vào số test case độc lập):

1. 2 request HTTP đồng thời PATCH disable 2 admin cuối → đúng MỘT 200,
   MỘT 409 last_admin_protection.
2. Variant PUT roles rút admin khỏi cả hai admin cuối đồng thời → một 200,
   một 409.
3. Serialize CLI↔API: `flask recover-admin` (subprocess thật, cùng advisory
   lock §7.4) chạy song song với PATCH disable → không dead-lock, không
   double-grant.

Server thật theo pattern B10 (plan dự phòng của T-LA-3-API vì Flask test
client chạy 2 thread gần như tuần tự — GIL — request thua mất phiên do
revoke tức thì → 401 thay vì 409): launcher `platform_core/tests/la3_server.py`
port
LA3_PORT (mặc định 5002), DB test, SECRET_KEY từ .env (khớp csrf_token_for
của tiến trình pytest). Request dùng http.client với connection pre-warm
trước barrier để cả hai PATCH vào server trong cùng một thời điểm.

Chạy trên `hospital_forecast_test` (conftest). admin_test bị disable tạm
trong suốt module (restore ở teardown — pattern D-41) để cặp admin temp là
ĐÚng 2 admin cuối.
"""
import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest
import sqlalchemy as sa
from flask import Flask

from platform_core import create_platform, db, security
from platform_core.auth_routes import csrf_token_for
from platform_core.models import AuthSession, User, UserRole

sys.stdout.reconfigure(encoding="utf-8")

ITERATIONS = 20
RACE_TIMEOUT = 120
TEMP_ADMINS = ("la3a_api", "la3b_api")
HOST = "127.0.0.1"
PORT = int(os.environ.get("LA3_PORT", "5002"))
BASE_DIR = Path(__file__).resolve().parents[2]

_created_users = []


def _mk_admin(suffix):
    user = User(
        username=f"{suffix}_{uuid4().hex[:10]}",
        password_hash=security.hash_password("TestPassword!123"),
        status="active",
        must_change_password=False,
        # T5 — active admin = đã từng active (recover-admin guard đọc field này)
        activated_at=datetime.now(timezone.utc),
    )
    db.session.add(user)
    db.session.flush()
    role_id = db.session.execute(
        sa.text("SELECT id FROM roles WHERE name = 'system_admin'")).scalar_one()
    db.session.add(UserRole(user_id=user.id, role_id=role_id, granted_by=None))
    db.session.commit()
    _created_users.append(user.id)
    return user


def _mk_session(user):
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
    return token, csrf_token_for(sess.id)


def _drop(uid):
    db.session.execute(sa.text(
        "UPDATE users SET created_by = NULL WHERE created_by = :i"), {"i": uid})
    db.session.execute(sa.text(
        "DELETE FROM audit_logs WHERE actor_user_id = :i OR object_id = :s"),
        {"i": uid, "s": str(uid)})
    db.session.execute(sa.text(
        "DELETE FROM auth_sessions WHERE user_id = :i"), {"i": uid})
    db.session.execute(sa.text(
        "DELETE FROM user_roles WHERE user_id = :i OR granted_by = :i"),
        {"i": uid})
    db.session.execute(sa.text(
        "DELETE FROM users WHERE id = :i"), {"i": uid})
    db.session.commit()
    if uid in _created_users:
        _created_users.remove(uid)


def _server_up():
    try:
        with socket.create_connection((HOST, PORT), timeout=1):
            return True
    except OSError:
        return False


@pytest.fixture(scope="module")
def la3_server():
    """Server thật trên port riêng (pattern B10) + app context cho DB test."""
    app = Flask("last-admin-concurrency-api")
    create_platform(app)
    proc = None
    if not _server_up():
        env = os.environ.copy()
        env["LA3_PORT"] = str(PORT)
        env["PYTHONUTF8"] = "1"
        proc = subprocess.Popen(
            [sys.executable,
             str(Path(__file__).resolve().parent / "la3_server.py")],
            cwd=BASE_DIR, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 90
        while time.time() < deadline and not _server_up():
            time.sleep(0.5)
        assert _server_up(), "server LA3 không boot được trong 90s"
    with app.app_context():
        # tắt admin_test trong suốt module (restore trong finally của teardown)
        prev = db.session.execute(sa.text(
            "SELECT status FROM users WHERE username = 'admin_test'"
        )).scalar_one()
        db.session.execute(sa.text(
            "UPDATE users SET status='disabled' WHERE username='admin_test'"))
        db.session.commit()
        yield app
        try:
            db.session.execute(sa.text(
                "UPDATE users SET status = :s WHERE username = 'admin_test'"),
                {"s": prev})
            db.session.commit()
        finally:
            for uid in list(_created_users):
                _drop(uid)
    if proc is not None:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()


def _race_two_requests(token_csrf, method, path, body, results, barrier):
    """Worker HTTP thật: pre-warm connection rồi đồng loạt gửi sau barrier."""
    conn = http.client.HTTPConnection(HOST, PORT, timeout=90)
    # pre-warm bằng request CÓ auth: làm nóng pool connection DB của server
    # (GET /api/health không chạm DB) và xác nhận cookie/phiên hợp lệ,
    # để hai request thật vào guard trong cùng một thời điểm sau barrier.
    conn.request("GET", "/api/auth/me", headers={
        "Cookie": f"hf_session={token_csrf[0]}"})
    warm = conn.getresponse()
    warm_body = warm.read()
    assert warm.status == 200, (
        f"pre-warm /api/auth/me thất bại: {warm.status} {warm_body[:200]}")
    barrier.wait(timeout=30)
    try:
        headers = {
            "Cookie": f"hf_session={token_csrf[0]}",
            "X-CSRF-Token": token_csrf[1],
            "Content-Type": "application/json",
        }
        conn.request(method, path, body=json.dumps(body), headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        results.append((resp.status, json.loads(raw) if raw else {}))
    except Exception as exc:  # noqa: BLE001 — lỗi thread → assert fail ở caller
        results.append(exc)
    finally:
        conn.close()


def _run_race(tokens, make_reqs):
    barrier = threading.Barrier(2)
    results = []
    threads = [
        threading.Thread(target=_race_two_requests,
                         args=(tokens[i], *make_reqs[i](), results, barrier))
        for i in range(2)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=RACE_TIMEOUT)
    assert not any(t.is_alive() for t in threads), "thread không kết thúc (dead-lock?)"
    assert len(results) == 2, f"thiếu kết quả: {results}"
    assert not any(isinstance(r, Exception) for r in results), \
        f"thread ném exception: {results}"
    return results


def _assert_one_winner(results, iteration):
    statuses = sorted(r[0] for r in results)
    assert statuses[0] == 200 and len(statuses) == 2 and statuses[1] in (
        401, 403, 409), (
        f"vòng {iteration}: phải đúng một 200 + một denial hợp lệ, "
        f"thấy {statuses}")
    loser = next(r for r in results if r[0] != 200)
    if loser[0] == 409:
        assert loser[1].get("code") == "last_admin_protection", loser[1]
    elif loser[0] == 401:
        assert loser[1].get("code") == "unauthenticated", loser[1]
    else:  # 403 — winner đã strip role/trước khi loser auth xong
        assert loser[1].get("code") == "forbidden", loser[1]
    return next(r for r in results if r[0] == 200), loser[0]


def _assert_one_temp_admin_left(app, iteration):
    with app.app_context():
        remaining = db.session.execute(sa.text(
            "SELECT COUNT(*) FROM users u JOIN user_roles ur "
            "ON ur.user_id = u.id JOIN roles r ON r.id = ur.role_id "
            "WHERE r.name='system_admin' AND u.status='active' "
            "AND u.username LIKE 'la3%'")).scalar_one()
    assert remaining == 1, (
        f"vòng {iteration}: phải còn đúng 1 admin temp, thấy {remaining}")


# ---------------------------------------------------------------------------
# T-LA-3-API-1 — 2 PATCH disable đồng thời trên 2 admin cuối; lặp ≥ 20
#
# Hiện tượng đã xác minh: winner disable user của loser → revoke session
# tức thì (C6 D-47). Nếu loser auth SAU commit của winner → 401
# unauthenticated (denial hợp lệ, KHÔNG có disable thứ hai). Đều [200,409]
# chỉ đạt khi loser auth trước commit của winner — phụ thuộc scheduler.
# Vì vậy: MỌI vòng đua đều kiểm bất biến (đúng 1 mutation, còn đúng 1
# admin active), và test lặp đến khi thu đủ 20 vòng [200,409] thuần
# (tối đa 8× lần thử); tổng số lần đua được in ra làm bằng chứng.
# ---------------------------------------------------------------------------
def test_t_la3_api_1_two_patches_one_wins(la3_server):
    app = la3_server
    successes = late_denials = 0
    max_attempts = ITERATIONS * 8
    for attempt in range(1, max_attempts + 1):
        with app.app_context():
            admin_a = _mk_admin(TEMP_ADMINS[0])
            admin_b = _mk_admin(TEMP_ADMINS[1])
            token_a, csrf_a = _mk_session(admin_a)
            token_b, csrf_b = _mk_session(admin_b)
            id_a, id_b = admin_a.id, admin_b.id

        results = _run_race(
            [(token_a, csrf_a), (token_b, csrf_b)],
            [lambda: ("PATCH", f"/api/admin/users/{id_b}",
                      {"status": "disabled"}),
             lambda: ("PATCH", f"/api/admin/users/{id_a}",
                      {"status": "disabled"})])
        _assert_one_winner(results, attempt)
        _assert_one_temp_admin_left(app, attempt)

        with app.app_context():
            _drop(id_a)
            _drop(id_b)

        if results[0][0] == 409 or results[1][0] == 409:
            successes += 1
        else:
            late_denials += 1
        if successes == ITERATIONS:
            print(f"\nT-LA-3-API-1: {successes} vòng [200,409] thuần sau "
                  f"{attempt} lần đua ({late_denials} vòng 401 do revoke "
                  "tức thì)", file=sys.stderr)
            return
    pytest.fail(
        f"chỉ {successes}/{ITERATIONS} vòng [200,409] sau {max_attempts} lần đua")


# ---------------------------------------------------------------------------
# T-LA-3-API-2 — variant PUT roles rút admin khỏi cả hai đồng thời; lặp ≥ 20
# (loser có thể 403 forbidden nếu winner strip role trước khi loser auth —
# same revocation-window; cấu trúc lặp như T-LA-3-API-1)
# ---------------------------------------------------------------------------
def test_t_la3_api_2_two_puts_one_wins(la3_server):
    app = la3_server
    successes = late_denials = 0
    max_attempts = ITERATIONS * 8
    for attempt in range(1, max_attempts + 1):
        with app.app_context():
            admin_a = _mk_admin(TEMP_ADMINS[0])
            admin_b = _mk_admin(TEMP_ADMINS[1])
            token_a, csrf_a = _mk_session(admin_a)
            token_b, csrf_b = _mk_session(admin_b)
            id_a, id_b = admin_a.id, admin_b.id

        results = _run_race(
            [(token_a, csrf_a), (token_b, csrf_b)],
            [lambda: ("PUT", f"/api/admin/users/{id_b}/roles",
                      {"roles": ["viewer"]}),
             lambda: ("PUT", f"/api/admin/users/{id_a}/roles",
                      {"roles": ["viewer"]})])
        _assert_one_winner(results, attempt)
        _assert_one_temp_admin_left(app, attempt)

        with app.app_context():
            _drop(id_a)
            _drop(id_b)

        if results[0][0] == 409 or results[1][0] == 409:
            successes += 1
        else:
            late_denials += 1
        if successes == ITERATIONS:
            print(f"\nT-LA-3-API-2: {successes} vòng [200,409] thuần sau "
                  f"{attempt} lần đua ({late_denials} vòng 403 do strip-role "
                  "tức thì)", file=sys.stderr)
            return
    pytest.fail(
        f"chỉ {successes}/{ITERATIONS} vòng [200,409] sau {max_attempts} lần đua")


# ---------------------------------------------------------------------------
# T-LA-3-API-3 — serialize CLI↔API trên cùng advisory lock; lặp ≥ 20
# ---------------------------------------------------------------------------
def _run_recover_cli(username):
    env = os.environ.copy()
    env.pop("FLASK_DEBUG", None)
    env.pop("DATABASE_URL_MIGRATE", None)
    proc = subprocess.run(
        [sys.executable, "-m", "flask", "--app", "app.py", "recover-admin",
         "--username", username],
        capture_output=True, text=True, timeout=RACE_TIMEOUT,
        cwd=BASE_DIR, env=env,
    )
    return proc


def test_t_la3_api_3_cli_serializes_with_patch(la3_server):
    app = la3_server
    for iteration in range(ITERATIONS):
        with app.app_context():
            admin_a = _mk_admin(TEMP_ADMINS[0])   # requester API (PATCH)
            target = _mk_admin(TEMP_ADMINS[1])    # bị PATCH disable + CLI recover
            token_a, csrf_a = _mk_session(admin_a)
            id_a, target_id = admin_a.id, target.id
            target_name = target.username

            barrier = threading.Barrier(2)
            results = []

            def api_worker():
                conn = http.client.HTTPConnection(HOST, PORT, timeout=90)
                conn.request("GET", "/api/auth/me",
                             headers={"Cookie": f"hf_session={token_a}"})
                warm = conn.getresponse()
                warm.read()
                assert warm.status == 200
                barrier.wait(timeout=30)
                try:
                    conn.request("PATCH", f"/api/admin/users/{target_id}",
                                 body=json.dumps({"status": "disabled"}),
                                 headers={
                                     "Cookie": f"hf_session={token_a}",
                                     "X-CSRF-Token": csrf_a,
                                     "Content-Type": "application/json"})
                    resp = conn.getresponse()
                    resp.read()
                    results.append(("api", resp.status))
                except Exception as exc:  # noqa: BLE001
                    results.append(("api_exc", exc))
                finally:
                    conn.close()

            def cli_worker():
                barrier.wait(timeout=30)
                proc = _run_recover_cli(target_name)
                results.append(("cli", proc.returncode))

            t1 = threading.Thread(target=api_worker)
            t2 = threading.Thread(target=cli_worker)
            t1.start(); t2.start()
            t1.join(timeout=RACE_TIMEOUT)
            t2.join(timeout=RACE_TIMEOUT)
            assert not t1.is_alive() and not t2.is_alive(), (
                f"vòng {iteration}: dead-lock giữa CLI và API")

            api_status = next(r[1] for r in results if r[0] in ("api", "api_exc"))
            if isinstance(api_status, Exception):
                raise api_status
            cli_rc = next(r[1] for r in results if r[0] == "cli")
            assert api_status in (200, 409), f"vòng {iteration}: PATCH {api_status}"
            assert cli_rc == 0, (
                f"vòng {iteration}: recover-admin rc={cli_rc}")

            with app.app_context():
                # không double-grant: target có ĐÚNG 1 dòng system_admin
                grants = db.session.execute(sa.text(
                    "SELECT COUNT(*) FROM user_roles ur "
                    "JOIN roles r ON r.id = ur.role_id "
                    "WHERE ur.user_id = :i AND r.name='system_admin'"),
                    {"i": target_id}).scalar_one()
                assert grants == 1, (
                    f"vòng {iteration}: double-grant system_admin ({grants})")
                _drop(id_a)
                _drop(target_id)
