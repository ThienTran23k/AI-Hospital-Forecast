# -*- coding: utf-8 -*-
"""ops/pg_tool.py — helper backup/restore cho backup-db.cmd / restore-db.cmd (B13).

Credential (D-23): parse file env của dự án (.env.migrate ưu tiên —
hospital_migrate là OWNER của cả 2 DB), SWAP tên database tới đích,
PGPASSWORD chỉ tồn tại trong bộ nhớ tiến trình — không ghi vào lệnh/source/log.

Lệnh:
  python ops/pg_tool.py backup <db_name> <out_dir>   # pg_dump -Fc + pg_restore -l
  python ops/pg_tool.py restore <target_db> <file>   # pg_restore -l trước, rồi --clean --if-exists

Exit code: 0 = OK; ≠0 = fail (stderr có lý do). Dump/restore ngoài repo (D-19).
"""
import os
import subprocess
import sys
import urllib.parse
from datetime import datetime

from dotenv import dotenv_values

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

PG_BIN = r"C:\Program Files\PostgreSQL\18\bin"
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def fail(message, code=1):
    print(f"[pg_tool] LỖI: {message}", file=sys.stderr)
    sys.exit(code)


def _credential(target_db):
    """(user, password, host, port) cho target_db — ưu tiên hospital_migrate."""
    for env_name in (".env.migrate", ".env.migrate.test", ".env"):
        path = os.path.join(PROJECT_ROOT, env_name)
        if not os.path.isfile(path):
            continue
        vals = dotenv_values(path)
        url = vals.get("DATABASE_URL_MIGRATE") or vals.get("DATABASE_URL") or ""
        if not url:
            continue
        parts = urllib.parse.urlsplit(url)
        return (parts.username, urllib.parse.unquote(parts.password or ""),
                parts.hostname, parts.port or 5432)
    fail("Không tìm thấy credential trong .env.migrate/.env")


def _run(cmd, password, **kwargs):
    env = dict(os.environ)
    env["PGPASSWORD"] = password  # chỉ trong bộ nhớ tiến trình (D-23)
    return subprocess.run(cmd, env=env, capture_output=True, text=True,
                          **kwargs)


def backup(db_name, out_dir):
    user, password, host, port = _credential(db_name)
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_file = os.path.join(out_dir, f"backup_{db_name}_{stamp}.dump")

    r = _run([os.path.join(PG_BIN, "pg_dump.exe"), "-U", user, "-h", host,
              "-p", str(port), "-Fc", "-f", out_file, db_name], password)
    if r.returncode != 0:
        fail(f"pg_dump thất bại: {r.stderr.strip()}")
    if not os.path.isfile(out_file) or os.path.getsize(out_file) == 0:
        fail(f"dump rỗng/không tồn tại: {out_file}")

    v = _run([os.path.join(PG_BIN, "pg_restore.exe"), "-l", out_file], password)
    if v.returncode != 0:
        fail(f"pg_restore -l xác minh THẤT BẠI: {v.stderr.strip()}")

    size = os.path.getsize(out_file)
    print(f"[pg_tool] backup OK: {db_name} -> {out_file} ({size} bytes), "
          "pg_restore -l exit=0")
    print(out_file)  # dòng cuối = đường dẫn (script khác có thể lấy)


def restore(target_db, dump_file):
    if not os.path.isfile(dump_file):
        fail(f"Không tìm thấy file dump: {dump_file}")
    user, password, host, port = _credential(target_db)

    # Xác minh dump TRƯỚC khi đụng đích (D-19)
    v = _run([os.path.join(PG_BIN, "pg_restore.exe"), "-l", dump_file], password)
    if v.returncode != 0:
        fail(f"dump hỏng — pg_restore -l thất bại: {v.stderr.strip()}")

    r = _run([os.path.join(PG_BIN, "pg_restore.exe"), "-U", user, "-h", host,
              "-p", str(port), "-d", target_db, "--clean", "--if-exists",
              dump_file], password)
    # Fail-loud (D-19/D-20): MỌI exit≠0 là thất bại — COPY failed, constraint,
    # permission... Lỗi "table does not exist" khi --clean đã được --if-exists
    # xử lý sẵn nên không còn lý do nào để nuốt exit≠0; restore lỗi một phần
    # phải dừng pipeline thay vì báo OK.
    if r.returncode != 0:
        combined = ((r.stderr or "") + (r.stdout or "")).strip()
        fail(f"pg_restore thất bại (rc={r.returncode}): {combined[:2000]}")

    print(f"[pg_tool] restore OK: {dump_file} -> {target_db} "
          f"(đã xác minh dump trước)")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        fail("Cú pháp: pg_tool.py backup <db> <out_dir> | restore <db> <file>")
    cmd = sys.argv[1]
    if cmd == "backup" and len(sys.argv) == 4:
        backup(sys.argv[2], sys.argv[3])
    elif cmd == "restore" and len(sys.argv) == 4:
        restore(sys.argv[2], sys.argv[3])
    else:
        fail("Tham số sai — xem docstring")
