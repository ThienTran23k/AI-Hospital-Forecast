# -*- coding: utf-8 -*-
"""platform_core.audit — B7: audit log (Architecture §9).

- Một nguồn danh tính: actor từ `g.identity` (session/token đã xác thực) hoặc
  `system` (CLI: init-admin/recover-admin/seed); không tin frontend.
- `actor_type` NOT NULL ∈ {user, system, anonymous} (D-35): `actor_user_id =
  NULL` chỉ hợp lệ khi `actor_type ∈ {system, anonymous}` — assert ở đây.
- Best-effort (§9): lỗi ghi audit không làm hỏng request nghiệp vụ — rollback
  + log warning + trả False. Riêng /api/retrain giữ rollback-if-audit-fail
  hiện có của app.py (không qua đường best-effort này).
- Token reset/mật khẩu KHÔNG BAO GIỜ truyền vào `detail` (§9) — trách nhiệm
  caller; module không tự lọc giá trị.
"""
from flask import current_app
from sqlalchemy.exc import SQLAlchemyError

from platform_core import db
from platform_core.models import AuditLog

VALID_RESULTS = ("success", "failure", "denied")


def write_audit(actor, action, object_type=None, object_id=None, result="success",
                detail=None, *, actor_type=None, ip_address=None,
                user_agent=None, commit=True) -> bool:
    """Ghi một dòng `audit_logs`; trả True khi ghi thành công (best-effort).

    - `actor`: ORM `User` đã xác thực, hoặc `None` cho actor hệ thống.
    - `actor_type`: bắt buộc truyền khi actor=None muốn ghi `anonymous`
      (`system` là mặc định cho đường CLI); khi actor=None mà truyền 'user'
      → AssertionError (user phải có actor thật).
    - `detail`: dict JSONB; không chứa token/mật khẩu.
    - `commit=False`: chỉ add vào session, KHÔNG commit — dành cho các đường
      đi cần mutation + audit CÙNG transaction (§7.4: init-admin/recover-admin,
      API admin GĐ3). Caller commit; nếu caller rollback, audit cũng hủy.
    """
    if result not in VALID_RESULTS:
        raise ValueError(f"result phải là một trong {VALID_RESULTS}: nhận '{result}'")

    if actor is not None:
        resolved_type = "user"
        if actor_type is not None and actor_type != resolved_type:
            raise AssertionError("actor User được cung cấp nhưng actor_type ≠ 'user'")
        actor_user_id = actor.id
    else:
        resolved_type = actor_type or "system"
        actor_user_id = None

    if actor_user_id is None and resolved_type not in ("system", "anonymous"):
        raise AssertionError(
            "actor_user_id = NULL chỉ hợp lệ khi actor_type ∈ {system, anonymous} (D-35)"
        )
    if actor_user_id is not None and resolved_type != "user":
        raise AssertionError("actor_user_id có giá trị yêu cầu actor_type='user'")

    entry = AuditLog(
        actor_user_id=actor_user_id,
        actor_type=resolved_type,
        action=action,
        object_type=object_type,
        object_id=str(object_id) if object_id is not None else None,
        result=result,
        detail=detail,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    try:
        db.session.add(entry)
        if commit:
            db.session.commit()
        return True
    except SQLAlchemyError:
        db.session.rollback()
        try:
            current_app.logger.warning(
                "write_audit FAILED cho action=%s — best-effort, bỏ qua (§9)", action
            )
        except RuntimeError:
            pass  # ngoài app context — không có logger
        return False
