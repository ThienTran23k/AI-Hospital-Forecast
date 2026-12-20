# -*- coding: utf-8 -*-
"""T-C4-1..T-C4-2 — health công khai thu gọn theo D-52 (C4)."""
import sys

import app as app_module
from platform_core import rbac
from platform_core.tests.test_release_invariant import ALLOWLIST

sys.stdout.reconfigure(encoding="utf-8")


def test_t_c4_1_health_public_trimmed_payload():
    client = app_module.app.test_client()
    rv = client.get("/api/health")
    assert rv.status_code == 200
    assert rv.get_json() == {"status": "ok"}


def test_t_c4_2_health_stays_in_allowlist_not_permission_gated():
    assert "health_check" in ALLOWLIST
    assert "health_check" not in rbac.PROTECTED_ENDPOINTS
    assert "health_check" not in rbac.PERMISSION_REQUIREMENTS
