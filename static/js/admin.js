// admin.js — T2: trang quản trị /admin (PLAN-UI-ACCOUNT-ONBOARDING v1.0).
// Nguyên tắc (Architecture §13): UI chỉ là tiện nghi — backend là cơ chế bảo vệ;
// mọi HTTP call đi qua apiFetch (window.apiFetch — CSRF tự động).
// T2 (khắc phục P2-3 — REVIEW-2026-11-19): KHÔNG còn inline onclick và KHÔNG còn
// innerHTML — dữ liệu user/audit (kể cả detail JSONB user-generated) chỉ vào DOM
// qua createElement/textContent, nên `'` `"` `<` `>` không thể thoát ngữ cảnh.
// Quyền/CSRF không vào localStorage. Lỗi 409 hiển thị đúng code
// (sod_conflict, last_admin_protection, username_exists, email_exists).
"use strict";

const $ = (id) => document.getElementById(id);
const state = {
    usersOffset: 0,
    auditOffset: 0,
    rolesCatalog: [],       // [{name, description, permissions, user_count}]
    permissionsCatalog: [], // [{code, description}]
    editTarget: null,
    rolesTarget: null,
    sessionsTarget: null,
    auditDetails: [],       // detail JSONB của các dòng đang hiển thị (cho dialog mở rộng)
    inviteUrl: null,        // T6 — URL một-lần đang hiển thị trong dialog (chỉ in-memory)
    importFile: null,       // T8 — File object đang chọn (FormData, không lưu nội dung)
    importReport: null,     // T8 — report preview mới nhất
    importResults: null,    // T8 — mảng {username, activate_url,…} CHỈ in-memory (một-lần)
    importDistributionFile: null, // T8 — payload XLSX phân phối (base64) từ response import, in-memory
    importPhase: "idle",    // T8 — idle | file_chosen | done
};

// Toast (cùng pattern script.js — region riêng của trang /admin).
function showAdminToast(message, options = {}) {
    const host = $("app-toast-region");
    if (!host) { console.warn("[Admin]", message); return; }
    const type = ["success", "error", "warning", "info"].includes(options.type)
        ? options.type : "info";
    const toast = document.createElement("div");
    toast.className = `app-toast app-toast-${type}`;
    toast.setAttribute("role", type === "error" || type === "warning" ? "alert" : "status");
    const content = document.createElement("div");
    content.textContent = String(message); // textContent — không HTML thô
    const close = document.createElement("button");
    close.className = "app-toast-close";
    close.textContent = "×";
    close.onclick = () => toast.remove();
    toast.append(content, close);
    host.append(toast);
    requestAnimationFrame(() => toast.classList.add("is-visible"));
    window.setTimeout(() => {
        if (!toast.isConnected) return;
        toast.classList.remove("is-visible");
        window.setTimeout(() => toast.remove(), 200);
    }, options.ttl || 5200);
}

function apiErrorText(payload, fallback) {
    return (payload && payload.error) || fallback || "Yêu cầu thất bại";
}

function closeDialog(id) { $(id)?.close(); }

// DOM helper — tạo element với textContent an toàn
function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
}

// ------------------------------------------------------------------
// Tabs
// ------------------------------------------------------------------
function showTab(name) {
    ["users", "roles", "audit"].forEach((tab) => {
        $(`tab-${tab}`).setAttribute("aria-selected", String(tab === name));
        $(`panel-${tab}`).hidden = tab !== name;
    });
    if (name === "users") loadUsers(state.usersOffset);
    if (name === "roles") loadRolesTab();
    if (name === "audit") loadAuditLogs(state.auditOffset);
}

// ------------------------------------------------------------------
// Tab Users
// ------------------------------------------------------------------
const STATUS_BADGE = {
    active: "admin-badge admin-badge-active",
    disabled: "admin-badge admin-badge-disabled",
    locked: "admin-badge admin-badge-locked",
    pending_activation: "admin-badge admin-badge-pending", // T6 dùng sau
};

async function loadUsers(offset = 0) {
    const params = new URLSearchParams({ limit: "20", offset: String(offset) });
    const search = $("user-search").value.trim();
    const status = $("user-status-filter").value;
    if (search) params.set("search", search);
    if (status) params.set("status", status);
    try {
        const response = await apiFetch(`/api/admin/users?${params}`);
        const body = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(apiErrorText(body));
        renderUsersTable(body.users || []);
        state.usersOffset = offset;
        const pageEnd = offset + (body.users || []).length;
        $("users-pageinfo").textContent =
            `Tổng ${body.total} · đang xem ${offset + 1}–${pageEnd || offset}`;
        $("users-prev").disabled = offset <= 0;
        $("users-next").disabled = pageEnd >= body.total;
    } catch (err) {
        showAdminToast(`Không tải được danh sách người dùng: ${err.message}`, { type: "error" });
    }
}

function renderUsersTable(users) {
    const tbody = $("users-tbody");
    tbody.textContent = "";
    if (!users.length) {
        const tr = el("tr");
        const td = el("td", "td-muted", "Không có người dùng nào khớp.");
        td.colSpan = 7;
        td.style.textAlign = "center";
        td.style.padding = "18px";
        tr.append(td);
        tbody.append(tr);
        return;
    }
    users.forEach((user) => {
        const tr = el("tr");
        tr.append(
            el("td", "td-strong", user.username),
            el("td", null, user.display_name || "—"),
            el("td", null, user.email || "—"),
        );

        // Badge trạng thái
        const tdStatus = el("td");
        const badge = el("span", STATUS_BADGE[user.status] || "admin-badge", user.status);
        tdStatus.append(badge);
        tr.append(tdStatus);

        // Roles — textContent từng tên, không chuỗi template
        const tdRoles = el("td", "td-muted");
        (user.roles || []).forEach((role, i) => {
            if (i > 0) tdRoles.append(", ");
            const r = el("span", "td-strong", role);
            r.style.fontWeight = "500";
            tdRoles.append(r);
        });
        if (!(user.roles || []).length) tdRoles.append("—");
        tr.append(tdRoles);

        tr.append(el("td", "td-muted td-nowrap",
            (user.last_login_at || "—").replace("T", " ").slice(0, 19)));

        // Actions — data-* + delegation (không ghép dữ liệu user vào JS string)
        // T6 — theo trạng thái:
        //   pending_activation      : Sửa · Vai trò · Phiên · Resend · Revoke · Vô hiệu hóa
        //                             (KHÔNG Reset mật khẩu — backend cũng từ chối)
        //   disabled, chưa từng active: Sửa · Vai trò · Phiên · Re-invite
        //                             (KHÔNG "Kích hoạt lại" — PATCH sẽ 409)
        //   disabled, từng active   : như cũ + "Kích hoạt lại" + Reset
        //   active                  : như cũ (Sửa · Vai trò · Phiên · Reset · Vô hiệu hóa)
        const tdAct = el("td", "td-actions");
        const act = (label, action, cls, extra = {}) => {
            const b = el("button", `btn-act ${cls || ""}`, label);
            b.dataset.action = action;
            b.dataset.userId = String(user.id);
            b.dataset.username = user.username;
            Object.entries(extra).forEach(([k, v]) => { b.dataset[k] = v; });
            return b;
        };
        const wasActivated = Boolean(user.activated_at);
        if (user.status === "pending_activation") {
            tdAct.append(
                act("Sửa", "edit", "", { displayName: user.display_name || "", email: user.email || "" }),
                act("Vai trò", "roles"),
                act("Phiên", "sessions"),
                act("Gửi lại lời mời", "resend"),
                act("Thu hồi lời mời", "revoke-invite", "danger"),
                act("Vô hiệu hóa", "toggle", "danger", { nextStatus: "disabled" }),
            );
        } else if (user.status === "disabled" && !wasActivated) {
            tdAct.append(
                act("Sửa", "edit", "", { displayName: user.display_name || "", email: user.email || "" }),
                act("Vai trò", "roles"),
                act("Phiên", "sessions"),
                act("Mời lại", "reinvite"),
            );
        } else {
            tdAct.append(
                act("Sửa", "edit", "", { displayName: user.display_name || "", email: user.email || "" }),
                act("Vai trò", "roles"),
                act("Phiên", "sessions"),
                act("Reset mật khẩu", "reset"),
                act(user.status === "disabled" ? "Kích hoạt lại" : "Vô hiệu hóa", "toggle",
                    user.status === "disabled" ? "" : "danger",
                    { nextStatus: user.status === "disabled" ? "active" : "disabled" }),
            );
        }
        tr.append(tdAct);
        tbody.append(tr);
    });
}

function usersPage(delta) { loadUsers(Math.max(0, state.usersOffset + delta * 20)); }

async function loadRolesCatalog() {
    if (state.rolesCatalog.length) return state.rolesCatalog;
    const response = await apiFetch("/api/admin/roles");
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(apiErrorText(body));
    state.rolesCatalog = body.roles || [];
    return state.rolesCatalog;
}

// Checkbox role — DOM API (role name là textContent, không chuỗi template)
function fillRoleCheckboxes(container, checkedNames) {
    container.textContent = "";
    (state.rolesCatalog.length ? state.rolesCatalog : []).forEach((r) => {
        const label = el("label", "role-option");
        const input = document.createElement("input");
        input.type = "checkbox";
        input.name = "role";
        input.value = r.name;
        if (checkedNames && checkedNames.has(r.name)) input.checked = true;
        const span = el("span", null, r.name);
        label.append(input, span);
        container.append(label);
    });
}

async function openCreateUser() {
    $("uc-error").hidden = true;
    $("user-create-form").reset();
    try {
        await loadRolesCatalog();
        fillRoleCheckboxes($("uc-roles"), null);
        $("user-create-dialog").showModal();
    } catch (err) {
        showAdminToast(err.message, { type: "error" });
    }
}

function collectCheckedRoles(containerId) {
    return [...document.querySelectorAll(`#${containerId} input:checked`)].map((n) => n.value);
}

// ------------------------------------------------------------------
// T6 — Invitation: dialog URL một-lần (create/resend/re-invite dùng chung)
// ------------------------------------------------------------------
function showInvitationDialog(invitation, contextLabel) {
    // Raw token chỉ nằm trong biến JS của lần hiển thị này — KHÔNG lưu
    // localStorage/sessionStorage/log; đóng dialog là mất (resend để lấy mới).
    state.inviteUrl = invitation.activate_url;
    $("invitation-url-box").textContent = invitation.activate_url; // textContent
    const expires = (invitation.expires_at || "").replace("T", " ").slice(0, 16);
    const meta = el("p", "dlg-hint",
        `${contextLabel} · Hết hạn: ${expires} · Lần phát: ${invitation.delivery_attempts} (${invitation.delivery_result})`);
    const old = $("invitation-dialog").querySelector(".invite-meta");
    if (old) old.remove();
    meta.className = "dlg-hint invite-meta";
    $("invitation-dialog").insertBefore(meta, $("invitation-url-box"));
    $("invitation-dialog").showModal();
}

async function copyInvitationUrl() {
    const url = state.inviteUrl || "";
    if (!url) return;
    try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(url);
        } else {
            // fallback: textarea tạm (không dùng document.execCommand ngoài copy)
            const ta = document.createElement("textarea");
            ta.value = url;
            ta.style.position = "fixed";
            ta.style.opacity = "0";
            document.body.append(ta);
            ta.select();
            document.execCommand("copy");
            ta.remove();
        }
        showAdminToast("Đã sao chép liên kết kích hoạt.", { type: "success" });
    } catch (err) {
        showAdminToast("Không sao chép được — hãy copy thủ công từ ô liên kết.", { type: "warning" });
    }
}

async function resendInvitation(id, username) {
    if (!window.confirm(`Gửi lại lời mời cho ${username}? Liên kết cũ sẽ bị thu hồi và thay bằng liên kết mới (hiển thị một lần).`)) return;
    try {
        const response = await apiFetch(`/api/admin/users/${id}/resend-invitation`, {
            method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
        });
        const body = await response.json().catch(() => ({}));
        if (response.ok) {
            closeDialog("user-create-dialog");
            showInvitationDialog(body.invitation, `Gửi lại lời mời cho ${username}`);
            loadUsers(state.usersOffset);
        } else {
            showAdminToast(`${apiErrorText(body)}${body.code ? ` (code: ${body.code})` : ""}`, { type: "error" });
            loadUsers(state.usersOffset);
        }
    } catch (err) {
        showAdminToast(err.message, { type: "error" });
    }
}

async function revokeInvitation(id, username) {
    if (!window.confirm(`Thu hồi lời mời còn hiệu lực của ${username}? Tài khoản vẫn ở trạng thái "Chờ kích hoạt" cho đến khi bị vô hiệu hóa hoặc được gửi lời mời mới.`)) return;
    try {
        const response = await apiFetch(`/api/admin/users/${id}/revoke-invitation`, {
            method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
        });
        const body = await response.json().catch(() => ({}));
        if (response.ok) {
            showAdminToast(body.revoked > 0 ? `Đã thu hồi ${body.revoked} lời mời.` : "Không có lời mời còn hiệu lực.", { type: "success" });
            loadUsers(state.usersOffset);
        } else {
            showAdminToast(apiErrorText(body), { type: "error" });
        }
    } catch (err) {
        showAdminToast(err.message, { type: "error" });
    }
}

async function reinviteDisabledUser(id, username) {
    if (!window.confirm(`Mời lại ${username}? Tài khoản sẽ chuyển về "Chờ kích hoạt" và nhận liên kết kích hoạt mới (hiển thị một lần).`)) return;
    try {
        const response = await apiFetch(`/api/admin/users/${id}/reinvite`, {
            method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
        });
        const body = await response.json().catch(() => ({}));
        if (response.ok) {
            showInvitationDialog(body.invitation, `Mời lại ${username}`);
            loadUsers(state.usersOffset);
        } else {
            showAdminToast(`${apiErrorText(body)}${body.code ? ` (code: ${body.code})` : ""}`, { type: "error" });
            loadUsers(state.usersOffset);
        }
    } catch (err) {
        showAdminToast(err.message, { type: "error" });
    }
}

async function submitCreateUser(event) {
    event.preventDefault();
    const payload = {
        username: $("uc-username").value,
        display_name: $("uc-display").value || undefined,
        email: $("uc-email").value || undefined,
        roles: collectCheckedRoles("uc-roles"),
    };
    try {
        const response = await apiFetch("/api/admin/users", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
        });
        const body = await response.json().catch(() => ({}));
        if (response.status === 201) {
            closeDialog("user-create-dialog");
            showAdminToast(`Đã tạo ${body.user.username} (Chờ kích hoạt). Sao chép liên kết và gửi cho người dùng qua kênh riêng.`, { type: "success" });
            showInvitationDialog(body.invitation, `Lời mời cho ${body.user.username}`);
            loadUsers(state.usersOffset);
            return;
        }
        showErrorIn($("uc-error"), `${apiErrorText(body)}${body.code ? ` (code: ${body.code})` : ""}`);
    } catch (err) {
        showErrorIn($("uc-error"), err.message);
    }
}

function showErrorIn(errorEl, message) {
    errorEl.textContent = message; // textContent — không innerHTML
    errorEl.hidden = false;
}

function openEditUser(id, username) {
    state.editTarget = id;
    $("ue-username").textContent = username;
    $("ue-display").value = "";
    $("ue-email").value = "";
    $("ue-error").hidden = true;
    // điền giá trị hiện tại từ dataset của dòng (đã render bằng textContent)
    const row = document.querySelector(`#users-tbody button[data-action="edit"][data-user-id="${id}"]`);
    if (row) {
        $("ue-display").value = row.dataset.displayName || "";
        $("ue-email").value = row.dataset.email || "";
    }
    $("user-edit-dialog").showModal();
}

async function submitEditUser(event) {
    event.preventDefault();
    try {
        const response = await apiFetch(`/api/admin/users/${state.editTarget}`, {
            method: "PATCH", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                display_name: $("ue-display").value,
                email: $("ue-email").value,
            }),
        });
        const body = await response.json().catch(() => ({}));
        if (response.ok) {
            closeDialog("user-edit-dialog");
            showAdminToast("Đã cập nhật.", { type: "success" });
            loadUsers(state.usersOffset);
            return;
        }
        showErrorIn($("ue-error"), `${apiErrorText(body)}${body.code ? ` (code: ${body.code})` : ""}`);
    } catch (err) {
        showErrorIn($("ue-error"), err.message);
    }
}

async function toggleUserStatus(id, username, nextStatus) {
    const confirmed = nextStatus === "disabled"
        ? window.confirm("Vô hiệu hóa sẽ thu hồi toàn bộ phiên của người dùng ngay lập tức. Tiếp tục?")
        : true;
    if (!confirmed) return;
    try {
        const response = await apiFetch(`/api/admin/users/${id}`, {
            method: "PATCH", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ status: nextStatus }),
        });
        const body = await response.json().catch(() => ({}));
        if (response.ok) {
            showAdminToast(nextStatus === "disabled" ? "Đã vô hiệu hóa." : "Đã kích hoạt lại.", { type: "success" });
            loadUsers(state.usersOffset);
        } else if (response.status === 409) {
            showAdminToast(`${apiErrorText(body)} (code: ${body.code})`, { type: "error" });
        } else {
            showAdminToast(apiErrorText(body), { type: "error" });
        }
    } catch (err) {
        showAdminToast(err.message, { type: "error" });
    }
}

async function openRolesDialog(id, username) {
    state.rolesTarget = id;
    $("ur-username").textContent = username;
    $("ur-error").hidden = true;
    try {
        const [roles, usersResponse] = await Promise.all([
            loadRolesCatalog(),
            apiFetch(`/api/admin/users?search=${encodeURIComponent(username)}&limit=1`),
        ]);
        const usersBody = await usersResponse.json().catch(() => ({}));
        const current = (usersBody.users || []).find((u) => u.id === id);
        fillRoleCheckboxes($("ur-roles"), new Set(current ? current.roles : []));
        $("user-roles-dialog").showModal();
    } catch (err) {
        showAdminToast(err.message, { type: "error" });
    }
}

async function submitRoles() {
    const roles = collectCheckedRoles("ur-roles");
    try {
        const response = await apiFetch(`/api/admin/users/${state.rolesTarget}/roles`, {
            method: "PUT", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ roles }),
        });
        const body = await response.json().catch(() => ({}));
        if (response.ok) {
            closeDialog("user-roles-dialog");
            showAdminToast("Đã cập nhật vai trò.", { type: "success" });
            loadUsers(state.usersOffset);
            return;
        }
        if (response.status === 409 && body.code === "sod_conflict") {
            showErrorIn($("ur-error"),
                "Bị chặn SoD: data_operator × model_approver chỉ ghép được khi user có system_admin. (code: sod_conflict)");
            return;
        }
        showErrorIn($("ur-error"), `${apiErrorText(body)}${body.code ? ` (code: ${body.code})` : ""}`);
    } catch (err) {
        showErrorIn($("ur-error"), err.message);
    }
}

// ------------------------------------------------------------------
// Sessions
// ------------------------------------------------------------------
async function openSessionsDialog(id, username) {
    state.sessionsTarget = id;
    $("us-username").textContent = username;
    $("us-error").hidden = true;
    await refreshSessionsList();
    $("user-sessions-dialog").showModal();
}

async function refreshSessionsList() {
    try {
        const response = await apiFetch(`/api/admin/users/${state.sessionsTarget}/sessions`);
        const body = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(apiErrorText(body));
        const tbody = $("us-tbody");
        tbody.textContent = "";
        const sessions = body.sessions || [];
        if (!sessions.length) {
            const tr = el("tr");
            const td = el("td", "td-muted", "Không có phiên nào.");
            td.colSpan = 6;
            tr.append(td);
            tbody.append(tr);
            return;
        }
        sessions.forEach((session) => {
            const active = !session.revoked_at;
            const tr = el("tr");
            tr.append(
                el("td", null, session.kind),
                el("td", "td-muted td-nowrap", (session.created_at || "").replace("T", " ").slice(0, 19)),
                el("td", "td-muted td-nowrap", (session.last_seen_at || "").replace("T", " ").slice(0, 19)),
                el("td", "td-muted", session.ip_address || "—"),
            );
            const tdStatus = el("td");
            tdStatus.append(el("span",
                active ? "admin-badge admin-badge-active" : "admin-badge admin-badge-disabled",
                active ? "active" : "revoked"));
            tr.append(tdStatus);
            const tdAct = el("td", "td-actions");
            if (active) {
                const b = el("button", "btn-act danger", "Thu hồi");
                b.dataset.action = "revoke-one";
                b.dataset.sessionId = session.id;
                tdAct.append(b);
            }
            tr.append(tdAct);
            tbody.append(tr);
        });
    } catch (err) {
        showErrorIn($("us-error"), err.message);
    }
}

async function revokeOneSession(sessionId) {
    try {
        const response = await apiFetch(
            `/api/admin/users/${state.sessionsTarget}/sessions/${sessionId}`,
            { method: "DELETE" });
        if (response.ok) {
            showAdminToast("Đã thu hồi phiên.", { type: "success" });
            await refreshSessionsList();
        } else {
            showAdminToast("Thu hồi phiên thất bại.", { type: "error" });
        }
    } catch (err) {
        showAdminToast(err.message, { type: "error" });
    }
}

async function revokeAllSessions() {
    if (!window.confirm("Thu hồi TOÀN BỘ phiên hiệu lực của người dùng này?")) return;
    try {
        const response = await apiFetch(
            `/api/admin/users/${state.sessionsTarget}/sessions`, { method: "DELETE" });
        const body = await response.json().catch(() => ({}));
        if (response.ok) {
            showAdminToast(`Đã thu hồi ${body.revoked} phiên.`, { type: "success" });
            await refreshSessionsList();
        } else {
            showAdminToast(apiErrorText(body), { type: "error" });
        }
    } catch (err) {
        showAdminToast(err.message, { type: "error" });
    }
}

// ------------------------------------------------------------------
// Reset token — URL hiện ĐÚNG MỘT LẦN trong dialog (không log, không lưu)
// ------------------------------------------------------------------
async function issueResetToken(id, username) {
    if (!window.confirm(`Phát liên kết đặt lại mật khẩu cho ${username}? Liên kết chỉ hiển thị một lần.`)) return;
    try {
        const response = await apiFetch(`/api/admin/users/${id}/reset-token`, {
            method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
        });
        const body = await response.json().catch(() => ({}));
        if (response.ok) {
            $("reset-url-box").textContent = body.reset_url; // textContent — URL không ghép vào HTML
            $("user-reset-dialog").showModal();
        } else {
            showAdminToast(apiErrorText(body), { type: "error" });
        }
    } catch (err) {
        showAdminToast(err.message, { type: "error" });
    }
}

// ------------------------------------------------------------------
// Tab Roles & Permissions — ma trận 5×14 chỉ đọc (đủ cột, cuộn ngang)
// ------------------------------------------------------------------
async function loadRolesTab() {
    try {
        const [rolesResponse, permsResponse] = await Promise.all([
            apiFetch("/api/admin/roles"), apiFetch("/api/admin/permissions"),
        ]);
        const rolesBody = await rolesResponse.json().catch(() => ({}));
        const permsBody = await permsResponse.json().catch(() => ({}));
        if (!rolesResponse.ok) throw new Error(apiErrorText(rolesBody));
        if (!permsResponse.ok) throw new Error(apiErrorText(permsBody));
        const roles = rolesBody.roles || [];
        const permissions = permsBody.permissions || [];
        state.rolesCatalog = roles;
        state.permissionsCatalog = permissions;

        const table = $("matrix-table");
        table.textContent = "";

        // thead — xây đúng cấu trúc (không còn hack head.replace cũ)
        const thead = document.createElement("thead");
        const headRow = el("tr");
        headRow.append(el("th", null, "Quyền"), el("th", null, "Mô tả"));
        roles.forEach((r) => {
            const th = el("th", null, r.name);
            th.style.textAlign = "center";
            headRow.append(th);
        });
        thead.append(headRow);
        table.append(thead);

        // tbody
        const tbody = document.createElement("tbody");
        permissions.forEach((perm) => {
            const tr = el("tr");
            tr.append(el("td", "td-strong", perm.code), el("td", "td-muted", perm.description));
            roles.forEach((role) => {
                const has = (role.permissions || []).includes(perm.code);
                const td = el("td", null, has ? "✓" : "—");
                td.style.textAlign = "center";
                if (has) { td.style.color = "var(--success-text)"; td.style.fontWeight = "700"; }
                tr.append(td);
            });
            tbody.append(tr);
        });
        table.append(tbody);
    } catch (err) {
        showAdminToast(err.message, { type: "error" });
    }
}

// ------------------------------------------------------------------
// Tab Audit Logs — preview rút gọn + dialog xem đầy đủ (dữ liệu giữ nguyên)
// ------------------------------------------------------------------
async function loadAuditLogs(offset = 0) {
    const params = new URLSearchParams({ limit: "20", offset: String(offset) });
    const action = $("audit-action").value.trim();
    const result = $("audit-result").value;
    const actorId = $("audit-actor").value.trim();
    const from = $("audit-from").value;
    const to = $("audit-to").value;
    if (action) params.set("action", action);
    if (result) params.set("result", result);
    if (actorId) params.set("actor_id", actorId);
    if (from) params.set("from", from);
    if (to) params.set("to", to);
    try {
        const response = await apiFetch(`/api/admin/audit-logs?${params}`);
        const body = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(apiErrorText(body));
        renderAuditTable(body.logs || []);
        state.auditOffset = offset;
        const pageEnd = offset + (body.logs || []).length;
        $("audit-pageinfo").textContent =
            `Tổng ${body.total} · đang xem ${offset + 1}–${pageEnd || offset}`;
        $("audit-prev").disabled = offset <= 0;
        $("audit-next").disabled = pageEnd >= body.total;
    } catch (err) {
        showAdminToast(`Không tải được audit log: ${err.message}`, { type: "error" });
    }
}

function detailPretty(detail) {
    if (detail == null) return "—";
    try {
        return JSON.stringify(detail, null, 1);
    } catch (err) {
        return String(detail);
    }
}

function renderAuditTable(logs) {
    const tbody = $("audit-tbody");
    tbody.textContent = "";
    state.auditDetails = logs.map((l) => l.detail);
    if (!logs.length) {
        const tr = el("tr");
        const td = el("td", "td-muted", "Không có bản ghi audit nào khớp.");
        td.colSpan = 6;
        td.style.textAlign = "center";
        td.style.padding = "18px";
        tr.append(td);
        tbody.append(tr);
        return;
    }
    logs.forEach((log, idx) => {
        const tr = el("tr");
        tr.append(
            el("td", "td-muted td-nowrap", (log.created_at || "").replace("T", " ").slice(0, 19)),
        );
        // Actor — textContent từng phần
        const tdActor = el("td");
        tdActor.append(log.actor_username || log.actor_type);
        if (log.actor_user_id) {
            const tag = el("span", "td-muted", ` #${log.actor_user_id}`);
            tag.style.fontSize = "10px";
            tdActor.append(tag);
        }
        tr.append(tdActor, el("td", "td-strong", log.action),
            el("td", "td-muted", `${log.object_type || "—"} ${log.object_id || ""}`));

        const RESULT_BADGE = {
            denied: ["admin-badge admin-badge-disabled", "denied"],
            failure: ["admin-badge admin-badge-locked", "failure"],
        };
        const [cls, label] = RESULT_BADGE[log.result] || ["admin-badge admin-badge-active", "success"];
        const tdResult = el("td");
        tdResult.append(el("span", cls, label));
        tr.append(tdResult);

        // Chi tiết: preview rút gọn + nút mở dialog đầy đủ (dữ liệu không mất)
        const tdDetail = el("td");
        const pretty = detailPretty(log.detail);
        const preview = el("div", "detail-preview",
            pretty.length > 160 ? pretty.slice(0, 160) + "…" : pretty);
        tdDetail.append(preview);
        if (log.detail != null) {
            const more = el("button", "btn-act", "Xem đầy đủ");
            more.style.marginTop = "5px";
            more.dataset.action = "audit-detail";
            more.dataset.idx = String(idx);
            tdDetail.append(more);
        }
        tr.append(tdDetail);
        tbody.append(tr);
    });
}

function auditPage(delta) { loadAuditLogs(Math.max(0, state.auditOffset + delta * 20)); }

function openAuditDetail(idx) {
    const log = (state.auditDetails || [])[idx];
    if (log == null) return;
    $("audit-detail-full").textContent = detailPretty(log); // textContent — chống XSS từ detail JSONB
    $("ad-meta").textContent = "";
    $("audit-detail-dialog").showModal();
}

// ------------------------------------------------------------------
// T8 — Import hàng loạt người dùng (CSV/XLSX → preview no-write → confirm atomic)
// ------------------------------------------------------------------
// Dữ liệu file user-generated: MỌI thứ vào DOM qua createElement/textContent
// (không innerHTML, không ghép chuỗi HTML). Raw activation URL chỉ nằm trong
// state JS của lần hiển thị này — KHÔNG localStorage/sessionStorage/log;
// đóng dialog là mất (dùng "Gửi lại lời mời" để sinh link mới).

function resetImportUi() {
    // dọn preview + kết quả + lỗi — quay về bước chọn file
    $("import-file-input").value = "";
    $("import-file-name").textContent = "Chưa chọn file";
    $("import-error").hidden = true;
    $("import-error").textContent = "";
    $("import-summary").hidden = true;
    $("import-summary").textContent = "";
    $("import-preview-wrap").hidden = true;
    $("import-preview-table").textContent = "";
    $("import-result-wrap").hidden = true;
    $("import-result-table").textContent = "";
    $("btn-import-confirm").disabled = true;
    $("btn-import-reset").hidden = true;
    state.importFile = null;
    state.importReport = null;
    state.importResults = null;
    state.importDistributionFile = null;
    state.importPhase = "idle";
}

function openImportUsers() {
    resetImportUi();
    $("user-import-dialog").showModal();
}

function showImportError(message) {
    showErrorIn($("import-error"), message);
}

async function downloadImportTemplate() {
    try {
        const response = await apiFetch("/api/admin/users/import/template");
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const blob = await response.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "user-import-template.csv";
        document.body.append(a);
        a.click();
        a.remove();
        window.setTimeout(() => URL.revokeObjectURL(url), 4000);
        showAdminToast("Đã tải file mẫu — điền dữ liệu rồi chọn file để xem trước.", { type: "info" });
    } catch (err) {
        showAdminToast(`Không tải được file mẫu: ${err.message}`, { type: "error" });
    }
}

function onImportFileChosen(event) {
    const file = event.target.files && event.target.files[0];
    if (!file) return;
    // dọn kết quả cũ khi chọn file mới
    $("import-error").hidden = true;
    $("import-error").textContent = "";
    $("import-summary").hidden = true;
    $("import-summary").textContent = "";
    $("import-preview-wrap").hidden = true;
    $("import-preview-table").textContent = "";
    $("import-result-wrap").hidden = true;
    $("import-result-table").textContent = "";
    $("btn-import-confirm").disabled = true;
    $("btn-import-reset").hidden = false;
    state.importFile = file;
    state.importReport = null;
    state.importResults = null;
    state.importDistributionFile = null;
    state.importPhase = "file_chosen";
    $("import-file-name").textContent = `${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
    previewImportFile();
}

function renderImportSummary(report) {
    const host = $("import-summary");
    host.textContent = "";
    const items = [
        [`Tổng dòng dữ liệu`, report.total_rows],
        [`Hợp lệ`, report.valid_rows],
        [`Lỗi`, report.error_rows],
        [`Dòng trống (bỏ qua)`, report.empty_rows_skipped],
    ];
    items.forEach(([label, value]) => {
        const card = el("div", "import-stat");
        card.append(el("div", "import-stat-value", String(value ?? "—")));
        card.append(el("div", "import-stat-label", label));
        host.append(card);
    });
    const badge = el("span",
        report.ok ? "admin-badge admin-badge-active" : "admin-badge admin-badge-locked",
        report.ok ? "Toàn bộ hợp lệ — có thể import" : "Còn lỗi — sửa file rồi upload lại");
    host.append(badge);
    host.hidden = false;
}

function renderImportPreview(report) {
    const table = $("import-preview-table");
    table.textContent = "";
    const thead = document.createElement("thead");
    const headRow = el("tr");
    ["Dòng", "Username", "Tên hiển thị", "Email", "Vai trò", "Kết quả kiểm tra"].forEach((h) => headRow.append(el("th", null, h)));
    thead.append(headRow);
    table.append(thead);
    const tbody = document.createElement("tbody");
    report.rows.forEach((row) => {
        const tr = el("tr");
        if (row.status === "error") tr.classList.add("import-row-error");
        tr.append(
            el("td", "td-muted td-nowrap", String(row.line)),
            el("td", "td-strong", row.username || row.username_raw || "—"),
            el("td", null, row.display_name || "—"),
            el("td", null, row.email || "—"),
            el("td", null, row.role || "—"),
        );
        const tdStatus = el("td");
        if (row.status === "ok") {
            tdStatus.append(el("span", "admin-badge admin-badge-active", "Hợp lệ"));
        } else {
            row.errors.forEach((e, i) => {
                const line = el("div", "import-cell-error",
                    `${e.field}: ${e.message}`);
                if (i > 0) line.style.marginTop = "4px";
                tdStatus.append(line);
            });
        }
        tr.append(tdStatus);
        tbody.append(tr);
    });
    table.append(tbody);
    $("import-preview-wrap").hidden = false;
}

function renderImportResults(users) {
    state.importResults = users; // in-memory only — không storage
    const table = $("import-result-table");
    table.textContent = "";
    const thead = document.createElement("thead");
    const headRow = el("tr");
    ["Username", "Vai trò", "Liên kết kích hoạt (một-lần)", ""].forEach((h) => headRow.append(el("th", null, h)));
    thead.append(headRow);
    table.append(thead);
    const tbody = document.createElement("tbody");
    users.forEach((u) => {
        const tr = el("tr");
        tr.append(
            el("td", "td-strong", u.username),
            el("td", null, u.role),
        );
        const tdUrl = el("td", "import-url-cell");
        tdUrl.append(el("span", "one-time-url import-inline-url", u.activate_url));
        tr.append(tdUrl);
        const tdAct = el("td", "td-actions");
        const copyBtn = el("button", "btn-act", "Sao chép");
        copyBtn.dataset.action = "import-copy-one";
        copyBtn.dataset.username = u.username;
        tdAct.append(copyBtn);
        tr.append(tdAct);
        tbody.append(tr);
    });
    table.append(tbody);
    $("import-result-wrap").hidden = false;
}

async function copyTextToClipboard(text, successMessage) {
    // writeText có thể treo vĩnh viễn ở webview không cấp quyền clipboard —
    // race với timeout ngắn để luôn rơi về fallback execCommand và hiện toast.
    const writeWithTimeout = (value) => new Promise((resolve, reject) => {
        let settled = false;
        const timer = window.setTimeout(() => {
            if (!settled) { settled = true; reject(new Error("clipboard_timeout")); }
        }, 1500);
        navigator.clipboard.writeText(value).then(() => {
            if (!settled) { settled = true; window.clearTimeout(timer); resolve(); }
        }, (err) => {
            if (!settled) { settled = true; window.clearTimeout(timer); reject(err); }
        });
    });
    try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            await writeWithTimeout(text);
        } else {
            throw new Error("clipboard_unavailable");
        }
        showAdminToast(successMessage, { type: "success" });
    } catch (err) {
        try {
            const ta = document.createElement("textarea");
            ta.value = text;
            ta.style.position = "fixed";
            ta.style.opacity = "0";
            document.body.append(ta);
            ta.select();
            document.execCommand("copy");
            ta.remove();
            showAdminToast(successMessage, { type: "success" });
        } catch (err2) {
            showAdminToast("Không sao chép được — hãy copy thủ công từ ô liên kết.", { type: "warning" });
        }
    }
}

async function previewImportFile() {
    const file = state.importFile;
    if (!file) return;
    const formData = new FormData();
    formData.append("file", file, file.name);
    try {
        const response = await apiFetch("/api/admin/users/import/preview",
            { method: "POST", body: formData });
        const body = await response.json().catch(() => ({}));
        if (response.status === 400 || response.status === 413) {
            showImportError(apiErrorText(body, "File không hợp lệ."));
            return;
        }
        if (!response.ok) {
            showImportError(`${apiErrorText(body)}${body.code ? ` (code: ${body.code})` : ""}`);
            return;
        }
        const report = body.report;
        state.importReport = report;
        renderImportSummary(report);
        renderImportPreview(report);
        $("btn-import-confirm").disabled = !(report.ok && report.total_rows > 0);
        if (report.structural_error) {
            showImportError(report.structural_error.message);
        }
    } catch (err) {
        showImportError(err.message);
    }
}

// Copy All — ghép username + link từ state in-memory (một-lần), dán vào kênh
// nội bộ admin đang dùng. KHÔNG qua backend, KHÔNG lưu ở đâu cả.
function buildDistributionText(users) {
    return users.map((u) =>
        `${u.username} — ${u.display_name || ""} — ${u.activate_url}`).join("\n");
}

async function copyAllImportLinks() {
    const users = state.importResults || [];
    if (!users.length) return;
    await copyTextToClipboard(
        buildDistributionText(users),
        `Đã sao chép ${users.length} dòng (username + link). Dán vào kênh nội bộ — gửi đúng người, link hết hạn sau 24 giờ.`,
    );
}

// Xuất file phân phối — file XLSX do BACKEND sinh trong response import
// (một-lần, giữ trong state in-memory này); server không lưu token/file ở
// đâu cả. XLSX mở đúng cột trên mọi cấu hình regional Excel (CSV ';'/','
// bị Excel VN/US tách khác nhau).
async function exportImportDistribution() {
    const filePayload = state.importDistributionFile;
    const users = state.importResults || [];
    if (!filePayload || !users.length) return;
    const confirmed = window.confirm(
        `Tạo file phân phối chứa ${users.length} LIÊN KẾT KÍCH HOẠT?\n\n`
        + "Mỗi liên kết cho phép NGƯỜI CẦM NÓ đặt mật khẩu tài khoản — hãy coi file này như một túi mật khẩu:\n"
        + "• Chỉ gửi qua kênh nội bộ cho đúng người (mỗi phòng một file nếu cần)\n"
        + "• Link hết hạn sau 24 giờ — người nhận phải dùng ngay\n"
        + "• Xóa file sau khi phát xong; link mất/hết hạn → dùng \"Gửi lại lời mời\"\n"
        + "• Hệ thống không lưu lại liên kết — đóng dialog là không tạo lại được file này",
    );
    if (!confirmed) return;
    try {
        // base64 → binary → Blob (file .xlsx thật sinh từ backend)
        const bin = atob(filePayload.content_base64);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        const blob = new Blob([bytes], { type: filePayload.mime });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filePayload.filename;
        document.body.append(a);
        a.click();
        a.remove();
        window.setTimeout(() => URL.revokeObjectURL(url), 4000);
        showAdminToast(`Đã tải ${filePayload.filename} (${users.length} người dùng) — phân phối qua kênh nội bộ và xóa file sau khi phát.`, { type: "success" });
        // Vết audit best-effort: CHỈ số lượng — không chứa link/token
        try {
            await apiFetch("/api/admin/users/import/export-log", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ count: users.length }),
            });
        } catch (err) { /* không chặn người dùng nếu ghi vết lỗi */ }
    } catch (err) {
        showAdminToast(`Không tạo được file phân phối: ${err.message} — dùng "Sao chép tất cả" thay thế.`, { type: "error" });
    }
}

async function confirmImport() {
    const file = state.importFile;
    const report = state.importReport;
    if (!file || !report || !report.ok || report.total_rows === 0) return;
    const message = `Import ${report.total_rows} người dùng ở trạng thái "Chờ kích hoạt"? `
        + `Toàn bộ batch được tạo trong một lần — một lỗi bất kỳ sẽ hủy nguyên khối `
        + `(không có dòng nào được tạo). Liên kết kích hoạt chỉ hiển thị một lần sau khi import.`;
    if (!window.confirm(message)) return;
    const formData = new FormData();
    formData.append("file", file, file.name);
    $("btn-import-confirm").disabled = true;
    try {
        const response = await apiFetch("/api/admin/users/import/confirm",
            { method: "POST", body: formData });
        const body = await response.json().catch(() => ({}));
        if (response.ok) {
            state.importPhase = "done";
            // File phân phối XLSX do backend sinh trong response này — giữ
            // in-memory cho nút Xuất file; đóng dialog là mất (không tái tạo)
            state.importDistributionFile = body.distribution_file || null;
            // preview/summary lỗi ẩn đi — chỉ còn danh sách kết quả + link
            $("import-summary").hidden = true;
            $("import-preview-wrap").hidden = true;
            $("import-preview-table").textContent = "";
            $("import-error").hidden = true;
            renderImportResults(body.users || []);
            showAdminToast(`Đã import ${body.imported} người dùng — sao chép liên kết và gửi qua kênh riêng.`, { type: "success" });
            loadUsers(state.usersOffset);
            return;
        }
        // 400/409/413 — hiển thị lỗi + report nếu có (backend không ghi gì)
        if (body.report) {
            state.importReport = body.report;
            renderImportSummary(body.report);
            renderImportPreview(body.report);
        }
        showImportError(`${apiErrorText(body)}${body.code ? ` (code: ${body.code})` : ""}`);
    } catch (err) {
        showImportError(err.message);
    } finally {
        // bật lại nút nếu chưa import xong (Admin sửa file upload lại)
        if (state.importPhase !== "done") {
            $("btn-import-confirm").disabled = !(state.importReport
                && state.importReport.ok && state.importReport.total_rows > 0);
        }
    }
}

// ------------------------------------------------------------------
// Boot — bind mọi sự kiện tại đây (không inline onclick trong markup).
// Trang /admin đòi user.manage (backend render 403/302 khi thiếu);
// client không tự quyết quyền truy cập.
// ------------------------------------------------------------------
document.addEventListener("DOMContentLoaded", () => {
    // Tabs
    document.querySelectorAll(".admin-tab").forEach((btn) => {
        btn.addEventListener("click", () => showTab(btn.dataset.tab));
    });

    // Users toolbar + pager
    $("btn-user-search").addEventListener("click", () => loadUsers(0));
    $("btn-open-create-user").addEventListener("click", openCreateUser);
    $("users-prev").addEventListener("click", () => usersPage(-1));
    $("users-next").addEventListener("click", () => usersPage(1));
    // Enter trong ô tìm kiếm cũng lọc
    $("user-search").addEventListener("keydown", (e) => {
        if (e.key === "Enter") loadUsers(0);
    });

    // Delegation: hàng actions trong bảng users (data-action/data-user-id/…)
    $("users-tbody").addEventListener("click", (e) => {
        const btn = e.target.closest("button[data-action]");
        if (!btn) return;
        const id = Number(btn.dataset.userId);
        const username = btn.dataset.username;
        switch (btn.dataset.action) {
            case "edit": openEditUser(id, username); break;
            case "roles": openRolesDialog(id, username); break;
            case "sessions": openSessionsDialog(id, username); break;
            case "reset": issueResetToken(id, username); break;
            case "toggle": toggleUserStatus(id, username, btn.dataset.nextStatus); break;
            case "resend": resendInvitation(id, username); break;
            case "revoke-invite": revokeInvitation(id, username); break;
            case "reinvite": reinviteDisabledUser(id, username); break;
        }
    });

    // Delegation: revoke một session trong dialog phiên
    $("us-tbody").addEventListener("click", (e) => {
        const btn = e.target.closest('button[data-action="revoke-one"]');
        if (btn) revokeOneSession(btn.dataset.sessionId);
    });

    // Delegation: audit "Xem đầy đủ"
    $("audit-tbody").addEventListener("click", (e) => {
        const btn = e.target.closest('button[data-action="audit-detail"]');
        if (btn) openAuditDetail(Number(btn.dataset.idx));
    });

    // T8 — Import hàng loạt
    $("btn-open-import-users").addEventListener("click", openImportUsers);
    $("btn-download-template").addEventListener("click", downloadImportTemplate);
    $("import-file-input").addEventListener("change", onImportFileChosen);
    $("btn-import-reset").addEventListener("click", resetImportUi);
    $("btn-import-confirm").addEventListener("click", confirmImport);
    $("btn-import-copy-all").addEventListener("click", copyAllImportLinks);
    $("btn-import-export").addEventListener("click", exportImportDistribution);
    $("import-result-table").addEventListener("click", (e) => {
        const btn = e.target.closest('button[data-action="import-copy-one"]');
        if (!btn) return;
        const u = (state.importResults || []).find((x) => x.username === btn.dataset.username);
        if (u) copyTextToClipboard(u.activate_url, `Đã sao chép liên kết kích hoạt cho ${u.username}.`);
    });

    // Audit toolbar + pager
    $("btn-audit-filter").addEventListener("click", () => loadAuditLogs(0));
    $("audit-prev").addEventListener("click", () => auditPage(-1));
    $("audit-next").addEventListener("click", () => auditPage(1));

    // Dialogs
    $("user-create-form").addEventListener("submit", submitCreateUser);
    $("user-edit-form").addEventListener("submit", submitEditUser);
    $("btn-submit-roles").addEventListener("click", submitRoles);
    $("btn-revoke-all-sessions").addEventListener("click", revokeAllSessions);
    $("btn-copy-invitation").addEventListener("click", copyInvitationUrl);
    // Đóng dialog invitation → URL một-lần hết hiệu lực hiển thị (xóa khỏi state)
    $("invitation-dialog").addEventListener("close", () => {
        state.inviteUrl = null;
        $("invitation-url-box").textContent = "";
    });
    // T8 — đóng dialog import → raw activation URLs KHÔNG còn giữ ở đâu
    // (in-memory only; mất link dùng "Gửi lại lời mời" để sinh link mới)
    $("user-import-dialog").addEventListener("close", () => {
        state.importResults = null;
        state.importDistributionFile = null;
        state.importFile = null;
        state.importReport = null;
        state.importPhase = "idle";
        $("import-result-table").textContent = "";
        $("import-result-wrap").hidden = true;
    });
    document.querySelectorAll("[data-close-dialog]").forEach((btn) => {
        btn.addEventListener("click", () => closeDialog(btn.dataset.closeDialog));
    });

    // Icons
    if (window.lucide) window.lucide.createIcons();

    loadUsers(0);
});
