/* theme.js — Chuyển giao diện Dark (mặc định) / Light (projector).
 * Nạp ĐỒNG BỘ trong <head> để đặt data-theme trước lần vẽ đầu (không nháy màu).
 * Chỉ lưu tùy chọn giao diện thuần túy (hosp_ui_theme) trong localStorage:
 * TUYỆT ĐỐI không lưu token/CSRF/quyền hay bất kỳ dữ liệu phiên nào ở đây.
 * Không chứa logic nghiệp vụ — chỉ lớp trình bày.
 */
(function () {
    "use strict";

    var STORAGE_KEY = "hosp_ui_theme";
    var root = document.documentElement;
    var currentTheme = "dark";

    function readStoredTheme() {
        try {
            var value = window.localStorage.getItem(STORAGE_KEY);
            return value === "light" ? "light" : "dark";
        } catch (err) {
            return "dark";
        }
    }

    function persistTheme(theme) {
        try {
            window.localStorage.setItem(STORAGE_KEY, theme);
        } catch (err) {
            /* localStorage bị chặn (chế độ riêng tư/WebView) — vẫn đổi theme trong phiên. */
        }
    }

    function syncToggleButtons() {
        var isLight = currentTheme === "light";
        var label = isLight ? "Chuyển sang giao diện tối" : "Chuyển sang giao diện sáng";
        var shortLabel = isLight ? "Giao diện tối" : "Giao diện sáng";

        var buttons = document.querySelectorAll("[data-theme-toggle]");
        for (var i = 0; i < buttons.length; i++) {
            var button = buttons[i];
            button.setAttribute("aria-pressed", isLight ? "true" : "false");
            button.setAttribute("aria-label", label);
            button.setAttribute("title", label);
            var labelNode = button.querySelector("[data-theme-toggle-label]");
            if (labelNode) labelNode.textContent = shortLabel;
        }
    }

    function applyTheme(theme, options) {
        var next = theme === "light" ? "light" : "dark";
        var opts = options || {};
        var changed = next !== currentTheme;

        currentTheme = next;
        root.setAttribute("data-theme", next);

        if (opts.persist) persistTheme(next);

        syncToggleButtons();

        if (changed && opts.notify !== false) {
            document.dispatchEvent(new CustomEvent("hosp:themechange", {
                detail: { theme: next }
            }));
        }
    }

    function setTheme(theme) {
        applyTheme(theme, { persist: true, notify: true });
    }

    function toggleTheme() {
        setTheme(currentTheme === "light" ? "dark" : "light");
    }

    /* Áp dụng ngay khi script chạy (đồng bộ, trước khi body được vẽ). */
    currentTheme = readStoredTheme();
    root.setAttribute("data-theme", currentTheme);

    /* Ủy quyền click: nút toggle xuất hiện tĩnh hoặc được chèn động đều hoạt động. */
    document.addEventListener("click", function (event) {
        var target = event.target && event.target.closest
            ? event.target.closest("[data-theme-toggle]")
            : null;
        if (!target) return;
        event.preventDefault();
        toggleTheme();
    });

    /* Đồng bộ giữa các tab cùng trình duyệt. */
    window.addEventListener("storage", function (event) {
        if (event.key !== STORAGE_KEY) return;
        var next = event.newValue === "light" ? "light" : "dark";
        applyTheme(next, { persist: false, notify: true });
    });

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", syncToggleButtons);
    } else {
        syncToggleButtons();
    }

    window.HospTheme = {
        KEY: STORAGE_KEY,
        get: function () { return currentTheme; },
        set: setTheme,
        toggle: toggleTheme,
        isLight: function () { return currentTheme === "light"; }
    };
})();
