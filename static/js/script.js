// Global State Variables
let currentHorizon = 30;
let currentPeriodMode = "days"; // "days" giữ hành vi cũ; "calendar_month" chọn trọn tháng lịch.
let forecastData = null;
let mainChart = null;
let mainChartDefaultRange = { min: undefined, max: undefined };
let selectedDashboardDate = null;
let featChart = null;

// Theme-aware palette cho ApexCharts (SVG/JS không tự đổi theo CSS variables).
// Dark giữ nguyên màu gốc; Light dùng màu đậm, tương phản cao cho máy chiếu.
const CHART_THEME_DARK = {
    isLight: false,
    foreColor: '#9ca3af',
    axisText: '#9ca3af',
    axisTitle: '#f3f4f6',
    axisLabelStrong: '#f3f4f6',
    gridBorder: 'rgba(255, 255, 255, 0.05)',
    gridBorderStrong: 'rgba(255, 255, 255, 0.07)',
    seriesActual: '#10b981',
    seriesForecast: '#3b82f6',
    seriesBand: '#f59e0b',
    seriesDanger: '#ef4444',
    bandGreen: { color: '#10b981', background: 'rgba(16, 185, 129, 0.1)' },
    bandYellow: { color: '#fbbf24', background: 'rgba(245, 158, 11, 0.1)' },
    bandRed: { color: '#f87171', background: 'rgba(239, 68, 68, 0.1)' },
    selectedDate: { line: '#fbbf24', labelBorder: '#f59e0b', labelBg: '#92400e', labelColor: '#fff7ed' },
    today: { line: '#60a5fa', labelBorder: '#3b82f6', labelBg: '#1d4ed8', labelColor: '#eff6ff' },
    markerStroke: '#ffffff',
    featureColors: [
        '#2563eb', '#3b82f6', '#60a5fa', '#10b981', '#34d399',
        '#a7f3d0', '#e2e8f0', '#64748b', '#475569', '#334155'
    ],
    featureLabel: '#fff',
    tooltipTheme: 'dark',
    chartMode: 'dark',
    gaugeTrack: 'rgba(255, 255, 255, 0.05)',
    gaugeValue: '#ffffff',
    gaugeLow: '#10b981',
    gaugeNormal: '#fbbf24',
    gaugeHigh: '#f97316',
    gaugeEmergency: '#ef4444',
    analyticsColors: ['#3b82f6', '#10b981', '#f59e0b', '#a78bfa', '#f472b6', '#22d3ee'],
    analyticsShiftColors: ['#3b82f6', '#f59e0b'],
    analyticsTypeColors: ['#3b82f6', '#10b981', '#f59e0b', '#a78bfa']
};

const CHART_THEME_LIGHT = {
    isLight: true,
    foreColor: '#334155',
    axisText: '#334155',
    axisTitle: '#0f172a',
    axisLabelStrong: '#0f172a',
    gridBorder: '#cbd5e1',
    gridBorderStrong: '#cbd5e1',
    seriesActual: '#047857',
    seriesForecast: '#1d4ed8',
    seriesBand: '#b45309',
    seriesDanger: '#b91c1c',
    bandGreen: { color: '#065f46', background: '#d1fae5' },
    bandYellow: { color: '#92400e', background: '#fef3c7' },
    bandRed: { color: '#991b1b', background: '#fee2e2' },
    selectedDate: { line: '#b45309', labelBorder: '#b45309', labelBg: '#fef3c7', labelColor: '#78350f' },
    today: { line: '#1d4ed8', labelBorder: '#1d4ed8', labelBg: '#1d4ed8', labelColor: '#ffffff' },
    markerStroke: '#ffffff',
    featureColors: [
        '#1d4ed8', '#2563eb', '#3b82f6', '#047857', '#059669',
        '#10b981', '#0f172a', '#475569', '#64748b', '#334155'
    ],
    featureLabel: '#ffffff',
    tooltipTheme: 'light',
    chartMode: 'light',
    gaugeTrack: '#e2e8f0',
    gaugeValue: '#0b1220',
    gaugeLow: '#047857',
    gaugeNormal: '#b45309',
    gaugeHigh: '#c2410c',
    gaugeEmergency: '#b91c1c',
    analyticsColors: ['#1d4ed8', '#047857', '#b45309', '#6d28d9', '#be185d', '#0e7490'],
    analyticsShiftColors: ['#1d4ed8', '#b45309'],
    analyticsTypeColors: ['#1d4ed8', '#047857', '#b45309', '#6d28d9']
};

function currentChartTheme() {
    return (window.HospTheme && window.HospTheme.isLight && window.HospTheme.isLight())
        ? CHART_THEME_LIGHT
        : CHART_THEME_DARK;
}

// Mini-task "Tự chọn tháng hiện tại + đánh dấu Hôm nay":
// - dashboardUserPickedMonth: người dùng đã CHỦ ĐỘNG chọn tháng (dropdown/tab/trọn tháng)
//   → hệ thống không tự ghi đè lựa chọn khi render lại.
// - dashboardAutoMonthApplied: việc tự chọn tháng hiện tại chỉ áp dụng MỘT lần đầu mở Dashboard.
let dashboardUserPickedMonth = false;
let dashboardAutoMonthApplied = false;

// ─────────────────────────────────────────────────────────────
// Ngày hôm nay theo giờ Việt Nam (Asia/Ho_Chi_Minh).
// KHÔNG dùng toISOString().slice(0,10) — có thể lệch ngày do quy đổi UTC.
// Dùng Intl với timezone cố định; hỏng thì fallback về giờ máy (local-date).
// ─────────────────────────────────────────────────────────────
function dashboardTodayISO() {
    try {
        return new Intl.DateTimeFormat('en-CA', {
            timeZone: 'Asia/Ho_Chi_Minh',
            year: 'numeric', month: '2-digit', day: '2-digit'
        }).format(new Date()); // "YYYY-MM-DD"
    } catch (err) {
        const now = new Date();
        return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
    }
}

function dashboardCurrentMonthValue() {
    return `${dashboardTodayISO().slice(0, 7)}-01`; // "YYYY-MM-01"
}

// ----------------------------------------------------------
// AUTH BOOTSTRAP + CSRF (B9 — Architecture v2.0 §6, D-16)
// - Token lấy từ GET /api/auth/me và CHỈ giữ trong bộ nhớ (closure bên dưới).
//   KHÔNG dùng localStorage/sessionStorage/cookie phụ.
// - Mọi request đi qua wrapper window.fetch (monkey-patch) — toàn bộ call site
//   hiện có tự động được gắn X-CSRF-Token ở POST/PUT/PATCH/DELETE nhánh cookie.
// - 403 `csrf_invalid` → gọi lại /api/auth/me lấy token mới → retry ĐÚNG 1 LẦN.
// - 401 `unauthenticated` → chuyển về /login (kèm next an toàn).
// ----------------------------------------------------------
const AUTH_ME_PATH = "/api/auth/me";
const AUTH_LOGIN_PATH = "/login";
const AUTH_PUBLIC_PAGES = ["/login", "/reset"];
const CSRF_HEADER = "X-CSRF-Token";
const CSRF_INVALID_CODE = "csrf_invalid";
const UNAUTHENTICATED_CODE = "unauthenticated";
const AUTH_MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

// Tham chiếu fetch gốc — wrapper dùng để tránh đệ quy. Không call site nào khác
// được gọi trực tiếp biến này.
const nativeFetch = window.fetch.bind(window);

// Bộ nhớ ứng dụng: token/user/permissions chỉ sống trong tab hiện tại.
const authState = { user: null, permissions: [], csrfToken: null };
let authBootPromise = null;

function apiBase() {
    // Mobile www khai báo `const API_BASE` ở đầu script (sync-from-web.py);
    // web không có biến này nên dùng URL tương đối.
    return (typeof API_BASE === "string" && API_BASE) ? API_BASE : "";
}

function apiUrl(path) {
    if (/^https?:\/\//i.test(path)) return path;
    return `${apiBase()}${path}`;
}

function applyAuthPayload(payload) {
    authState.user = payload && payload.user ? payload.user : null;
    authState.permissions = Array.isArray(payload && payload.permissions)
        ? payload.permissions : [];
    authState.csrfToken = payload && payload.csrf_token ? payload.csrf_token : null;
}

function isPublicPage(pathname) {
    return AUTH_PUBLIC_PAGES.includes(pathname);
}

function redirectToLogin() {
    if (isPublicPage(window.location.pathname)) return;
    const next = `${window.location.pathname}${window.location.search}`;
    const target = `${AUTH_LOGIN_PATH}?next=${encodeURIComponent(next)}`;
    window.location.replace(target);
}

async function refreshAuthSession() {
    let response;
    try {
        response = await nativeFetch(apiUrl(AUTH_ME_PATH), {
            method: "GET",
            credentials: "same-origin",
            cache: "no-store",
            headers: { "Accept": "application/json" }
        });
    } catch (err) {
        console.error("Không thể lấy phiên đăng nhập:", err);
        return null;
    }
    if (response.status === 401) {
        authState.user = null;
        authState.permissions = [];
        authState.csrfToken = null;
        redirectToLogin();
        return null;
    }
    if (!response.ok) {
        console.error(`GET ${AUTH_ME_PATH} thất bại: HTTP ${response.status}`);
        return null;
    }
    const payload = await response.json().catch(() => null);
    if (!payload) return null;
    applyAuthPayload(payload);
    return payload;
}

function bootstrapAuth() {
    if (!authBootPromise) authBootPromise = refreshAuthSession();
    return authBootPromise;
}

function authFetch(input, init) {
    const options = Object.assign({}, init || {});
    const method = String(options.method || "GET").toUpperCase();
    options.method = method;
    if (!options.credentials) options.credentials = "same-origin";

    if (AUTH_MUTATING_METHODS.has(method)) {
        const headers = new Headers(options.headers || {});
        if (authState.csrfToken) headers.set(CSRF_HEADER, authState.csrfToken);
        options.headers = headers;
    }

    return (async () => {
        let response = await nativeFetch(input, options);

        // 403 csrf_invalid: làm mới token rồi retry tối đa MỘT lần.
        if (AUTH_MUTATING_METHODS.has(method) && response.status === 403) {
            const errorBody = await response.clone().json().catch(() => null);
            if (errorBody && errorBody.code === CSRF_INVALID_CODE) {
                const refreshed = await refreshAuthSession();
                if (refreshed && authState.csrfToken) {
                    const retryOptions = Object.assign({}, options);
                    const retryHeaders = new Headers(retryOptions.headers || {});
                    retryHeaders.set(CSRF_HEADER, authState.csrfToken);
                    retryOptions.headers = retryHeaders;
                    response = await nativeFetch(input, retryOptions);
                }
            }
        }

        // 401 chỉ chuyển trang khi đúng mã unauthenticated (401 nghiệp vụ khác
        // — ví dụ wrong_current_password — vẫn trả về cho caller xử lý).
        if (response.status === 401) {
            const errorBody = await response.clone().json().catch(() => null);
            if (errorBody && errorBody.code === UNAUTHENTICATED_CODE) {
                authState.csrfToken = null;
                redirectToLogin();
            }
        }

        // GĐ3 C8 — 403 thiếu quyền (forbidden/must_change_password): toast +
        // refetch /me; KHÔNG retry (csrf_invalid đã xử lý riêng phía trên).
        if (response.status === 403) {
            const deniedBody = await response.clone().json().catch(() => null);
            if (deniedBody && deniedBody.code === "forbidden") {
                handlePermissionDenied(deniedBody);
            }
        }

        return response;
    })();
}

// Mọi call site fetch(...) trong file này (và thư viện nạp sau) đi qua wrapper.
window.apiFetch = authFetch;
window.fetch = authFetch;

// ----------------------------------------------------------
// GĐ3 C8 — permission helpers + gate hiển thị (Architecture §13)
// UI chỉ là tiện nghi — backend mới là cơ chế bảo vệ (nguyên tắc §2);
// authState.permissions chỉ đọc từ /api/auth/me (B9), không lưu localStorage.
// ----------------------------------------------------------
function hasPermission(...codes) {
    const owned = new Set(authState.permissions);
    return codes.every(code => owned.has(code));
}

function hasAnyPermission(...codes) {
    const owned = new Set(authState.permissions);
    return codes.some(code => owned.has(code));
}

// Bảng gate §13: [id phần tử, đủ quyền] — ẩn khi thiếu; hiện lại khi đủ
// (sau refetch /me khi role đổi giữa phiên).
function applyPermissionGates() {
    // GĐ3 C10.1: khối upload/retrain + tên panel registry theo quyền
    const canUploadAndRetrain = hasPermission("data.upload") && hasPermission("model.retrain");
    const gates = [
        ["admin-nav-link", hasPermission("user.manage")],
        ["save-forecast-run-button", hasPermission("forecast.run.create")],
        ["validate-upload-button", hasPermission("data.validate")],
        ["confirm-upload-retrain", hasPermission("data.upload", "model.retrain")],
        ["upload-confirm-submit", hasPermission("data.upload", "model.retrain")],
        ["upload-retrain-block", canUploadAndRetrain],
        ["import-logs-card", hasPermission("importlog.view")],
        // Phương án A (audit xuất/tải 2026-11-20): "Xuất CSV biểu đồ" là chức năng
        // xuất báo cáo chính thức → gate theo report.export. Viewer vẫn xem
        // forecast/biểu đồ (forecast.view không đổi) nhưng ẩn nút này. Đây là
        // kiểm soát giao diện chính thức — không bảo vệ tuyệt đối khỏi copy tay.
        ["export-chart-csv-button", hasPermission("report.export")],
        // Analytics XLSX export cùng nguyên tắc Phương án A: xuất báo cáo = report.export
        ["analytics-export-xlsx-button", hasPermission("report.export")],
    ];
    gates.forEach(([elementId, allowed]) => {
        const element = document.getElementById(elementId);
        if (element) {
            element.hidden = !allowed;
            element.style.display = allowed ? "" : "none";
        }
    });
    const registryTitle = document.getElementById("model-registry-title");
    if (registryTitle) {
        registryTitle.textContent = canUploadAndRetrain
            ? "Hệ thống Quản trị Phiên bản Mô hình (Model Registry)"
            : "Thông tin phiên bản mô hình";
    }
}

// 403 nghiệp vụ từ backend (thiếu quyền — đã đăng nhập) → toast + refetch /me
// cập nhật authState; KHÔNG retry tự động (403 không phải CSRF — B9 pattern).
function handlePermissionDenied(errorBody) {
    refreshAuthSession();
    showAppToast(
        (errorBody && errorBody.error) || "Không có quyền thực hiện thao tác này",
        { type: "error" }
    );
}

// ----------------------------------------------------------
// Thông báo thống nhất: toast + hộp xác nhận hành động
// ----------------------------------------------------------
let appConfirmResolver = null;

function setupAppNotifications() {
    const dialog = document.getElementById('app-action-confirm-dialog');
    const confirmButton = document.getElementById('app-action-confirm-accept');
    const cancelButton = document.getElementById('app-action-confirm-cancel');
    if (!dialog || dialog.dataset.initialized === 'true') return;

    dialog.dataset.initialized = 'true';
    if (confirmButton) confirmButton.addEventListener('click', () => dialog.close('confirm'));
    if (cancelButton) cancelButton.addEventListener('click', () => dialog.close('cancel'));
    dialog.addEventListener('click', event => {
        if (event.target === dialog) dialog.close('cancel');
    });
    dialog.addEventListener('close', () => {
        const resolver = appConfirmResolver;
        appConfirmResolver = null;
        if (resolver) resolver(dialog.returnValue === 'confirm');
    });
}

function showAppConfirm({
    title = 'Xác nhận thao tác',
    message = 'Bạn có chắc chắn muốn tiếp tục?',
    detail = '',
    confirmText = 'Xác nhận',
    cancelText = 'Hủy',
    tone = 'primary'
} = {}) {
    const dialog = document.getElementById('app-action-confirm-dialog');
    const titleNode = document.getElementById('app-action-confirm-title');
    const messageNode = document.getElementById('app-action-confirm-message');
    const detailNode = document.getElementById('app-action-confirm-detail');
    const confirmButton = document.getElementById('app-action-confirm-accept');
    const cancelButton = document.getElementById('app-action-confirm-cancel');

    if (!dialog || typeof dialog.showModal !== 'function') {
        showAppToast('Trình duyệt hiện tại không hỗ trợ hộp xác nhận an toàn. Thao tác đã được hủy.', { type: 'warning' });
        return Promise.resolve(false);
    }
    if (dialog.open || appConfirmResolver) return Promise.resolve(false);

    if (titleNode) titleNode.textContent = title;
    if (messageNode) messageNode.textContent = message;
    if (detailNode) {
        detailNode.textContent = detail;
        detailNode.hidden = !detail;
    }
    if (confirmButton) {
        confirmButton.textContent = confirmText;
        confirmButton.classList.toggle('is-danger', tone === 'danger');
    }
    if (cancelButton) cancelButton.textContent = cancelText;

    return new Promise(resolve => {
        appConfirmResolver = resolve;
        dialog.returnValue = 'cancel';
        dialog.showModal();
        if (cancelButton) cancelButton.focus();
    });
}

function showAppToast(message, options = {}) {
    const host = document.getElementById('app-toast-region');
    if (!host) {
        console.warn('[Dashboard notification]', message);
        return;
    }

    const normalized = typeof options === 'string' ? { type: options } : options;
    const type = ['success', 'error', 'warning', 'info'].includes(normalized.type) ? normalized.type : 'info';
    const titles = {
        success: 'Thành công',
        error: 'Có lỗi xảy ra',
        warning: 'Cần lưu ý',
        info: 'Thông tin'
    };
    const icons = {
        success: 'check-circle-2',
        error: 'x-circle',
        warning: 'alert-triangle',
        info: 'info'
    };
    const duration = Number.isFinite(normalized.duration)
        ? Math.max(0, normalized.duration)
        : (type === 'error' ? 8000 : type === 'warning' ? 6500 : 4800);

    const toast = document.createElement('div');
    toast.className = `app-toast app-toast-${type}`;
    toast.setAttribute('role', type === 'error' || type === 'warning' ? 'alert' : 'status');

    const icon = document.createElement('span');
    icon.className = 'app-toast-icon';
    icon.innerHTML = `<i data-lucide="${icons[type]}"></i>`;

    const content = document.createElement('div');
    content.className = 'app-toast-content';
    const heading = document.createElement('strong');
    heading.textContent = normalized.title || titles[type];
    const body = document.createElement('p');
    body.textContent = String(message ?? '');
    content.append(heading, body);

    const closeButton = document.createElement('button');
    closeButton.type = 'button';
    closeButton.className = 'app-toast-close';
    closeButton.setAttribute('aria-label', 'Đóng thông báo');
    closeButton.innerHTML = '<i data-lucide="x"></i>';

    const removeToast = () => {
        if (!toast.isConnected) return;
        toast.classList.remove('is-visible');
        window.setTimeout(() => toast.remove(), 180);
    };
    closeButton.addEventListener('click', removeToast);
    toast.append(icon, content, closeButton);
    host.appendChild(toast);

    while (host.children.length > 4) host.firstElementChild.remove();
    if (window.lucide) lucide.createIcons({ attrs: { 'stroke-width': 2 } });
    window.requestAnimationFrame(() => toast.classList.add('is-visible'));
    if (duration > 0) window.setTimeout(removeToast, duration);
}

// On Load Page Initialization
window.onload = async function() {
    setupAppNotifications();
    setupHighLoadDaysDialog();
    setupDashboardDateSelection();
    setupActualUploadValidation();

    // B9: chỉ nạp dữ liệu sau khi xác thực; 401 → /login (không render dữ liệu).
    const session = await bootstrapAuth();
    if (!session) return;

    // GĐ3 C8 — trang /admin dùng script.js chỉ làm nền auth (authState +
    // authFetch/CSRF); dashboard init không chạy trên trang quản trị.
    if (window.location.pathname === "/admin") {
        applyPermissionGates();
        return;
    }

    // GĐ3 C8 — gate hiển thị theo permissions (backend vẫn tự kiểm từng request).
    applyPermissionGates();

    // T3 — Self-service account UI (chip + đổi mật khẩu/phiên đăng nhập/đăng xuất).
    // Chỉ gọi sau bootstrapAuth(); KHÔNG chạy trên /admin (return sớm phía trên).
    initAccountUI();

    fetchForecastData();
    loadModelRegistry(); // Tự động tải danh sách mô hình khi vừa vào trang
    loadForecastRuns(); // Nạp các Forecast Run đã lưu ở backend
    if (hasPermission("importlog.view")) {
        loadImportLogs(); // Nạp nhật ký nhập dữ liệu (viewer/analyst không thấy)
    }
    initializeAnalyticsDashboard(); //Kích hoạt Analytics
    lucide.createIcons();
};

// Đồng bộ trạng thái của các lựa chọn kỳ dự báo.
function syncForecastPeriodControls() {
    const buttons = document.querySelectorAll('#filter-horizon .segment-btn');
    buttons.forEach(btn => {
        const isCalendarMonth = btn.getAttribute('data-mode') === 'calendar_month';
        const isActive = currentPeriodMode === 'calendar_month'
            ? isCalendarMonth
            : (!isCalendarMonth && parseInt(btn.getAttribute('data-val'), 10) === currentHorizon);
        btn.classList.toggle('active', isActive);
        btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
    });
}

// Chọn horizon cố định theo số ngày (giữ nguyên các lựa chọn cũ).
function setHorizon(days) {
    clearDashboardDateSelection({ restoreZoom: false });
    currentHorizon = Number(days);
    currentPeriodMode = "days";
    syncForecastPeriodControls();
    fetchForecastData();
}

// Chọn toàn bộ tháng lịch; backend tự xác định 28/29/30/31 ngày.
function setCalendarMonth() {
    clearDashboardDateSelection({ restoreZoom: false });
    currentPeriodMode = "calendar_month";
    dashboardUserPickedMonth = true; // chủ động của người dùng — không tự ghi đè
    syncForecastPeriodControls();
    fetchForecastData();
}

// On Filter dropdown change
function onFilterChange() {
    clearDashboardDateSelection({ restoreZoom: false });
    dashboardUserPickedMonth = true; // chủ động của người dùng — không tự ghi đè
    fetchForecastData();
}

// Main function to fetch data from Flask Backend API
async function fetchForecastData() {
    const monthSelect = document.getElementById('filter-month');
    const month = monthSelect.value;
    const params = new URLSearchParams({
        month,
        horizon: String(currentHorizon),
        period_mode: currentPeriodMode
    });
    const url = `/api/forecast?${params.toString()}`;
    
    try {
        const response = await fetch(url);
        const data = await response.json();
        forecastData = data;
        
        // --- Tự động vẽ Dropdown và Heatmap Tabs động ---
        if (data.available_months && data.selected_month) {
            renderDynamicFilters(data.available_months, data.selected_month);
        }
        // ---------------------------------------------------------------

        // ─── Lần đầu mở Dashboard: mặc định chọn THÁNG HIỆN TẠI (giờ VN) ───
        // Chỉ tự chọn khi: chưa ai chủ động chọn tháng, tháng hiện tại nằm trong
        // danh sách tháng khả dụng, và khác tháng backend tự chọn (auto).
        // Người dùng chọn tháng khác sau đó → dashboardUserPickedMonth chặn ghi đè.
        if (!dashboardAutoMonthApplied && !dashboardUserPickedMonth
            && Array.isArray(data.available_months)) {
            const currentMonthValue = dashboardCurrentMonthValue();
            const hasCurrentMonth = data.available_months.some(m => m.value === currentMonthValue);
            if (hasCurrentMonth && data.selected_month !== currentMonthValue) {
                dashboardAutoMonthApplied = true; // chỉ tự chọn MỘT lần — khi thực sự override
                monthSelect.value = currentMonthValue;
                fetchForecastData(); // nạp đúng tháng hiện tại — chạy tối đa 1 lần
                return;
            }
        }
        
        // Update Dashboard Elements
        updateKPIs(data.kpis);
        updateModelInfo(data.model_info);
        
        renderMainChart(data.chart_data, data.zoom_start, data.zoom_end); 
        renderFeatureImportance(data.feature_importance);
        renderSummaryTable(data.monthly_summary);
        renderHeatmap(data.heatmap);
        renderDecisionWarnings(data.decision_support, data.dynamic_thresholds);
        updateHeatmapLegend(data.dynamic_thresholds);

        // ─── ĐỒNG BỘ: TỰ ĐỘNG NHẬN DIỆN NGÀY HÔM NAY THEO THỜI GIAN THỰC ───
        const today = new Date();
        const yyyy = today.getFullYear();
        const mm = String(today.getMonth() + 1).padStart(2, '0');
        const dd = String(today.getDate()).padStart(2, '0');
        
        const todayStr = `${yyyy}-${mm}-${dd}`;       // Sinh ra chuỗi định dạng "2026-06-11"
        const formattedToday = `${dd}/${mm}/${yyyy}`; // Sinh ra chuỗi định dạng "11/06/2026"

        let defaultDayValue = data.kpis.avg_daily;
        let defaultDateLabel = "Trung bình tháng";
        
        // Tìm ngày hôm nay trong chuỗi dữ liệu nhận được từ API
        const todayData = data.heatmap.find(d => d.date === todayStr);
        
        if (todayData) {
            defaultDayValue = todayData.value;
            defaultDateLabel = `Hôm nay (${formattedToday})`;
        } else if (data.heatmap.length > 0) {
            // Dự phòng nếu ngày hôm nay nằm ngoài khoảng hiển thị của biểu đồ
            const firstDay = data.heatmap[0];
            defaultDayValue = firstDay.value;
            const dateParts = firstDay.date.split('-');
            defaultDateLabel = `${dateParts[2]}/${dateParts[1]}/${dateParts[0]}`;
        }
        
        // Vẽ thước đo mặc định ban đầu
        renderStressGauge(defaultDayValue, defaultDateLabel, data.dynamic_thresholds);
        
        // Cập nhật lại các icon nếu có thay đổi động trong HTML
        lucide.createIcons();
    } catch (err) {
        console.error("Lỗi khi tải dữ liệu dự báo từ backend:", err);
    }
}

// ─── High-load KPI: accessible detail dialog ────────────────────────────────
function setupHighLoadDaysDialog() {
    const trigger = document.getElementById('kpi-high-load-card');
    const dialog = document.getElementById('high-load-days-dialog');
    const closeButton = document.getElementById('close-high-load-days-dialog');

    if (!trigger || !dialog || trigger.dataset.highLoadBound === 'true') return;
    trigger.dataset.highLoadBound = 'true';

    trigger.addEventListener('click', openHighLoadDaysDialog);
    trigger.addEventListener('keydown', function(event) {
        if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault();
            openHighLoadDaysDialog();
        }
    });

    if (closeButton) {
        closeButton.addEventListener('click', closeHighLoadDaysDialog);
    }
    dialog.addEventListener('click', function(event) {
        // Click vào nền tối bên ngoài hộp thoại sẽ đóng hộp thoại.
        if (event.target === dialog) closeHighLoadDaysDialog();
    });
}

function closeHighLoadDaysDialog() {
    const dialog = document.getElementById('high-load-days-dialog');
    if (!dialog) return;
    if (typeof dialog.close === 'function' && dialog.open) {
        dialog.close();
    } else {
        dialog.removeAttribute('open');
    }
}

function formatHighLoadNumber(value) {
    if (value === null || value === undefined || !Number.isFinite(Number(value))) return '—';
    return Number(value).toLocaleString('vi-VN', {
        minimumFractionDigits: 0,
        maximumFractionDigits: 1
    });
}

function openHighLoadDaysDialog() {
    if (!forecastData) return;

    const dialog = document.getElementById('high-load-days-dialog');
    const tbody = document.getElementById('high-load-days-tbody');
    const countNode = document.getElementById('high-load-modal-count');
    const thresholdNode = document.getElementById('high-load-modal-threshold');
    const sourceNode = document.getElementById('high-load-modal-threshold-source');
    const rangeNode = document.getElementById('high-load-modal-range');
    const emptyNode = document.getElementById('high-load-days-empty');
    if (!dialog || !tbody) return;

    const details = Array.isArray(forecastData.high_load_days_detail)
        ? forecastData.high_load_days_detail
        : [];
    const count = Number(forecastData.kpis?.high_load_days ?? details.length);
    const threshold = forecastData.high_load_threshold ?? forecastData.dynamic_thresholds?.warning;
    const thresholdSource = forecastData.high_load_threshold_source || 'Ngưỡng cảnh báo hiện hành';

    if (countNode) countNode.textContent = Number(count || 0).toLocaleString('vi-VN');
    if (thresholdNode) thresholdNode.textContent = `${formatHighLoadNumber(threshold)} lượt`;
    if (sourceNode) sourceNode.textContent = thresholdSource;
    if (rangeNode) {
        rangeNode.textContent = `${formatDateVn(forecastData.zoom_start)} – ${formatDateVn(forecastData.zoom_end)}`;
    }

    tbody.replaceChildren();
    details.forEach(item => {
        const row = document.createElement('tr');

        const dateCell = document.createElement('td');
        dateCell.textContent = formatDateVn(item.date);
        row.appendChild(dateCell);

        const valueCell = document.createElement('td');
        valueCell.textContent = `${formatHighLoadNumber(item.counted_value)} lượt`;
        valueCell.style.fontWeight = '700';
        row.appendChild(valueCell);

        const sourceCell = document.createElement('td');
        const sourceBadge = document.createElement('span');
        sourceBadge.className = `high-load-source-badge source-${item.value_source || 'fallback'}`;
        sourceBadge.textContent = item.value_source === 'actual'
            ? 'Actual'
            : item.value_source === 'forecast'
                ? 'Forecast'
                : 'Giá trị dự phòng';
        sourceCell.appendChild(sourceBadge);
        row.appendChild(sourceCell);

        const actualCell = document.createElement('td');
        actualCell.textContent = `${formatHighLoadNumber(item.actual)}${item.actual === null ? '' : ' lượt'}`;
        row.appendChild(actualCell);

        const forecastCell = document.createElement('td');
        forecastCell.textContent = `${formatHighLoadNumber(item.forecast)}${item.forecast === null ? '' : ' lượt'}`;
        row.appendChild(forecastCell);

        const excessCell = document.createElement('td');
        excessCell.textContent = `+${formatHighLoadNumber(item.excess_over_threshold)} lượt`;
        excessCell.style.color = 'var(--warning-text)';
        row.appendChild(excessCell);

        const actionCell = document.createElement('td');
        const actionButton = document.createElement('button');
        actionButton.type = 'button';
        actionButton.className = 'segment-btn high-load-view-button';
        actionButton.textContent = 'Xem trên biểu đồ';
        actionButton.setAttribute('aria-label', `Xem ngày ${formatDateVn(item.date)} trên biểu đồ`);
        actionButton.addEventListener('click', () => focusForecastChartDate(item.date));
        actionCell.appendChild(actionButton);
        row.appendChild(actionCell);

        tbody.appendChild(row);
    });

    if (emptyNode) emptyNode.hidden = details.length > 0;
    if (typeof dialog.showModal === 'function') {
        if (!dialog.open) dialog.showModal();
    } else {
        dialog.setAttribute('open', '');
    }
}

function setupDashboardDateSelection() {
    const clearButton = document.getElementById('clear-selected-dashboard-date');
    if (clearButton && clearButton.dataset.bound !== 'true') {
        clearButton.dataset.bound = 'true';
        clearButton.addEventListener('click', () => clearDashboardDateSelection({ restoreZoom: true }));
    }
}

function getLocalDateMidpoint(dateStr) {
    if (!dateStr || !/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) return NaN;
    const [year, month, day] = dateStr.split('-').map(Number);
    return new Date(year, month - 1, day, 12, 0, 0, 0).getTime();
}

function buildSelectedDateAnnotation(dateStr) {
    if (!dateStr) return [];
    const x = getLocalDateMidpoint(dateStr);
    if (!Number.isFinite(x)) return [];
    const palette = currentChartTheme().selectedDate;
    return [{
        x,
        borderColor: palette.line,
        borderWidth: 3,
        strokeDashArray: 0,
        opacity: 1,
        label: {
            text: `NGÀY ĐANG CHỌN · ${formatDateVn(dateStr)}`,
            borderColor: palette.labelBorder,
            orientation: 'horizontal',
            position: 'top',
            offsetY: 4,
            style: {
                background: palette.labelBg,
                color: palette.labelColor,
                fontSize: '10px',
                fontWeight: 700
            }
        }
    }];
}

// Mini-task: marker "Hôm nay" trên biểu đồ chính — đường dọc xanh nét đứt,
// đồng bộ marker heatmap (viền xanh + badge). Chỉ vẽ khi ngày hôm nay (giờ VN)
// nằm trong dữ liệu đang hiển thị; nếu hôm nay = ngày đang chọn thì bỏ qua
// (vạch vàng NGÀY ĐANG CHỌN đã đánh dấu đúng ngày đó — tránh 2 nhãn chồng nhau).
function buildTodayAnnotation(chartData) {
    const todayISO = dashboardTodayISO();
    if (selectedDashboardDate === todayISO) return [];
    if (!Array.isArray(chartData) || !chartData.some(item => item.date === todayISO)) return [];
    const x = getLocalDateMidpoint(todayISO);
    if (!Number.isFinite(x)) return [];
    const palette = currentChartTheme().today;
    return [{
        x,
        borderColor: palette.line,
        borderWidth: 2,
        strokeDashArray: 4,
        opacity: 0.9,
        label: {
            text: `HÔM NAY · ${formatDateVn(todayISO)}`,
            borderColor: palette.labelBorder,
            orientation: 'horizontal',
            position: 'top',
            offsetY: 22, // hạ thấp hơn nhãn NGÀY ĐANG CHỌN để không chồng khi hai ngày gần nhau
            style: {
                background: palette.labelBg,
                color: palette.labelColor,
                fontSize: '10px',
                fontWeight: 700
            }
        }
    }];
}

function buildSelectedDateMarkers(chartData, dateStr) {
    if (!dateStr || !Array.isArray(chartData)) return [];
    const pointIndex = chartData.findIndex(item => item.date === dateStr);
    if (pointIndex < 0) return [];

    const point = chartData[pointIndex];
    const markers = [];
    const palette = currentChartTheme();
    if (point.actual !== null && point.actual !== undefined && Number.isFinite(Number(point.actual))) {
        markers.push({
            seriesIndex: 0,
            dataPointIndex: pointIndex,
            fillColor: palette.seriesActual,
            strokeColor: palette.markerStroke,
            size: 9,
            shape: 'circle'
        });
    }
    if (point.forecast !== null && point.forecast !== undefined && Number.isFinite(Number(point.forecast))) {
        markers.push({
            seriesIndex: 1,
            dataPointIndex: pointIndex,
            fillColor: palette.seriesForecast,
            strokeColor: palette.markerStroke,
            size: 9,
            shape: 'circle'
        });
    }
    return markers;
}

function syncSelectedDashboardDateUI() {
    const indicator = document.getElementById('selected-date-indicator');
    const label = document.getElementById('selected-date-label');
    const hasSelection = Boolean(selectedDashboardDate);

    if (indicator) indicator.hidden = !hasSelection;
    if (label && hasSelection) label.textContent = `Ngày đang chọn: ${formatDateVn(selectedDashboardDate)}`;

    document.querySelectorAll('#calendar-cells-container .calendar-cell[data-date]').forEach(cell => {
        const isSelected = cell.dataset.date === selectedDashboardDate;
        cell.classList.toggle('is-selected-date', isSelected);
        cell.setAttribute('aria-pressed', isSelected ? 'true' : 'false');
    });
}

function updateMainChartDateSelection({ zoom = false, restoreRange = false } = {}) {
    if (!mainChart) return;

    const options = {
        annotations: { xaxis: buildSelectedDateAnnotation(selectedDashboardDate) },
        markers: { discrete: buildSelectedDateMarkers(forecastData?.chart_data || [], selectedDashboardDate) }
    };

    if (zoom && selectedDashboardDate) {
        const center = getLocalDateMidpoint(selectedDashboardDate);
        if (Number.isFinite(center)) {
            const dayMs = 24 * 60 * 60 * 1000;
            options.xaxis = { min: center - 3 * dayMs, max: center + 3 * dayMs };
        }
    } else if (!selectedDashboardDate && restoreRange) {
        options.xaxis = { min: mainChartDefaultRange.min, max: mainChartDefaultRange.max };
    }
    mainChart.updateOptions(options, false, true);
}

function selectDashboardDate(dateStr, { source = 'dashboard', zoomChart = true, scrollChart = false } = {}) {
    if (!dateStr || !/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) return;
    selectedDashboardDate = dateStr;
    syncSelectedDashboardDateUI();

    // Giữ hành vi Gauge hiện có: Heatmap/Gauge đọc giá trị Forecast của ngày.
    // Điều này không thay đổi cách KPI Ngày tải cao ưu tiên Actual khi đã có dữ liệu.
    const heatmapDay = forecastData?.heatmap?.find(day => day.date === dateStr);
    if (heatmapDay) {
        renderStressGauge(
            heatmapDay.value,
            formatDateVn(dateStr),
            forecastData.dynamic_thresholds
        );
    }

    updateMainChartDateSelection({ zoom: zoomChart });

    if (scrollChart) {
        const chartCard = document.getElementById('main-forecast-chart-card');
        const chartElement = document.getElementById('main-forecast-chart');
        (chartCard || chartElement)?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
}

function clearDashboardDateSelection({ restoreZoom = true } = {}) {
    selectedDashboardDate = null;
    syncSelectedDashboardDateUI();
    updateMainChartDateSelection({ zoom: false, restoreRange: restoreZoom });
}

function focusForecastChartDate(dateStr) {
    selectDashboardDate(dateStr, {
        source: 'high-load-list',
        zoomChart: true,
        scrollChart: true
    });
    closeHighLoadDaysDialog();
}

// Update KPI card numbers
function updateKPIs(kpis) {
    document.getElementById('kpi-avg').textContent = Number(kpis.avg_daily || 0).toLocaleString('vi-VN');
    document.getElementById('kpi-peak').textContent = Number(kpis.peak_day || 0).toLocaleString('vi-VN');
    document.getElementById('kpi-mae').textContent = Number(kpis.mae || 0).toLocaleString('vi-VN', {
        minimumFractionDigits: 1,
        maximumFractionDigits: 1
    });

    const metricValue = Number(kpis.mape);
    document.getElementById('kpi-mape').textContent = Number.isFinite(metricValue)
        ? `${metricValue.toFixed(2)}%`
        : '—';

    const metricName = kpis.metric_name || 'Chưa xác minh';
    const kpiMetricLabel = document.getElementById('kpi-metric-label');
    if (kpiMetricLabel) kpiMetricLabel.textContent = metricName;

    const metricNote = document.getElementById('kpi-metric-note');
    if (metricNote) {
        metricNote.textContent = metricName.toLowerCase().includes('mape')
            ? 'Chỉ số của bundle cũ; không so sánh trực tiếp với WAPE.'
            : 'Chỉ số đánh giá lưu trong model Active; cần xét cùng kỳ kiểm định.';
    }

    const highLoadDays = document.getElementById('kpi-high-load-days');
    if (highLoadDays) {
        highLoadDays.textContent = Number(kpis.high_load_days || 0).toLocaleString('vi-VN');
    }
}

// Update Model Metadata
function updateModelInfo(info) {
    document.getElementById('model-name-label').textContent = `${info.model_name} (${info.version})`;
    document.getElementById('model-train-date').textContent = info.train_date;
    document.getElementById('model-features-count').textContent = info.features_count;
    document.getElementById('model-mae-val').textContent = info.mae.toFixed(1);
    document.getElementById('model-mape-val').textContent = info.mape.toFixed(2) + "%";
    const metricLabel = document.getElementById('model-metric-label');
    if (metricLabel) metricLabel.textContent = info.metric_name || 'Chưa xác minh';
    
    // Đồng bộ ngày huấn luyện động lên Header chính
    document.getElementById('meta-updated').textContent = formatDateVn(info.train_date);
    
    // Đồng bộ tên mô hình đang hoạt động lên Header chính
    document.getElementById('meta-model').textContent = `${info.model_name} ${info.version}`;
}

// Hàm bổ trợ chuyển đổi định dạng ngày YYYY-MM-DD sang DD/MM/YYYY
function formatDateVn(dateStr) {
    if (!dateStr) return "N/A";
    const parts = dateStr.split('-');
    if (parts.length === 3) {
        return `${parts[2]}/${parts[1]}/${parts[0]}`;
    }
    return dateStr;
}

// Render main forecast time series chart (using ApexCharts)
function renderMainChart(chartData, zoomStart, zoomEnd) {
    const dates = chartData.map(item => item.date);
    const actuals = chartData.map(item => item.actual);
    const forecasts = chartData.map(item => item.forecast);
    const lowerBounds = chartData.map(item => item.lower_bound);
    const upperBounds = chartData.map(item => item.upper_bound);
    const palette = currentChartTheme();

    // SỬA LỖI: Kiểm tra tính hợp lệ của ngày để phòng ngừa giá trị NaN gây sập đồ thị
    const minTime = (zoomStart && !isNaN(Date.parse(zoomStart))) ? new Date(zoomStart).getTime() : undefined;
    const maxTime = (zoomEnd && !isNaN(Date.parse(zoomEnd))) ? new Date(zoomEnd).getTime() : undefined;
    mainChartDefaultRange = { min: minTime, max: maxTime };

    const series = [
        { name: 'Thực tế (Actual)', type: 'line', data: actuals },
        { name: 'Dự báo (Forecast)', type: 'line', data: forecasts },
        { name: 'Biên dưới (Lower Bound)', type: 'line', data: lowerBounds },
        { name: 'Biên trên (Upper Bound)', type: 'line', data: upperBounds }
    ];

    const options = {
        series: series,
        chart: {
            height: 350,
            type: 'line',
            foreColor: palette.foreColor, 
            background: 'transparent',
            toolbar: { show: true },
            animations: { enabled: true, easing: 'easeinout', speed: 500 },
            events: {
                dataPointSelection: function(event, chartContext, config) {
                    if (config.seriesIndex !== 0 && config.seriesIndex !== 1) return;
                    const selectedDate = dates[config.dataPointIndex];
                    if (selectedDate) {
                        selectDashboardDate(selectedDate, {
                            source: 'main-chart',
                            zoomChart: false,
                            scrollChart: false
                        });
                    }
                }
            }
        },
        stroke: {
            width: [3, 3, 1.5, 1.5],
            curve: 'smooth',
            dashArray: [0, 0, 4, 4]
        },
        colors: [palette.seriesActual, palette.seriesForecast, palette.seriesBand, palette.seriesBand],
        markers: {
            size: [4, 4, 0, 0],
            strokeWidth: 0,
            hover: { size: 6 },
            discrete: buildSelectedDateMarkers(chartData, selectedDashboardDate)
        },
        xaxis: {
            type: 'datetime',
            categories: dates,
            // Sử dụng các mốc thời gian đã được xác thực an toàn
            min: minTime,
            max: maxTime,
            labels: {
                format: 'dd/MM/yyyy',
                style: { colors: palette.axisText, fontSize: '11px' }
            }
        },
        yaxis: {
            title: {
                text: 'Số lượng lượt khám bệnh',
                style: { color: palette.axisTitle, fontWeight: 600 }
            },
            labels: { style: { colors: palette.axisText } }
        },
        grid: {
            borderColor: palette.gridBorder,
        },
        tooltip: {
            theme: palette.tooltipTheme, 
            shared: true,
            x: { format: 'dd/MM/yyyy' }
        },
        annotations: {
            xaxis: [
                ...buildSelectedDateAnnotation(selectedDashboardDate),
                ...buildTodayAnnotation(chartData)
            ],
            yaxis: [
                {
                    y: 0,
                    y2: 2000,
                    fillColor: palette.seriesActual,
                    opacity: 0.03,
                    label: {
                        borderColor: 'transparent',
                        style: { color: palette.bandGreen.color, background: palette.bandGreen.background, fontSize: '10px', fontWeight: 700 },
                        text: 'Tải thấp (<2k)'
                    }
                },
                {
                    y: 2000,
                    y2: 5000,
                    fillColor: palette.seriesBand,
                    opacity: 0.03,
                    label: {
                        borderColor: 'transparent',
                        style: { color: palette.bandYellow.color, background: palette.bandYellow.background, fontSize: '10px', fontWeight: 700 },
                        text: 'Bình thường (2k-5k)'
                    }
                },
                {
                    y: 5000,
                    y2: 8000,
                    fillColor: palette.seriesDanger,
                    opacity: 0.03,
                    label: {
                        borderColor: 'transparent',
                        style: { color: palette.bandRed.color, background: palette.bandRed.background, fontSize: '10px', fontWeight: 700 },
                        text: 'Tải cao (>5k)'
                    }
                }
            ]
        }
    };

    if (mainChart) {
        mainChart.updateOptions(options);
    } else {
        mainChart = new ApexCharts(document.querySelector("#main-forecast-chart"), options);
        mainChart.render();
    }
}

// Bảng ánh xạ dịch nghĩa các đặc trưng kỹ thuật sang ngôn ngữ vận hành y tế
const featureTranslation = {
    'lag_1': 'Lượt khám hôm qua',
    'lag_7': 'Lượt khám cùng ngày tuần trước',
    'lag_30': 'Lượt khám cùng ngày tháng trước',
    'rolling_mean_7': 'Trung bình tải khám 7 ngày gần nhất',
    'dayofweek': 'Chu kỳ Thứ trong tuần',
    'month': 'Yếu tố Mùa / Tháng trong năm',
    'day': 'Ngày trong tháng',
    'is_weekend': 'Yếu tố ngày Cuối tuần',
    'is_holiday': 'Biến động ngày Nghỉ lễ'
};

function renderFeatureImportance(featImp) {
    // VIỆT HÓA NHÃN: Chuyển đổi tên đặc trưng từ API sang tiếng Việt rõ nghĩa
    const features = featImp.map(item => featureTranslation[item.feature] || item.feature);
    const importances = featImp.map(item => item.importance * 100);
    const palette = currentChartTheme();

    const options = {
        series: [{ name: 'Độ ảnh hưởng', data: importances }],
        chart: {
            type: 'bar',
            height: 240,
            foreColor: palette.foreColor,
            background: 'transparent',
            toolbar: { show: false }
        },
        plotOptions: {
            bar: {
                borderRadius: 4,
                horizontal: true,
                barHeight: '65%',
                distributed: true
            }
        },
        // Bảng màu theo theme (tối ưu tương phản trên nền tối / máy chiếu)
        colors: palette.featureColors,
        dataLabels: {
            enabled: true,
            formatter: function (val) { return val.toFixed(1) + "%"; },
            style: { fontSize: '11px', colors: [palette.featureLabel] }
        },
        xaxis: {
            categories: features,
            title: { text: 'Tỷ lệ đóng góp quyết định (%)', style: { color: palette.axisText } },
            labels: { style: { colors: palette.axisText } }
        },
        yaxis: {
            labels: { style: { colors: palette.axisLabelStrong, fontWeight: 600, fontSize: '11px' } }
        },
        grid: { borderColor: palette.gridBorder },
        legend: { show: false },
        tooltip: { theme: palette.tooltipTheme }
    };

    if (featChart) {
        featChart.updateOptions(options);
    } else {
        featChart = new ApexCharts(document.querySelector("#feature-importance-chart"), options);
        featChart.render();
    }
}

// Render Monthly Summary Table Rows
function renderSummaryTable(summary) {
    const tbody = document.getElementById('summary-table-body');
    tbody.innerHTML = '';
    summary.forEach(row => {
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td style="font-weight: 700; color: var(--primary-text);">${row.Month}</td>
            <td>${row.Avg.toLocaleString('vi-VN')} <span class="badge bg-primary-light">lượt/ngày</span></td>
            <td><span class="badge bg-danger-light">${row.Peak.toLocaleString('vi-VN')}</span></td>
            <td><span class="badge bg-success-light">${row.Min.toLocaleString('vi-VN')}</span></td>
        `;
        tbody.appendChild(tr);
    });
}

// Render Calendar Heatmap for Selected Month
function renderHeatmap(heatmapDays) {
    const container = document.getElementById('calendar-cells-container');
    container.innerHTML = '';
    if (heatmapDays.length === 0) return;

    // Marker "Hôm nay" — chỉ đánh dấu ngày, KHÔNG gán giá trị 0 hay tạo dữ liệu giả.
    // Không đụng logic tính màu/tooltip: actual null vẫn để null (phân biệt với 0).
    const todayISO = dashboardTodayISO();

    const firstDayOffset = heatmapDays[0].weekday;
    for (let i = 0; i < firstDayOffset; i++) {
        const emptyCell = document.createElement('div');
        emptyCell.classList.add('calendar-cell', 'cell-empty');
        container.appendChild(emptyCell);
    }
    
    heatmapDays.forEach(day => {
            const cell = document.createElement('div');
            cell.classList.add('calendar-cell', `cell-${day.color_class}`);
            cell.dataset.date = day.date;
            cell.setAttribute('role', 'button');
            cell.setAttribute('tabindex', '0');
            cell.setAttribute('aria-pressed', selectedDashboardDate === day.date ? 'true' : 'false');

            const dateParts = day.date.split('-');
            const formattedDate = `${dateParts[2]}/${dateParts[1]}/${dateParts[0]}`;

            // Marker "Hôm nay" — chỉ khi tháng đang hiển thị chứa ngày hiện tại
            // (heatmapDays chỉ gồm ngày của tháng đang mở nên so trực tiếp là đủ).
            const isToday = day.date === todayISO;
            if (isToday) cell.classList.add('is-today');
            
            // KIỂM TRA: Vẽ thêm hàng số liệu Thực tế nếu có
            let actualRowHtml = '';
            if (day.actual_value !== undefined && day.actual_value !== null) {
                actualRowHtml = `
                    <div class="tooltip-row" style="margin-top: 2px; font-size: 10px; color: var(--success-text); font-weight: 700;">
                      <span>Thực tế (Actual):</span>
                      <strong>${day.actual_value.toLocaleString('vi-VN')} lượt</strong>
                  </div>
                `;
            }
            
            cell.innerHTML = `
                <span class="day-num">${day.day}</span>
                ${isToday ? '<span class="today-badge">Hôm nay</span>' : ''}
                <span class="day-value">${day.value.toLocaleString('vi-VN')}</span>
                
                <div class="tooltip-card">
                    <div class="tooltip-title">Ngày ${formattedDate}</div>
                    <div class="tooltip-row">
                        <span>Dự báo (Forecast):</span>
                        <strong>${day.value.toLocaleString('vi-VN')} lượt</strong>
                    </div>
                    ${actualRowHtml}
                    <div class="tooltip-row" style="margin-top: 2px; font-size: 10px; color: var(--warning-text);">
                        <span>Khoảng (95% CI):</span>
                        <strong>${day.lower_bound.toLocaleString('vi-VN')} - ${day.upper_bound.toLocaleString('vi-VN')} ca</strong>
                    </div>
                    <div class="tooltip-row" style="margin-top: 4px; padding-top: 4px; border-top: 1px dashed var(--border-color);">
                        <span>Mức độ tải:</span>
                        <span class="badge ${day.color_class === 'red' ? 'bg-danger-light' : day.color_class === 'yellow' ? 'bg-primary-light' : 'bg-success-light'}">
                            ${day.load_level === 'High' ? '🔴 TẢI CAO' : day.load_level === 'Normal' ? '🟡 BÌNH THƯỜNG' : '🟢 TẢI THẤP'}
                        </span>
                    </div>
                    <div class="tooltip-recom">${day.recommendation}</div>
                </div>
            `;
            cell.setAttribute('aria-label', `Chọn ngày ${formattedDate}${isToday ? ' (Hôm nay)' : ''}, dự báo ${day.value.toLocaleString('vi-VN')} lượt khám`);
            const selectHeatmapDate = () => selectDashboardDate(day.date, {
                source: 'heatmap',
                zoomChart: true,
                scrollChart: true
            });
            cell.addEventListener('click', selectHeatmapDate);
            cell.addEventListener('keydown', event => {
                if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    selectHeatmapDate();
                }
            });
            container.appendChild(cell);
        });
    syncSelectedDashboardDateUI();
}

// Thay đổi trạng thái hoạt động của các tab (May -> Dec)
function updateHeatmapTabState(monthValue) {
    const tabs = document.querySelectorAll('#calendar-tabs-container .calendar-tab');
    tabs.forEach(btn => {
        if (btn.id === `tab-${monthValue}`) {
            btn.classList.add('active');
        } else {
            btn.classList.remove('active');
        }
    });
}

// Heatmap Tab Switch Handler
async function switchHeatmapMonth(monthValue) {
    clearDashboardDateSelection({ restoreZoom: false });
    dashboardUserPickedMonth = true; // chủ động của người dùng — không tự ghi đè
    document.getElementById('filter-month').value = monthValue;

    fetchForecastData();
}

// Render Decision Support Warnings (Hàm vẽ cảnh báo động DSS)
//  nhóm đa tầng tối ưu
// Sửa lại cảnh báo không đúng do đã chuyển sang sinh tháng tự động
// Thêm tính năng cảnh báo động tùy thuộc lưu lượng bệnh nhân 3 tháng gần nhất
function renderDecisionWarnings(warnings, thresholds) {
    const container = document.getElementById('dss-warnings-container');
    container.innerHTML = '';
    
    // Lấy các ngưỡng động từ API, dự phòng số cứng cũ nếu dữ liệu lỗi
    const t_low = thresholds ? thresholds.low : 2000;
    const t_warn = thresholds ? thresholds.warning : 5000;
    const t_high = thresholds ? thresholds.high_warning : 5200;
    const t_emerg = thresholds ? thresholds.emergency : 5500;
    
    // Lọc danh sách cảnh báo của tháng đang chọn
    const selectedMonthStr = document.getElementById('filter-month').value;
    let selectedMonthNum = "06"; 
    
    if (selectedMonthStr && selectedMonthStr !== 'auto') {
        const parts = selectedMonthStr.split('-');
        if (parts.length === 3) {
            selectedMonthNum = parts[1];
        }
    }
    
    const filteredWarnings = warnings.filter(item => {
        const dateParts = item.date.split('/');
        return dateParts[1] === selectedMonthNum; 
    });
    
    
    // TRƯỜNG HỢP 1: THÁNG ĐANG CHỌN VẬN HÀNH TIÊU CHUẨN (KHÔNG CÓ CẢNH BÁO ĐỎ CỰC ĐOAN)
    if (filteredWarnings.length === 0) {
        const heatmapDays = (forecastData && forecastData.heatmap) ? forecastData.heatmap : [];
        
        if (heatmapDays && heatmapDays.length > 0) {
            const validDays = heatmapDays.filter(d => d.value !== undefined && d.day !== undefined);
            
            if (validDays.length > 0) {
                const dayNamesShort = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"];
                
                // 1. Tự động tính toán trung bình tháng hiện tại (Ví dụ: 3.767 ca)
                const monthAvg = Math.round(validDays.reduce((acc, d) => acc + d.value, 0) / validDays.length);
                
                // 2. Sắp xếp toàn bộ ngày trong tháng giảm dần để tìm đỉnh cao
                const sortedAllDays = [...validDays].sort((a, b) => b.value - a.value);
                
                // Luôn lấy đúng 3 ngày bận nhất tháng làm badge nổi bật sảnh chính
                const topBusiest = sortedAllDays.slice(0, 3);
                
                // ─── THIẾT LẬP NGƯỠNG BẬN RỘN CHỌN LỌC (MIDPOINT) ĐỂ LỌC BỚT TRÀN THÔNG TIN ───
                // Ngưỡng bận rộn thực tế = Trung bình tháng + (Ngưỡng đỏ - Trung bình tháng) / 2
                // Với số liệu của bạn: 3767 + (6617 - 3767) * 0.5 = ~5.192 ca
                const busyThreshold = Math.round(monthAvg + (t_warn - monthAvg) * 0.5);
                
                // Chỉ lấy các ngày còn lại (từ vị trí thứ 4 trở đi) có giá trị vượt ngưỡng chọn lọc này
                const remainingBusy = sortedAllDays.slice(3).filter(d => d.value >= busyThreshold && d.value < t_warn);
                const remainingCount = remainingBusy.length;
                
                // Hàm định dạng nhãn ngày gọn gàng (Ví dụ: T2 ngày 15/06)
                const formatDayLabel = (d) => {
                    const paddedDay = d.day < 10 ? `0${d.day}` : d.day;
                    return `${dayNamesShort[d.weekday]} ngày ${paddedDay}/${selectedMonthNum}`;
                };

                // Thiết lập khung Tooltip nổi tương tác
                let remainingText = '';
                if (remainingCount > 0) {
                    const minVal = Math.round(remainingBusy[remainingBusy.length - 1].value).toLocaleString('vi-VN');
                    const maxVal = Math.round(remainingBusy[0].value).toLocaleString('vi-VN');
                    
                    const remainingListHtml = remainingBusy.map(d => `
                        <div style="display: flex; justify-content: space-between; border-bottom: 1px solid var(--border-subtle); padding: 5px 0; font-size: 10px; font-family: 'Inter', sans-serif;">
                            <span style="color: var(--text-muted);">📅 ${formatDayLabel(d)}:</span>
                            <strong style="color: var(--primary-text);">${Math.round(d.value).toLocaleString('vi-VN')} ca</strong>
                        </div>
                    `).join('');

                    remainingText = `
                        <span class="dynamic-tooltip-container" 
                              style="position: relative; display: inline-block; cursor: help; vertical-align: middle;"
                              onmouseenter="const t = this.querySelector('.dynamic-tooltip-box'); if(t) { t.style.opacity = '1'; t.style.visibility = 'visible'; t.style.transform = 'translateX(-50%) translateY(0)'; }"
                              onmouseleave="const t = this.querySelector('.dynamic-tooltip-box'); if(t) { t.style.opacity = '0'; t.style.visibility = 'hidden'; t.style.transform = 'translateX(-50%) translateY(8px)'; }">
                            
                            <span style="font-size: 11px; color: var(--text-muted); font-style: italic; border-bottom: 1px dashed var(--dashed-border); padding-bottom: 1px;">
                                và +${remainingCount} ngày bận rộn khác (dao động từ ${minVal} đến ${maxVal} ca)
                            </span>
                            
                            <span class="dynamic-tooltip-box" style="
                                opacity: 0;
                                visibility: hidden;
                                transition: opacity 0.15s ease-out, transform 0.15s ease-out;
                                position: absolute;
                                bottom: 100%;
                                margin-bottom: 4px;
                                left: 50%;
                                transform: translateX(-50%) translateY(8px);
                                background: var(--tooltip-bg);
                                color: var(--text-main);
                                padding: 14px;
                                border-radius: var(--radius-md);
                                width: 260px;
                                box-shadow: var(--shadow-dss-tooltip);
                                border: 1px solid var(--border-tooltip);
                                z-index: 999;
                                font-style: normal;
                                line-height: 1.5;
                                text-align: left;
                                pointer-events: auto;
                            ">
                                <strong style="color: var(--warning-text); font-size: 11px; display: block; border-bottom: 1px solid var(--border-tooltip); padding-bottom: 6px; margin-bottom: 8px; font-family: 'Outfit', sans-serif;">
                                    📋 Chi tiết các ngày bận rộn khác:
                                </strong>
                                <div style="max-height: 160px; overflow-y: auto; padding-right: 4px; display: flex; flex-direction: column;">
                                    ${remainingListHtml}
                                </div>
                            </span>
                        </span>
                    `;
                }

                // Sắp xếp tăng dần để tìm Top 3 ngày vắng nhất tháng (tiêu chuẩn)
                const topQuietest = [...validDays].sort((a, b) => a.value - b.value).slice(0, 3);

                let htmlContent = `
                    <div style="background: var(--success-panel-bg); border: 1px solid var(--success-panel-border); padding: 16px; border-radius: var(--radius-md); margin-bottom: 15px; box-shadow: var(--shadow-sm);">
                        <span style="color: var(--success); font-weight: 700; font-size: 13px; display: flex; align-items: center; gap: 8px;">
                            <span style="width: 8px; height: 8px; border-radius: 50%; background-color: var(--success); display: inline-block; box-shadow: 0 0 8px var(--success);"></span>
                            DỰ BÁO: VẬN HÀNH TIÊU CHUẨN
                        </span>
                        <p style="font-size: 11px; color: var(--text-muted); line-height: 1.5; margin-top: 8px;">
                            Dự báo trong tháng này, lượt khám hàng ngày sẽ vận hành ổn định và <strong>không có ngày nào vượt mức áp lực bận rộn thực tế</strong> (<strong style="color: var(--text-strong);">${Math.round(t_warn).toLocaleString('vi-VN')} ca/ngày</strong> - giới hạn bận rộn tính theo tải thực tế 3 tháng gần nhất). Lượt khám trung bình của tháng dự kiến là <strong style="color: var(--primary);">${monthAvg.toLocaleString('vi-VN')} ca/ngày</strong>.
                        </p>
                    </div>

                    <!-- ─── TOP 3 NGÀY ĐÔNG NHẤT THÁNG KÈM THEO TOOLTIP DANH SÁCH CHỌN LỌC ─── -->
                    <div class="dss-item" style="border-left-color: var(--warning); background: var(--warning-panel-bg); border-top-color: var(--warning-item-border); border-right-color: var(--warning-item-border); border-bottom-color: var(--warning-item-border); margin-bottom: 15px;">
                        <div class="dss-item-header">
                            <span class="date-label" style="color: var(--warning-text); font-weight: 700;">🔥 Các ngày cao điểm trong tháng (Xếp giảm dần từ đông nhất)</span>
                        </div>
                        <div style="margin: 8px 0; display: flex; flex-wrap: wrap; gap: 6px; align-items: center; position: relative;">
                            ${topBusiest.map(d => `
                                <span class="badge bg-primary-light" style="font-size: 10px; border: 1px solid var(--warning-badge-border); padding: 4px 8px; color: var(--warning-text);">
                                    ${formatDayLabel(d)}: <strong>${d.value.toLocaleString('vi-VN')}</strong> ca
                                </span>
                            `).join('')}
                            ${remainingText}
                        </div>
                        <ul class="dss-item-recoms" style="margin-top: 4px;">
                            <li>Bảng danh sách trên hiển thị 3 ngày cao điểm nhất. Cụm ngày bận rộn lân cận (nếu có) biểu thị các ngày có lượng khám tiệm cận vùng đỏ (dự báo từ <strong style="color: var(--text-strong);">${busyThreshold.toLocaleString('vi-VN')} ca/ngày</strong> trở lên).</li>
                            <li><strong>Khuyến nghị vận hành thường nhật:</strong> Duy trì tua trực lâm sàng chuẩn của bệnh viện. Chỉ cần lưu ý nhân sự đi trực đúng giờ và sẵn sàng mở toàn bộ các quầy tiếp đón chính vào khung giờ cao điểm sáng (07:00 - 09:30) để sảnh luôn được thông suốt.</li>
                            <li>Nhân viên y tế vẫn được nghỉ phép theo kế hoạch định kỳ bình thường, nhưng hạn chế dồn các lịch họp ban ngành kéo dài hoặc lịch đào tạo nội bộ trùng vào nhóm ngày này.</li>
                        </ul>
                    </div>

                    <!-- ─── TOP 3 NGÀY VẮNG NHẤT THÁNG ─── -->
                    <div class="dss-item" style="border-left-color: var(--success); background: var(--success-panel-bg); border-top-color: var(--success-item-border); border-right-color: var(--success-item-border); border-bottom-color: var(--success-item-border); margin-bottom: 15px;">
                        <div class="dss-item-header">
                            <span class="date-label" style="color: var(--success-text); font-weight: 700;">🍃 3 ngày thông thoáng nhất sảnh khám (Thấp tải)</span>
                        </div>
                        <div style="margin: 8px 0; display: flex; flex-wrap: wrap; gap: 6px;">
                            ${topQuietest.map(d => `
                                <span class="badge bg-success-light" style="font-size: 10px; border: 1px solid var(--success-badge-border); padding: 4px 8px; color: var(--success-text);">
                                    ${formatDayLabel(d)}: <strong>${d.value.toLocaleString('vi-VN')}</strong> ca
                                </span>
                            `).join('')}
                        </div>
                        <ul class="dss-item-recoms" style="margin-top: 4px;">
                            <li>Lượng bệnh nhân đến khám thưa thớt, công suất sảnh khám cực kỳ thông thoáng.</li>
                            <li><strong>Khuyến nghị:</strong> Ưu tiên sắp xếp duyệt nghỉ phép năm hoặc nghỉ bù cho nhân viên y tế vào các ngày này.</li>
                        </ul>
                    </div>
                `;

                container.innerHTML = htmlContent;
                return;
            }
        }
    }
    
    // TRƯỜNG HỢP 2: CÓ CẢNH BÁO ĐỎ (ĐÃ ĐƯỢC BACKEND TÍNH TOÁN THEO NGƯỠNG ĐỘNG)
    filteredWarnings.forEach(item => {
        const div = document.createElement('div');
        div.classList.add('dss-item');
        
        let recomsHtml = '';
        item.recoms.forEach(rec => {
            recomsHtml += `<li>${rec}</li>`;
        });
        
        div.innerHTML = `
            <div class="dss-item-header" style="margin-bottom: 4px;">
                <span class="date-label">${item.day_name}, ngày ${item.date}</span>
                <span class="val-label">Dự báo: <strong style="color: var(--text-strong);">${item.value.toLocaleString('vi-VN')} lượt</strong></span>
            </div>
            <div style="font-size: 11px; color: var(--text-muted); margin-bottom: 10px; border-bottom: 1px dashed var(--border-color); padding-bottom: 6px; font-family: 'Outfit', sans-serif;">
                Dao động tin cậy (95% CI): <strong style="color: var(--warning-text);">${item.lower_bound.toLocaleString('vi-VN')} ca</strong> đến <strong style="color: var(--danger-text);">${item.upper_bound.toLocaleString('vi-VN')} ca</strong>
            </div>
            <ul class="dss-item-recoms">
                ${recomsHtml}
            </ul>
        `;
        container.appendChild(div);
    });
}

// Simple HTML Escaper
function escapeHtml(text) {
    return text
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

/* QUẢN LÝ MÔ HÌNH VÀ HUÂN LUYỆN LẠI */


// Tải danh sách model; dropdown phía trên chỉ phản ánh model Active.
async function loadModelRegistry() {
    try {
        const response = await fetch("/api/models");
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const data = await response.json();

        const tbody = document.getElementById('model-registry-tbody');
        const controlSelect = document.getElementById('control-model-select');
        if (!tbody) return;

        tbody.innerHTML = '';
        if (controlSelect) {
            controlSelect.innerHTML = '';
            controlSelect.disabled = true;
        }

        if (!data.models || data.models.length === 0) {
            tbody.innerHTML = `<tr><td colspan="5" style="text-align: center; color: var(--text-muted); padding: 20px;">Chưa có mô hình nào.</td></tr>`;
            return;
        }

        const activeModel = data.models.find(model => model.is_active);
        if (controlSelect && activeModel) {
            const activeOption = document.createElement('option');
            activeOption.value = activeModel.filename;
            activeOption.textContent = `${activeModel.version} — Đang Active`;
            activeOption.selected = true;
            controlSelect.appendChild(activeOption);
        }

        data.models.forEach(model => {
            const tr = document.createElement('tr');
            const shortName = model.filename === "hospital_xgb_bundle.pkl"
                ? "Gốc (Default)"
                : model.version;

            const metricName = model.metric_name || "Chưa xác minh";
            const metricNumber = Number(model.metric_value);
            const metricValue = model.metric_value === null || model.metric_value === undefined || !Number.isFinite(metricNumber)
                ? "—"
                : metricNumber.toFixed(2);

            let statusBadge = `<span class="badge bg-success-light" style="font-size: 9px; padding: 2px 6px;">Active</span>`;
            let actionButtons = `<span style="color: var(--text-muted); font-style: italic;">Đang chạy</span>`;

            if (!model.is_active) {
                if (model.model_status === 'challenger') {
                    statusBadge = `<span class="badge bg-primary-light" style="font-size: 9px; padding: 2px 6px; background-color: var(--badge-primary-bg); color: var(--primary-text-2); border: 1px solid var(--primary-badge-border);">Challenger</span>`;
                } else {
                    statusBadge = `<span class="badge" style="font-size: 9px; padding: 2px 6px; background-color: var(--surface-chip); color: var(--text-muted); border: 1px solid var(--border-color);">Offline</span>`;
                }

                let deleteButtonHtml = "";
                if (model.filename !== "hospital_xgb_bundle.pkl"
                        && hasPermission("model.delete")) {  // GĐ3 C8 gate
                    deleteButtonHtml = `<button onclick="deleteModel('${model.filename}')" class="segment-btn" style="font-size: 10px; padding: 4px 10px; cursor: pointer; color: var(--danger); margin-left: 4px; background: transparent; border: 1px solid var(--border-color);">Xóa</button>`;
                }

                // GĐ3 C8 — Activate chỉ hiện khi có một trong hai quyền
                // (model.activate ∨ model.rollback); backend quyết nhánh trong lock.
                actionButtons = hasAnyPermission("model.activate", "model.rollback")
                    ? `<button onclick="activateModel('${model.filename}')" class="segment-btn active" style="font-size: 10px; padding: 4px 10px; cursor: pointer; background-color: var(--primary);">Kích hoạt</button>\n                    ${deleteButtonHtml}`
                    : `<span style="color: var(--text-muted); font-style: italic; font-size: 10px;">Chờ duyệt</span>`;
            }

            tr.innerHTML = `
                <td style="padding: 10px 12px; font-weight: 700; color: var(--text-main);">
                    <div style="display: flex; align-items: center; gap: 4px;">
                        ${shortName}
                    </div>
                    <span style="font-size: 10px; font-weight: 500; color: var(--text-muted); display: block; margin-top: 2px;">Huấn luyện lúc: ${model.train_date}</span>
                </td>
                <td style="padding: 10px 12px; text-align: center; color: var(--warning-text); font-weight: 700;">${model.mae}</td>
                <td style="padding: 10px 12px; text-align: center; color: var(--success-text); font-weight: 700;">${metricValue === "—" ? "—" : `${metricName}: ${metricValue}%`}</td>
                <td style="padding: 10px 12px; text-align: center;">${statusBadge}</td>
                <td style="padding: 10px 12px; text-align: right;">${actionButtons}</td>
            `;
            tbody.appendChild(tr);
        });

        if (window.lucide) lucide.createIcons();
    } catch (err) {
        console.error("Lỗi khi tải Model Registry:", err);
    }
}

// ─── P2: kiểm tra trước khi nhập dữ liệu và tạo Challenger ──────────────────
let validatedUploadSignature = null;
let latestUploadValidation = null;

function getSelectedUploadSignature(file) {
    if (!file) return null;
    return `${file.name}|${file.size}|${file.lastModified}`;
}

function setupActualUploadValidation() {
    const fileInput = document.getElementById('upload-csv-file');
    const panel = document.getElementById('upload-validation-panel');
    const dialog = document.getElementById('upload-retrain-dialog');
    const scopeCheck = document.getElementById('upload-confirm-scope');
    const qualityCheck = document.getElementById('upload-confirm-quality');
    if (!fileInput || fileInput.dataset.validationBound === 'true') return;
    fileInput.dataset.validationBound = 'true';

    fileInput.addEventListener('change', () => {
        closeUploadRetrainDialog();
        validatedUploadSignature = null;
        latestUploadValidation = null;
        if (panel) panel.hidden = true;
        if (scopeCheck) scopeCheck.checked = false;
        if (qualityCheck) qualityCheck.checked = false;
        updateConfirmRetrainButton();
    });

    [scopeCheck, qualityCheck].forEach(check => {
        if (check) check.addEventListener('change', updateUploadRetrainDialogButton);
    });
    if (dialog) {
        dialog.addEventListener('click', event => {
            if (event.target === dialog) closeUploadRetrainDialog();
        });
        dialog.addEventListener('change', event => {
            if (event.target && event.target.name === 'upload-conflict-policy') {
                updateUploadRetrainDialogButton();
            }
        });
        dialog.addEventListener('cancel', () => {
            // Native Escape closes the dialog; keep the validated preview available.
        });
    }
}

function updateConfirmRetrainButton() {
    const button = document.getElementById('confirm-upload-retrain');
    const fileInput = document.getElementById('upload-csv-file');
    const file = fileInput && fileInput.files && fileInput.files[0];
    const previewMatchesFile = !!file && validatedUploadSignature === getSelectedUploadSignature(file);
    if (!button) return;
    button.disabled = !(latestUploadValidation && latestUploadValidation.can_retrain !== false && latestUploadValidation.has_potential_changes !== false && previewMatchesFile);
}

function updateUploadRetrainDialogButton() {
    const button = document.getElementById('upload-confirm-submit');
    const scopeCheck = document.getElementById('upload-confirm-scope');
    const qualityCheck = document.getElementById('upload-confirm-quality');
    const fileInput = document.getElementById('upload-csv-file');
    const file = fileInput && fileInput.files && fileInput.files[0];
    const previewMatchesFile = !!file && validatedUploadSignature === getSelectedUploadSignature(file);
    const conflictCount = Number(latestUploadValidation?.conflict_days_count || 0);
    const selectedPolicy = document.querySelector('input[name="upload-conflict-policy"]:checked');
    const conflictResolved = conflictCount === 0 || !!selectedPolicy;
    if (!button) return;
    button.disabled = !(
        latestUploadValidation && latestUploadValidation.can_retrain !== false &&
        previewMatchesFile && conflictResolved &&
        scopeCheck && scopeCheck.checked && qualityCheck && qualityCheck.checked
    );
}

function closeUploadRetrainDialog() {
    const dialog = document.getElementById('upload-retrain-dialog');
    if (!dialog) return;
    if (typeof dialog.close === 'function' && dialog.open) dialog.close();
    else dialog.removeAttribute('open');
}

function openUploadRetrainDialog() {
    const dialog = document.getElementById('upload-retrain-dialog');
    const summary = document.getElementById('upload-confirm-summary');
    const warningBox = document.getElementById('upload-confirm-warnings');
    const scopeCheck = document.getElementById('upload-confirm-scope');
    const qualityCheck = document.getElementById('upload-confirm-quality');
    const submitButton = document.getElementById('upload-confirm-submit');
    if (!dialog || !latestUploadValidation) return false;

    const report = latestUploadValidation;
    const upload = report.upload || {};
    if (summary) {
        summary.innerHTML = `
            <div><span>File</span><strong>${escapeHtml(String(upload.filename || '—'))}</strong></div>
            <div><span>Khoảng dữ liệu</span><strong>${escapeHtml(String(upload.date_start || '—'))} → ${escapeHtml(String(upload.date_end || '—'))}</strong></div>
            <div><span>Số ngày upload</span><strong>${formatUploadNumber(upload.rows_uploaded)}</strong></div>
            <div><span>Ngày mới sẽ thêm</span><strong>${formatUploadNumber(report.new_days_count)}</strong></div>
            <div><span>Ngày khớp Actual (bỏ qua)</span><strong>${formatUploadNumber(report.unchanged_overlap_days_count)}</strong></div>
            <div><span>Ngày khác Actual (cần chọn)</span><strong>${formatUploadNumber(report.conflict_days_count)}</strong></div>
            <div><span>Ngày Actual = 0</span><strong>${formatUploadNumber(upload.zero_actual_days)}</strong></div>
            <div><span>Actual không nguyên</span><strong>${formatUploadNumber(upload.non_integer_actual_days)}</strong></div>
            <div><span>Ngày thiếu sau khi ghép</span><strong>${formatUploadNumber(report.combined_gap_count)}</strong></div>
            <div><span>Tổng Actual trong file</span><strong>${formatUploadNumber(upload.actual_sum)}</strong></div>
        `;
    }

    const conflictBox = document.getElementById('upload-conflict-resolution');
    const conflictCount = Number(report.conflict_days_count || 0);
    if (conflictBox) {
        if (conflictCount > 0) {
            const samples = Array.isArray(report.conflict_samples) ? report.conflict_samples : [];
            const sampleRows = samples.map(item => `
                <tr>
                    <td>${escapeHtml(String(item.date || '—'))}</td>
                    <td>${formatUploadNumber(item.existing_actual)}</td>
                    <td>${formatUploadNumber(item.uploaded_actual)}</td>
                    <td>${formatUploadNumber(item.difference)}</td>
                </tr>`).join('');
            conflictBox.hidden = false;
            conflictBox.innerHTML = `
                <div class="upload-conflict-title"><i data-lucide="git-compare-arrows"></i><span>Cần lựa chọn xử lý ${formatUploadNumber(conflictCount)} ngày có Actual khác nhau</span></div>
                <p class="upload-conflict-note">Các ngày này đã có trong historical_data.csv nhưng giá trị upload khác giá trị đang lưu. Không có lựa chọn mặc định.</p>
                <div class="upload-conflict-table-wrap">
                    <table class="upload-conflict-table"><thead><tr><th>Ngày</th><th>Đang lưu</th><th>File upload</th><th>Chênh lệch</th></tr></thead><tbody>${sampleRows}</tbody></table>
                </div>
                ${conflictCount > samples.length ? `<p class="upload-conflict-note">Hiển thị ${samples.length} / ${formatUploadNumber(conflictCount)} ngày xung đột đầu tiên.</p>` : ''}
                <label class="upload-conflict-option"><input type="radio" name="upload-conflict-policy" value="keep_existing"><span><strong>Giữ dữ liệu hiện tại</strong><small>Bỏ qua các giá trị khác nhau trong file; vẫn bổ sung những ngày hoàn toàn mới.</small></span></label>
                <label class="upload-conflict-option"><input type="radio" name="upload-conflict-policy" value="use_uploaded"><span><strong>Sử dụng giá trị trong file upload</strong><small>Thay thế Actual cũ chỉ tại những ngày xung đột đã liệt kê. Chỉ chọn khi đã xác minh file là bản điều chỉnh đúng.</small></span></label>
            `;
        } else {
            conflictBox.hidden = false;
            conflictBox.innerHTML = `<div class="upload-conflict-no-conflict"><i data-lucide="check-circle-2"></i><span>Không có ngày xung đột. Các ngày đã có với Actual giống nhau sẽ được bỏ qua.</span></div>`;
        }
    }
    if (warningBox) {
        const warnings = Array.isArray(report.warnings) ? report.warnings : [];
        warningBox.innerHTML = warnings.length
            ? `<div class="upload-confirm-warnings-title">Các điểm cần lưu ý</div><ul>${warnings.map(item => `<li>${escapeHtml(String(item))}</li>`).join('')}</ul>`
            : '<p>Không phát hiện cảnh báo bổ sung.</p>';
    }
    if (scopeCheck) scopeCheck.checked = false;
    if (qualityCheck) qualityCheck.checked = false;
    dialog.querySelectorAll('input[name="upload-conflict-policy"]').forEach(input => { input.checked = false; });
    if (submitButton) {
        submitButton.disabled = true;
        submitButton.innerHTML = '<i data-lucide="shield-check"></i> Xác nhận & tạo Challenger';
    }

    if (typeof dialog.showModal === 'function') dialog.showModal();
    else dialog.setAttribute('open', 'open');
    if (window.lucide) lucide.createIcons();
    updateUploadRetrainDialogButton();
    return true;
}

function formatUploadNumber(value) {
    if (value === null || value === undefined || !Number.isFinite(Number(value))) return '—';
    return Number(value).toLocaleString('vi-VN', { maximumFractionDigits: 1 });
}

function renderUploadValidation(report) {
    const panel = document.getElementById('upload-validation-panel');
    const summary = document.getElementById('upload-validation-summary');
    const warnings = document.getElementById('upload-validation-warnings');
    const confirmButton = document.getElementById('confirm-upload-retrain');
    const note = document.getElementById('upload-validation-note');
    if (!panel || !summary || !warnings) return;

    const u = report.upload || {};
    summary.innerHTML = `
        <div class="upload-quality-grid">
            <div><span>File</span><strong>${escapeHtml(String(u.filename || '—'))}</strong></div>
            <div><span>Số dòng hợp lệ</span><strong>${formatUploadNumber(u.rows_uploaded)}</strong></div>
            <div><span>Khoảng ngày</span><strong>${escapeHtml(String(u.date_start || '—'))} → ${escapeHtml(String(u.date_end || '—'))}</strong></div>
            <div><span>Tổng Actual</span><strong>${formatUploadNumber(u.actual_sum)}</strong></div>
            <div><span>Ngày Actual = 0</span><strong>${formatUploadNumber(u.zero_actual_days)}</strong></div>
            <div><span>Ngày mới sẽ thêm</span><strong>${formatUploadNumber(report.new_days_count)}</strong></div>
            <div><span>Ngày khớp Actual (bỏ qua)</span><strong>${formatUploadNumber(report.unchanged_overlap_days_count)}</strong></div>
            <div><span>Ngày khác Actual (cần chọn)</span><strong>${formatUploadNumber(report.conflict_days_count)}</strong></div>
            <div><span>Ngày thiếu sau khi ghép</span><strong>${formatUploadNumber(report.combined_gap_count)}</strong></div>
        </div>
        <p class="upload-quality-subnote">Lịch sử hiện tại: ${formatUploadNumber(report.history?.rows_history)} dòng (${escapeHtml(String(report.history?.date_start || '—'))} → ${escapeHtml(String(report.history?.date_end || '—'))}). Các dòng trống hoàn toàn được bỏ qua: ${formatUploadNumber(u.empty_rows_skipped)}.</p>
    `;

    const items = Array.isArray(report.warnings) ? report.warnings : [];
    warnings.innerHTML = items.length
        ? `<ul>${items.map(item => `<li>${escapeHtml(String(item))}</li>`).join('')}</ul>`
        : '<p>Không phát hiện cảnh báo.</p>';

    const noChanges = report.has_potential_changes === false;
    const hasGaps = Number(report.combined_gap_count || 0) > 0;
    const canRetrain = report.can_retrain !== false && !noChanges;
    if (hasGaps) {
        warnings.innerHTML += '<p class="upload-quality-errors"><strong>Chưa thể Retrain:</strong> chuỗi ngày sau khi ghép vẫn còn ngày khuyết. Hãy bổ sung Actual thật hoặc ghi Actual = 0 cho ngày đã xác minh không phát sinh lượt; sau đó kiểm tra lại file. Không nên bỏ qua vì lag_1/lag_7/lag_30 đang dịch theo từng dòng dữ liệu.</p>';
    }
    if (noChanges) {
        warnings.innerHTML += '<p class="upload-quality-nochange"><strong>Không có thay đổi dữ liệu:</strong> tất cả ngày upload đã tồn tại với Actual giống dữ liệu hiện tại. Hệ thống sẽ bỏ qua file này và không tạo Challenger.</p>';
    }
    if (note) {
        note.textContent = noChanges
            ? 'Không có thay đổi cần áp dụng. historical_data.csv sẽ được giữ nguyên và hệ thống không tạo Challenger.'
            : 'Trước khi cập nhật dữ liệu và tạo Challenger, hãy xác nhận đã đối chiếu phạm vi nguồn và rà soát các cảnh báo chất lượng ở trên.';
    }
    if (confirmButton) confirmButton.hidden = !canRetrain;
    panel.hidden = false;
    latestUploadValidation = report;
    updateConfirmRetrainButton();
    panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function renderUploadValidationErrors(errors) {
    const panel = document.getElementById('upload-validation-panel');
    const summary = document.getElementById('upload-validation-summary');
    const warnings = document.getElementById('upload-validation-warnings');
    const confirmButton = document.getElementById('confirm-upload-retrain');
    latestUploadValidation = null;
    validatedUploadSignature = null;
    closeUploadRetrainDialog();
    if (confirmButton) confirmButton.hidden = true;
    if (summary) summary.innerHTML = '';
    if (warnings) warnings.innerHTML = `<ul class="upload-quality-errors">${(errors || ['File không hợp lệ.']).map(item => `<li>${escapeHtml(String(item))}</li>`).join('')}</ul>`;
    if (panel) {
        panel.hidden = false;
        panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
    updateConfirmRetrainButton();
}

// Lần bấm đầu chỉ kiểm tra và hiển thị preview; chưa ghi actual, chưa retrain.
async function triggerRetrain() {
    const fileInput = document.getElementById('upload-csv-file');
    const button = document.getElementById('validate-upload-button');
    if (!fileInput || fileInput.files.length === 0) {
        showAppToast('Vui lòng chọn file CSV/Excel có hai cột date và actual.', { type: 'warning' });
        return;
    }

    const file = fileInput.files[0];
    const formData = new FormData();
    formData.append('file', file);
    if (button) { button.disabled = true; button.dataset.originalHtml = button.innerHTML; button.textContent = 'Đang kiểm tra...'; }

    try {
        const response = await fetch('/api/validate-upload', { method: 'POST', body: formData });
        const data = await response.json();
        if (!response.ok || !data.success) {
            renderUploadValidationErrors(data.errors || [data.error || `HTTP ${response.status}`]);
            return;
        }
        validatedUploadSignature = getSelectedUploadSignature(file);
        renderUploadValidation(data.report);
    } catch (err) {
        console.error('Lỗi kiểm tra dữ liệu upload:', err);
        renderUploadValidationErrors(['Không thể kết nối máy chủ để kiểm tra file.']);
    } finally {
        if (button) { button.disabled = false; button.innerHTML = button.dataset.originalHtml || 'Kiểm tra dữ liệu'; if (window.lucide) lucide.createIcons(); }
    }
}

// Bước 1: mở hộp xác nhận riêng sau khi người dùng đã xem preview.
function confirmValidatedRetrain() {
    const fileInput = document.getElementById('upload-csv-file');
    if (!fileInput || !fileInput.files.length) {
        showAppToast('Vui lòng chọn lại file rồi kiểm tra dữ liệu.', { type: 'warning' });
        return;
    }
    const file = fileInput.files[0];
    if (!latestUploadValidation || latestUploadValidation.can_retrain === false || validatedUploadSignature !== getSelectedUploadSignature(file)) {
        showAppToast('File đã thay đổi hoặc chưa được kiểm tra. Hãy bấm Kiểm tra dữ liệu trước.', { type: 'warning', duration: 6500 });
        return;
    }
    openUploadRetrainDialog();
}

// Bước 2: chỉ gửi file lên /api/retrain sau khi hai nội dung xác nhận đã được đọc và chọn.
async function executeValidatedRetrain() {
    const fileInput = document.getElementById('upload-csv-file');
    const scopeCheck = document.getElementById('upload-confirm-scope');
    const qualityCheck = document.getElementById('upload-confirm-quality');
    const submitButton = document.getElementById('upload-confirm-submit');
    const panelButton = document.getElementById('confirm-upload-retrain');

    if (!fileInput || !fileInput.files.length) {
        closeUploadRetrainDialog();
        showAppToast('Vui lòng chọn lại file rồi kiểm tra dữ liệu.', { type: 'warning' });
        return;
    }
    const file = fileInput.files[0];
    if (!latestUploadValidation || latestUploadValidation.can_retrain === false || latestUploadValidation.has_potential_changes === false || validatedUploadSignature !== getSelectedUploadSignature(file)) {
        closeUploadRetrainDialog();
        showAppToast('File đã thay đổi, không có dữ liệu mới/điều chỉnh hoặc bản kiểm tra không còn hợp lệ. Hãy kiểm tra lại file.', { type: 'warning', duration: 6500 });
        return;
    }
    if (!scopeCheck?.checked || !qualityCheck?.checked) {
        updateUploadRetrainDialogButton();
        return;
    }
    const conflictCount = Number(latestUploadValidation.conflict_days_count || 0);
    const selectedPolicy = document.querySelector('input[name="upload-conflict-policy"]:checked');
    if (conflictCount > 0 && !selectedPolicy) {
        showAppToast('Hãy chọn cách xử lý các ngày có Actual khác nhau.', { type: 'warning' });
        updateUploadRetrainDialogButton();
        return;
    }

    const formData = new FormData();
    formData.append('file', file);
    formData.append('conflict_policy', selectedPolicy ? selectedPolicy.value : 'keep_existing');
    formData.append('history_fingerprint', latestUploadValidation.history_fingerprint || '');
    formData.append('upload_fingerprint', latestUploadValidation.upload_fingerprint || '');
    if (submitButton) {
        submitButton.disabled = true;
        submitButton.innerHTML = '<i data-lucide="loader-circle" class="upload-confirm-spinner"></i> Đang tạo Challenger...';
    }
    if (panelButton) panelButton.disabled = true;
    if (window.lucide) lucide.createIcons();

    try {
        const response = await fetch('/api/retrain', { method: 'POST', body: formData });
        const data = await response.json();
        if (!response.ok || !data.success) {
            closeUploadRetrainDialog();
            if (data.code === 'preview_stale' || data.code === 'history_changed_during_training') {
                latestUploadValidation = null;
                validatedUploadSignature = null;
                updateConfirmRetrainButton();
                showAppToast(data.error || 'Dữ liệu đã thay đổi. Hãy kiểm tra file lại.', { type: 'warning', title: 'Cần kiểm tra dữ liệu lại', duration: 9000 });
            } else {
                showAppToast(data.error || `HTTP ${response.status}`, { type: 'error', title: 'Không thể tạo Challenger', duration: 9000 });
            }
            return;
        }

        closeUploadRetrainDialog();
        if (data.no_changes) {
            showAppToast(data.message || 'Không có thay đổi dữ liệu; không tạo Challenger.', { type: 'info', title: 'Không có dữ liệu mới' , duration: 8500 });
            await loadImportLogs();
            return;
        }
        const conflictAction = data.conflict_policy_applied === 'use_uploaded'
            ? 'Đã áp dụng các giá trị upload tại ngày xung đột.'
            : 'Giữ nguyên Actual cũ tại các ngày xung đột.';
        showAppToast(
            `Model: ${data.filename} · MAE: ${data.new_mae} · WAPE: ${data.new_wape}%. ${conflictAction} Active vẫn là ${data.active_model}.`,
            { type: 'success', title: 'Tạo Challenger thành công', duration: 10000 }
        );

        fileInput.value = '';
        validatedUploadSignature = null;
        latestUploadValidation = null;
        const panel = document.getElementById('upload-validation-panel');
        if (panel) panel.hidden = true;
        await fetchForecastData();
        await loadModelRegistry();
        await loadForecastRuns();
        await loadImportLogs();
    } catch (err) {
        console.error(err);
        closeUploadRetrainDialog();
        showAppToast('Không thể kết nối với máy chủ huấn luyện. Model Active và dữ liệu hiện tại chưa được xác nhận thay đổi.', { type: 'error', duration: 9000 });
    } finally {
        if (submitButton) {
            submitButton.disabled = false;
            submitButton.innerHTML = '<i data-lucide="shield-check"></i> Xác nhận & tạo Challenger';
        }
        if (panelButton) panelButton.disabled = false;
        if (window.lucide) lucide.createIcons();
        updateConfirmRetrainButton();
    }
}

// Chỉ nút Kích hoạt trong Registry mới thực hiện việc đổi Active.
async function activateModel(filename) {
    const confirmed = await showAppConfirm({
        title: 'Kích hoạt phiên bản mô hình?',
        message: `Bạn sắp chuyển hệ thống sang model ${filename}.`,
        detail: 'Model này sẽ trở thành Active để phục vụ dự báo. Hãy chắc chắn bạn đã xem xét thông tin và kết quả đánh giá của phiên bản này trong Model Registry.',
        confirmText: 'Kích hoạt model',
        cancelText: 'Quay lại',
        tone: 'primary'
    });
    if (!confirmed) return;

    try {
        const response = await fetch("/api/activate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ filename: filename })
        });
        const data = await response.json();

        if (!response.ok || !data.success) {
            showAppToast(data.error || `HTTP ${response.status}`, { type: 'error', title: 'Kích hoạt model thất bại', duration: 9000 });
            return;
        }

        showAppToast(data.message || 'Model đã được kích hoạt.', { type: 'success', title: 'Đã kích hoạt model', duration: 6500 });

        await fetchForecastData();
        await loadModelRegistry();
    } catch (err) {
        console.error(err);
        showAppToast('Không thể kết nối máy chủ để kích hoạt mô hình. Hãy tải lại Registry để xác nhận trạng thái Active.', { type: 'error', duration: 9000 });
    }
}

async function deleteModel(filename) {
    const confirmed = await showAppConfirm({
        title: 'Xóa vĩnh viễn phiên bản mô hình?',
        message: `Bạn đang yêu cầu xóa tệp ${filename}.`,
        detail: 'Thao tác xóa tệp model không thể hoàn tác từ giao diện. Hãy kiểm tra chắc chắn đây không phải phiên bản cần giữ để đối chiếu hoặc khôi phục.',
        confirmText: 'Xóa phiên bản',
        cancelText: 'Giữ lại',
        tone: 'danger'
    });
    if (!confirmed) return;
    
    try {
        const response = await fetch("/api/delete_model", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ filename: filename })
        });
        const data = await response.json();
        
        if (data.success) {
            showAppToast(data.message || 'Đã xóa phiên bản mô hình.', { type: 'success', title: 'Đã xóa model' });
            loadModelRegistry(); 
        } else {
            showAppToast(data.error || 'Không thể xóa phiên bản mô hình.', { type: 'error', title: 'Xóa model thất bại', duration: 9000 });
        }
    } catch (err) {
        console.error(err);
        showAppToast('Không thể kết nối máy chủ khi xóa mô hình. Hãy tải lại Registry để kiểm tra trạng thái.', { type: 'error', duration: 9000 });
    }
}

// ─── IMPORT LOG / DATA PROVENANCE ───────────────────────────────────────────
function formatImportLogDate(value) {
    if (!value) return '—';
    const parsed = new Date(value);
    return Number.isNaN(parsed.getTime()) ? String(value) : parsed.toLocaleString('vi-VN');
}

function importLogStatusBadge(status) {
    if (status === 'applied') return '<span class="badge bg-success-light" style="font-size:9px;padding:3px 7px;">Đã áp dụng</span>';
    if (status === 'no_changes') return '<span class="badge" style="font-size:9px;padding:3px 7px;background:var(--badge-primary-bg);color:var(--primary-text-2);border:1px solid var(--primary-badge-border);">Không thay đổi</span>';
    return '<span class="badge" style="font-size:9px;padding:3px 7px;background:var(--badge-warning-bg);color:var(--warning-text);">Cần kiểm tra</span>';
}

async function loadImportLogs() {
    const tbody = document.getElementById('import-logs-tbody');
    const footnote = document.getElementById('import-logs-footnote');
    if (!tbody) return;
    try {
        const response = await fetch('/api/import-logs?limit=50');
        const data = await response.json();
        if (!response.ok || !data.success) throw new Error(data.error || `HTTP ${response.status}`);
        const logs = Array.isArray(data.logs) ? data.logs : [];
        tbody.innerHTML = '';
        if (!logs.length) {
            tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:20px;">Chưa có lần nhập dữ liệu nào được ghi nhận.</td></tr>';
        } else {
            logs.forEach(log => {
                const summary = `+${Number(log.new_days_count || 0)} mới · ${Number(log.unchanged_days_count || 0)} bỏ qua · ${Number(log.conflicts_applied_count || 0)} điều chỉnh · ${Number(log.conflicts_kept_count || 0)} giữ cũ`;
                const modelLine = log.model_filename
                    ? `<span style="display:block;color:var(--text-muted);font-size:10px;margin-top:3px;">${escapeHtml(log.model_filename)}</span>`
                    : '<span style="display:block;color:var(--text-muted);font-size:10px;margin-top:3px;">Không tạo Challenger</span>';
                const operatorLabel = log.operator_name
                    ? `${escapeHtml(log.operator_name)}${log.operator_verified ? '' : ' <span title="Tên từ bản ghi cũ trước phân quyền — tự khai báo, chưa xác thực" style="color:var(--warning-text);">*</span>'}`
                    : '<span style="color:var(--text-muted);">—</span>';
                const tr = document.createElement('tr');
                tr.innerHTML = `
                    <td style="padding:9px 11px;min-width:145px;">
                        <strong>${escapeHtml(formatImportLogDate(log.imported_at_utc))}</strong>
                        <span style="display:block;color:var(--text-muted);font-size:9px;margin-top:3px;">${escapeHtml(String(log.import_id || '').slice(0,8))}</span>
                    </td>
                    <td style="padding:9px 11px;min-width:170px;max-width:240px;overflow-wrap:anywhere;">${escapeHtml(log.filename || '—')}</td>
                    <td style="padding:9px 11px;white-space:nowrap;">${operatorLabel}</td>
                    <td style="padding:9px 11px;min-width:245px;">${escapeHtml(summary)}</td>
                    <td style="padding:9px 11px;min-width:135px;">${importLogStatusBadge(log.status)}${modelLine}</td>
                    <td style="padding:9px 11px;text-align:right;"><button type="button" class="segment-btn" style="font-size:10px;padding:5px 9px;" onclick="viewImportLog('${escapeHtml(log.import_id || '')}')">Chi tiết</button></td>
                `;
                tbody.appendChild(tr);
            });
        }
        if (footnote) footnote.textContent = `Hiển thị ${logs.length} lần nhập gần nhất. Nhật ký lưu trong model/import_logs/; tên người thực hiện (nếu có) là tự khai báo, chưa xác thực.`;
        if (window.lucide) lucide.createIcons();
    } catch (err) {
        console.error('Lỗi tải Import Log:', err);
        tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;color:var(--danger);padding:18px;">Không tải được nhật ký nhập dữ liệu: ${escapeHtml(err.message || String(err))}</td></tr>`;
    }
}

async function viewImportLog(importId) {
    if (!/^[a-f0-9]{32}$/i.test(String(importId || ''))) {
        showAppToast('Import ID không hợp lệ.', { type: 'error' });
        return;
    }
    const dialog = document.getElementById('import-log-detail-dialog');
    const body = document.getElementById('import-log-detail-body');
    const subtitle = document.getElementById('import-log-detail-subtitle');
    if (!dialog || !body) return;
    body.innerHTML = '<p style="color:var(--text-muted);">Đang tải chi tiết...</p>';
    try {
        const response = await fetch(`/api/import-logs/${encodeURIComponent(importId)}`);
        const data = await response.json();
        if (!response.ok || !data.success) throw new Error(data.error || `HTTP ${response.status}`);
        const log = data.log || {};
        const source = log.source || {};
        const operator = log.operator || {};
        const upload = log.upload_summary || {};
        const validationWarnings = Array.isArray(log.validation_warnings) ? log.validation_warnings : [];
        const comparison = log.comparison || {};
        const history = log.history || {};
        const model = log.model || null;
        if (subtitle) subtitle.textContent = `${source.filename || 'File nguồn'} · ${formatImportLogDate(log.imported_at_utc)} · Import ID ${log.import_id || ''}`;

        const conflictRows = (comparison.conflict_records || []).map(item => `
            <tr>
                <td>${escapeHtml(item.date || '—')}</td>
                <td>${formatUploadNumber(item.actual_before)}</td>
                <td>${formatUploadNumber(item.actual_uploaded)}</td>
                <td><strong>${formatUploadNumber(item.actual_after)}</strong></td>
                <td>${item.resolution === 'uploaded_value_applied' ? '<span style="color:var(--warning-text);">Đã áp dụng upload</span>' : '<span style="color:var(--success-text-2);">Giữ dữ liệu cũ</span>'}</td>
            </tr>`).join('');
        const addedRows = (comparison.added_records || []).map(item => `
            <tr><td>${escapeHtml(item.date || '—')}</td><td>—</td><td>${formatUploadNumber(item.actual_after)}</td><td><strong>${formatUploadNumber(item.actual_after)}</strong></td><td><span style="color:var(--success-text-2);">Ngày mới</span></td></tr>`).join('');
        const allChangeRows = addedRows + conflictRows;
        const unchangedDates = Array.isArray(comparison.unchanged_dates) ? comparison.unchanged_dates : [];
        const policyLabel = comparison.conflict_policy === 'use_uploaded' ? 'Sử dụng giá trị upload' : 'Giữ dữ liệu hiện tại';
        const modelHtml = model
            ? `<div><span>Challenger</span><strong>${escapeHtml(model.filename || '—')}</strong></div><div><span>MAE / WAPE</span><strong>${formatUploadNumber(model.mae)} / ${formatUploadNumber(model.wape_pct)}%</strong></div><div><span>Khoảng huấn luyện</span><strong>${escapeHtml(model.training_start_date || '—')} → ${escapeHtml(model.training_end_date || '—')}</strong></div>`
            : '<div><span>Challenger</span><strong>Không tạo — không có thay đổi</strong></div>';

        body.innerHTML = `
            <div class="import-log-detail-grid">
                <div><span>Trạng thái</span><strong>${log.status === 'applied' ? 'Đã áp dụng' : 'Không có thay đổi'}</strong></div>
                <div><span>Người thực hiện</span><strong>${escapeHtml(operator.display_name || operator.self_declared_name || '—')}</strong></div>
                <div><span>Khoảng ngày</span><strong>${escapeHtml(log.date_range?.start || '—')} → ${escapeHtml(log.date_range?.end || '—')}</strong></div>
                <div><span>Dòng upload / tổng Actual</span><strong>${formatUploadNumber(upload.rows_uploaded)} / ${formatUploadNumber(upload.actual_sum)}</strong></div>
                <div><span>Ngày mới / Actual giống</span><strong>${formatUploadNumber(comparison.new_days_count)} / ${formatUploadNumber(comparison.unchanged_days_count)}</strong></div>
                <div><span>Xung đột: áp dụng / giữ cũ</span><strong>${formatUploadNumber(comparison.conflicts_applied_count)} / ${formatUploadNumber(comparison.conflicts_kept_count)}</strong></div>
                <div><span>Chính sách xung đột</span><strong>${escapeHtml(policyLabel)}</strong></div>
                <div><span>Actual = 0 / không nguyên</span><strong>${formatUploadNumber(upload.zero_actual_days)} / ${formatUploadNumber(upload.non_integer_actual_days)}</strong></div>
                <div><span>Số dòng lịch sử trước / sau</span><strong>${formatUploadNumber(history.rows_before)} / ${formatUploadNumber(history.rows_after)}</strong></div>
                ${modelHtml}
            </div>
            <p style="font-size:10px;color:var(--text-muted);line-height:1.5;margin:12px 0 0;">${escapeHtml(operator.note || 'Tên người thực hiện chưa được xác thực bởi hệ thống đăng nhập.')}</p>
            ${allChangeRows ? `
                <h4 style="font-size:12px;color:var(--text-body);margin:17px 0 7px;">Chi tiết ngày được thêm hoặc xử lý xung đột</h4>
                <div class="import-log-detail-table-wrap"><table class="import-log-detail-table"><thead><tr><th>Ngày</th><th>Actual trước</th><th>Actual upload</th><th>Actual sau</th><th>Xử lý</th></tr></thead><tbody>${allChangeRows}</tbody></table></div>` : '<p style="font-size:11px;color:var(--primary-text-2);margin-top:15px;">Không có ngày nào được thêm hoặc thay đổi.</p>'}
            <details style="margin-top:14px;color:var(--text-muted);font-size:10px;">
                <summary style="cursor:pointer;color:var(--primary-text-2);">Thông tin kiểm chứng (SHA-256)</summary>
                <p style="overflow-wrap:anywhere;">File gốc: ${escapeHtml(source.source_file_sha256 || '—')}</p>
                <p style="overflow-wrap:anywhere;">Dữ liệu chuẩn hóa: ${escapeHtml(source.canonical_upload_sha256 || '—')}</p>
                <p style="overflow-wrap:anywhere;">History trước: ${escapeHtml(history.sha256_before || '—')}</p>
                <p style="overflow-wrap:anywhere;">History sau: ${escapeHtml(history.sha256_after || '—')}</p>
            </details>
            ${unchangedDates.length ? `<details style="margin-top:10px;color:var(--text-muted);font-size:10px;"><summary style="cursor:pointer;color:var(--primary-text-2);">Xem ${unchangedDates.length} ngày Actual giống nhau đã bỏ qua</summary><p style="line-height:1.7;overflow-wrap:anywhere;">${unchangedDates.map(escapeHtml).join(' · ')}</p></details>` : ''}
            ${validationWarnings.length ? `<details style="margin-top:10px;color:var(--text-muted);font-size:10px;"><summary style="cursor:pointer;color:var(--warning-text);">Cảnh báo tại thời điểm nhập (${validationWarnings.length})</summary><ul style="padding-left:18px;line-height:1.6;">${validationWarnings.map(item => `<li>${escapeHtml(String(item))}</li>`).join('')}</ul></details>` : ''}
        `;
        if (!dialog.open) dialog.showModal();
        if (window.lucide) lucide.createIcons();
    } catch (err) {
        console.error('Lỗi tải chi tiết Import Log:', err);
        body.innerHTML = `<p style="color:var(--danger);">Không thể tải chi tiết: ${escapeHtml(err.message || String(err))}</p>`;
        if (!dialog.open) dialog.showModal();
    }
}

function closeImportLogDetail() {
    const dialog = document.getElementById('import-log-detail-dialog');
    if (dialog?.open) dialog.close();
}

// Lưu một Forecast Run độc lập theo phương pháp đã chọn (Recursive hoặc Rolling One-Step).
async function saveForecastRun() {
    if (!forecastData || !forecastData.zoom_start || !forecastData.zoom_end) {
        showAppToast('Chưa có khoảng dự báo hợp lệ để lưu Forecast Run.', { type: 'warning' });
        return;
    }

    const button = document.getElementById("save-forecast-run-button");
    if (button) {
        button.disabled = true;
        button.textContent = "Đang lưu...";
    }

    try {
        const response = await fetch("/api/forecast-runs", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                start_date: forecastData.zoom_start,
                end_date: forecastData.zoom_end,
                period_mode: forecastData.period_mode || currentPeriodMode,
                method: (document.getElementById("forecast-run-method") || {}).value || "recursive_fixed_origin"
            })
        });
        const data = await response.json();

        if (!response.ok || !data.success) {
            showAppToast(data.error || `HTTP ${response.status}`, { type: 'error', title: 'Không thể lưu Forecast Run', duration: 9000 });
            return;
        }

        const run = data.run;
        showAppToast(
            `Model ${run.model_version} · cutoff ${run.actual_cutoff_date} · ${run.forecast_start_date} → ${run.forecast_end_date} (${run.forecast_days} ngày) · ${run.forecast_method_label}. ${run.training_provenance_verified ? 'Mốc huấn luyện đã được xác minh.' : 'Lưu ý: chưa xác minh được mốc kết thúc huấn luyện.'}`,
            { type: 'success', title: 'Đã lưu Forecast Run', duration: 10000 }
        );
        await loadForecastRuns();
    } catch (err) {
        console.error("Lỗi lưu Forecast Run:", err);
        showAppToast('Không thể kết nối máy chủ khi lưu Forecast Run.', { type: 'error', duration: 9000 });
    } finally {
        if (button) {
            button.disabled = false;
            button.innerHTML = '<i data-lucide="save" style="width: 11px; height: 11px; display: inline; vertical-align: middle;"></i> Lưu lần dự báo';
            if (window.lucide) lucide.createIcons();
        }
    }
}

// Tải danh sách Forecast Run; metrics được cập nhật động khi historical actual có thêm dữ liệu.
async function loadForecastRuns() {
    const tbody = document.getElementById("forecast-runs-tbody");
    if (!tbody) return;

    try {
        const response = await fetch("/api/forecast-runs");
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);

        tbody.innerHTML = "";
        const runs = data.runs || [];
        if (runs.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" style="text-align:center; color:var(--text-muted); padding:18px;">Chưa có Forecast Run nào được lưu.</td></tr>';
            return;
        }

        runs.forEach(run => {
            const tr = document.createElement("tr");
            const createdAt = run.created_at ? new Date(run.created_at).toLocaleString("vi-VN") : "—";
            const evaluationText = run.evaluated_days > 0
                ? `${run.evaluated_days}/${run.forecast_days} ngày · MAE ${Number(run.evaluation_mae).toLocaleString("vi-VN", { maximumFractionDigits: 1 })} · WAPE ${run.evaluation_wape_pct === null ? "—" : `${Number(run.evaluation_wape_pct).toFixed(2)}%`}`
                : `Chưa có actual (0/${run.forecast_days} ngày)`;
            const provenanceBadge = run.training_provenance_verified
                ? '<span style="color:var(--success-text);">Đã xác minh cutoff train</span>'
                : '<span style="color:var(--warning-text);">Chưa xác minh cutoff train</span>';
            tr.innerHTML = `
                <td style="padding:10px 12px; min-width:135px;">
                    <strong>${escapeHtml(createdAt)}</strong>
                    <span style="display:block; color:var(--text-muted); font-size:10px; margin-top:3px;">${escapeHtml(run.run_id.slice(0, 8))}</span>
                </td>
                <td style="padding:10px 12px; min-width:160px;">
                    <strong>${escapeHtml(run.model_version || "—")}</strong>
                    <span style="display:block; color:var(--text-muted); font-size:10px; margin-top:3px;">${escapeHtml(run.model_filename || "")}</span>
                </td>
                <td style="padding:10px 12px; text-align:center; white-space:nowrap;">${escapeHtml(run.actual_cutoff_date || "—")}</td>
                <td style="padding:10px 12px; text-align:center; white-space:nowrap;">${escapeHtml(run.forecast_start_date || "—")} → ${escapeHtml(run.forecast_end_date || "—")}<span style="display:block;color:var(--text-muted);font-size:10px;">${Number(run.horizon_days || 0)} ngày · ${escapeHtml(run.period_mode_label || "Kỳ cũ") } · ${escapeHtml(run.forecast_method_label || run.forecast_method || "—")}</span></td>
                <td style="padding:10px 12px; min-width:230px;">${escapeHtml(evaluationText)}<span style="display:block;font-size:10px;margin-top:3px;">${provenanceBadge}</span></td>
                <td style="padding:10px 12px; text-align:right; white-space:nowrap;">${hasPermission("report.export") ? `<button class="segment-btn active" style="font-size:10px;padding:5px 10px;" onclick="downloadForecastRunCSV('${escapeHtml(run.run_id)}')"><i data-lucide="download" style="width:11px;height:11px;display:inline;vertical-align:middle;"></i> CSV</button>` : `<span style=\"color:var(--text-muted);font-size:10px;font-style:\"italic\"\">—</span>`}</td>
            `;
            tbody.appendChild(tr);
        });

        if (window.lucide) lucide.createIcons();
    } catch (err) {
        console.error("Lỗi tải Forecast Runs:", err);
        tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;color:var(--danger);padding:18px;">Không tải được lịch sử Forecast Runs: ${escapeHtml(err.message || String(err))}</td></tr>`;
    }
}

// Xuất một Forecast Run đã lưu; actual được ghép từ historical_data.csv mới nhất.
async function downloadForecastRunCSV(runId) {
    try {
        const response = await fetch(`/api/forecast-runs/${encodeURIComponent(runId)}/export.csv`);
        if (!response.ok) {
            const errorData = await response.json().catch(() => ({}));
            throw new Error(errorData.error || `HTTP ${response.status}`);
        }
        const blob = await response.blob();
        const objectUrl = window.URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = objectUrl;
        link.download = `Forecast_Run_${runId.slice(0, 8)}.csv`;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        window.URL.revokeObjectURL(objectUrl);
        showAppToast(`Đã tạo file Forecast_Run_${runId.slice(0, 8)}.csv.`, { type: 'success', title: 'Đã xuất Forecast Run' });
    } catch (err) {
        console.error("Lỗi xuất Forecast Run:", err);
        showAppToast(err.message || String(err), { type: 'error', title: 'Không thể xuất Forecast Run', duration: 9000 });
    }
}

// Tự động trích xuất dữ liệu dự báo trên biểu đồ và xuất thành file CSV
function downloadForecastCSV() {
    if (!forecastData || !forecastData.chart_data || !forecastData.zoom_start || !forecastData.zoom_end) {
        showAppToast('Không có dữ liệu dự báo hiện tại trong khoảng đang chọn để xuất báo cáo.', { type: 'warning' });
        return;
    }
    
    const startTime = new Date(forecastData.zoom_start).getTime();
    const endTime = new Date(forecastData.zoom_end).getTime();
    
    let csvContent = "data:text/csv;charset=utf-8,";
    csvContent += "Ngay,Luot thuc te (Actual),Luot du bao (Forecast),Bien duoi (Lower Bound),Bien tren (Upper Bound)\r\n";
    
    forecastData.chart_data.forEach(item => {
        const itemTime = new Date(item.date).getTime();
        
        if (itemTime >= startTime && itemTime <= endTime) {
            const actual = item.actual !== null ? item.actual : "";
            const forecast = item.forecast !== null ? item.forecast : "";
            const lower = item.lower_bound !== null ? item.lower_bound : "";
            const upper = item.upper_bound !== null ? item.upper_bound : "";
            
            csvContent += `${item.date},${actual},${forecast},${lower},${upper}\r\n`;
        }
    });
    
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement("a");
    link.setAttribute("href", encodedUri);
    
    // --- NÂNG CẤP: TỰ ĐỘNG CHUYỂN ĐỔI TÊN FILE CHUẨN ĐỊNH DẠNG "thang_x_yyyy" ---
    const activeMonth = document.getElementById('filter-month').value; // Ví dụ: "2026-01-01"
    let filenameSuffix = "bao_cao";
    
    if (activeMonth && activeMonth !== 'auto') {
        const parts = activeMonth.split('-'); // Tách chuỗi ["2026", "01", "01"]
        if (parts.length === 3) {
            const year = parts[0];             // Lấy năm "2026"
            const month = parseInt(parts[1], 10); // Chuyển "01" thành số nguyên 1
            filenameSuffix = `thang_${month}_${year}`; // Kết quả dạng "thang_1_2026"
        }
    }
    
    // Thiết lập tên file động sạch sẽ cho báo cáo CSV tải về
    link.setAttribute("download", `Bao_cao_du_bao_kham_benh_${filenameSuffix}.csv`);
    document.body.appendChild(link);
    
    link.click();
    document.body.removeChild(link);
    showAppToast(`Đã tạo file Bao_cao_du_bao_kham_benh_${filenameSuffix}.csv.`, { type: 'success', title: 'Đã xuất báo cáo CSV' });
}

// Hàm vẽ động dropdown Bộ lọc tháng và các Tab chuyển lịch sảnh dưới theo Năm hoạt động
function renderDynamicFilters(availableMonths, selectedMonthValue) {
    const selectEl = document.getElementById('filter-month');
    const tabsContainer = document.getElementById('calendar-tabs-container');
    
    // 1. Vẽ Dropdown options — vẽ lại khi danh sách tháng đổi (so chữ ký,
    //    cùng cơ chế với heatmap tabs) để sau retrain kéo dài data, dropdown
    //    cũng tự cuộn theo năm mới mà không cần F5. Giữ lựa chọn hiện tại
    //    nếu vẫn còn hợp lệ trong danh sách mới.
    const selectSignature = availableMonths.map(m => m.value).join(',');
    if (selectEl.dataset.signature !== selectSignature) {
        selectEl.dataset.signature = selectSignature;
        const previousValue = selectEl.value;
        selectEl.replaceChildren(
            new Option("Tự động nhận diện (Tháng dự báo mới nhất)", "auto")
        );
        availableMonths.forEach(m => {
            const opt = document.createElement('option');
            opt.value = m.value; // Ví dụ: "2026-01-01"
            opt.textContent = m.label; // Ví dụ: "Tháng 1 / 2026"
            selectEl.appendChild(opt);
        });
        const stillValid = Array.from(selectEl.options)
            .some(opt => opt.value === previousValue);
        if (stillValid) selectEl.value = previousValue;
    }
    
    // 2. Vẽ Heatmap tabs NHÓM THEO NĂM — mỗi năm một hàng
    //    (2026 | T1..T12, 2027 | T1..T12) để 24 tháng không dàn thành một
    //    hàng dài làm vỡ layout. Vẽ lại khi danh sách tháng thực sự đổi
    //    (retrain kéo dài data sang năm mới) — so bằng chữ ký danh sách.
    const tabsSignature = availableMonths.map(m => m.value).join(',');
    if (tabsContainer.dataset.signature !== tabsSignature) {
        tabsContainer.dataset.signature = tabsSignature;
        tabsContainer.replaceChildren();

        const monthsByYear = new Map();
        availableMonths.forEach(m => {
            const year = String(m.value).slice(0, 4);
            if (!monthsByYear.has(year)) monthsByYear.set(year, []);
            monthsByYear.get(year).push(m);
        });

        monthsByYear.forEach((monthsOfYear, year) => {
            const row = document.createElement('div');
            row.className = 'calendar-tab-row';

            const yearChip = document.createElement('span');
            yearChip.className = 'calendar-tab-year';
            yearChip.textContent = year;
            row.appendChild(yearChip);

            monthsOfYear.forEach(m => {
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'calendar-tab';
                btn.id = `tab-${m.value}`;
                btn.textContent = m.short_label; // Ví dụ: "T1"
                btn.onclick = () => switchHeatmapMonth(m.value);
                row.appendChild(btn);
            });

            tabsContainer.appendChild(row);
        });
    }
    
    // Cập nhật trạng thái được chọn hoạt động cho đồng bộ sảnh hiển thị
    if (selectedMonthValue) {
        selectEl.value = selectedMonthValue;
        updateHeatmapTabState(selectedMonthValue);
    }
}

// Hàm tính oán và vẽ thước đo áp lưc
let stressGaugeChart = null;
let lastStressGaugeState = null;

// Hàm nội suy phân mảnh tính toán Chỉ số áp lực phần trăm
function calculateStressIndex(v, thresholds) {
    // Cải tiến kiểm tra an toàn: nếu thresholds tồn tại và có thuộc tính tương ứng thì dùng, ngược lại dùng fallback mặc định
    const t_low = (thresholds && thresholds.low !== undefined) ? thresholds.low : 2000;
    const t_warn = (thresholds && thresholds.warning !== undefined) ? thresholds.warning : 5000;
    const t_emerg = (thresholds && thresholds.emergency !== undefined) ? thresholds.emergency : 5500;
    const palette = currentChartTheme();
    
    let pct = 0;
    let statusText = "";
    let color = palette.gaugeLow; // Màu xanh lục
    
    if (v <= t_low) {
        pct = Math.round((v / t_low) * 30);
        statusText = "🟢 Tải thấp - Sảnh thông thoáng";
        color = palette.gaugeLow;
    } else if (v <= t_warn) {
        pct = Math.round(30 + ((v - t_low) / (t_warn - t_low)) * 45);
        statusText = "🟡 Bình thường - Vận hành tiêu chuẩn";
        color = palette.gaugeNormal; // Màu vàng
    } else if (v <= t_emerg) {
        pct = Math.round(75 + ((v - t_warn) / (t_emerg - t_warn)) * 20);
        statusText = "🟠 Tải cao - Sảnh bận rộn";
        color = palette.gaugeHigh; // Màu cam sảnh bận
    } else {
        pct = Math.round(Math.min(100, 95 + ((v - t_emerg) / (t_emerg * 0.2)) * 5));
        statusText = "🚨 Báo động - Sảnh quá tải cực đoan!";
        color = palette.gaugeEmergency; // Màu đỏ quá tải
    }
    
    return { pct, statusText, color };
}

// Hàm vẽ/Cập nhật Thước đo Áp lực sảnh khám
function renderStressGauge(value, dateLabel, thresholds) {
    lastStressGaugeState = { value, dateLabel, thresholds };
    const palette = currentChartTheme();
    const { pct, statusText, color } = calculateStressIndex(value, thresholds);
    
    // Cập nhật các thẻ nhãn chữ bên dưới thước đo
    document.getElementById('gauge-date-label').textContent = `Đang xem ngày: ${dateLabel}`;
    const statusEl = document.getElementById('gauge-status-label');
    statusEl.textContent = statusText;
    statusEl.style.color = color;
    document.getElementById('gauge-value-label').innerHTML = `Dự kiến: <strong style="color: var(--text-strong);">${Math.round(value).toLocaleString('vi-VN')}</strong> ca`;

    const options = {
        series: [pct],
        chart: {
            type: 'radialBar',
            height: 150,
            sparkline: { enabled: true }
        },
        plotOptions: {
            radialBar: {
                startAngle: -90,
                endAngle: 90,
                track: {
                    background: palette.gaugeTrack,
                    strokeWidth: '85%',
                    margin: 0
                },
                dataLabels: {
                    name: { show: false },
                    value: {
                        offsetY: -5,
                        fontSize: '18px',
                        fontWeight: '700',
                        fontFamily: 'Outfit, sans-serif',
                        color: palette.gaugeValue,
                        formatter: function (val) {
                            return val + "%";
                        }
                    }
                }
            }
        },
        grid: {
            padding: {
                top: -10,
                bottom: -10
            }
        },
        fill: {
            colors: [color] //Đồng bộ màu động theo mức độ quá tải
        },
        labels: ['Áp lực sảnh']
    };

    if (stressGaugeChart) {
        stressGaugeChart.updateOptions(options);
    } else {
        stressGaugeChart = new ApexCharts(document.querySelector("#stress-gauge-chart"), options);
        stressGaugeChart.render();
    }
}

// Hàm cập nhật chú thích Heatmap Legend theo ngưỡng bách phân vị động từ Backend
function updateHeatmapLegend(thresholds) {
    if (!thresholds) return;

    // Lấy ngưỡng Low (mặc định 2.000) và ngưỡng Warning (bách phân vị 75% di động)
    const lowVal = Math.round(thresholds.low).toLocaleString('vi-VN');
    const warningVal = Math.round(thresholds.warning).toLocaleString('vi-VN');

    // Chèn giá trị động vào các phần tử giao diện tương ứng
    const lowEl = document.getElementById('legend-low-val');
    const lowRangeEl = document.getElementById('legend-low-range-val');
    const highRangeEl = document.getElementById('legend-high-range-val');
    const warningEl = document.getElementById('legend-warning-val');

    if (lowEl) lowEl.textContent = lowVal;
    if (lowRangeEl) lowRangeEl.textContent = lowVal;
    if (highRangeEl) highRangeEl.textContent = warningVal;
    if (warningEl) warningEl.textContent = warningVal;
}


// ==========================================================
// ANALYTICS MODULE
// ==========================================================

const analyticsCharts = {};

let analyticsInitialized = false;
let analyticsRequestSequence = 0;
let lastAnalyticsData = null;

const ANALYTICS_UNKNOWN_GROUPS = [
    "Chưa phân loại",
    "Cần xác minh"
];

function analyticsChartColors() {
    return currentChartTheme().analyticsColors;
}

function analyticsFormatNumber(value) {
    const number = Number(value);

    return Number.isFinite(number)
        ? Math.round(number).toLocaleString("vi-VN")
        : "0";
}

function analyticsFormatDate(dateString) {
    if (!dateString) return "—";

    const parts = String(dateString).split("-");

    if (parts.length !== 3) return dateString;

    return `${parts[2]}/${parts[1]}/${parts[0]}`;
}

function analyticsSetStatus(message, type = "") {
    const element = document.getElementById("analytics-status");

    if (!element) return;

    element.textContent = message;
    element.className = "analytics-status";

    if (type === "error") {
        element.classList.add("is-error");
    } else if (type === "success") {
        element.classList.add("is-success");
    }
}


// ----------------------------------------------------------
// 1. Tạo danh sách tùy chọn bộ lọc
// ----------------------------------------------------------

function analyticsPopulateSelect(
    selectId,
    values,
    defaultLabel
) {
    const select = document.getElementById(selectId);

    if (!select) return;

    const previousValue = select.value;

    select.replaceChildren(
        new Option(defaultLabel, "all")
    );

    [...new Set(values || [])]
        .filter(value => value !== null && value !== undefined)
        .map(value => String(value).trim())
        .filter(Boolean)
        .sort((a, b) => a.localeCompare(b, "vi"))
        .forEach(value => {
            select.add(new Option(value, value));
        });

    const hasPreviousOption = Array.from(select.options)
        .some(option => option.value === previousValue);

    select.value = hasPreviousOption
        ? previousValue
        : "all";
}


// ----------------------------------------------------------
// 2. Quản lý vòng đời biểu đồ
// ----------------------------------------------------------

function analyticsRenderChart(
    key,
    elementId,
    options,
    emptyMessage = "Không có dữ liệu phù hợp với bộ lọc."
) {
    const container = document.getElementById(elementId);

    if (!container) return;

    // Hủy biểu đồ cũ trước khi tạo biểu đồ mới
    if (analyticsCharts[key]) {
        analyticsCharts[key].destroy();
        delete analyticsCharts[key];
    }

    container.replaceChildren();

    const isPieOrDonut =
    options?.chart?.type === "pie" ||
    options?.chart?.type === "donut";

    const noData =
        !options ||
        !Array.isArray(options.series) ||
        options.series.length === 0 ||
        (
            isPieOrDonut
                ? !options.series.some(value =>
                    Number.isFinite(Number(value)) &&
                    Number(value) > 0
                )
                : options.series.every(series => {
                    return !Array.isArray(series.data) ||
                        !series.data.some(value => {
                            const numericValue =
                                typeof value === "object" && value !== null
                                    ? Number(value.y)
                                    : Number(value);

                            return Number.isFinite(numericValue) &&
                                numericValue !== 0;
                        });
                })
        );
    if (noData) {
        const emptyElement = document.createElement("div");

        emptyElement.className = "analytics-chart-empty";
        emptyElement.textContent = emptyMessage;

        container.appendChild(emptyElement);
        return;
    }

    if (typeof ApexCharts === "undefined") {
        container.textContent =
            "Không tải được ApexCharts. Hãy kiểm tra kết nối thư viện.";
        return;
    }

    analyticsCharts[key] = new ApexCharts(
        container,
        options
    );

    analyticsCharts[key].render();
}


function analyticsBaseChartOptions(height = 320) {
    const palette = currentChartTheme();
    return {
        chart: {
            height,
            background: "transparent",
            foreColor: palette.foreColor,
            toolbar: {
                show: true
            },
            animations: {
                enabled: true,
                speed: 350
            }
        },
        theme: {
            mode: palette.chartMode
        },
        tooltip: {
            theme: palette.tooltipTheme
        },
        grid: {
            borderColor: palette.gridBorderStrong
        },
        noData: {
            text: "Không có dữ liệu"
        }
    };
}


// ----------------------------------------------------------
// 3. Biểu đồ xếp hạng nhóm chuyên khoa
// ----------------------------------------------------------

function renderAnalyticsSpecialtyChart(summary) {
    const rows = (summary || [])
        .filter(row => {
            return !ANALYTICS_UNKNOWN_GROUPS.includes(
                row.NhomAnalytics
            );
        })
        .sort((a, b) => Number(b.tong_luot) - Number(a.tong_luot))
        .slice(0, 12);

    if (rows.length === 0) {
        analyticsRenderChart(
            "specialty",
            "analytics-specialty-chart",
            null
        );
        return;
    }

    const analyticsPalette = currentChartTheme();
    const options = {
        ...analyticsBaseChartOptions(
            Math.max(320, rows.length * 34)
        ),
        chart: {
            ...analyticsBaseChartOptions().chart,
            type: "bar",
            height: Math.max(320, rows.length * 34)
        },
        series: [{
            name: "Lượt khám",
            data: rows.map(row => Number(row.tong_luot) || 0)
        }],
        colors: [analyticsPalette.analyticsColors[0]],
        plotOptions: {
            bar: {
                horizontal: true,
                borderRadius: 4,
                barHeight: "65%"
            }
        },
        dataLabels: {
            enabled: false
        },
        xaxis: {
            categories: rows.map(row => row.NhomAnalytics),
            labels: {
                formatter: value =>
                    Number(value).toLocaleString("vi-VN")
            }
        },
        yaxis: {
            labels: {
                maxWidth: 170
            }
        },
        legend: {
            show: false
        },
        tooltip: {
            theme: analyticsPalette.tooltipTheme,
            y: {
                formatter: value =>
                    `${analyticsFormatNumber(value)} lượt`
            }
        }
    };

    analyticsRenderChart(
        "specialty",
        "analytics-specialty-chart",
        options
    );
}


// ----------------------------------------------------------
// 4. Biểu đồ xu hướng theo tháng
// ----------------------------------------------------------

function renderAnalyticsMonthlyChart(summary, monthlyData) {
    const topGroups = (summary || [])
        .filter(row => {
            return !ANALYTICS_UNKNOWN_GROUPS.includes(
                row.NhomAnalytics
            );
        })
        .sort((a, b) => Number(b.tong_luot) - Number(a.tong_luot))
        .slice(0, 6)
        .map(row => row.NhomAnalytics);

    const months = [...new Set(
        (monthlyData || []).map(row => row.Thang)
    )].sort();

    if (topGroups.length === 0 || months.length === 0) {
        analyticsRenderChart(
            "monthly",
            "analytics-monthly-chart",
            null
        );
        return;
    }

    const lookup = new Map();

    (monthlyData || []).forEach(row => {
        lookup.set(
            `${row.Thang}|||${row.NhomAnalytics}`,
            Number(row.tong_luot) || 0
        );
    });

    const analyticsPalette = currentChartTheme();
    const series = topGroups.map((group, index) => ({
        name: group,
        data: months.map(month => {
            const key = `${month}|||${group}`;

            // null biểu thị không có bản ghi cho tổ hợp tháng/nhóm đó
            return lookup.has(key)
                ? lookup.get(key)
                : null;
        }),
        color: analyticsPalette.analyticsColors[
            index % analyticsPalette.analyticsColors.length
        ]
    }));

    const options = {
        ...analyticsBaseChartOptions(340),
        chart: {
            ...analyticsBaseChartOptions().chart,
            type: "line",
            height: 340
        },
        series,
        stroke: {
            curve: "smooth",
            width: 2
        },
        markers: {
            size: 2,
            hover: {
                size: 5
            }
        },
        xaxis: {
            categories: months,
            labels: {
                rotate: -45,
                rotateAlways: false,
                hideOverlappingLabels: true
            },
            tickAmount: Math.min(12, months.length)
        },
        yaxis: {
            labels: {
                formatter: value =>
                    Number(value).toLocaleString("vi-VN")
            }
        },
        legend: {
            position: "bottom",
            horizontalAlign: "left",
            fontSize: "11px"
        },
        tooltip: {
            theme: analyticsPalette.tooltipTheme,
            shared: true,
            y: {
                formatter: value =>
                    value == null
                        ? "Không có bản ghi"
                        : `${analyticsFormatNumber(value)} lượt`
            }
        }
    };

    analyticsRenderChart(
        "monthly",
        "analytics-monthly-chart",
        options
    );
}


// ----------------------------------------------------------
// 5. Biểu đồ so sánh ca khám
// ----------------------------------------------------------

function renderAnalyticsShiftChart(summary, shiftData) {
    const topGroups = (summary || [])
        .filter(row => {
            return !ANALYTICS_UNKNOWN_GROUPS.includes(
                row.NhomAnalytics
            );
        })
        .sort((a, b) => Number(b.tong_luot) - Number(a.tong_luot))
        .slice(0, 8)
        .map(row => row.NhomAnalytics);

    const shifts = [...new Set(
        (shiftData || [])
            .map(row => row.CaKham)
            .filter(Boolean)
    )].sort((a, b) => {
        const order = { "Sáng": 0, "Chiều": 1 };

        return (order[a] ?? 99) - (order[b] ?? 99);
    });

    if (topGroups.length === 0 || shifts.length === 0) {
        analyticsRenderChart(
            "shift",
            "analytics-shift-chart",
            null
        );
        return;
    }

    const lookup = new Map();

    (shiftData || []).forEach(row => {
        lookup.set(
            `${row.NhomAnalytics}|||${row.CaKham}`,
            Number(row.tong_luot) || 0
        );
    });

    const analyticsPalette = currentChartTheme();
    const series = shifts.map((shift, index) => ({
        name: shift,
        data: topGroups.map(group => {
            return lookup.get(`${group}|||${shift}`) || 0;
        }),
        color: index === 0
            ? analyticsPalette.analyticsShiftColors[0]
            : analyticsPalette.analyticsShiftColors[1]
    }));

    const options = {
        ...analyticsBaseChartOptions(
            Math.max(340, topGroups.length * 42)
        ),
        chart: {
            ...analyticsBaseChartOptions().chart,
            type: "bar",
            height: Math.max(340, topGroups.length * 42)
        },
        series,
        plotOptions: {
            bar: {
                horizontal: true,
                borderRadius: 3,
                barHeight: "65%"
            }
        },
        dataLabels: {
            enabled: false
        },
        xaxis: {
            categories: topGroups,
            labels: {
                formatter: value =>
                    Number(value).toLocaleString("vi-VN")
            }
        },
        yaxis: {
            labels: {
                maxWidth: 160
            }
        },
        legend: {
            position: "bottom"
        },
        tooltip: {
            theme: analyticsPalette.tooltipTheme,
            y: {
                formatter: value =>
                    `${analyticsFormatNumber(value)} lượt`
            }
        }
    };

    analyticsRenderChart(
        "shift",
        "analytics-shift-chart",
        options
    );
}


// ----------------------------------------------------------
// 6. Biểu đồ cơ cấu loại khám
// ----------------------------------------------------------

function renderAnalyticsTypeChart(typeData) {
    const totals = new Map();

    (typeData || []).forEach(row => {
        const typeName = row.LoaiKham || "Chưa ghi nhận";

        totals.set(
            typeName,
            (totals.get(typeName) || 0)
                + (Number(row.tong_luot) || 0)
        );
    });

    const entries = [...totals.entries()]
        .filter(([, value]) => value > 0)
        .sort((a, b) => b[1] - a[1]);

    if (entries.length === 0) {
        analyticsRenderChart(
            "type",
            "analytics-type-chart",
            null
        );
        return;
    }

    const analyticsPalette = currentChartTheme();
    const options = {
        ...analyticsBaseChartOptions(340),
        chart: {
            ...analyticsBaseChartOptions().chart,
            type: "donut",
            height: 340
        },
        series: entries.map(([, value]) => value),
        labels: entries.map(([name]) => name),
        colors: analyticsPalette.analyticsTypeColors,
        dataLabels: {
            enabled: true,
            formatter: function (percent) {
                return `${percent.toFixed(1)}%`;
            }
        },
        legend: {
            position: "bottom",
            fontSize: "12px"
        },
        plotOptions: {
            pie: {
                donut: {
                    size: "58%"
                }
            }
        },
        tooltip: {
            theme: analyticsPalette.tooltipTheme,
            y: {
                formatter: value =>
                    `${analyticsFormatNumber(value)} lượt`
            }
        }
    };

    analyticsRenderChart(
        "type",
        "analytics-type-chart",
        options
    );
}


// ----------------------------------------------------------
// 7. Bảng chi tiết phòng khám
// ----------------------------------------------------------

function renderAnalyticsRoomTable(roomData) {
    const tbody = document.getElementById(
        "analytics-room-table-body"
    );

    if (!tbody) return;

    tbody.replaceChildren();

    const rows = (roomData || [])
        .slice()
        .sort((a, b) => Number(b.tong_luot) - Number(a.tong_luot))
        .slice(0, 50);

    if (rows.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");

        td.colSpan = 4;
        td.textContent = "Không có phòng phù hợp với bộ lọc.";

        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
    }

    rows.forEach(row => {
        const tr = document.createElement("tr");

        [
            row.NhomAnalytics || "Chưa phân loại",
            row.TenPhongKham || "Chưa ghi nhận",
            analyticsFormatNumber(row.tong_luot),
            analyticsFormatNumber(row.so_ngay)
        ].forEach(value => {
            const td = document.createElement("td");
            td.textContent = String(value);
            tr.appendChild(td);
        });

        tbody.appendChild(tr);
    });
}


// ----------------------------------------------------------
// 8. Cập nhật KPI Analytics
// ----------------------------------------------------------

function updateAnalyticsKPIs(data) {
    const meta = data.meta || {};
    const specialtyRows = data.specialty_summary || [];
    const roomRows = data.room_summary || [];

    const totalVisits = Number(meta.total_visits) || 0;

    const roomCount = new Set(
        roomRows.map(row => row.TenPhongKham)
            .filter(Boolean)
    ).size;

    const groupCount = new Set(
        specialtyRows.map(row => row.NhomAnalytics)
            .filter(Boolean)
    ).size;

    // Nhóm đông nhất: nhóm chuyên khoa có tổng lượt khám cao nhất trong phạm vi
    // lọc hiện tại (loại trừ các nhóm chất lượng dữ liệu "Chưa phân loại"/"Cần
    // xác minh" — không phải khoa thực). Tỷ trọng tính trên tổng mọi lượt khám.
    const classifiedGroupRows = specialtyRows.filter(
        row => !ANALYTICS_UNKNOWN_GROUPS.includes(row.NhomAnalytics)
    );

    const topGroupRow = classifiedGroupRows.reduce((best, row) => {
        return !best || (Number(row.tong_luot) || 0) > (Number(best.tong_luot) || 0)
            ? row
            : best;
    }, null);

    const topGroupShare = topGroupRow && totalVisits > 0
        ? (Number(topGroupRow.tong_luot) || 0) / totalVisits * 100
        : null;

    document.getElementById(
        "analytics-total-visits"
    ).textContent = analyticsFormatNumber(totalVisits);

    document.getElementById(
        "analytics-room-count"
    ).textContent = analyticsFormatNumber(roomCount);

    document.getElementById(
        "analytics-specialty-count"
    ).textContent = analyticsFormatNumber(groupCount);

    document.getElementById(
        "analytics-top-group-name"
    ).textContent = topGroupRow
        ? (topGroupRow.NhomAnalytics || "—")
        : "—";

    document.getElementById(
        "analytics-top-group-share"
    ).textContent = topGroupShare !== null
        ? `${topGroupShare.toFixed(1)}%`
        : "—";
}


// ----------------------------------------------------------
// 9. Tải dữ liệu từ Flask API
// ----------------------------------------------------------

async function loadAnalyticsDashboard() {
    const requestId = ++analyticsRequestSequence;

    analyticsSetStatus("Đang tải dữ liệu Analytics...");

    try {
        const params = new URLSearchParams();

        const start = document.getElementById(
            "analytics-start-date"
        ).value;

        const end = document.getElementById(
            "analytics-end-date"
        ).value;

        const specialty = document.getElementById(
            "analytics-specialty-filter"
        ).value;

        const shift = document.getElementById(
            "analytics-shift-filter"
        ).value;

        const visitType = document.getElementById(
            "analytics-type-filter"
        ).value;

        if (start) params.set("start", start);
        if (end) params.set("end", end);

        if (specialty && specialty !== "all") {
            params.set("specialty", specialty);
        }

        if (shift && shift !== "all") {
            params.set("shift", shift);
        }

        if (visitType && visitType !== "all") {
            params.set("visit_type", visitType);
        }

        const query = params.toString();

        const response = await fetch(
            `/api/analytics/data${query ? `?${query}` : ""}`
        );

        const data = await response.json();

        // Bỏ qua kết quả cũ nếu người dùng thay bộ lọc liên tục
        if (requestId !== analyticsRequestSequence) return;

        if (!response.ok || !data.success) {
            throw new Error(
                data.error || `HTTP ${response.status}`
            );
        }

        // Cập nhật danh sách lọc, giữ lựa chọn người dùng nếu còn hợp lệ.
        // Dropdown Chuyên khoa/nhóm: loại các nhóm chất lượng dữ liệu
        // ("Chưa phân loại", "Cần xác minh") — không phải khoa thực để chọn lọc;
        // nếu người dùng đang chọn nhóm bị loại, select tự reset về "Tất cả nhóm".
        analyticsPopulateSelect(
            "analytics-specialty-filter",
            (data.options.specialties || []).filter(
                name => !ANALYTICS_UNKNOWN_GROUPS.includes(name)
            ),
            "Tất cả nhóm"
        );

        analyticsPopulateSelect(
            "analytics-shift-filter",
            data.options.shifts,
            "Tất cả ca"
        );

        analyticsPopulateSelect(
            "analytics-type-filter",
            data.options.visit_types,
            "Tất cả loại khám"
        );

        // Lần đầu mở Dashboard: chọn toàn bộ khoảng lịch sử có sẵn
        const startInput = document.getElementById(
            "analytics-start-date"
        );

        const endInput = document.getElementById(
            "analytics-end-date"
        );

        if (!startInput.value && data.options.date_min) {
            startInput.value = data.options.date_min;
        }

        if (!endInput.value && data.options.date_max) {
            endInput.value = data.options.date_max;
        }

        // Cập nhật KPI và các biểu đồ
        updateAnalyticsKPIs(data);

        renderAnalyticsSpecialtyChart(
            data.specialty_summary
        );

        renderAnalyticsMonthlyChart(
            data.specialty_summary,
            data.monthly_trend
        );

        renderAnalyticsShiftChart(
            data.specialty_summary,
            data.shift_summary
        );

        renderAnalyticsTypeChart(
            data.type_summary
        );

        renderAnalyticsRoomTable(
            data.room_summary
        );

        lastAnalyticsData = data;

        const meta = data.meta || {};

        analyticsSetStatus(
            `Đang hiển thị ${analyticsFormatNumber(meta.rows)} dòng dữ liệu, ` +
            `${analyticsFormatNumber(meta.total_visits)} lượt khám ` +
            `(${analyticsFormatDate(meta.date_min)} – ` +
            `${analyticsFormatDate(meta.date_max)}). ` +
            `Biểu đồ chuyên khoa chỉ xếp hạng các nhóm đã được gán nhãn dự kiến; ` +
            `nhóm chưa phân loại hoặc cần xác minh được theo dõi riêng.`,
            "success"
        );

        if (window.lucide) {
            lucide.createIcons();
        }

    } catch (error) {
        if (requestId !== analyticsRequestSequence) return;

        console.error("Lỗi tải Analytics:", error);

        analyticsSetStatus(
            `Không tải được Analytics: ${error.message}`,
            "error"
        );
    }
}


// ----------------------------------------------------------
// 9b. Xuất tổng hợp Analytics ra Excel (theo bộ lọc hiện tại)
// ----------------------------------------------------------

async function exportAnalyticsXlsx() {
    const button = document.getElementById(
        "analytics-export-xlsx-button"
    );

    if (!button || button.disabled) return;
    button.disabled = true;

    // Dựng cùng tham số lọc với loadAnalyticsDashboard — xuất đúng những gì
    // đang hiển thị trên màn hình
    const params = new URLSearchParams();

    const start = document.getElementById("analytics-start-date").value;
    const end = document.getElementById("analytics-end-date").value;
    const specialty = document.getElementById(
        "analytics-specialty-filter"
    ).value;
    const shift = document.getElementById("analytics-shift-filter").value;
    const visitType = document.getElementById("analytics-type-filter").value;

    if (start) params.set("start", start);
    if (end) params.set("end", end);
    if (specialty && specialty !== "all") params.set("specialty", specialty);
    if (shift && shift !== "all") params.set("shift", shift);
    if (visitType && visitType !== "all") params.set("visit_type", visitType);

    try {
        const response = await fetch(
            `/api/analytics/export.xlsx?${params.toString()}`
        );

        if (!response.ok) {
            const data = await response.json().catch(() => null);
            throw new Error(
                (data && data.error) || `HTTP ${response.status}`
            );
        }

        const blob = await response.blob();
        const disposition = response.headers.get("Content-Disposition") || "";
        const match = disposition.match(
            /filename\*=UTF-8''([^;]+)|filename="?([^";]+)"?/i
        );
        const filename = match
            ? decodeURIComponent(match[1] || match[2])
            : "Bao_cao_Analytics.xlsx";

        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = filename;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        URL.revokeObjectURL(url);

        showAppToast(`Đã xuất ${filename}`, {
            type: "success",
            title: "Đã xuất Excel"
        });
    } catch (err) {
        showAppToast(err.message, {
            type: "error",
            title: "Xuất Excel thất bại"
        });
    } finally {
        button.disabled = false;
    }
}


// ----------------------------------------------------------
// 10. Khởi tạo một lần khi mở Dashboard
// ----------------------------------------------------------

function initializeAnalyticsDashboard() {
    if (analyticsInitialized) return;

    analyticsInitialized = true;

    [
        "analytics-start-date",
        "analytics-end-date",
        "analytics-specialty-filter",
        "analytics-shift-filter",
        "analytics-type-filter"
    ].forEach(id => {
        const element = document.getElementById(id);

        if (element) {
            element.addEventListener(
                "change",
                loadAnalyticsDashboard
            );
        }
    });

    const exportButton = document.getElementById(
        "analytics-export-xlsx-button"
    );

    if (exportButton) {
        exportButton.addEventListener(
            "click",
            exportAnalyticsXlsx
        );
    }

    loadAnalyticsDashboard();
}

// Đổi giao diện Dark/Light: vẽ lại các biểu đồ ApexCharts bằng bảng màu mới
// (không gọi lại API, không đổi dữ liệu/lựa chọn của người dùng).
function refreshChartsForTheme() {
    if (forecastData && Array.isArray(forecastData.chart_data)) {
        renderMainChart(forecastData.chart_data, forecastData.zoom_start, forecastData.zoom_end);
    }
    if (forecastData && Array.isArray(forecastData.feature_importance)) {
        renderFeatureImportance(forecastData.feature_importance);
    }
    if (lastStressGaugeState) {
        renderStressGauge(
            lastStressGaugeState.value,
            lastStressGaugeState.dateLabel,
            lastStressGaugeState.thresholds
        );
    }
    if (lastAnalyticsData) {
        renderAnalyticsSpecialtyChart(lastAnalyticsData.specialty_summary);
        renderAnalyticsMonthlyChart(
            lastAnalyticsData.specialty_summary,
            lastAnalyticsData.monthly_trend
        );
        renderAnalyticsShiftChart(
            lastAnalyticsData.specialty_summary,
            lastAnalyticsData.shift_summary
        );
        renderAnalyticsTypeChart(lastAnalyticsData.type_summary);
    }
}

document.addEventListener("hosp:themechange", refreshChartsForTheme);

// ==========================================================
// T3 — Self-service Account UI (PLAN-UI-ACCOUNT-ONBOARDING v1.0)
// Chỉ dùng API sẵn có: POST /api/auth/change-password,
// GET/DELETE /api/auth/my-sessions, POST /api/auth/logout —
// KHÔNG thêm endpoint, KHÔNG đổi auth/CSRF/session cơ chế.
// Quyền "tự quản tài khoản" là đặc quyền đăng nhập (auth_routes
// chỉ cần require_login); UI không tự quyết — 401/403 do backend.
// ==========================================================

function accountDisplayName() {
    const user = authState.user;
    if (!user) return "";
    return user.display_name || user.username || "";
}

// Chip: tên + avatar chữ cái đầu; menu đóng khi bấm ra ngoài / Esc.
function renderAccountChip() {
    const wrap = document.getElementById("account-wrap");
    const chipName = document.getElementById("account-name");
    const avatar = document.getElementById("account-avatar");
    const menuName = document.getElementById("account-menu-name");
    if (!wrap || !authState.user) return;
    const name = accountDisplayName();
    if (chipName) chipName.textContent = name;
    if (menuName) menuName.textContent = name;
    if (avatar) avatar.textContent = (name.trim()[0] || "?").toUpperCase();
    wrap.hidden = false;
    if (window.lucide) window.lucide.createIcons();
}

function toggleAccountMenu(open) {
    const chip = document.getElementById("account-chip");
    const menu = document.getElementById("account-menu");
    if (!chip || !menu) return;
    const shouldOpen = typeof open === "boolean" ? open : menu.hidden;
    menu.hidden = !shouldOpen;
    chip.setAttribute("aria-expanded", shouldOpen ? "true" : "false");
}

function initAccountUI() {
    const chip = document.getElementById("account-chip");
    const menu = document.getElementById("account-menu");
    const wrap = document.getElementById("account-wrap");
    if (!chip || !menu || !wrap || wrap.dataset.accountInit === "true") return;
    wrap.dataset.accountInit = "true";

    chip.addEventListener("click", () => toggleAccountMenu());
    document.addEventListener("click", (event) => {
        if (!menu.hidden && !wrap.contains(event.target)) toggleAccountMenu(false);
    });
    document.addEventListener("keydown", (event) => {
        if (event.key === "Escape" && !menu.hidden) toggleAccountMenu(false);
    });

    document.getElementById("menu-change-password")?.addEventListener("click", () => {
        toggleAccountMenu(false);
        openAccountChangePasswordDialog();
    });
    document.getElementById("menu-my-sessions")?.addEventListener("click", () => {
        toggleAccountMenu(false);
        openAccountSessionsDialog();
    });
    document.getElementById("menu-logout")?.addEventListener("click", accountLogout);

    // Dialog đổi mật khẩu + dialog phiên
    document.getElementById("account-change-password-form")?.addEventListener("submit", submitAccountChangePassword);
    document.getElementById("acp-cancel")?.addEventListener("click", () => {
        document.getElementById("account-change-password-dialog")?.close();
    });
    document.getElementById("acs-refresh")?.addEventListener("click", loadAccountSessions);
    document.getElementById("acs-close")?.addEventListener("click", () => {
        document.getElementById("account-sessions-dialog")?.close();
    });

    renderAccountChip();
}

// ---------------------------------------------------------
// Đổi mật khẩu (self-service) — cùng cơ chế backend hiện có:
// đúng current_password; thành công → CSRF token mới trả về
// phải cập nhật vào authState (session hiện tại được giữ,
// các phiên KHÁC bị backend thu hồi với reason=password_changed).
// ---------------------------------------------------------
function openAccountChangePasswordDialog() {
    const form = document.getElementById("account-change-password-form");
    const errorBox = document.getElementById("acp-error");
    const dialog = document.getElementById("account-change-password-dialog");
    if (!dialog || !form) return;
    form.reset();
    if (errorBox) errorBox.hidden = true;
    dialog.showModal();
}

function accountPasswordError(message) {
    const errorBox = document.getElementById("acp-error");
    if (!errorBox) { showAppToast(message, { type: "error" }); return; }
    errorBox.textContent = message; // textContent — chống XSS
    errorBox.hidden = false;
}

async function submitAccountChangePassword(event) {
    event.preventDefault();
    const currentPassword = document.getElementById("acp-current").value;
    const newPassword = document.getElementById("acp-new").value;
    const confirmPassword = document.getElementById("acp-confirm").value;
    if (!currentPassword || !newPassword) {
        accountPasswordError("Vui lòng điền đầy đủ mật khẩu hiện tại và mật khẩu mới.");
        return;
    }
    if (newPassword.length < 8) {
        // Client-side gợi ý sớm; chính sách thực thi vẫn ở backend (P2-2/T4).
        accountPasswordError("Mật khẩu mới cần tối thiểu 8 ký tự.");
        return;
    }
    if (newPassword !== confirmPassword) {
        accountPasswordError("Mật khẩu mới và ô nhập lại chưa khớp.");
        return;
    }
    const submit = document.getElementById("acp-submit");
    if (submit) submit.disabled = true;
    try {
        const response = await apiFetch("/api/auth/change-password", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                current_password: currentPassword,
                new_password: newPassword,
            }),
        });
        const body = await response.json().catch(() => ({}));
        if (response.ok) {
            // Bắt buộc: CSRF token gắn với session — backend đã luân chuyển.
            if (body.csrf_token) authState.csrfToken = body.csrf_token;
            document.getElementById("account-change-password-dialog")?.close();
            showAppToast("Đã đổi mật khẩu. Các phiên đăng nhập khác đã bị thu hồi.", { type: "success" });
        } else if (response.status === 401) {
            accountPasswordError(body.error || "Mật khẩu hiện tại không đúng");
        } else {
            accountPasswordError(body.error || "Không đổi được mật khẩu");
        }
    } catch (err) {
        accountPasswordError(err.message || "Lỗi mạng khi đổi mật khẩu");
    } finally {
        if (submit) submit.disabled = false;
    }
}

// ---------------------------------------------------------
// Phiên đăng nhập của chính mình (chỉ GET/DELETE my-sessions)
// ---------------------------------------------------------
function accountSessionStatusBadge(session) {
    const td = document.createElement("td");
    let cls = "account-session-badge account-session-badge--active";
    let label = "active";
    if (session.revoked) {
        cls = "account-session-badge account-session-badge--revoked";
        label = "revoked";
    } else if (session.current) {
        cls = "account-session-badge account-session-badge--current";
        label = "phiên này";
    }
    const badge = document.createElement("span");
    badge.className = cls;
    badge.textContent = label;
    td.appendChild(badge);
    return td;
}

async function loadAccountSessions() {
    const tbody = document.getElementById("account-sessions-tbody");
    if (!tbody) return;
    tbody.textContent = "";
    const loadingRow = document.createElement("tr");
    const loadingCell = document.createElement("td");
    loadingCell.colSpan = 7;
    loadingCell.textContent = "Đang tải…";
    loadingCell.className = "account-session-muted";
    loadingRow.appendChild(loadingCell);
    tbody.appendChild(loadingRow);

    try {
        const response = await apiFetch("/api/auth/my-sessions");
        const body = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error((body && body.error) || "Không tải được phiên");
        tbody.textContent = "";
        const sessions = body.sessions || [];
        if (!sessions.length) {
            const tr = document.createElement("tr");
            const td = document.createElement("td");
            td.colSpan = 7;
            td.textContent = "Không có phiên nào.";
            td.className = "account-session-muted";
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }
        const fmt = (iso) => (iso || "—").replace("T", " ").slice(0, 19);
        sessions.forEach((session) => {
            const tr = document.createElement("tr");
            const kindCell = document.createElement("td");
            kindCell.className = "account-session-strong";
            kindCell.textContent = session.kind;
            tr.appendChild(kindCell);
            tr.appendChild(accountSessionStatusBadge(session));
            const createdCell = document.createElement("td");
            createdCell.className = "account-session-muted";
            createdCell.textContent = fmt(session.created_at);
            tr.appendChild(createdCell);
            const seenCell = document.createElement("td");
            seenCell.className = "account-session-muted";
            seenCell.textContent = fmt(session.last_seen_at);
            tr.appendChild(seenCell);
            const expiresCell = document.createElement("td");
            expiresCell.className = "account-session-muted";
            expiresCell.textContent = fmt(session.absolute_expires_at || session.expires_at);
            tr.appendChild(expiresCell);
            const ipCell = document.createElement("td");
            ipCell.className = "account-session-muted";
            ipCell.textContent = session.ip_address || "—";
            tr.appendChild(ipCell);
            const actionCell = document.createElement("td");
            actionCell.className = "account-session-actions";
            if (!session.revoked) {
                const revokeButton = document.createElement("button");
                revokeButton.type = "button";
                revokeButton.className = "account-session-revoke";
                revokeButton.textContent = session.current ? "Đăng xuất phiên này" : "Thu hồi";
                revokeButton.dataset.sessionId = session.id;
                revokeButton.dataset.current = session.current ? "true" : "false";
                revokeButton.addEventListener("click", () => revokeAccountSession(revokeButton));
                actionCell.appendChild(revokeButton);
            }
            tr.appendChild(actionCell);
            tbody.appendChild(tr);
        });
    } catch (err) {
        tbody.textContent = "";
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 7;
        td.className = "account-session-muted";
        td.textContent = err.message || "Lỗi tải phiên";
        tr.appendChild(td);
        tbody.appendChild(tr);
    }
}

function openAccountSessionsDialog() {
    const dialog = document.getElementById("account-sessions-dialog");
    if (!dialog) return;
    dialog.showModal();
    loadAccountSessions();
}

async function revokeAccountSession(button) {
    const sessionId = button.dataset.sessionId;
    if (!sessionId) return;
    const isCurrent = button.dataset.current === "true";
    const confirmed = await showAppConfirm({
        title: isCurrent ? "Đăng xuất phiên này?" : "Thu hồi phiên?",
        message: isCurrent
            ? "Đây là phiên hiện tại của bạn — thu hồi sẽ buộc đăng nhập lại ngay."
            : "Phiên trên thiết bị đó sẽ buộc đăng nhập lại ở lần hoạt động kế tiếp.",
        confirmText: isCurrent ? "Đăng xuất" : "Thu hồi",
        cancelText: "Hủy",
    });
    if (!confirmed) return;
    try {
        const response = await apiFetch(`/api/auth/my-sessions/${sessionId}`, {
            method: "DELETE",
        });
        if (!response.ok) {
            const body = await response.json().catch(() => ({}));
            showAppToast((body && body.error) || "Không thu hồi được phiên", { type: "error" });
            return;
        }
        if (isCurrent) {
            // Backend đã xóa cookie phiên hiện tại → về login như flow logout.
            window.location.replace("/login");
            return;
        }
        showAppToast("Đã thu hồi phiên.", { type: "success" });
        loadAccountSessions();
    } catch (err) {
        showAppToast(err.message || "Lỗi mạng khi thu hồi phiên", { type: "error" });
    }
}

// ---------------------------------------------------------
// Đăng xuất — POST /api/auth/logout (flow B10); thành công → /login
// ---------------------------------------------------------
async function accountLogout() {
    toggleAccountMenu(false);
    const confirmed = await showAppConfirm({
        title: "Đăng xuất?",
        message: "Bạn sẽ phải đăng nhập lại để tiếp tục sử dụng hệ thống.",
        confirmText: "Đăng xuất",
        cancelText: "Hủy",
    });
    if (!confirmed) return;
    try {
        const response = await apiFetch("/api/auth/logout", { method: "POST" });
        if (response.ok) {
            authState.user = null;
            authState.permissions = [];
            authState.csrfToken = null;
            window.location.replace("/login");
            return;
        }
        const body = await response.json().catch(() => ({}));
        showAppToast((body && body.error) || "Không đăng xuất được. Vui lòng thử lại.", { type: "error" });
    } catch (err) {
        showAppToast(err.message || "Lỗi mạng khi đăng xuất", { type: "error" });
    }
}
