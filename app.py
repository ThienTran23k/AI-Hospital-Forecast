from flask import Flask, request, Response, render_template, jsonify, g, send_file
import pickle
import os
import pandas as pd
import numpy as np
import datetime
import json
import holidays
import hashlib
import uuid
import csv
import io
import threading
from functools import wraps

from platform_core import create_platform
from platform_core.rbac import (
    require_login,
    require_permission,
    require_permission_in_lock,
)

# Khởi tạo Flask
app = Flask(__name__)

# Nền tảng platform_core (B4 — Architecture v2.0 §4.1): wiring DB platform
create_platform(app)

# ─── CORS cho ứng dụng Mobile (Capacitor WebView) ────────────────────────────
# Chỉ thêm header CORS khi request đến từ một origin nằm trong danh sách cho phép.
# Web app hiện tại chạy same-origin nên không gửi Origin ngoài danh sách,
# do đó hành vi của web không thay đổi. Khi chuyển môi trường (máy chủ khác,
# thiết bị thật qua LAN...), mở rộng danh sách qua biến môi trường
# MOBILE_CORS_ORIGINS (các origin phân tách bằng dấu phẩy) thay vì sửa code.
MOBILE_CORS_ORIGINS = [
    origin.strip()
    for origin in os.environ.get(
        "MOBILE_CORS_ORIGINS",
        "capacitor://localhost,https://localhost,http://localhost,"
        "http://localhost:5500,http://127.0.0.1:5500"
    ).split(",")
    if origin.strip()
]

@app.after_request
def add_mobile_cors_headers(response):
    origin = request.headers.get("Origin")
    if origin and origin in MOBILE_CORS_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Vary"] = "Origin"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
        response.headers["Access-Control-Max-Age"] = "600"
    return response

# Khởi tạo bộ ngày lễ Việt Nam cho các năm liên quan
vn_holidays = holidays.VN(years=[2024, 2025, 2026, 2027, 2028, 2029, 2030])

# Hàm kiểm tra tự động xem ngày đó có phải nghỉ lễ không
def check_is_holiday(dt):
    # CHUẨN HÓA: Ép kiểu dữ liệu về date nguyên bản để đối chiếu chính xác với thư viện holidays
    if hasattr(dt, 'date'):
        dt = dt.date()
    elif isinstance(dt, str):
        try:
            dt = pd.to_datetime(dt).date()
        except:
            pass
    return 1 if dt in vn_holidays else 0

# Khai báo Danh sách đặc trưng đầy đủ dùng cho việc HUẤN LUYỆN LẠI mô hình mới
FEATURES_WITH_HOLIDAY = [
    'dayofweek', 'month', 'day', 'is_weekend', 'is_holiday',
    'lag_1', 'lag_7', 'lag_30', 'rolling_mean_7'
]

# Hàm phân tích định dạng ngày linh hoạt toàn cục (Global Scope)
def parse_date(d):
    if isinstance(d, (datetime.datetime, datetime.date, pd.Timestamp)):
        return pd.to_datetime(d)
        
    d = str(d).strip()
    
    if ' ' in d:
        d = d.split(' ')[0]
        
    for fmt in ('%d/%m/%y', '%d/%m/%Y', '%Y-%m-%d', '%m/%d/%Y'):
        try:
            return datetime.datetime.strptime(d, fmt)
        except:
            pass
    return pd.NaT

# Hàm tính toán WAPE (Weighted Absolute Percentage Error) - Tiêu chuẩn vàng trong dự báo y tế & vận hành
def calculate_wape(y_true, y_pred):
    y_true = np.array(y_true)
    y_pred = np.array(y_pred)
    total_actual = np.sum(np.abs(y_true))
    if total_actual == 0:
        return 0.0
    return np.sum(np.abs(y_true - y_pred)) / total_actual

# ─── Load Model Bundle (NÂNG CẤP: Tải động mô hình đang Active) ──────────────
bundle_folder = os.path.join(app.root_path, "model")
active_config_path = os.path.join(bundle_folder, "active_model.json")
hist_path   = os.path.join(app.root_path, "model", "historical_data.csv")

# Mặc định sử dụng file gốc nếu chưa có cấu hình kích hoạt cụ thể
active_model_file = "hospital_xgb_bundle.pkl"
if os.path.exists(active_config_path):
    try:
        with open(active_config_path, "r") as f:
            config = json.load(f)
            active_model_file = config.get("active_model", "hospital_xgb_bundle.pkl")
    except:
        pass

bundle_path = os.path.join(bundle_folder, active_model_file)

# Helper hàm lấy tên file active phục vụ kiểm tra
def get_active_model_filename():
    if os.path.exists(active_config_path):
        try:
            with open(active_config_path, "r") as f:
                config = json.load(f)
                return config.get("active_model", "hospital_xgb_bundle.pkl")
        except:
            pass
    return "hospital_xgb_bundle.pkl"

try:
    with open(bundle_path, "rb") as f:
        bundle = pickle.load(f)
    model_xgb      = bundle['model']
    features_xgb   = bundle['features']
    mae_xgb        = float(bundle['mae'])
    mape_xgb       = float(bundle['mape'])
    train_date_xgb = bundle.get('train_date', datetime.datetime(2026, 6, 1))
    version_xgb    = bundle.get('version', 'v1')
    model_name_xgb = bundle.get('model_name', 'Hospital_XGBoost')
    metric_name_xgb = bundle.get(
        'metric_name',
        'MAPE (bản gốc)' if active_model_file == 'hospital_xgb_bundle.pkl' and 'mape' in bundle and 'wape' not in bundle else 'Chưa xác minh'
    )
    print(f"Loaded Active Model Bundle: {active_model_file} successfully!")
    print(f"Features: {features_xgb}")
    print(f"MAE: {mae_xgb} | {metric_name_xgb}: {round(mape_xgb*100,2)} %")
except Exception as e:
    print(f"Lỗi load Bundle: {e}")
    model_xgb = None
    features_xgb = ['dayofweek', 'month', 'day', 'is_weekend', 'lag_1', 'lag_7', 'lag_30', 'rolling_mean_7']
    mae_xgb, mape_xgb = 574.5, 0.1905
    metric_name_xgb = 'Chưa xác minh'

# ─── Load Historical Data ────────────────────────────────────────────────────
try:
    df_hist = pd.read_csv(hist_path)
    df_hist.columns = [c.strip().lower() for c in df_hist.columns]
    df_hist = df_hist.dropna(subset=['date', 'actual'])
    df_hist = df_hist[df_hist['date'].astype(str).str.strip() != '']
    
    df_hist['date'] = df_hist['date'].apply(parse_date)
    df_hist = df_hist.dropna(subset=['date'])
    df_hist['actual'] = pd.to_numeric(df_hist['actual'], errors='coerce')
    df_hist = df_hist.dropna(subset=['actual'])
    df_hist = df_hist.sort_values('date').set_index('date')
    print(f"Loaded Historical Data successfully! Rows: {len(df_hist)}")
    print(f"Date range: {df_hist.index.min().date()} to {df_hist.index.max().date()}")
except Exception as e:
    print(f"Lỗi load Historical Data: {e}")
    df_hist = None

# ─── Forecast Cache (tránh recompute nhiều lần) ───────────────────────────
_forecast_cache = {}
MODEL_STATE_LOCK = threading.RLock()

# Import audit trail: one immutable JSON record per accepted import/no-op attempt.
IMPORT_LOGS_DIR = os.path.join(bundle_folder, "import_logs")
IMPORT_LOGS_LIMIT_DEFAULT = 50
IMPORT_LOGS_LIMIT_MAX = 200
IMPORT_LOG_LOCK = threading.RLock()


def synchronized_model_state(view_function):
    """Giữ nhất quán model/metrics trong lúc forecast và lúc activate."""
    @wraps(view_function)
    def _wrapped(*args, **kwargs):
        with MODEL_STATE_LOCK:
            return view_function(*args, **kwargs)
    return _wrapped


# ─── Forecast Cache (Cơ chế sinh dự báo quá khứ & tương lai an toàn tuyệt đối) ───
def get_forecast_up_to(end_date, start_date=None):
    if model_xgb is None or df_hist is None:
        return {}
    
    last_actual_date = df_hist.index.max()
    
    # 1. TỰ ĐỘNG CÂN BẰNG MỐC BẮT ĐẦU (Tránh đứt gãy chuỗi Lag Features)
    if start_date is None:
        if end_date <= last_actual_date:
            start_predict = end_date.replace(day=1)
        else:
            start_predict = last_actual_date + pd.Timedelta(days=1)
    else:
        if end_date > last_actual_date:
            start_predict = min(start_date, last_actual_date + pd.Timedelta(days=1))
        else:
            start_predict = start_date

    end_key = f"{start_predict.date()}_{end_date.date()}"
    if end_key in _forecast_cache:
        return _forecast_cache[end_key]

    pred_dates = pd.date_range(start=start_predict, end=end_date)
    results = {}

    # SỬA LỖI CASCADE 0: Xác định cận dưới an toàn dựa trên số ca khám thấp nhất lịch sử (giữ nguyên sụt tải ngày Tết)
    hist_min = float(df_hist['actual'].min()) if df_hist is not None else 300.0

    for current_date in pred_dates:
        # Lấy giá trị trễ thực tế nếu có trong CSV, ngược lại lấy giá trị đã dự đoán trước đó
        def get_val(d):
            if df_hist is not None and d in df_hist.index:
                return float(df_hist.loc[d, 'actual'])
            return results.get(d, 4500.0)

        lag_1 = get_val(current_date - pd.Timedelta(days=1))
        lag_7 = get_val(current_date - pd.Timedelta(days=7))
        lag_30= get_val(current_date - pd.Timedelta(days=30))
        roll7 = float(np.mean([get_val(current_date - pd.Timedelta(days=i)) for i in range(1, 8)]))

        feat_df = pd.DataFrame([{
            'dayofweek':    current_date.dayofweek,
            'month':        current_date.month,
            'day':          current_date.day,
            'is_weekend':   1 if current_date.dayofweek >= 5 else 0,
            'is_holiday':   check_is_holiday(current_date),
            'lag_1':        lag_1,
            'lag_7':        lag_7,
            'lag_30':       lag_30,
            'rolling_mean_7': roll7
        }])[features_xgb]

        pred = float(model_xgb.predict(feat_df)[0])
        # Sử dụng mức thấp nhất từng ghi nhận làm cận dưới an toàn (không lo bị sập về 0)
        results[current_date] = max(hist_min, pred)

    _forecast_cache[end_key] = results
    return results

def build_high_load_day_details(display_range, history_df, forecast_values, warning_threshold, fallback_value=4500.0):
    """Return the exact values used by the High-load KPI and matching detail rows.

    The current KPI rule is preserved: use Actual when available; otherwise use
    Forecast; if neither is available, retain the legacy 4500 fallback.
    A day is counted only when the selected value is strictly greater than P75.
    """
    display_values = []
    high_load_days_detail = []

    for day in display_range:
        actual_value = None
        if history_df is not None and day in history_df.index:
            raw_actual = history_df.loc[day, 'actual']
            if hasattr(raw_actual, 'iloc'):
                raw_actual = raw_actual.iloc[0]
            if pd.notna(raw_actual):
                actual_value = float(raw_actual)

        raw_forecast = forecast_values.get(day)
        forecast_value = None
        if raw_forecast is not None and pd.notna(raw_forecast):
            forecast_value = float(raw_forecast)

        if actual_value is not None:
            counted_value = actual_value
            value_source = 'actual'
        elif forecast_value is not None:
            counted_value = forecast_value
            value_source = 'forecast'
        else:
            counted_value = float(fallback_value)
            value_source = 'fallback'

        display_values.append(counted_value)

        # Match the KPI's existing strict '>' comparison exactly.
        if counted_value > warning_threshold:
            high_load_days_detail.append({
                'date': day.strftime('%Y-%m-%d'),
                'counted_value': round(counted_value, 1),
                'value_source': value_source,
                'actual': round(actual_value, 1) if actual_value is not None else None,
                'forecast': round(forecast_value, 1) if forecast_value is not None else None,
                'warning_threshold': round(float(warning_threshold), 1),
                'excess_over_threshold': round(counted_value - warning_threshold, 1)
            })

    return display_values, high_load_days_detail


# ─── Routes ──────────────────────────────────────────────────────────────────
@app.route('/')
@require_permission("forecast.view")
def index():
    return render_template('index.html')

@app.route('/api/forecast', methods=['GET'])
@require_permission("forecast.view")
@synchronized_model_state
def get_forecast():
    month_param = request.args.get('month', 'auto')
    period_mode = request.args.get('period_mode', 'days').strip().lower()
    try:
        horizon = int(request.args.get('horizon', 30))
    except (TypeError, ValueError):
        return jsonify({"error": "Horizon phải là số ngày hợp lệ."}), 400

    if period_mode not in {"days", "calendar_month"}:
        return jsonify({"error": "Chế độ kỳ dự báo không hợp lệ."}), 400
    if horizon < 1:
        return jsonify({"error": "Horizon phải lớn hơn hoặc bằng 1 ngày."}), 400

    last_actual_date = df_hist.index.max() if df_hist is not None else pd.to_datetime("2025-12-31")

    if month_param == 'auto':
        start_date = last_actual_date + pd.Timedelta(days=1)
        start_date = start_date.replace(day=1)
    else:
        try:
            start_date = pd.to_datetime(month_param)
        except:
            start_date = pd.to_datetime("2026-06-01")

    if period_mode == "calendar_month":
        # Chế độ tháng lịch luôn bắt đầu từ ngày 01 và kết thúc đúng ngày cuối tháng.
        start_date = pd.Timestamp(start_date).normalize().replace(day=1)
        end_date = start_date + pd.offsets.MonthEnd(0)
    else:
        # Giữ nguyên hành vi cũ: horizon là số ngày tính cả ngày bắt đầu.
        end_date = start_date + pd.Timedelta(days=horizon - 1)

    effective_horizon_days = int((end_date - start_date).days + 1)

    # Định nghĩa overlap_start tại đây để truyền vào hàm dự báo bên dưới
    overlap_start = pd.to_datetime("2025-12-01")

    # TỰ ĐỘNG TÍNH TOÁN DANH SÁCH THÁNG DỰ BÁO KHẢ DỤNG
    # Bắt đầu từ tháng 1 của "năm hoạt động" (năm chứa ngày data cuối + 1) và
    # luôn đủ 2 năm: năm hoạt động + năm kế tiếp, hoặc đến hết (năm nay + 1)
    # nếu hôm nay đã vượt xa data — tự cuộn theo thời gian và độ tươi data.
    # Nhờ vậy có thể chọn tháng năm sau ngay cả khi data chưa phủ hết năm
    # hiện tại, và độ dài danh sách luôn ổn định 24 tháng khi data tươi.
    active_year = (last_actual_date + pd.Timedelta(days=1)).year
    end_year = max(active_year + 1, pd.Timestamp.now().year + 1)
    available_months = []
    month_names_vn = ["Tháng 1", "Tháng 2", "Tháng 3", "Tháng 4", "Tháng 5", "Tháng 6", "Tháng 7", "Tháng 8", "Tháng 9", "Tháng 10", "Tháng 11", "Tháng 12"]
    for year in range(active_year, end_year + 1):
        for m in range(1, 13):
            m_date = pd.to_datetime(f"{year}-{m:02d}-01")
            available_months.append({
                "value": m_date.strftime('%Y-%m-%d'),
                "label": f"{month_names_vn[m-1]} / {year}",
                # Tab heatmap: nhãn T{m} trần — năm đã thể hiện bằng chip đầu
                # mỗi hàng tab (frontend nhóm tab theo năm, 2 hàng)
                "short_label": f"T{m}",
            })

    # Tính toán dự báo tự động
    forecasts = get_forecast_up_to(end_date, start_date=overlap_start)
    if not forecasts:
        return jsonify({"error": "Không thể tạo dữ liệu dự báo"}), 500

    # ── Chart data: SỬA LỖI ĐỂ TRẢ VỀ DỮ LIỆU ĐỘNG ──────────────────────
    chart_data = []
    # LOẠI BỎ KHAI BÁO LẠI TRÙNG LẶP (overlap_start đã được khai báo ở trên)
    overlap_end   = last_actual_date 
    
    for d in pd.date_range(overlap_start, end_date):
        actual_val = None
        if d <= overlap_end:
            # Lấy kèm giá trị thực tế lịch sử (nếu có) để truyền xuống vẽ tooltip đối chiếu
            actual_val = df_hist.loc[d, 'actual'] if (df_hist is not None and d in df_hist.index) else None
            if actual_val is not None:
                if hasattr(actual_val, 'iloc'): # Tránh lỗi trả về Series nếu dữ liệu trùng ngày
                    actual_val = actual_val.iloc[0]
                actual_val = float(actual_val)
            
        forecast_val = forecasts.get(d, None)
        lower_bound = None
        upper_bound = None
        
        if forecast_val is not None:
            lower_bound = round(max(0, forecast_val - 1.96 * mae_xgb), 1)
            upper_bound = round(forecast_val + 1.96 * mae_xgb, 1)
            forecast_val = round(forecast_val, 1)
            
        chart_data.append({
            "date": d.strftime('%Y-%m-%d'),
            "actual": actual_val,
            "forecast": forecast_val,
            "lower_bound": lower_bound,
            "upper_bound": upper_bound
        })

    # ─── CẢI TIẾN 1: TỰ ĐỘNG TÍNH TOÁN NGƯỠNG CẢNH BÁO ĐỘNG (Dữ liệu 90 ngày thực tế gần nhất) ───
    # Mặc định an toàn nếu không có lịch sử
    thresh_low = 2000.0
    thresh_warning = 4800.0
    thresh_high_warning = 5200.0
    thresh_emergency = 5500.0
    warning_threshold_source = "Ngưỡng mặc định"
    
    if df_hist is not None and len(df_hist) > 0:
        # Lấy 90 ngày dữ liệu thực tế cuối cùng
        recent_90_days = df_hist.tail(90)['actual']
        if len(recent_90_days) > 10:
            # Tính toán các bách phân vị di động thực tế (giữ nguyên công thức hiện tại).
            thresh_warning = float(np.percentile(recent_90_days, 75))      # 75% bận rộn thường nhật
            thresh_high_warning = float(np.percentile(recent_90_days, 90)) # 90% tải trọng đỉnh
            thresh_emergency = float(np.percentile(recent_90_days, 95))    # 95% báo động quá tải cực đoan
            warning_threshold_source = "P75 của tối đa 90 giá trị Actual gần nhất"
            
    # Gửi các ngưỡng động này về Frontend để vẽ Thước đo và đồng bộ cảnh báo
    dynamic_thresholds = {
        "low": round(thresh_low, 1), # <──  DÒNG NÀY ĐỂ TRÁNH LỖI UNDEFINED Ở JS
        "warning": round(thresh_warning, 1),
        "high_warning": round(thresh_high_warning, 1),
        "emergency": round(thresh_emergency, 1)
    }

    # ─── KPIs cho khoảng hiển thị và danh sách chi tiết ngày tải cao ─────────────
    display_range = pd.date_range(start_date, end_date)
    display_preds, high_load_days_detail = build_high_load_day_details(
        display_range=display_range,
        history_df=df_hist,
        forecast_values=forecasts,
        warning_threshold=thresh_warning,
        fallback_value=4500.0
    )

    kpis = {
        "avg_daily":  int(np.mean(display_preds)),
        "peak_day":   int(np.max(display_preds)),
        "min_day":    int(np.min(display_preds)),
        "high_load_days": len(high_load_days_detail), # Số dòng chi tiết luôn khớp KPI.
        "mae":        round(mae_xgb, 1),
        "mape":       round(mape_xgb*100, 2),
        "metric_name": metric_name_xgb,
        "confidence": round((1-mape_xgb)*100, 2)  # Legacy compatibility only; not a model accuracy score.
    }

    # ── Monthly Summary (Ưu tiên lấy thực tế nếu có) ───────────────────────────
    month_names = {1:"Jan",2:"Feb",3:"Mar",4:"Apr",5:"May",6:"June",
                   7:"July",8:"Aug",9:"Sept",10:"Oct",11:"Nov",12:"Dec"}
    months_in_range = sorted(set((d.year, d.month) for d in display_range))
    monthly_summary = []
    for yr, mn in months_in_range:
        mn_preds = []
        for d in display_range:
            if d.year == yr and d.month == mn:
                if df_hist is not None and d in df_hist.index:
                    val = df_hist.loc[d, 'actual']
                    if hasattr(val, 'iloc'):
                        val = val.iloc[0]
                    mn_preds.append(float(val))
                else:
                    mn_preds.append(forecasts.get(d, 4500.0))
        if mn_preds:
            monthly_summary.append({
                "Month": f"{month_names[mn]} {yr}",
                "Avg":   int(np.mean(mn_preds)),
                "Peak":  int(np.max(mn_preds)),
                "Min":   int(np.min(mn_preds)),
                "HighLoad": int(sum(1 for v in mn_preds if v>5000))
            })

    # ── Weekly average pattern (từ historical data 2025) ─────────────────
    weekly_pattern = []
    day_names = ["Thứ 2","Thứ 3","Thứ 4","Thứ 5","Thứ 6","Thứ 7","Chủ nhật"]
    if df_hist is not None:
        hist_2025 = df_hist[df_hist.index.year == 2025]
        for dow in range(7):
            vals = hist_2025[hist_2025.index.dayofweek == dow]['actual']
            weekly_pattern.append({
                "day": day_names[dow],
                "avg": int(vals.mean()) if len(vals) > 0 else 0
            })
    
    # ── Monthly historical comparison (2024 vs 2025) ──────────────────────
    monthly_hist_comparison = []
    if df_hist is not None:
        for mn in range(1, 13):
            row = {"month": month_names[mn]}
            for yr in [2024, 2025]:
                subset = df_hist[(df_hist.index.year==yr) & (df_hist.index.month==mn)]
                row[str(yr)] = int(subset['actual'].mean()) if len(subset) > 0 else 0
            monthly_hist_comparison.append(row)

    # ─── Heatmap (ĐỒNG BỘ NGƯỠNG ĐỘNG VỚI HỆ THỐNG CẢNH BÁO) ─────────────────
    hm_month = start_date.month
    hm_year  = start_date.year
    first_day = pd.to_datetime(f"{hm_year}-{hm_month:02d}-01")
    if hm_month == 12:
        last_day = pd.to_datetime(f"{hm_year}-12-31")
    else:
        last_day = pd.to_datetime(f"{hm_year}-{hm_month+1:02d}-01") - pd.Timedelta(days=1)
        
    heatmap_days = []
    for d in pd.date_range(first_day, last_day):
        v = forecasts.get(d, 4500.0)
        actual_val = float(df_hist.loc[d, 'actual']) if (df_hist is not None and d in df_hist.index) else None
            
        lower = max(0, v - 1.96 * mae_xgb)
        upper = v + 1.96 * mae_xgb
        
        # SỬ DỤNG NGƯỠNG ĐỘNG ĐỂ PHÂN LOẠI MÀU SẮC LỊCH
        if v > thresh_warning:
            lv, cc = "High", "red"
            rc = f"⚠️ Kịch bản tối đa {int(upper)} ca. Điều động khẩn cấp thêm Bác sĩ & Tăng cường quầy đón tiếp."
        elif v < thresh_low:
            lv, cc = "Low", "green"
            rc = "🟢 Tải thấp. Duy trì ca trực chuẩn, tạo điều kiện cho nhân viên nghỉ bù luân phiên."
        else:
            lv, cc = "Normal", "yellow"
            rc = f"🟡 Tải bình thường (Dự kiến tối đa {int(upper)} ca). Vận hành lâm sàng theo lịch trực thường nhật."
            
        heatmap_days.append({
            "date": d.strftime('%Y-%m-%d'), "day": d.day,
            "weekday": d.weekday(), "value": int(v),
            "actual_value": int(actual_val) if actual_val is not None else None,
            "lower_bound": int(lower),
            "upper_bound": int(upper),
            "load_level": lv, "color_class": cc, "recommendation": rc
        })

        # ─── Khuyến nghị động DSS dựa trên mức độ tải trọng thực tế (MỐC ĐỘNG THÍCH ỨNG) ───
    decision_warnings = []
    for d in display_range:
        if df_hist is not None and d in df_hist.index:
            v = float(df_hist.loc[d, 'actual'])
        else:
            v = forecasts.get(d, 4500.0)
            
        # Kích hoạt cảnh báo dựa trên các ngưỡng bách phân vị di động
        if v > thresh_warning:
            lower = max(0, v - 1.96 * mae_xgb)
            upper = v + 1.96 * mae_xgb
            
            recoms = []
            weekday_index = d.weekday()
            
            if upper >= thresh_emergency:
                recoms.extend([
                    f"🚨 BÁO ĐỘNG KHẨN CẤP (Kịch bản tải kịch trần lên tới {int(upper)} ca - Vượt mốc giới hạn đỏ {int(thresh_emergency)} ca của bệnh viện): Kích hoạt quy trình ứng phó khẩn cấp.",
                    "Huy động khẩn cấp +4 Bác sĩ lâm sàng dự phòng sảnh đón tiếp.",
                    "Tạm hoãn các cuộc hội chẩn hoặc lịch họp ban ngành không khẩn cấp trong ngày.",
                    "Mở toàn bộ quầy tiếp đón trực tiếp và khởi động các ki-ốt đăng ký tự động dự phòng."
                ])
            elif upper >= thresh_high_warning:
                recoms.extend([
                    f"⚠️ CẢNH BÁO CAO (Kịch bản tải kịch trần lên tới {int(upper)} ca - Vượt mốc cảnh báo cao {int(thresh_high_warning)} ca): Tăng cường thêm +2-3 Bác sĩ phòng khám.",
                    "Chuẩn bị mở thêm 2 quầy tiếp đón phụ trong khung giờ cao điểm sáng (07:00 - 10:00)."
                ])
            else:
                recoms.extend([
                    f"📢 CẢNH BÁO (Kịch bản tải kịch trần dự kiến {int(upper)} ca - Vượt mốc tải thường nhật {int(thresh_warning)} ca): Điều phối thêm +1 Bác sĩ trực dự phòng sảnh."
                ])
                
            if weekday_index == 0:
                recoms.append("⏱️ Lưu ý Thứ Hai đầu tuần: Đẩy nhanh tốc độ duyệt kết quả cận lâm sàng phòng Lab.")
            elif weekday_index == 4:
                recoms.append("🏥 Lưu ý Thứ Sáu cuối tuần: Đẩy nhanh các thủ tục xuất viện để giải phóng giường bệnh sảnh nội trú.")
                
            decision_warnings.append({
                "date": d.strftime('%d/%m/%Y'),
                "day_name": day_names[weekday_index],
                "value": int(v),
                "lower_bound": int(lower),
                "upper_bound": int(upper),
                "recoms": recoms
            })

    # ─── Feature Importance ĐỘNG THEO MODEL ĐANG ACTIVE ───
    feat_imp = []
    if model_xgb is not None:
        try:
            # Lấy danh sách độ quan trọng trực tiếp từ XGBoost hiện tại
            imp = model_xgb.feature_importances_
            # Map tương ứng với danh sách đặc trưng thực tế của model đó (8 hoặc 9 đặc trưng)
            feat_imp = [{"feature": f, "importance": float(i)}
                        for f, i in zip(features_xgb, imp)]
            # Sắp xếp giảm dần để đồ thị hiển thị đẹp mắt từ cao xuống thấp
            feat_imp = sorted(feat_imp, key=lambda x: x['importance'], reverse=True)
        except Exception as e:
            print(f"Lỗi tính toán Feature Importance động: {e}")
            feat_imp = []
            
            
    # ── Model Info (SỬA LỖI ĐỊNH DẠNG NGÀY KHÔNG CHUẨN) ───────────────────
    if isinstance(train_date_xgb, (datetime.datetime, pd.Timestamp)):
        train_date_str = train_date_xgb.strftime('%d/%m/%Y %H:%M')
    else:
        try:
            train_date_str = pd.to_datetime(train_date_xgb).strftime('%d/%m/%Y %H:%M')
        except:
            train_date_str = str(train_date_xgb)

    model_info = {
        "model_name":     model_name_xgb,
        "version":        version_xgb,
        "train_date":     train_date_str,
        "features_count": len(features_xgb),
        "features":       features_xgb,
        "mae":            round(mae_xgb, 1),
        "mape":           round(mape_xgb*100, 2),
        "metric_name":    metric_name_xgb
    }

    zoom_start = start_date.strftime('%Y-%m-%d')
    zoom_end   = end_date.strftime('%Y-%m-%d')  

    return jsonify({
        "kpis": kpis,
        "high_load_days_detail": high_load_days_detail,
        "high_load_threshold": round(thresh_warning, 1),
        "high_load_threshold_source": warning_threshold_source,
        "chart_data": chart_data,
        "monthly_summary": monthly_summary,
        "weekly_pattern": weekly_pattern,
        "monthly_hist_comparison": monthly_hist_comparison,
        "heatmap": heatmap_days,
        "decision_support": decision_warnings,
        "feature_importance": feat_imp,
        "model_info": model_info,
        "zoom_start": zoom_start,
        "zoom_end": zoom_end,
        "selected_month": start_date.strftime('%Y-%m-%d'),
        "period_mode": period_mode,
        "horizon_days": effective_horizon_days,
        "available_months": available_months,
        "dynamic_thresholds": dynamic_thresholds # <── Gửi mốc cảnh báo động về JS
    })

def _temporary_path_for(destination):
    """Tạo tên file tạm cùng thư mục để os.replace có tính nguyên tử."""
    folder = os.path.dirname(destination) or "."
    os.makedirs(folder, exist_ok=True)
    base = os.path.basename(destination)
    return os.path.join(folder, f".{base}.{uuid.uuid4().hex}.tmp")


def _atomic_pickle_dump(payload, destination):
    temp_path = _temporary_path_for(destination)
    try:
        with open(temp_path, "wb") as temp_file:
            pickle.dump(payload, temp_file, protocol=pickle.HIGHEST_PROTOCOL)
            temp_file.flush()
            os.fsync(temp_file.fileno())
        os.replace(temp_path, destination)
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


def _atomic_json_dump(payload, destination):
    temp_path = _temporary_path_for(destination)
    try:
        with open(temp_path, "w", encoding="utf-8") as temp_file:
            json.dump(payload, temp_file, ensure_ascii=False, indent=2)
            temp_file.flush()
            os.fsync(temp_file.fileno())
        os.replace(temp_path, destination)
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


def _atomic_bytes_dump(payload, destination):
    # Ghi bytes theo kiểu atomic; dùng khôi phục history nếu audit log thất bại.
    temp_path = _temporary_path_for(destination)
    try:
        with open(temp_path, "wb") as temp_file:
            temp_file.write(payload)
            temp_file.flush()
            os.fsync(temp_file.fileno())
        os.replace(temp_path, destination)
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


def _atomic_history_csv_dump(history_frame, destination):
    """Lưu lịch sử vận hành theo định dạng date,actual mà hệ thống đang dùng."""
    temp_path = _temporary_path_for(destination)
    try:
        frame_to_save = history_frame[['actual']].copy().reset_index()
        frame_to_save.to_csv(temp_path, index=False, encoding="utf-8")
        with open(temp_path, "r+b") as temp_file:
            temp_file.flush()
            os.fsync(temp_file.fileno())
        os.replace(temp_path, destination)
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)




# ==========================================================
# FORECAST RUNS - Lưu bản chụp dự báo bất biến theo model/data cutoff
# ==========================================================
FORECAST_RUNS_DIR = os.path.join(bundle_folder, "forecast_runs")
MAX_FORECAST_RUN_DAYS = 180


def _parse_iso_day(value, field_name):
    """Parse đúng định dạng YYYY-MM-DD từ payload Forecast Run."""
    try:
        if not isinstance(value, str) or len(value.strip()) != 10:
            raise ValueError
        parsed = pd.Timestamp(datetime.datetime.strptime(value.strip(), "%Y-%m-%d"))
        return parsed.normalize()
    except Exception:
        raise ValueError(f"Trường {field_name} phải là ngày hợp lệ theo định dạng YYYY-MM-DD.")


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _get_bundle_training_end(bundle):
    """Lấy ngày cuối tập train từ metadata; cố gắng suy ra từ snapshot nếu cần."""
    raw_value = bundle.get("training_end_date")
    if raw_value:
        try:
            return pd.Timestamp(raw_value).normalize()
        except Exception:
            pass

    training_data = bundle.get("training_data")
    if isinstance(training_data, pd.DataFrame):
        if "date" in training_data.columns and not training_data.empty:
            parsed = pd.to_datetime(training_data["date"], errors="coerce").dropna()
            if not parsed.empty:
                return parsed.max().normalize()
        if isinstance(training_data.index, pd.DatetimeIndex) and len(training_data.index):
            return pd.Timestamp(training_data.index.max()).normalize()

    return None


def _generate_frozen_recursive_forecast(model, features, history_frame, start_date, end_date):
    """Dự báo đệ quy; tuyệt đối không đọc actual sau ngày cutoff."""
    if history_frame is None or history_frame.empty:
        raise ValueError("Không có lịch sử actual trước ngày bắt đầu dự báo.")

    history = history_frame[["actual"]].copy().sort_index()
    history.index = pd.DatetimeIndex(pd.to_datetime(history.index)).normalize()
    history.index.name = "date"
    if history.index.has_duplicates:
        raise ValueError("Lịch sử actual có ngày trùng; cần làm sạch trước khi lưu Forecast Run.")

    history["actual"] = pd.to_numeric(history["actual"], errors="coerce")
    history = history.dropna(subset=["actual"])
    if history.empty:
        raise ValueError("Không có actual hợp lệ trong snapshot lịch sử.")

    history_lookup = history["actual"].astype(float).to_dict()
    history_min = float(history["actual"].min())
    results = {}

    for current_date in pd.date_range(start_date, end_date, freq="D"):
        def get_prior_value(prior_date):
            # Chỉ dùng lịch sử đã khóa trước forecast start.
            if prior_date in history_lookup:
                return float(history_lookup[prior_date])
            # Từ forecast start trở đi chỉ dùng các dự báo trước đó.
            if prior_date in results:
                return float(results[prior_date])
            return 4500.0

        row = {
            "dayofweek": current_date.dayofweek,
            "month": current_date.month,
            "day": current_date.day,
            "is_weekend": 1 if current_date.dayofweek >= 5 else 0,
            "is_holiday": check_is_holiday(current_date),
            "lag_1": get_prior_value(current_date - pd.Timedelta(days=1)),
            "lag_7": get_prior_value(current_date - pd.Timedelta(days=7)),
            "lag_30": get_prior_value(current_date - pd.Timedelta(days=30)),
            "rolling_mean_7": float(np.mean([
                get_prior_value(current_date - pd.Timedelta(days=offset))
                for offset in range(1, 8)
            ]))
        }
        feature_frame = pd.DataFrame([row])[features]
        prediction = float(np.asarray(model.predict(feature_frame), dtype=float)[0])
        if not np.isfinite(prediction):
            raise ValueError(f"Model trả về dự báo không hợp lệ tại ngày {current_date:%Y-%m-%d}.")
        results[current_date] = max(history_min, prediction)

    return results, history


def _generate_rolling_one_step_forecast(model, features, history_frame, start_date, end_date):
    """Walk-forward one-step: mỗi ngày chỉ dùng actual có ngày nhỏ hơn ngày đang dự báo."""
    if history_frame is None or history_frame.empty:
        raise ValueError("Không có lịch sử actual để tạo dự báo cuốn chiếu.")

    history = history_frame[["actual"]].copy().sort_index()
    history.index = pd.DatetimeIndex(pd.to_datetime(history.index)).normalize()
    history.index.name = "date"
    if history.index.has_duplicates:
        raise ValueError("Lịch sử actual có ngày trùng; cần làm sạch trước khi lưu Forecast Run.")
    history["actual"] = pd.to_numeric(history["actual"], errors="coerce")
    history = history.dropna(subset=["actual"])
    if history.empty:
        raise ValueError("Không có actual hợp lệ trong snapshot lịch sử.")

    history_lookup = history["actual"].astype(float).to_dict()
    results = {}
    input_cutoffs = {}

    for current_date in pd.date_range(start_date, end_date, freq="D"):
        prior_actual = history[history.index < current_date]
        prior_cutoff = pd.Timestamp(prior_actual.index.max()).normalize() if not prior_actual.empty else None
        hist_min = float(prior_actual["actual"].min()) if not prior_actual.empty else 300.0

        def get_prior_value(prior_date):
            if prior_date < current_date and prior_date in history_lookup:
                return float(history_lookup[prior_date])
            if prior_date in results:
                return float(results[prior_date])
            return 4500.0

        row = {
            "dayofweek": current_date.dayofweek,
            "month": current_date.month,
            "day": current_date.day,
            "is_weekend": 1 if current_date.dayofweek >= 5 else 0,
            "is_holiday": check_is_holiday(current_date),
            "lag_1": get_prior_value(current_date - pd.Timedelta(days=1)),
            "lag_7": get_prior_value(current_date - pd.Timedelta(days=7)),
            "lag_30": get_prior_value(current_date - pd.Timedelta(days=30)),
            "rolling_mean_7": float(np.mean([
                get_prior_value(current_date - pd.Timedelta(days=offset))
                for offset in range(1, 8)
            ]))
        }
        feature_frame = pd.DataFrame([row])[features]
        prediction = float(np.asarray(model.predict(feature_frame), dtype=float)[0])
        if not np.isfinite(prediction):
            raise ValueError(f"Model trả về dự báo không hợp lệ tại ngày {current_date:%Y-%m-%d}.")
        results[current_date] = max(hist_min, prediction)
        input_cutoffs[current_date] = prior_cutoff.strftime("%Y-%m-%d") if prior_cutoff is not None else None

    return results, history, input_cutoffs


def _actual_for_date(day):
    """Lấy actual hiện hành theo ngày, không phụ thuộc timestamp có phần giờ hay không."""
    if df_hist is None or df_hist.empty:
        return None
    normalized_day = pd.Timestamp(day).normalize()
    normalized_index = pd.DatetimeIndex(pd.to_datetime(df_hist.index)).normalize()
    matches = df_hist.loc[normalized_index == normalized_day, "actual"]
    if matches.empty:
        return None
    try:
        number = float(matches.iloc[-1])
        return number if np.isfinite(number) else None
    except Exception:
        return None


def _evaluate_forecast_run(run_payload):
    """Đối chiếu forecast bất biến với actual đang có trong operational history."""
    rows = run_payload.get("forecast_rows", [])
    actual_pairs = []
    for row in rows:
        try:
            day = pd.Timestamp(row["date"]).normalize()
            actual = _actual_for_date(day)
            if actual is not None:
                actual_pairs.append((actual, float(row["forecast"])))
        except Exception:
            continue

    evaluated_days = len(actual_pairs)
    total_days = len(rows)
    if evaluated_days:
        absolute_errors = [abs(actual - forecast) for actual, forecast in actual_pairs]
        evaluation_mae = float(np.mean(absolute_errors))
        total_actual = float(sum(abs(actual) for actual, _ in actual_pairs))
        evaluation_wape = (
            float(sum(absolute_errors) / total_actual * 100)
            if total_actual > 0 else None
        )
    else:
        evaluation_mae = None
        evaluation_wape = None

    return {
        "evaluated_days": evaluated_days,
        "pending_days": max(0, total_days - evaluated_days),
        "forecast_days": total_days,
        "evaluation_mae": round(evaluation_mae, 2) if evaluation_mae is not None else None,
        "evaluation_wape_pct": round(evaluation_wape, 2) if evaluation_wape is not None else None,
        "is_complete": total_days > 0 and evaluated_days == total_days
    }


def _load_forecast_run(run_id):
    """Đọc run theo UUID; không nhận đường dẫn tùy ý từ client."""
    try:
        normalized_id = str(uuid.UUID(str(run_id)))
    except Exception:
        return None
    path = os.path.join(FORECAST_RUNS_DIR, f"{normalized_id}.json")
    if not os.path.isfile(path):
        return None
    with open(path, "r", encoding="utf-8") as source:
        payload = json.load(source)
    if payload.get("run_id") != normalized_id:
        return None
    return payload


def _forecast_run_summary(run_payload):
    evaluation = _evaluate_forecast_run(run_payload)
    return {
        "run_id": run_payload.get("run_id"),
        "created_at": run_payload.get("created_at"),
        "model_name": run_payload.get("model_name"),
        "model_version": run_payload.get("model_version"),
        "model_filename": run_payload.get("model_filename"),
        "model_train_date": run_payload.get("model_train_date"),
        "training_end_date": run_payload.get("training_end_date"),
        "training_provenance_verified": run_payload.get("training_provenance_verified", False),
        "actual_cutoff_date": run_payload.get("actual_cutoff_date"),
        "actual_input_end_date": run_payload.get("actual_input_end_date"),
        "forecast_start_date": run_payload.get("forecast_start_date"),
        "forecast_end_date": run_payload.get("forecast_end_date"),
        "horizon_days": run_payload.get("horizon_days"),
        "period_mode": run_payload.get("period_mode", "days"),
        "period_mode_label": run_payload.get("period_mode_label", "Theo số ngày"),
        "forecast_method": run_payload.get("forecast_method"),
        "forecast_method_label": run_payload.get("forecast_method_label"),
        "model_metric_name": run_payload.get("model_metric_name"),
        "model_metric_value_pct": run_payload.get("model_metric_value_pct"),
        **evaluation
    }


@app.route("/api/forecast-runs", methods=["GET"])
@require_permission("forecast.view")
@synchronized_model_state
def list_forecast_runs():
    os.makedirs(FORECAST_RUNS_DIR, exist_ok=True)
    runs = []
    try:
        for filename in os.listdir(FORECAST_RUNS_DIR):
            if not filename.lower().endswith(".json"):
                continue
            try:
                with open(os.path.join(FORECAST_RUNS_DIR, filename), "r", encoding="utf-8") as source:
                    payload = json.load(source)
                runs.append(_forecast_run_summary(payload))
            except Exception as read_error:
                app.logger.warning("Bỏ qua Forecast Run không đọc được %s: %s", filename, read_error)
        runs.sort(key=lambda item: item.get("created_at", ""), reverse=True)
        return jsonify({"runs": runs})
    except Exception as e:
        app.logger.exception("Lỗi đọc lịch sử Forecast Runs")
        return jsonify({"error": str(e)}), 500


@app.route("/api/forecast-runs", methods=["POST"])
@require_permission("forecast.run.create")
@synchronized_model_state
def create_forecast_run():
    """Tạo Forecast Run đệ quy từ mốc actual cutoff cố định."""
    if model_xgb is None:
        return jsonify({"error": "Chưa có model Active hợp lệ để tạo dự báo."}), 409
    if df_hist is None or df_hist.empty:
        return jsonify({"error": "Chưa có historical actual để tạo Forecast Run."}), 409

    data = request.get_json(silent=True) or {}
    try:
        start_date = _parse_iso_day(data.get("start_date"), "start_date")
        end_date = _parse_iso_day(data.get("end_date"), "end_date")
        if end_date < start_date:
            raise ValueError("Ngày kết thúc phải lớn hơn hoặc bằng ngày bắt đầu.")
        horizon_days = int((end_date - start_date).days + 1)
        if horizon_days > MAX_FORECAST_RUN_DAYS:
            raise ValueError(f"Mỗi Forecast Run tối đa {MAX_FORECAST_RUN_DAYS} ngày.")
        if horizon_days < 1:
            raise ValueError("Khoảng dự báo không hợp lệ.")

        period_mode = str(data.get("period_mode", "days")).strip().lower()
        period_mode_labels = {
            "days": "Theo số ngày",
            "calendar_month": "Trọn tháng lịch"
        }
        if period_mode not in period_mode_labels:
            raise ValueError("Chế độ kỳ dự báo không hợp lệ.")
        if period_mode == "calendar_month":
            expected_start = start_date.replace(day=1)
            expected_end = expected_start + pd.offsets.MonthEnd(0)
            if start_date != expected_start or end_date != expected_end:
                raise ValueError("Forecast Run theo tháng lịch phải bắt đầu ngày 01 và kết thúc đúng ngày cuối tháng.")

        history_before_start = df_hist[df_hist.index < start_date][["actual"]].copy().sort_index()
        if history_before_start.empty:
            raise ValueError("Không có actual trước ngày bắt đầu dự báo để tạo lag features.")
        actual_cutoff = pd.Timestamp(history_before_start.index.max()).normalize()
        history_snapshot = history_before_start.loc[history_before_start.index <= actual_cutoff].copy()
        forecast_method = data.get("method", "recursive_fixed_origin")
        supported_methods = {
            "recursive_fixed_origin": "Recursive — khóa actual tại cutoff",
            "rolling_one_step": "Rolling One-Step — cập nhật actual từng ngày"
        }
        if forecast_method not in supported_methods:
            raise ValueError("Phương pháp dự báo không hợp lệ. Hãy chọn Recursive hoặc Rolling One-Step.")

        active_filename = get_active_model_filename()
        if (
            not isinstance(active_filename, str)
            or os.path.basename(active_filename) != active_filename
            or not active_filename.lower().endswith(".pkl")
        ):
            return jsonify({"error": "Tên model Active không hợp lệ."}), 409
        active_bundle_path = os.path.join(bundle_folder, active_filename)
        if not os.path.isfile(active_bundle_path):
            return jsonify({"error": "Không tìm thấy bundle của model Active trên máy chủ."}), 409

        with open(active_bundle_path, "rb") as bundle_file:
            active_bundle = pickle.load(bundle_file)

        training_end = _get_bundle_training_end(active_bundle)
        training_provenance_verified = training_end is not None
        if training_end is not None and training_end > actual_cutoff:
            return jsonify({
                "error": (
                    f"Không thể lưu đánh giá ngoài mẫu: model Active đã được huấn luyện đến "
                    f"{training_end:%Y-%m-%d}, sau mốc actual cutoff {actual_cutoff:%Y-%m-%d}. "
                    "Hãy chọn model được huấn luyện không muộn hơn actual cutoff của lần dự báo."
                ),
                "training_end_date": training_end.strftime("%Y-%m-%d"),
                "actual_cutoff_date": actual_cutoff.strftime("%Y-%m-%d")
            }), 409

        features = list(features_xgb)
        unsupported = set(features) - set(FEATURES_WITH_HOLIDAY)
        if unsupported:
            raise ValueError(
                "Bộ sinh Forecast Run chưa hỗ trợ features: " + ", ".join(sorted(unsupported))
            )

        if forecast_method == "recursive_fixed_origin":
            predictions, frozen_history = _generate_frozen_recursive_forecast(
                model_xgb, features, history_snapshot, start_date, end_date
            )
            input_cutoffs = {day: actual_cutoff.strftime("%Y-%m-%d") for day in predictions}
        else:
            # Lịch sử được phép dùng đến ngày trước forecast_end; từng dự báo ngày t
            # chỉ được dùng actual trước t. Actual của chính ngày t không được dùng.
            rolling_history = df_hist[df_hist.index < end_date][["actual"]].copy().sort_index()
            predictions, frozen_history, input_cutoffs = _generate_rolling_one_step_forecast(
                model_xgb, features, rolling_history, start_date, end_date
            )

        model_mae = float(mae_xgb)
        forecast_rows = []
        for day, value in predictions.items():
            forecast_rows.append({
                "date": day.strftime("%Y-%m-%d"),
                "input_actual_cutoff_date": input_cutoffs.get(day),
                "forecast": round(float(value), 1),
                "lower_bound": round(max(0.0, float(value) - 1.96 * model_mae), 1),
                "upper_bound": round(float(value) + 1.96 * model_mae, 1)
            })

        frozen_history = frozen_history.copy()
        frozen_history.index.name = "date"
        history_for_hash = frozen_history.reset_index().copy()
        history_for_hash["date"] = pd.to_datetime(history_for_hash["date"]).dt.strftime("%Y-%m-%d")
        canonical_history_csv = history_for_hash.to_csv(index=False, columns=["date", "actual"])
        history_sha256 = hashlib.sha256(canonical_history_csv.encode("utf-8")).hexdigest()
        training_end_text = training_end.strftime("%Y-%m-%d") if training_end is not None else None
        actual_input_end = pd.Timestamp(frozen_history.index.max()).normalize()
        train_date_value = active_bundle.get("train_date", train_date_xgb)
        try:
            train_date_text = pd.to_datetime(train_date_value).isoformat()
        except Exception:
            train_date_text = str(train_date_value)

        metric_name = active_bundle.get("metric_name", metric_name_xgb)
        metric_raw = active_bundle.get("wape", active_bundle.get("mape", mape_xgb))
        try:
            metric_pct = round(float(metric_raw) * 100, 2)
        except Exception:
            metric_pct = None

        run_id = str(uuid.uuid4())
        created_at = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
        run_payload = {
            "schema_version": 1,
            "run_id": run_id,
            "created_at": created_at,
            "forecast_method": forecast_method,
            "forecast_method_label": supported_methods[forecast_method],
            "period_mode": period_mode,
            "period_mode_label": period_mode_labels[period_mode],
            "forecast_start_date": start_date.strftime("%Y-%m-%d"),
            "forecast_end_date": end_date.strftime("%Y-%m-%d"),
            "horizon_days": horizon_days,
            "actual_cutoff_date": actual_cutoff.strftime("%Y-%m-%d"),
            "actual_input_end_date": actual_input_end.strftime("%Y-%m-%d"),
            "actual_history_rows": int(len(frozen_history)),
            "actual_history_sha256": history_sha256,
            "actual_history_snapshot": [
                {"date": day.strftime("%Y-%m-%d"), "actual": float(row.actual)}
                for day, row in frozen_history.iterrows()
            ],
            "model_filename": active_filename,
            "model_file_sha256": _sha256_file(active_bundle_path),
            "model_name": active_bundle.get("model_name", model_name_xgb),
            "model_version": active_bundle.get("version", version_xgb),
            "model_train_date": train_date_text,
            "training_start_date": active_bundle.get("training_start_date"),
            "training_end_date": training_end_text,
            "training_provenance_verified": training_provenance_verified,
            "training_data_sha256": active_bundle.get("training_data_sha256"),
            "training_rows": active_bundle.get("training_rows"),
            "training_params": active_bundle.get("training_params"),
            "model_features": features,
            "model_features_count": len(features),
            "model_mae": model_mae,
            "model_metric_name": metric_name,
            "model_metric_value_pct": metric_pct,
            "forecast_rows": forecast_rows
        }

        os.makedirs(FORECAST_RUNS_DIR, exist_ok=True)
        run_path = os.path.join(FORECAST_RUNS_DIR, f"{run_id}.json")
        _atomic_json_dump(run_payload, run_path)

        summary = _forecast_run_summary(run_payload)
        return jsonify({
            "success": True,
            "message": "Đã lưu Forecast Run. Các giá trị dự báo được khóa độc lập và không thay đổi khi actual vận hành được cập nhật.",
            "run": summary
        }), 201

    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        app.logger.exception("Lỗi tạo Forecast Run")
        return jsonify({"error": f"Không thể tạo Forecast Run: {str(e)}"}), 500


@app.route("/api/forecast-runs/<run_id>/export.csv", methods=["GET"])
@require_permission("report.export")
@synchronized_model_state
def export_forecast_run_csv(run_id):
    run_payload = _load_forecast_run(run_id)
    if run_payload is None:
        return jsonify({"error": "Không tìm thấy Forecast Run."}), 404

    evaluation = _evaluate_forecast_run(run_payload)
    output = io.StringIO(newline="")
    fieldnames = [
        "run_id", "created_at", "forecast_method", "forecast_method_label", "period_mode", "period_mode_label", "model_filename", "model_name",
        "model_version", "model_train_date", "training_start_date", "training_end_date",
        "training_provenance_verified", "model_file_sha256", "training_data_sha256",
        "training_params", "training_rows", "model_features", "model_features_count", "model_mae", "model_metric_name",
        "model_metric_value_pct", "actual_cutoff_date", "actual_input_end_date", "actual_history_rows",
        "actual_history_sha256", "forecast_start_date", "forecast_end_date", "horizon_days",
        "forecast_date", "input_actual_cutoff_date", "actual_current", "forecast", "lower_bound", "upper_bound",
        "absolute_error", "evaluated_days", "pending_days", "evaluation_mae",
        "evaluation_wape_pct"
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()

    for row in run_payload.get("forecast_rows", []):
        day = pd.Timestamp(row["date"]).normalize()
        actual = _actual_for_date(day)
        forecast_value = float(row["forecast"])
        absolute_error = abs(actual - forecast_value) if actual is not None else None
        export_row = {
            **{key: run_payload.get(key) for key in fieldnames},
            "training_params": json.dumps(run_payload.get("training_params"), ensure_ascii=False, sort_keys=True) if run_payload.get("training_params") is not None else "",
            "model_features": ";".join(run_payload.get("model_features", [])),
            "forecast_date": day.strftime("%Y-%m-%d"),
            "input_actual_cutoff_date": row.get("input_actual_cutoff_date"),
            "actual_current": actual,
            "forecast": forecast_value,
            "lower_bound": row.get("lower_bound"),
            "upper_bound": row.get("upper_bound"),
            "absolute_error": round(absolute_error, 1) if absolute_error is not None else None,
            **evaluation
        }
        writer.writerow(export_row)

    csv_text = "\ufeff" + output.getvalue()
    filename = f"Forecast_Run_{run_payload['run_id'][:8]}_{run_payload['forecast_start_date']}_{run_payload['forecast_end_date']}.csv"
    return Response(
        csv_text,
        content_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


# ─── API 1: Tải danh sách tất cả mô hình trong thư mục ───────────────────────
@app.route('/api/models', methods=['GET'])
@require_permission("forecast.view")
def list_models():
    bundle_folder = os.path.join(app.root_path, "model")
    active_model = get_active_model_filename()
    models = []
    try:
        for file in os.listdir(bundle_folder):
            if file.endswith(".pkl"):
                fpath = os.path.join(bundle_folder, file)
                try:
                    with open(fpath, "rb") as f:
                        b = pickle.load(f)
                    
                    train_date = b.get('train_date', '')
                    
                    # 1. CHUẨN HÓA MỐC THỜI GIAN THỰC TẾ ĐỂ SẮP XẾP CHRONOLOGICAL
                    if isinstance(train_date, (datetime.datetime, pd.Timestamp)):
                        sort_timestamp = pd.to_datetime(train_date)
                    else:
                        try:
                            sort_timestamp = pd.to_datetime(train_date)
                        except:
                            sort_timestamp = pd.Timestamp.min
                    
                    # 2. ĐỊNH DẠNG HIỂN THỊ VIỆT NAM CHO NGƯỜI DÙNG
                    if sort_timestamp != pd.Timestamp.min:
                        train_date_str = sort_timestamp.strftime('%d/%m/%Y %H:%M')
                    else:
                        train_date_str = str(train_date)
                        
                    raw_metric = b.get('wape', b.get('mape', None))
                    metric_value = (
                        round(float(raw_metric) * 100, 2)
                        if raw_metric is not None else None
                    )
                    metric_name = b.get('metric_name')
                    if not metric_name:
                        if file == 'hospital_xgb_bundle.pkl' and 'mape' in b and 'wape' not in b:
                            metric_name = 'MAPE (bản gốc)'
                        else:
                            metric_name = 'Chưa xác minh'

                    models.append({
                        "filename": file,
                        "model_name": b.get('model_name', 'XGBoost'),
                        "version": b.get('version', 'v1.0'),
                        "train_date_raw": sort_timestamp,
                        "train_date": train_date_str,
                        "mae": round(float(b.get('mae', 574.5)), 1),
                        # Giữ mape để frontend/phiên bản cũ không bị gãy.
                        "mape": metric_value,
                        "metric_name": metric_name,
                        "metric_value": metric_value,
                        "model_status": b.get('model_status', 'offline'),
                        "is_active": (file == active_model)
                    })
                except Exception as e:
                    print(f"Lỗi đọc file mô hình {file}: {e}")
                    pass
                    
        # SẮP XẾP THEO MỐC THỜI GIAN THỰC TẾ (CHRONOLOGICAL) TRƯỚC
        models.sort(key=lambda x: x['train_date_raw'], reverse=True)
        
        # XÓA KEY ẨN TRÁNH LỖI KHI CHUYỂN ĐỔI SANG JSON GỬI ĐI
        for m in models:
            m.pop('train_date_raw', None)
            
        return jsonify({"models": models})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ─── API 2: Huấn luyện mô hình Challenger mới (Không kích hoạt tự động) ──────
def get_adaptive_xgb_params(n_samples):
    """
    Tự động điều chỉnh siêu tham số XGBoost dựa trên quy mô dữ liệu thực tế (số lượng dòng).
    Đảm bảo mô hình tự động chuyển đổi từ cấu hình chống overfit (khi ít dữ liệu)
    sang cấu hình học sâu, nắm bắt chi tiết (khi dữ liệu lớn theo năm tháng).
    """
    if n_samples < 500:
        # GIAI ĐOẠN ĐẦU (Dữ liệu dưới 1.5 năm): Khống chế overfit tối đa
        return {
            "n_estimators": 150,
            "max_depth": 3,
            "learning_rate": 0.05,
            "subsample": 0.7,
            "colsample_bytree": 0.7,
            "reg_alpha": 15.0,
            "reg_lambda": 20.0,
            "min_child_weight": 4,
            "random_state": 42,
            "n_jobs": -1
        }
    elif n_samples < 1200:
        # GIAI ĐOẠN TRUNG HẠN (Dữ liệu từ 1.5 đến 3 năm): Tăng nhẹ dung lượng mô hình
        return {
            "n_estimators": 250,
            "max_depth": 4,
            "learning_rate": 0.03,
            "subsample": 0.75,
            "colsample_bytree": 0.75,
            "reg_alpha": 10.0,
            "reg_lambda": 15.0,
            "min_child_weight": 6,
            "random_state": 42,
            "n_jobs": -1
        }
    else:
        # GIAI ĐOẠN DÀI HẠN (Dữ liệu trên 3 năm): Khai thác triệt để các mẫu hình phức tạp
        return {
            "n_estimators": 400,
            "max_depth": 5,
            "learning_rate": 0.02,
            "subsample": 0.8,
            "colsample_bytree": 0.8,
            "reg_alpha": 5.0,
            "reg_lambda": 10.0,
            "min_child_weight": 8,
            "random_state": 42,
            "n_jobs": -1
        }


def _sanitize_import_operator(value):
    # Tên người thực hiện là tự khai báo; không xem đây là xác thực danh tính.
    if value is None:
        return None
    cleaned = " ".join(str(value).replace("\x00", "").split())
    return cleaned[:80] or None


def _write_import_audit_log(record):
    # Một audit record bất biến cho mỗi import/no-op, ghi file JSON atomic.
    import_id = str(record.get("import_id", "")).lower()
    if len(import_id) != 32 or not all(ch in "0123456789abcdef" for ch in import_id):
        raise ValueError("Import ID không hợp lệ.")
    os.makedirs(IMPORT_LOGS_DIR, exist_ok=True)
    destination = os.path.join(IMPORT_LOGS_DIR, f"import_{import_id}.json")
    with IMPORT_LOG_LOCK:
        if os.path.exists(destination):
            raise FileExistsError("Import log đã tồn tại; không ghi đè audit record.")
        _atomic_json_dump(record, destination)
    return destination


def _read_import_audit_log(import_id):
    # Chỉ chấp nhận UUID hex; không cho phép truy cập path tùy ý.
    import_id = str(import_id or "").strip().lower()
    if len(import_id) != 32 or not all(ch in "0123456789abcdef" for ch in import_id):
        return None
    path = os.path.join(IMPORT_LOGS_DIR, f"import_{import_id}.json")
    if not os.path.isfile(path):
        return None
    with open(path, "r", encoding="utf-8") as source:
        payload = json.load(source)
    return payload if payload.get("import_id") == import_id else None


def _list_import_audit_logs(limit=IMPORT_LOGS_LIMIT_DEFAULT):
    # Trả về các audit record mới nhất; API chỉ đọc, không có thao tác sửa/xóa.
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = IMPORT_LOGS_LIMIT_DEFAULT
    limit = max(1, min(limit, IMPORT_LOGS_LIMIT_MAX))
    if not os.path.isdir(IMPORT_LOGS_DIR):
        return []

    paths = []
    for filename in os.listdir(IMPORT_LOGS_DIR):
        if not filename.startswith("import_") or not filename.endswith(".json"):
            continue
        path = os.path.join(IMPORT_LOGS_DIR, filename)
        if os.path.isfile(path):
            try:
                paths.append((os.path.getmtime(path), path))
            except OSError:
                continue
    paths.sort(key=lambda item: item[0], reverse=True)

    records = []
    for _, path in paths[:limit]:
        try:
            with open(path, "r", encoding="utf-8") as source:
                record = json.load(source)
            if isinstance(record, dict) and record.get("import_id"):
                records.append(record)
        except (OSError, ValueError, json.JSONDecodeError):
            app.logger.exception("Bỏ qua import log hỏng: %s", os.path.basename(path))
    return records


def _build_import_audit_record(
    upload_report, conflict_policy, identity, operator_name,
    history_before_sha256, history_after_sha256, status, active_model_before,
    model_info=None
):
    # Lưu đầy đủ các ngày để có thể kiểm tra giá trị trước/sau, không chỉ 10 dòng preview.
    upload = upload_report.get("upload", {})
    unchanged_dates = list(upload_report.get("unchanged_overlap_dates", upload_report.get("unchanged_overlap_dates_sample", [])))
    conflict_details = list(upload_report.get("conflict_details", upload_report.get("conflict_samples", [])))
    new_records = list(upload_report.get("new_records", []))

    conflicts = []
    for item in conflict_details:
        used_upload = conflict_policy == "use_uploaded"
        conflicts.append({
            "date": item.get("date"),
            "actual_before": float(item.get("existing_actual")),
            "actual_uploaded": float(item.get("uploaded_actual")),
            "actual_after": float(item.get("uploaded_actual" if used_upload else "existing_actual")),
            "resolution": "uploaded_value_applied" if used_upload else "existing_value_kept"
        })

    rows_added = [{"date": item.get("date"), "actual_after": float(item.get("actual"))} for item in new_records]
    applied_conflicts = sum(1 for item in conflicts if item["resolution"] == "uploaded_value_applied")
    kept_conflicts = len(conflicts) - applied_conflicts
    imported_at = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    history_rows_before = int(upload_report.get("history", {}).get("rows_history", 0))

    # ── Danh tính người thực hiện (P2-1/P2-4) ────────────────────────────────
    # CHỈ lấy từ principal backend đã xác thực (`Identity` do middleware RBAC
    # resolve mỗi request). Client không bao giờ được quyết định user_id,
    # username hay identity_verified — tên tự khai báo (operator_name) chỉ là
    # ghi chú, nằm riêng ở self_declared_name.
    # user_id/username/self_declared_name là key ADDITIVE trong JSON record
    # (schema_version giữ 1); reader dùng .get() nên record CŨ (self_declared,
    # chưa có user_id) vẫn đọc nguyên trạng và không bị hiểu nhầm thành verified.
    if identity is None or getattr(identity, "user", None) is None:
        raise ValueError(
            "Import audit yêu cầu principal đã xác thực — fail-closed, "
            "không ghi audit giả danh tính."
        )
    _actor = identity.user
    _session_kind = getattr(getattr(identity, "auth_session", None), "kind", None)

    return {
        "schema_version": 1,
        "import_id": uuid.uuid4().hex,
        "status": status,
        "imported_at_utc": imported_at,
        "source": {
            "filename": os.path.basename(str(upload.get("filename") or "unknown")),
            "format": os.path.splitext(str(upload.get("filename") or ""))[1].lower().lstrip("."),
            "source_file_sha256": upload.get("source_file_sha256"),
            "canonical_upload_sha256": upload_report.get("upload_fingerprint")
        },
        "operator": {
            "user_id": _actor.id,
            "username": _actor.username,
            "display_name": _actor.display_name or _actor.username,
            "self_declared_name": operator_name or None,
            "identity_verified": True,
            "identification_method": (
                f"authenticated_{_session_kind}" if _session_kind
                else "authenticated_session"
            ),
            "note": (
                "Danh tính lấy từ phiên đăng nhập do backend xác thực (RBAC). "
                "self_declared_name (nếu có) chỉ là ghi chú bổ sung do người thao "
                "tác tự khai, KHÔNG dùng để xác thực hay quyết định identity_verified."
            )
        },
        "date_range": {"start": upload.get("date_start"), "end": upload.get("date_end")},
        "upload_summary": {
            "rows_uploaded": int(upload.get("rows_uploaded", 0)),
            "empty_rows_skipped": int(upload.get("empty_rows_skipped", 0)),
            "actual_sum": float(upload.get("actual_sum", 0.0)),
            "zero_actual_days": int(upload.get("zero_actual_days", 0)),
            "non_integer_actual_days": int(upload.get("non_integer_actual_days", 0)),
            "upload_gap_count": int(upload.get("upload_gap_count", 0)),
            "upload_gap_sample": list(upload.get("upload_gap_sample", []))
        },
        "validation_warnings": list(upload_report.get("warnings", [])),
        "comparison": {
            "new_days_count": int(upload_report.get("new_days_count", 0)),
            "unchanged_days_count": int(upload_report.get("unchanged_overlap_days_count", 0)),
            "unchanged_dates": unchanged_dates,
            "conflict_days_count": int(upload_report.get("conflict_days_count", 0)),
            "conflicts_applied_count": int(applied_conflicts),
            "conflicts_kept_count": int(kept_conflicts),
            "conflict_policy": conflict_policy,
            "added_records": rows_added,
            "conflict_records": conflicts
        },
        "history": {
            "rows_before": history_rows_before,
            "rows_after": history_rows_before + len(rows_added),
            "sha256_before": history_before_sha256,
            "sha256_after": history_after_sha256
        },
        "model": model_info,
        "active_model_before": active_model_before,
        "active_model_after": active_model_before,
        "created_by_authenticated_user": True
    }


class ActualUploadValidationError(ValueError):
    """Lỗi dữ liệu đầu vào có thể trả trực tiếp cho giao diện upload."""
    def __init__(self, errors):
        self.errors = errors if isinstance(errors, list) else [str(errors)]
        super().__init__("; ".join(self.errors))


def _date_gap_info(date_values):
    """Đếm ngày lịch bị thiếu trong đoạn min-max; không tự suy diễn thành Actual=0."""
    dates = pd.DatetimeIndex(pd.to_datetime(list(date_values))).normalize().unique().sort_values()
    if len(dates) < 2:
        return 0, []
    expected = pd.date_range(dates.min(), dates.max(), freq='D')
    missing = expected.difference(dates)
    return int(len(missing)), [d.strftime('%Y-%m-%d') for d in missing[:10]]


def _read_actual_upload(uploaded_file):
    """Đọc và xác thực file actual mà không ghi bất kỳ dữ liệu nào xuống đĩa."""
    filename = str(getattr(uploaded_file, 'filename', '') or '')
    filename_lower = filename.lower()
    try:
        # Hash byte gốc của file để nhật ký có thể nhận diện đúng nguồn được tải lên.
        source_stream = getattr(uploaded_file, 'stream', uploaded_file)
        source_position = source_stream.tell() if hasattr(source_stream, 'tell') else 0
        source_digest = hashlib.sha256()
        if hasattr(source_stream, 'seek'):
            source_stream.seek(0)
        for chunk in iter(lambda: source_stream.read(1024 * 1024), b''):
            source_digest.update(chunk)
        source_file_sha256 = source_digest.hexdigest()
        if hasattr(source_stream, 'seek'):
            source_stream.seek(source_position)

        if filename_lower.endswith('.csv'):
            raw = pd.read_csv(uploaded_file)
        elif filename_lower.endswith(('.xlsx', '.xls')):
            raw = pd.read_excel(uploaded_file)
        else:
            raise ActualUploadValidationError(
                "Định dạng tệp không hợp lệ. Chỉ hỗ trợ CSV hoặc Excel (.xlsx / .xls)."
            )
    except ActualUploadValidationError:
        raise
    except Exception as exc:
        raise ActualUploadValidationError(
            f"Không thể đọc file tải lên. Hãy kiểm tra file có bị hỏng hoặc sai định dạng không ({exc})."
        )

    normalized_columns = [str(column).strip().lower() for column in raw.columns]
    if len(normalized_columns) != len(set(normalized_columns)):
        raise ActualUploadValidationError(
            "Tên cột bị trùng sau khi chuẩn hóa (ví dụ Date và date). Hãy giữ mỗi cột một tên duy nhất."
        )
    raw.columns = normalized_columns
    if not {'date', 'actual'}.issubset(raw.columns):
        raise ActualUploadValidationError(
            "File tải lên bắt buộc phải chứa hai cột 'date' và 'actual'."
        )

    data = raw[['date', 'actual']].copy()
    data['_source_row'] = np.arange(len(data)) + 2  # hàng 1 là header
    for column in ('date', 'actual'):
        data[column] = data[column].map(
            lambda value: np.nan if isinstance(value, str) and not value.strip() else value
        )

    fully_empty = data[['date', 'actual']].isna().all(axis=1)
    empty_rows_skipped = int(fully_empty.sum())
    data = data.loc[~fully_empty].copy()
    if data.empty:
        raise ActualUploadValidationError("File tải lên không có dòng dữ liệu date/actual.")

    parsed_dates = data['date'].apply(parse_date)
    numeric_actual = pd.to_numeric(data['actual'], errors='coerce')
    errors = []

    missing_date_rows = data.loc[data['date'].isna(), '_source_row'].astype(int).tolist()
    invalid_date_mask = parsed_dates.isna() & data['date'].notna()
    invalid_date_rows = data.loc[invalid_date_mask, '_source_row'].astype(int).tolist()
    missing_actual_rows = data.loc[data['actual'].isna(), '_source_row'].astype(int).tolist()
    invalid_number_mask = numeric_actual.isna() & data['actual'].notna()
    invalid_number_rows = data.loc[invalid_number_mask, '_source_row'].astype(int).tolist()

    if missing_date_rows:
        errors.append(f"Thiếu ngày tại {len(missing_date_rows)} dòng (ví dụ hàng {missing_date_rows[:5]}).")
    if invalid_date_rows:
        errors.append(f"Không đọc được ngày tại {len(invalid_date_rows)} dòng (ví dụ hàng {invalid_date_rows[:5]}).")
    if missing_actual_rows:
        errors.append(f"Thiếu Actual tại {len(missing_actual_rows)} dòng (ví dụ hàng {missing_actual_rows[:5]}).")
    if invalid_number_rows:
        errors.append(f"Actual không phải số tại {len(invalid_number_rows)} dòng (ví dụ hàng {invalid_number_rows[:5]}).")

    finite_mask = numeric_actual.notna() & np.isfinite(numeric_actual.astype(float))
    nonfinite_rows = data.loc[numeric_actual.notna() & ~finite_mask, '_source_row'].astype(int).tolist()
    if nonfinite_rows:
        errors.append(f"Actual chứa giá trị vô hạn tại {len(nonfinite_rows)} dòng (ví dụ hàng {nonfinite_rows[:5]}).")

    negative_mask = numeric_actual.notna() & (numeric_actual < 0)
    negative_rows = data.loc[negative_mask, '_source_row'].astype(int).tolist()
    if negative_rows:
        errors.append(f"Actual âm tại {len(negative_rows)} dòng (ví dụ hàng {negative_rows[:5]}). Số lượt khám không được âm.")

    valid_date_values = pd.DatetimeIndex(pd.to_datetime(parsed_dates[parsed_dates.notna()])).normalize()
    duplicated_mask = valid_date_values.duplicated(keep=False)
    if duplicated_mask.any():
        duplicate_dates = [
            d.strftime('%Y-%m-%d') for d in valid_date_values[duplicated_mask].unique()[:5]
        ]
        errors.append(
            "File có nhiều dòng cho cùng một ngày: " + ', '.join(duplicate_dates)
            + ". Hãy gộp/xác minh trước; hệ thống không tự cộng các dòng trùng."
        )

    if errors:
        raise ActualUploadValidationError(errors)

    original_order = pd.DatetimeIndex(valid_date_values)
    out_of_order = not original_order.is_monotonic_increasing
    clean = pd.DataFrame({
        'date': pd.DatetimeIndex(pd.to_datetime(parsed_dates)).normalize(),
        'actual': numeric_actual.astype(float).to_numpy()
    }).sort_values('date')
    clean = clean.reset_index(drop=True)

    gap_count, gap_sample = _date_gap_info(clean['date'])
    non_integer_count = int((~np.isclose(clean['actual'].to_numpy(), np.round(clean['actual'].to_numpy()))).sum())
    stats = {
        'filename': os.path.basename(filename),
        'source_file_sha256': source_file_sha256,
        'rows_uploaded': int(len(clean)),
        'empty_rows_skipped': empty_rows_skipped,
        'date_start': clean['date'].min().strftime('%Y-%m-%d'),
        'date_end': clean['date'].max().strftime('%Y-%m-%d'),
        'actual_sum': float(clean['actual'].sum()),
        'actual_min': float(clean['actual'].min()),
        'actual_max': float(clean['actual'].max()),
        'zero_actual_days': int((clean['actual'] == 0).sum()),
        'non_integer_actual_days': non_integer_count,
        'out_of_order': bool(out_of_order),
        'upload_gap_count': gap_count,
        'upload_gap_sample': gap_sample
    }
    return clean, stats


def _read_existing_history_for_upload():
    """Đọc history và chặn trường hợp sẽ âm thầm loại bỏ dòng lỗi/ngày trùng."""
    if not os.path.exists(hist_path):
        raise ActualUploadValidationError("Không tìm thấy model/historical_data.csv để ghép dữ liệu.")
    try:
        # Đọc một snapshot byte duy nhất để fingerprint và dữ liệu parse luôn khớp nhau.
        with open(hist_path, "rb") as history_file:
            history_bytes = history_file.read()
        history_fingerprint = hashlib.sha256(history_bytes).hexdigest()
        raw = pd.read_csv(io.BytesIO(history_bytes))
    except Exception as exc:
        raise ActualUploadValidationError(f"Không đọc được historical_data.csv: {exc}")

    normalized_columns = [str(column).strip().lower() for column in raw.columns]
    if len(normalized_columns) != len(set(normalized_columns)):
        raise ActualUploadValidationError("historical_data.csv có tên cột trùng sau khi chuẩn hóa.")
    raw.columns = normalized_columns
    if not {'date', 'actual'}.issubset(raw.columns):
        raise ActualUploadValidationError("historical_data.csv phải có hai cột date và actual.")

    history = raw[['date', 'actual']].copy()
    for column in ('date', 'actual'):
        history[column] = history[column].map(
            lambda value: np.nan if isinstance(value, str) and not value.strip() else value
        )
    fully_empty = history.isna().all(axis=1)
    history = history.loc[~fully_empty].copy()
    parsed_dates = history['date'].apply(parse_date)
    numeric_actual = pd.to_numeric(history['actual'], errors='coerce')

    errors = []
    invalid_mask = parsed_dates.isna() | numeric_actual.isna()
    finite_mask = numeric_actual.notna() & np.isfinite(numeric_actual.astype(float))
    invalid_mask = invalid_mask | (numeric_actual.notna() & ~finite_mask)
    negative_mask = numeric_actual.notna() & (numeric_actual < 0)
    if invalid_mask.any():
        errors.append(f"historical_data.csv có {int(invalid_mask.sum())} dòng date/actual không hợp lệ.")
    if negative_mask.any():
        errors.append(f"historical_data.csv có {int(negative_mask.sum())} dòng Actual âm.")

    valid_dates = pd.DatetimeIndex(pd.to_datetime(parsed_dates[parsed_dates.notna()])).normalize()
    duplicates = valid_dates[valid_dates.duplicated(keep=False)].unique()
    if len(duplicates):
        examples = [d.strftime('%Y-%m-%d') for d in duplicates[:5]]
        errors.append(
            "historical_data.csv có ngày trùng: " + ', '.join(examples)
            + ". Cần xử lý rõ các dòng lịch sử trước khi nhập thêm; hệ thống không tự chọn dòng để bỏ."
        )
    if errors:
        raise ActualUploadValidationError(errors)

    clean = pd.DataFrame({
        'date': pd.DatetimeIndex(pd.to_datetime(parsed_dates)).normalize(),
        'actual': numeric_actual.astype(float).to_numpy()
    }).sort_values('date').reset_index(drop=True)
    if clean.empty:
        raise ActualUploadValidationError('historical_data.csv không có dữ liệu date/actual hợp lệ.')
    gap_count, gap_sample = _date_gap_info(clean['date'])
    stats = {
        'rows_history': int(len(clean)),
        'date_start': clean['date'].min().strftime('%Y-%m-%d') if not clean.empty else None,
        'date_end': clean['date'].max().strftime('%Y-%m-%d') if not clean.empty else None,
        'history_gap_count': gap_count,
        'history_gap_sample': gap_sample,
        'history_fingerprint': history_fingerprint
    }
    return clean, stats


def _canonical_actual_fingerprint(df_new):
    """Fingerprint ổn định của nội dung date/actual đã chuẩn hóa từ file upload."""
    canonical = df_new[['date', 'actual']].copy().sort_values('date').reset_index(drop=True)
    canonical['date'] = pd.to_datetime(canonical['date']).dt.strftime('%Y-%m-%d')
    payload = canonical.to_csv(index=False, lineterminator='\n', float_format='%.17g')
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()


def _classify_actual_overlaps(df_old, df_new):
    """Phân loại ngày overlap thành Actual giống nhau và Actual xung đột."""
    old_values = df_old.set_index('date')['actual'].to_dict()
    new_values = df_new.set_index('date')['actual'].to_dict()
    overlap_dates = sorted(set(old_values).intersection(new_values))

    unchanged_dates = []
    conflict_details = []
    for day in overlap_dates:
        old_value = float(old_values[day])
        new_value = float(new_values[day])
        # Dung sai cực nhỏ chỉ để hấp thụ sai số biểu diễn float; không làm tròn nghiệp vụ.
        if np.isclose(old_value, new_value, rtol=0.0, atol=1e-9):
            unchanged_dates.append(day)
        else:
            conflict_details.append({
                'date': pd.Timestamp(day).strftime('%Y-%m-%d'),
                'existing_actual': old_value,
                'uploaded_actual': new_value,
                'difference': new_value - old_value
            })

    return overlap_dates, unchanged_dates, conflict_details


def _merge_actual_history(df_old, df_new, conflict_policy='keep_existing'):
    """Ghép dữ liệu an toàn: thêm ngày mới; overlap chỉ thay khi policy yêu cầu."""
    if conflict_policy not in ('keep_existing', 'use_uploaded'):
        raise ValueError("Chính sách xử lý ngày xung đột không hợp lệ.")

    old = df_old[['date', 'actual']].copy().set_index('date')
    new = df_new[['date', 'actual']].copy().set_index('date')
    new_dates = new.index.difference(old.index)
    additions = new.loc[new_dates]
    combined = pd.concat([old, additions])

    if conflict_policy == 'use_uploaded':
        # Chỉ các ngày upload đã có trong history được thay; ngày giống nhau không đổi.
        overlap = new.index.intersection(old.index)
        if len(overlap):
            combined.loc[overlap, 'actual'] = new.loc[overlap, 'actual'].to_numpy()

    combined.index.name = 'date'
    return combined.reset_index().sort_values('date').reset_index(drop=True)


def _build_actual_upload_preview(uploaded_file):
    df_new, upload_stats = _read_actual_upload(uploaded_file)
    df_old, history_stats = _read_existing_history_for_upload()

    overlap_dates, unchanged_dates, conflict_details = _classify_actual_overlaps(df_old, df_new)
    old_dates = set(pd.DatetimeIndex(df_old['date']))
    new_dates = set(pd.DatetimeIndex(df_new['date']))
    new_only_count = len(new_dates - old_dates)
    conflict_days_count = len(conflict_details)
    unchanged_days_count = len(unchanged_dates)

    # Preview giả định an toàn: ngày cũ được giữ nguyên cho đến khi người dùng chọn.
    # Gap chỉ phụ thuộc tập ngày nên kết quả không đổi theo lựa chọn conflict policy.
    combined = _merge_actual_history(df_old, df_new, conflict_policy='keep_existing')
    combined_gap_count, combined_gap_sample = _date_gap_info(combined['date'])
    upload_fingerprint = _canonical_actual_fingerprint(df_new)

    warnings = []
    if upload_stats['upload_gap_count']:
        warnings.append(
            f"File upload thiếu {upload_stats['upload_gap_count']} ngày bên trong khoảng "
            f"{upload_stats['date_start']} đến {upload_stats['date_end']}. Không tự động điền 0. "
            f"Ví dụ: {', '.join(upload_stats['upload_gap_sample'])}."
        )
    if history_stats['history_gap_count']:
        warnings.append(
            f"Lịch sử hiện tại đã có {history_stats['history_gap_count']} ngày khuyết trong khoảng "
            f"{history_stats['date_start']} đến {history_stats['date_end']}; ví dụ: {', '.join(history_stats['history_gap_sample'])}."
        )
    if combined_gap_count:
        warnings.append(
            f"Sau khi ghép, chuỗi vẫn thiếu {combined_gap_count} ngày trong khoảng "
            f"{combined['date'].min().strftime('%Y-%m-%d')} đến {combined['date'].max().strftime('%Y-%m-%d')}. "
            f"Ví dụ: {', '.join(combined_gap_sample)}. Hệ thống không tự sinh Actual=0 cho các ngày này."
        )
    if upload_stats['zero_actual_days']:
        warnings.append(
            f"Có {upload_stats['zero_actual_days']} ngày Actual=0. Giá trị 0 được giữ là số liệu thực tế hợp lệ, không phải ngày thiếu dữ liệu."
        )
    if upload_stats['non_integer_actual_days']:
        warnings.append(
            f"Có {upload_stats['non_integer_actual_days']} giá trị Actual không nguyên. Hãy xác minh vì số lượt khám thường là số đếm nguyên; hệ thống không tự làm tròn."
        )
    if upload_stats['out_of_order']:
        warnings.append("Ngày trong file không theo thứ tự tăng dần; hệ thống sẽ sắp xếp theo ngày trước khi ghép.")
    if unchanged_days_count:
        warnings.append(
            f"Có {unchanged_days_count} ngày đã tồn tại và Actual giống dữ liệu hiện tại. Các dòng này sẽ được bỏ qua, không ghi đè."
        )
    if conflict_days_count:
        warnings.append(
            f"Có {conflict_days_count} ngày đã tồn tại nhưng Actual khác dữ liệu hiện tại. Bạn phải chọn giữ dữ liệu cũ hoặc sử dụng giá trị upload; hệ thống không tự ghi đè."
        )
    warnings.append(
        "File chỉ có date và actual nên hệ thống không thể tự xác minh cơ sở/đơn vị/phạm vi báo cáo. "
        "Hãy đối chiếu nguồn trích xuất; ghi nhận riêng mọi thay đổi phạm vi (ví dụ gộp cơ sở) trước khi retrain."
    )

    has_potential_changes = bool(new_only_count > 0 or conflict_days_count > 0)
    report = {
        'upload': upload_stats,
        'history': history_stats,
        'overlap_days_count': int(len(overlap_dates)),
        'overlap_dates_sample': [d.strftime('%Y-%m-%d') for d in overlap_dates[:10]],
        'unchanged_overlap_days_count': int(unchanged_days_count),
        'unchanged_overlap_dates_sample': [d.strftime('%Y-%m-%d') for d in unchanged_dates[:10]],
        'unchanged_overlap_dates': [d.strftime('%Y-%m-%d') for d in unchanged_dates],
        'conflict_days_count': int(conflict_days_count),
        'conflict_samples': conflict_details[:10],
        'conflict_details': conflict_details,
        'new_days_count': int(new_only_count),
        'new_records': [
            {'date': pd.Timestamp(row.date).strftime('%Y-%m-%d'), 'actual': float(row.actual)}
            for row in df_new.loc[~df_new['date'].isin(df_old['date'])].itertuples(index=False)
        ],
        'has_potential_changes': has_potential_changes,
        'combined_rows': int(len(combined)),
        'combined_gap_count': int(combined_gap_count),
        'combined_gap_sample': combined_gap_sample,
        'can_retrain': bool(combined_gap_count == 0 and has_potential_changes),
        'history_fingerprint': history_stats['history_fingerprint'],
        'upload_fingerprint': upload_fingerprint,
        'warnings': warnings,
        'upload_policy': (
            'New dates are inserted; same-date/same-Actual rows are skipped; '
            'same-date/different-Actual rows require explicit keep_existing or use_uploaded selection. '
            'Duplicate dates inside upload are rejected.'
        )
    }
    return df_new, df_old, report


def _public_actual_upload_report(report):
    """Ẩn row-level records dùng riêng cho audit log khỏi payload preview/retrain."""
    private_fields = {'unchanged_overlap_dates', 'conflict_details', 'new_records'}
    return {key: value for key, value in report.items() if key not in private_fields}


@app.route('/api/import-logs', methods=['GET'])
@require_permission("importlog.view")
def get_import_logs():
    # Danh sách lần nhập gần nhất; audit record chỉ đọc, không có API sửa/xóa.
    limit = request.args.get('limit', IMPORT_LOGS_LIMIT_DEFAULT)
    records = _list_import_audit_logs(limit)
    summaries = []
    for record in records:
        upload = record.get('upload_summary', {})
        comparison = record.get('comparison', {})
        model_info = record.get('model') or {}
        summaries.append({
            'import_id': record.get('import_id'),
            'status': record.get('status'),
            'imported_at_utc': record.get('imported_at_utc'),
            'filename': record.get('source', {}).get('filename'),
            'operator_name': record.get('operator', {}).get('display_name'),
            'operator_verified': bool(record.get('operator', {}).get('identity_verified')),
            'rows_uploaded': upload.get('rows_uploaded', 0),
            'new_days_count': comparison.get('new_days_count', 0),
            'unchanged_days_count': comparison.get('unchanged_days_count', 0),
            'conflict_days_count': comparison.get('conflict_days_count', 0),
            'conflicts_applied_count': comparison.get('conflicts_applied_count', 0),
            'conflicts_kept_count': comparison.get('conflicts_kept_count', 0),
            'conflict_policy': comparison.get('conflict_policy'),
            'model_filename': model_info.get('filename'),
            'mae': model_info.get('mae'),
            'wape_pct': model_info.get('wape_pct')
        })
    return jsonify({'success': True, 'logs': summaries, 'count': len(summaries)})


@app.route('/api/import-logs/<import_id>', methods=['GET'])
@require_permission("importlog.view")
def get_import_log_detail(import_id):
    record = _read_import_audit_log(import_id)
    if record is None:
        return jsonify({'success': False, 'error': 'Không tìm thấy Import Log.'}), 404
    return jsonify({'success': True, 'log': record})


@app.route('/api/validate-upload', methods=['POST'])
@require_permission("data.validate", deny_action="data.validate")
def validate_actual_upload():
    if 'file' not in request.files:
        return jsonify({'success': False, 'errors': ['Không tìm thấy file dữ liệu tải lên.']}), 400
    uploaded_file = request.files['file']
    if uploaded_file.filename == '':
        return jsonify({'success': False, 'errors': ['Tên file không hợp lệ.']}), 400
    try:
        _, _, report = _build_actual_upload_preview(uploaded_file)
        return jsonify({'success': True, 'report': _public_actual_upload_report(report)})
    except ActualUploadValidationError as exc:
        return jsonify({'success': False, 'errors': exc.errors, 'error': str(exc)}), 400
    except Exception as exc:
        app.logger.exception('Lỗi kiểm tra dữ liệu upload')
        return jsonify({'success': False, 'errors': [f'Không thể kiểm tra file: {str(exc)}']}), 500


@app.route('/api/retrain', methods=['POST'])
@require_permission("data.upload", "model.retrain", deny_action="model.retrain")
def retrain_model():
    """Tạo Challenger mới; tuyệt đối không thay đổi model đang Active."""
    global df_hist

    # Fail-closed (P2-1/P2-4): bắt buộc principal đã xác thực TRƯỚC khi đọc file
    # hay ghi audit. @require_permission phía trên thường bảo đảm điều này,
    # kiểm lại tường minh để không bao giờ ghi audit với danh tính giả/thiếu.
    identity = getattr(g, "identity", None)
    if identity is None or getattr(identity, "user", None) is None:
        return jsonify({"error": "Yêu cầu đăng nhập",
                        "code": "unauthenticated"}), 401

    if 'file' not in request.files:
        return jsonify({"error": "Không tìm thấy file dữ liệu tải lên."}), 400

    uploaded_file = request.files['file']
    if uploaded_file.filename == '':
        return jsonify({"error": "Tên file không hợp lệ."}), 400

    try:
        # Chỉ tiếp nhận quyết định conflict từ các lựa chọn được định nghĩa rõ.
        conflict_policy = str(request.form.get('conflict_policy', '') or '').strip()
        preview_history_fingerprint = str(request.form.get('history_fingerprint', '') or '').strip()
        preview_upload_fingerprint = str(request.form.get('upload_fingerprint', '') or '').strip()
        operator_name = _sanitize_import_operator(request.form.get('operator_name', ''))

        try:
            df_new, df_old, upload_report = _build_actual_upload_preview(uploaded_file)
        except ActualUploadValidationError as exc:
            return jsonify({"success": False, "error": str(exc), "errors": exc.errors}), 400

        # Buộc request Retrain phải đi sau một lần preview mới và đúng cùng nội dung file/history.
        if (
            not preview_history_fingerprint
            or not preview_upload_fingerprint
            or preview_history_fingerprint != upload_report.get('history_fingerprint')
            or preview_upload_fingerprint != upload_report.get('upload_fingerprint')
        ):
            return jsonify({
                "success": False,
                "code": "preview_stale",
                "error": "Dữ liệu lịch sử hoặc file upload đã khác với lần kiểm tra trước. Hãy bấm Kiểm tra dữ liệu lại trước khi Retrain."
            }), 409

        conflict_days_count = int(upload_report.get('conflict_days_count', 0))
        if conflict_days_count and conflict_policy not in ('keep_existing', 'use_uploaded'):
            return jsonify({
                "success": False,
                "code": "conflict_decision_required",
                "requires_conflict_resolution": True,
                "error": "File có ngày trùng nhưng Actual khác dữ liệu hiện tại. Hãy chọn cách xử lý xung đột rồi xác nhận lại.",
                "upload_summary": _public_actual_upload_report(upload_report)
            }), 409
        if not conflict_policy:
            conflict_policy = 'keep_existing'
        if conflict_policy not in ('keep_existing', 'use_uploaded'):
            return jsonify({"success": False, "error": "Lựa chọn xử lý ngày xung đột không hợp lệ."}), 400

        # Không tạo Challenger nếu file chỉ chứa các bản ghi đã tồn tại với Actual giống nhau,
        # hoặc người dùng chọn giữ lịch sử và không có ngày mới để bổ sung.
        has_new_dates = int(upload_report.get('new_days_count', 0)) > 0
        has_selected_corrections = conflict_days_count > 0 and conflict_policy == 'use_uploaded'
        if not has_new_dates and not has_selected_corrections:
            # Ghi audit event no-op để vẫn lưu dấu vết lần nhập đã được rà soát.
            # Không ghi historical_data.csv và không tạo Challenger.
            with MODEL_STATE_LOCK:
                current_history_fingerprint = _sha256_file(hist_path) if os.path.exists(hist_path) else None
                if current_history_fingerprint != preview_history_fingerprint:
                    return jsonify({
                        "success": False,
                        "code": "history_changed_during_training",
                        "error": "historical_data.csv đã thay đổi sau lần kiểm tra. Hãy kiểm tra file lại trước khi tiếp tục."
                    }), 409
                active_before_noop = get_active_model_filename()
                no_change_record = _build_import_audit_record(
                    upload_report=upload_report,
                    conflict_policy=conflict_policy,
                    identity=identity,
                    operator_name=operator_name,
                    history_before_sha256=current_history_fingerprint,
                    history_after_sha256=current_history_fingerprint,
                    status="no_changes",
                    active_model_before=active_before_noop,
                    model_info=None
                )
                _write_import_audit_log(no_change_record)
            return jsonify({
                "success": True,
                "no_changes": True,
                "message": "Không có thay đổi dữ liệu được áp dụng. Các ngày Actual giống nhau đã được bỏ qua; không ghi historical_data.csv và không tạo Challenger. Lần nhập đã được ghi vào Import Log.",
                "active_model": active_before_noop,
                "import_log_id": no_change_record['import_id'],
                "upload_summary": _public_actual_upload_report(upload_report)
            })

        if int(upload_report.get('combined_gap_count', 0)) > 0:
            gap_count = int(upload_report.get('combined_gap_count', 0))
            gap_examples = ', '.join(upload_report.get('combined_gap_sample', []))
            return jsonify({
                "success": False,
                "error": (
                    f"Chưa thể retrain vì chuỗi Actual sau khi ghép còn thiếu {gap_count} ngày lịch. "
                    f"Hãy bổ sung Actual thật hoặc Actual=0 đã xác minh cho các ngày đó. Ví dụ: {gap_examples}."
                ),
                "upload_summary": _public_actual_upload_report(upload_report)
            }), 400

        df_new = df_new[['date', 'actual']].copy()
        df_old = df_old[['date', 'actual']].copy()
        df_all = _merge_actual_history(df_old, df_new, conflict_policy=conflict_policy).set_index('date')
        df_all = df_all[['actual']]
        df_all.index.name = 'date'

        # Tạo feature giống logic hiện tại; chưa thay đổi thuật toán/siêu tham số
        # trong đợt sửa vòng đời model này để phép thử chỉ tập trung vào Active/Challenger.
        df_features = df_all.copy()
        df_features['lag_1'] = df_features['actual'].shift(1)
        df_features['lag_7'] = df_features['actual'].shift(7)
        df_features['lag_30'] = df_features['actual'].shift(30)
        df_features['rolling_mean_7'] = df_features['actual'].shift(1).rolling(window=7).mean()
        df_features['dayofweek'] = df_features.index.dayofweek
        df_features['month'] = df_features.index.month
        df_features['day'] = df_features.index.day
        df_features['is_weekend'] = df_features['dayofweek'].apply(lambda value: 1 if value >= 5 else 0)
        df_features['is_holiday'] = df_features.index.to_series().apply(check_is_holiday)
        df_train = df_features.dropna().sort_index()

        # Cần đủ mẫu sau khi tạo lag để chia train/test có ý nghĩa.
        if len(df_train) < 40:
            return jsonify({
                "error": "Dữ liệu sau khi tạo lag còn dưới 40 mẫu. Cần bổ sung chuỗi lịch sử dài hơn để retrain."
            }), 400

        from xgboost import XGBRegressor
        from sklearn.metrics import mean_absolute_error

        test_horizon = 30
        if len(df_train) > test_horizon * 2:
            split_idx = len(df_train) - test_horizon
        else:
            split_idx = int(len(df_train) * 0.8)

        if split_idx <= 0 or split_idx >= len(df_train):
            return jsonify({"error": "Không thể chia dữ liệu train/test với số mẫu hiện tại."}), 400

        df_tr = df_train.iloc[:split_idx]
        df_te = df_train.iloc[split_idx:]

        X_train = df_tr[FEATURES_WITH_HOLIDAY]
        y_train = df_tr['actual']
        X_test = df_te[FEATURES_WITH_HOLIDAY]
        y_test = df_te['actual']

        n_samples = len(df_train)
        adaptive_params = get_adaptive_xgb_params(n_samples)

        # Model đánh giá trên tập holdout.
        eval_model = XGBRegressor(**adaptive_params)
        eval_model.fit(X_train, y_train)
        test_preds = eval_model.predict(X_test)
        new_mae = float(mean_absolute_error(y_test, test_preds))
        new_wape = float(calculate_wape(y_test, test_preds))

        # Model Challenger cuối cùng được fit trên toàn bộ dữ liệu hiện có.
        challenger_model = XGBRegressor(**adaptive_params)
        challenger_model.fit(df_train[FEATURES_WITH_HOLIDAY], df_train['actual'])

        trained_at = datetime.datetime.now()
        max_data_date = df_all.index.max()
        version = f"v{max_data_date.strftime('%d/%m/%y')}"
        date_str = max_data_date.strftime('%d-%m-%Y')
        # Microsecond suffix prevents concurrent/rapid retrains from sharing a bundle path.
        time_str = trained_at.strftime('%Hh%M%S%f')
        new_filename = f"xgb_to_{date_str}_{time_str}.pkl"
        new_bundle_path = os.path.join(bundle_folder, new_filename)

        # Lưu snapshot thực sự đã dùng để train vào bundle. Snapshot này không
        # được dùng làm operational history khi activate/rollback.
        training_snapshot = df_all.reset_index().copy()
        snapshot_csv = training_snapshot.to_csv(index=False, date_format='%Y-%m-%d')
        snapshot_hash = hashlib.sha256(snapshot_csv.encode('utf-8')).hexdigest()

        new_bundle = {
            'model': challenger_model,
            'features': FEATURES_WITH_HOLIDAY.copy(),
            'mae': new_mae,
            'mape': new_wape,  # Tương thích các bundle/frontend cũ.
            'wape': new_wape,
            'metric_name': 'WAPE',
            'train_date': trained_at,
            'version': version,
            'model_name': 'Hospital_XGBoost',
            'model_status': 'challenger',
            'evaluation_method': 'one_step_holdout',
            'evaluation_days': int(len(df_te)),
            'training_rows': int(len(df_train)),
            'training_start_date': df_all.index.min().strftime('%Y-%m-%d'),
            'training_end_date': max_data_date.strftime('%Y-%m-%d'),
            'training_data_sha256': snapshot_hash,
            'training_params': adaptive_params.copy(),
            'training_data': training_snapshot
        }

        # Ghi file Challenger trước. Chỉ sau khi model bundle được lưu thành công
        # mới commit operational history; nếu commit history lỗi thì xóa Challenger.
        _atomic_pickle_dump(new_bundle, new_bundle_path)
        try:
            # Commit history + audit trong cùng vùng khóa. Nếu audit write thất bại,
            # khôi phục byte-for-byte historical_data.csv và hủy Challenger vừa tạo.
            with MODEL_STATE_LOCK:
                if not os.path.exists(hist_path):
                    current_history_fingerprint = None
                    history_before_bytes = b''
                else:
                    with open(hist_path, 'rb') as history_file:
                        history_before_bytes = history_file.read()
                    current_history_fingerprint = hashlib.sha256(history_before_bytes).hexdigest()

                if current_history_fingerprint != preview_history_fingerprint:
                    if os.path.exists(new_bundle_path):
                        os.remove(new_bundle_path)
                    return jsonify({
                        "success": False,
                        "code": "history_changed_during_training",
                        "error": "historical_data.csv đã thay đổi trong lúc huấn luyện. Challenger vừa tạo đã được hủy; hãy kiểm tra dữ liệu lại rồi thử lại."
                    }), 409

                active_model_before = get_active_model_filename()
                model_info = {
                    'filename': new_filename,
                    'mae': round(new_mae, 1),
                    'wape_pct': round(new_wape * 100, 2),
                    'training_start_date': df_all.index.min().strftime('%Y-%m-%d'),
                    'training_end_date': max_data_date.strftime('%Y-%m-%d'),
                    'training_rows': int(len(df_train)),
                    'evaluation_days': int(len(df_te)),
                    'evaluation_method': 'one_step_holdout',
                    'status': 'challenger'
                }
                audit_record = _build_import_audit_record(
                    upload_report=upload_report,
                    conflict_policy=conflict_policy,
                    identity=identity,
                    operator_name=operator_name,
                    history_before_sha256=current_history_fingerprint,
                    history_after_sha256=None,
                    status='applied',
                    active_model_before=active_model_before,
                    model_info=model_info
                )

                _atomic_history_csv_dump(df_all, hist_path)
                audit_record['history']['sha256_after'] = _sha256_file(hist_path)
                audit_record['history']['rows_after'] = int(len(df_all))
                try:
                    _write_import_audit_log(audit_record)
                except Exception:
                    # Audit là một phần bắt buộc của commit; không để Actual thay đổi
                    # nếu không thể ghi dấu vết tương ứng.
                    if history_before_bytes:
                        _atomic_bytes_dump(history_before_bytes, hist_path)
                    elif os.path.exists(hist_path):
                        os.remove(hist_path)
                    raise

                # Actual vận hành/cache chỉ cập nhật sau khi history và audit cùng thành công.
                df_hist = df_all.copy()
                _forecast_cache.clear()
        except Exception:
            if os.path.exists(new_bundle_path):
                os.remove(new_bundle_path)
            raise

        # Không thay đổi model_xgb, features_xgb, MAE/WAPE hay active_model.json.

        return jsonify({
            "success": True,
            "message": "Đã tạo Challenger thành công. Model Active hiện tại vẫn được giữ nguyên; cần bấm Kích hoạt riêng nếu muốn sử dụng Challenger.",
            "filename": new_filename,
            "new_mae": round(new_mae, 1),
            "new_wape": round(new_wape * 100, 2),
            "new_mape": round(new_wape * 100, 2),
            "active_model": get_active_model_filename(),
            "training_start_date": df_all.index.min().strftime('%Y-%m-%d'),
            "training_end_date": max_data_date.strftime('%Y-%m-%d'),
            "training_rows": int(len(df_train)),
            "evaluation_days": int(len(df_te)),
            "upload_summary": _public_actual_upload_report(upload_report),
            "conflict_policy_applied": conflict_policy,
            "import_log_id": audit_record['import_id']
        })

    except Exception as e:
        app.logger.exception("Lỗi khi tạo Challenger")
        return jsonify({"error": f"Lỗi huấn luyện lại: {str(e)}"}), 500


def _is_valid_model_filename(filename):
    """Bundle .pkl hợp lệ: tên trần nằm trực tiếp trong model/, không ẩn file.

    Dùng chung cho /api/activate và /api/delete_model để chặn path traversal:
    basename khác tên gốc (chứa ../), có dấu phân cách (/ hoặc \\) hoặc đường
    dẫn tuyệt đối (os.path.join sẽ bỏ prefix) đều bị từ chối trước khi ghép
    đường dẫn hay đụng tới filesystem.
    """
    if not isinstance(filename, str) or not filename:
        return False
    if os.path.basename(filename) != filename:
        return False
    if "/" in filename or "\\" in filename:
        return False
    if filename.startswith("."):
        return False
    return filename.lower().endswith(".pkl")


# ─── API 3: Kích hoạt model đã được kiểm duyệt ───────────────────────────────
@app.route('/api/activate', methods=['POST'])
@require_login
@synchronized_model_state
def activate_model():
    global model_xgb, mae_xgb, mape_xgb, train_date_xgb
    global version_xgb, model_name_xgb, features_xgb, metric_name_xgb

    data = request.get_json(silent=True) or {}
    filename = data.get("filename")
    if not filename:
        return jsonify({"error": "Không tìm thấy tên file cần kích hoạt."}), 400

    # Chặn path traversal; chỉ được kích hoạt một file .pkl nằm trực tiếp
    # trong thư mục model/.
    if not _is_valid_model_filename(filename):
        return jsonify({"error": "Tên file mô hình không hợp lệ."}), 400

    target_path = os.path.join(bundle_folder, filename)
    if not os.path.isfile(target_path):
        return jsonify({"error": "Mô hình không tồn tại thực tế trên server."}), 404

    try:
        with open(target_path, "rb") as model_file:
            bundle = pickle.load(model_file)

        candidate_model = bundle.get('model')
        default_features = [
            'dayofweek', 'month', 'day', 'is_weekend',
            'lag_1', 'lag_7', 'lag_30', 'rolling_mean_7'
        ]
        candidate_features = bundle.get('features', default_features)

        if candidate_model is None or not callable(getattr(candidate_model, 'predict', None)):
            raise ValueError("Bundle không chứa model có hàm predict().")
        if not isinstance(candidate_features, (list, tuple)) or not candidate_features:
            raise ValueError("Danh sách features trong bundle không hợp lệ.")
        if len(candidate_features) != len(set(candidate_features)):
            raise ValueError("Danh sách features bị trùng tên.")

        supported_features = set(FEATURES_WITH_HOLIDAY)
        if not set(candidate_features).issubset(supported_features):
            raise ValueError(
                "Model có feature mà bộ sinh dự báo hiện tại chưa hỗ trợ: "
                + ', '.join(sorted(set(candidate_features) - supported_features))
            )

        candidate_features = list(candidate_features)
        candidate_mae = float(bundle['mae'])
        candidate_error = float(bundle.get('wape', bundle.get('mape')))
        if not np.isfinite(candidate_mae) or candidate_mae < 0:
            raise ValueError("MAE trong bundle không hợp lệ.")
        if not np.isfinite(candidate_error) or candidate_error < 0:
            raise ValueError("Chỉ số lỗi trong bundle không hợp lệ.")

        candidate_metric_name = bundle.get(
            'metric_name',
            'MAPE (bản gốc)' if filename == 'hospital_xgb_bundle.pkl' and 'mape' in bundle and 'wape' not in bundle else 'Chưa xác minh'
        )
        candidate_train_date = bundle.get('train_date', datetime.datetime.now())
        candidate_version = bundle.get('version', 'v1.1')
        candidate_model_name = bundle.get('model_name', 'Hospital_XGBoost')

        # C3 — quyết nhánh activate/rollback theo train_date đích so với Active
        # hiện hành (đang ổn định vì đã trong MODEL_STATE_LOCK), rồi kiểm quyền
        # động TƯƠI từ DB (§7). Denial xảy ra TRƯỚC mọi mutation: pointer,
        # trạng thái RAM và cache dự báo đều nguyên vẹn.
        def _coerce_train_date(value):
            try:
                ts = pd.Timestamp(value)
            except (TypeError, ValueError):
                return None
            return None if pd.isna(ts) else ts

        candidate_ts = _coerce_train_date(candidate_train_date)
        active_ts = _coerce_train_date(train_date_xgb)
        try:
            newer_than_active = active_ts is None or (
                candidate_ts is not None and candidate_ts > active_ts
            )
        except TypeError:
            newer_than_active = False

        needed_code = ("model.activate" if newer_than_active
                       else "model.rollback")
        denial = require_permission_in_lock(g.identity.user.id, needed_code)
        if denial is not None:
            return denial

        # Kiểm tra model có thể predict đúng số feature trước khi đổi Active.
        dry_run_features = pd.DataFrame([
            {feature: 0.0 for feature in candidate_features}
        ])[candidate_features]
        dry_run_prediction = np.asarray(candidate_model.predict(dry_run_features), dtype=float)
        if dry_run_prediction.size != 1 or not np.isfinite(dry_run_prediction[0]):
            raise ValueError("Model không vượt qua kiểm tra predict thử.")

        # Khóa forecast trong lúc ghi pointer và thay trạng thái model trong RAM.
        # Nếu ghi pointer thất bại, model đang chạy không bị thay đổi.
        with MODEL_STATE_LOCK:
            _atomic_json_dump({"active_model": filename}, active_config_path)
            model_xgb = candidate_model
            features_xgb = candidate_features
            mae_xgb = candidate_mae
            mape_xgb = candidate_error
            metric_name_xgb = candidate_metric_name
            train_date_xgb = candidate_train_date
            version_xgb = candidate_version
            model_name_xgb = candidate_model_name

            # Không nạp training snapshot vào df_hist. Operational history vẫn
            # là historical_data.csv mới nhất, kể cả khi rollback model cũ.
            _forecast_cache.clear()

        return jsonify({
            "success": True,
            "message": f"Kích hoạt thành công phiên bản mô hình: {filename}",
            "filename": filename,
            "metric_name": metric_name_xgb,
            "mae": round(mae_xgb, 1),
            "mape": round(mape_xgb * 100, 2)
        })

    except Exception as e:
        app.logger.exception("Lỗi khi kích hoạt model")
        return jsonify({"error": f"Lỗi kích hoạt mô hình: {str(e)}"}), 500

# ─── API 4: Xóa mô hình không dùng (Trừ file gốc và file đang active) ────────
@app.route('/api/delete_model', methods=['POST'])
@require_permission("model.delete", deny_action="model.delete")
@synchronized_model_state
def delete_model():
    data = request.json or {}
    filename = data.get("filename")
    if not filename:
        return jsonify({"error": "Không tìm thấy tên file cần xóa"}), 400

    # Chặn path traversal như /api/activate — chỉ xóa file .pkl tên trần
    # nằm trực tiếp trong model/ (basename/đường dẫn tuyệt đối/../ đều từ chối).
    if not _is_valid_model_filename(filename):
        return jsonify({"error": "Tên file mô hình không hợp lệ."}), 400

    if filename == "hospital_xgb_bundle.pkl":
        return jsonify({"error": "Không được phép xóa phiên bản mô hình mặc định gốc của hệ thống"}), 400
        
    active_model = get_active_model_filename()
    if filename == active_model:
        return jsonify({"error": "Không thể xóa mô hình đang ở trạng thái Hoạt động"}), 400

    # Dùng biến toàn cục bundle_folder — cùng nguồn với /api/activate, không tự
    # suy lại từ root_path (tránh hai nguồn sự thật khác nhau về đường dẫn model).
    target_path = os.path.join(bundle_folder, filename)
    
    if os.path.exists(target_path):
        try:
            os.remove(target_path)
            return jsonify({"success": True, "message": f"Đã xóa thành công file mô hình {filename}"})
        except Exception as e:
            return jsonify({"error": f"Lỗi xóa file vật lý: {str(e)}"}), 500
    return jsonify({"error": "File mô hình không tồn tại"}), 404



# ==========================================================
# ANALYTICS API - Phân tích nhu cầu khám bệnh
# Tách biệt với pipeline dự báo XGBoost hiện tại
# ==========================================================

ANALYTICS_DETAIL_PATH = os.path.join(
    app.root_path, "data", "analytics_detail.csv"
)

_ANALYTICS_CACHE = {
    "mtime": None,
    "data": None
}


def load_analytics_detail():
    """Đọc dữ liệu Analytics; nạp lại khi file CSV thay đổi."""

    if not os.path.exists(ANALYTICS_DETAIL_PATH):
        raise FileNotFoundError(
            "Không tìm thấy data/analytics_detail.csv. "
            "Hãy kiểm tra thư mục data trong dự án Flask."
        )

    file_mtime = os.path.getmtime(ANALYTICS_DETAIL_PATH)

    if (
        _ANALYTICS_CACHE["data"] is None
        or _ANALYTICS_CACHE["mtime"] != file_mtime
    ):
        df = pd.read_csv(
            ANALYTICS_DETAIL_PATH,
            encoding="utf-8-sig"
        )

        required_columns = [
            "NgayKham",
            "SoLuongDangKyKham",
            "TenPhongKham",
            "CaKham",
            "LoaiKham",
            "NhomAnalytics",
        ]

        missing = [
            col for col in required_columns
            if col not in df.columns
        ]

        if missing:
            raise ValueError(
                f"File Analytics thiếu cột: {missing}"
            )

        df["NgayKham"] = pd.to_datetime(
            df["NgayKham"], errors="coerce"
        )

        df["SoLuongDangKyKham"] = pd.to_numeric(
            df["SoLuongDangKyKham"], errors="coerce"
        )

        df = df.dropna(
            subset=["NgayKham", "SoLuongDangKyKham"]
        ).copy()

        df = df.loc[
            df["SoLuongDangKyKham"] >= 0
        ].copy()

        for col in [
            "TenPhongKham",
            "CaKham",
            "LoaiKham",
            "NhomAnalytics",
        ]:
            df[col] = (
                df[col]
                .fillna("")
                .astype(str)
                .str.strip()
            )

        _ANALYTICS_CACHE["mtime"] = file_mtime
        _ANALYTICS_CACHE["data"] = df

    return _ANALYTICS_CACHE["data"].copy()


def analytics_records(df):
    """Chuyển DataFrame thành danh sách JSON, xử lý NaN an toàn."""
    return json.loads(
        df.to_json(
            orient="records",
            force_ascii=False,
            date_format="iso"
        )
    )


def _analytics_filtered_bundle():
    """Đọc, lọc và tổng hợp dữ liệu Analytics — dùng chung cho
    /api/analytics/data (xem) và /api/analytics/export.xlsx (xuất) để logic
    lọc/tổng hợp chỉ tồn tại MỘT nơi, không bị lệch nhau khi sửa.

    Trả về (bundle, None) khi hợp lệ — bundle chứa DataFrame thô, caller tự
    JSON hóa bằng analytics_records — hoặc (None, (message, status_code))
    khi tham số lọc sai. Lỗi đọc file (FileNotFoundError) được ném lên caller
    xử lý như cũ (404).
    """
    df_all = load_analytics_detail()
    df = df_all.copy()

    # ------------------------------------------
    # 1. Lấy các tham số lọc từ URL
    # ------------------------------------------
    start_param = request.args.get("start", "").strip()
    end_param = request.args.get("end", "").strip()
    specialty = request.args.get("specialty", "").strip()
    shift = request.args.get("shift", "").strip()
    visit_type = request.args.get("visit_type", "").strip()

    start_date = None
    end_date = None

    if start_param:
        start_date = pd.to_datetime(
            start_param, errors="coerce"
        )

        if pd.isna(start_date):
            return None, ("Ngày bắt đầu không hợp lệ.", 400)

        start_date = start_date.normalize()

    if end_param:
        end_date = pd.to_datetime(
            end_param, errors="coerce"
        )

        if pd.isna(end_date):
            return None, ("Ngày kết thúc không hợp lệ.", 400)

        end_date = end_date.normalize()

    if (
        start_date is not None
        and end_date is not None
        and start_date > end_date
    ):
        return None, ("Ngày bắt đầu không được sau ngày kết thúc.", 400)

    if start_date is not None:
        df = df.loc[df["NgayKham"] >= start_date]

    if end_date is not None:
        df = df.loc[df["NgayKham"] <= end_date]

    if specialty and specialty != "all":
        df = df.loc[
            df["NhomAnalytics"] == specialty
        ]

    if shift and shift != "all":
        df = df.loc[df["CaKham"] == shift]

    if visit_type and visit_type != "all":
        df = df.loc[df["LoaiKham"] == visit_type]

    # ------------------------------------------
    # 2. Thông tin tổng quan của tập dữ liệu lọc
    # ------------------------------------------
    total_visits = float(
        df["SoLuongDangKyKham"].sum()
    )

    if df.empty:
        date_min = None
        date_max = None
    else:
        date_min = df["NgayKham"].min().strftime("%Y-%m-%d")
        date_max = df["NgayKham"].max().strftime("%Y-%m-%d")

    meta = {
        "rows": int(len(df)),
        "total_visits": int(round(total_visits)),
        "date_min": date_min,
        "date_max": date_max,
    }

    # ------------------------------------------
    # 3. Danh sách tùy chọn lọc từ dữ liệu đầy đủ
    # ------------------------------------------
    def unique_values(column):
        return sorted([
            value
            for value in df_all[column].unique().tolist()
            if value
        ])

    options = {
        "specialties": unique_values("NhomAnalytics"),
        "shifts": unique_values("CaKham"),
        "visit_types": unique_values("LoaiKham"),
        "date_min": (
            df_all["NgayKham"].min().strftime("%Y-%m-%d")
            if not df_all.empty else None
        ),
        "date_max": (
            df_all["NgayKham"].max().strftime("%Y-%m-%d")
            if not df_all.empty else None
        ),
    }

    # ------------------------------------------
    # 4. Tổng hợp theo nhóm Analytics
    # ------------------------------------------
    specialty_summary = (
        df.groupby("NhomAnalytics")
        .agg(
            tong_luot=("SoLuongDangKyKham", "sum"),
            so_ten_phong=("TenPhongKham", "nunique"),
            so_ngay=("NgayKham", "nunique"),
        )
        .reset_index()
        .sort_values("tong_luot", ascending=False)
    )

    if total_visits > 0:
        specialty_summary["ty_trong_pct"] = (
            specialty_summary["tong_luot"]
            / total_visits * 100
        ).round(2)
    else:
        specialty_summary["ty_trong_pct"] = 0.0

    # ------------------------------------------
    # 5. Xu hướng theo tháng
    # ------------------------------------------
    df["Thang"] = (
        df["NgayKham"].dt.to_period("M").astype(str)
    )

    monthly_trend = (
        df.groupby(["Thang", "NhomAnalytics"])
        .agg(
            tong_luot=("SoLuongDangKyKham", "sum")
        )
        .reset_index()
        .sort_values(["Thang", "NhomAnalytics"])
    )

    # ------------------------------------------
    # 6. Phân tích theo ca khám
    # ------------------------------------------
    shift_summary = (
        df.groupby(["NhomAnalytics", "CaKham"])
        .agg(
            tong_luot=("SoLuongDangKyKham", "sum")
        )
        .reset_index()
    )

    # ------------------------------------------
    # 7. Phân tích theo loại khám
    # ------------------------------------------
    type_summary = (
        df.groupby(["NhomAnalytics", "LoaiKham"])
        .agg(
            tong_luot=("SoLuongDangKyKham", "sum")
        )
        .reset_index()
    )

    # ------------------------------------------
    # 8. Chi tiết theo phòng khám
    # ------------------------------------------
    room_summary = (
        df.groupby(["NhomAnalytics", "TenPhongKham"])
        .agg(
            tong_luot=("SoLuongDangKyKham", "sum"),
            so_ngay=("NgayKham", "nunique"),
        )
        .reset_index()
        .sort_values("tong_luot", ascending=False)
    )

    filters = {
        "start": start_param or "Toàn bộ",
        "end": end_param or "Toàn bộ",
        "specialty": specialty or "Tất cả",
        "shift": shift or "Tất cả",
        "visit_type": visit_type or "Tất cả",
    }

    bundle = {
        "meta": meta,
        "options": options,
        "filters": filters,
        "specialty_summary": specialty_summary,
        "monthly_trend": monthly_trend,
        "shift_summary": shift_summary,
        "type_summary": type_summary,
        "room_summary": room_summary,
    }
    return bundle, None


@app.route("/api/analytics/data", methods=["GET"])
@require_permission("analytics.view")
def get_analytics_data():
    """Trả dữ liệu tổng hợp cho Dashboard Analytics."""
    try:
        bundle, err = _analytics_filtered_bundle()
        if err:
            return jsonify({"success": False, "error": err[0]}), err[1]

        return jsonify({
            "success": True,
            "meta": bundle["meta"],
            "options": bundle["options"],
            "specialty_summary": analytics_records(
                bundle["specialty_summary"]
            ),
            "monthly_trend": analytics_records(
                bundle["monthly_trend"]
            ),
            "shift_summary": analytics_records(
                bundle["shift_summary"]
            ),
            "type_summary": analytics_records(
                bundle["type_summary"]
            ),
            "room_summary": analytics_records(
                bundle["room_summary"]
            ),
        })

    except FileNotFoundError as exc:
        return jsonify({
            "success": False,
            "error": str(exc)
        }), 404

    except Exception as exc:
        app.logger.exception("Lỗi API Analytics")
        return jsonify({
            "success": False,
            "error": f"Không thể tải dữ liệu Analytics: {str(exc)}"
        }), 500


@app.route("/api/analytics/export.xlsx", methods=["GET"])
@require_permission("report.export")
def export_analytics_xlsx():
    """Xuất tổng hợp Analytics theo bộ lọc hiện tại ra XLSX nhiều sheet.

    Nội dung = đúng 6 khối đang hiển thị trên module Analytics, kèm sheet
    "Thông tin" (bộ lọc, người xuất, thời điểm) để truy vết. openpyxl được
    lazy import cùng pattern _build_distribution_xlsx — Excel mở đúng tiếng
    Việt, không vướng encoding như CSV. GET không đổi dữ liệu → không cần CSRF.

    Permission: report.export (D-04 + Phương án A audit xuất/tải 2026-11-20 —
    xuất báo cáo là chức năng egress chính thức, tách khỏi analytics.view
    vốn chỉ cho xem trên màn hình; cùng tiền lệ với
    /api/forecast-runs/<id>/export.csv).
    """
    try:
        bundle, err = _analytics_filtered_bundle()
        if err:
            return jsonify({"success": False, "error": err[0]}), err[1]

        meta = bundle["meta"]
        if meta["rows"] == 0:
            return jsonify({
                "success": False,
                "error": "Không có dữ liệu trong phạm vi lọc để xuất."
            }), 400

        from openpyxl import Workbook
        from openpyxl.styles import Font

        filters = bundle["filters"]

        wb = Workbook()

        def _fill_sheet(ws, headers, rows):
            for col, name in enumerate(headers, start=1):
                ws.cell(row=1, column=col, value=name).font = Font(bold=True)
            for r, row in enumerate(rows, start=2):
                for c, value in enumerate(row, start=1):
                    ws.cell(row=r, column=c, value=value)
            ws.freeze_panes = "A2"

        def _rows(df, columns, int_columns=()):
            out = []
            for rec in df[columns].itertuples(index=False):
                row = []
                for col, value in zip(columns, rec):
                    if col in int_columns and value is not None:
                        value = int(round(float(value)))
                    row.append(value)
                out.append(row)
            return out

        # Sheet 1: Thông tin xuất — phục vụ truy vết nguồn/bộ lọc/người xuất
        ws_info = wb.active
        ws_info.title = "Thông tin"
        info_rows = [
            ("Báo cáo", "Analytics — Hệ thống dự báo nhu cầu khám bệnh"),
            ("Nguồn dữ liệu", "data/analytics_detail.csv"),
            ("Khoảng ngày lọc", f"{filters['start']} → {filters['end']}"),
            ("Nhóm chuyên khoa", filters["specialty"]),
            ("Ca khám", filters["shift"]),
            ("Loại khám", filters["visit_type"]),
            ("Tổng lượt khám", meta["total_visits"]),
            ("Số dòng chi tiết", meta["rows"]),
            ("Người xuất", g.identity.user.username),
            ("Thời điểm xuất", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        ]
        for row_idx, (label, value) in enumerate(info_rows, start=1):
            ws_info.cell(row=row_idx, column=1, value=label).font = Font(bold=True)
            ws_info.cell(row=row_idx, column=2, value=value)

        ws = wb.create_sheet("Nhóm chuyên khoa")
        _fill_sheet(
            ws,
            ["Nhóm", "Tổng lượt", "Số phòng", "Số ngày", "Tỷ trọng (%)"],
            _rows(
                bundle["specialty_summary"],
                ["NhomAnalytics", "tong_luot", "so_ten_phong", "so_ngay", "ty_trong_pct"],
                int_columns=("tong_luot", "so_ten_phong", "so_ngay"),
            ),
        )

        ws = wb.create_sheet("Xu hướng tháng")
        _fill_sheet(
            ws,
            ["Tháng", "Nhóm", "Tổng lượt"],
            _rows(
                bundle["monthly_trend"],
                ["Thang", "NhomAnalytics", "tong_luot"],
                int_columns=("tong_luot",),
            ),
        )

        ws = wb.create_sheet("Theo ca")
        _fill_sheet(
            ws,
            ["Nhóm", "Ca khám", "Tổng lượt"],
            _rows(
                bundle["shift_summary"],
                ["NhomAnalytics", "CaKham", "tong_luot"],
                int_columns=("tong_luot",),
            ),
        )

        ws = wb.create_sheet("Theo loại khám")
        _fill_sheet(
            ws,
            ["Nhóm", "Loại khám", "Tổng lượt"],
            _rows(
                bundle["type_summary"],
                ["NhomAnalytics", "LoaiKham", "tong_luot"],
                int_columns=("tong_luot",),
            ),
        )

        ws = wb.create_sheet("Chi tiết phòng khám")
        _fill_sheet(
            ws,
            ["Nhóm", "Phòng khám", "Tổng lượt", "Số ngày"],
            _rows(
                bundle["room_summary"],
                ["NhomAnalytics", "TenPhongKham", "tong_luot", "so_ngay"],
                int_columns=("tong_luot", "so_ngay"),
            ),
        )

        buf = io.BytesIO()
        wb.save(buf)
        buf.seek(0)

        date_min = meta["date_min"] or "na"
        date_max = meta["date_max"] or "na"
        filename = f"Bao_cao_Analytics_{date_min}_den_{date_max}.xlsx"
        return send_file(
            buf,
            mimetype=(
                "application/vnd.openxmlformats-officedocument"
                ".spreadsheetml.sheet"
            ),
            as_attachment=True,
            download_name=filename,
        )

    except FileNotFoundError as exc:
        return jsonify({
            "success": False,
            "error": str(exc)
        }), 404

    except Exception as exc:
        app.logger.exception("Lỗi xuất Analytics XLSX")
        return jsonify({
            "success": False,
            "error": f"Không thể xuất dữ liệu Analytics: {str(exc)}"
        }), 500



# ─── API 5: Health check — ứng dụng Mobile dùng để kiểm tra kết nối backend ──
# D-52: payload public chỉ còn {"status": "ok"} — không leak trạng thái nội bộ
# (model/history/analytics). Chẩn đoán chi tiết xem log server.
@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({"status": "ok"})


if __name__ == '__main__':
    app.run(debug=app.config["DEBUG"], threaded=True)