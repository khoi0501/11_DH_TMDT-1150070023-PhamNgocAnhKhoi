# DT071 – Bảo vệ bí mật và thông tin nhạy cảm trong log ứng dụng

Đồ án môn **An toàn Bảo mật Hệ thống Thông tin** (Mã đề tài: **DT071**).

> **Lưu ý bảo mật:** Thư mục `data/` và `dataset/` chứa mẫu log nhạy cảm nên được loại trừ qua `.gitignore`. Không in nguyên giá trị secret thô ra console, file log hay báo cáo.

---

## 1. Cấu trúc thư mục

```text
d:\DT071\
├── dataset/
│   └── prowl_logs.json          # Dữ liệu Prowl Secrets Corpus (source="log")
├── data/
│   ├── train.parquet            # Tập train (80% theo text, seed=42)
│   └── test.parquet             # Tập test (20% theo text, không rò rỉ train-test)
├── results/
│   ├── eda.json                 # Thống kê khám phá dữ liệu (EDA)
│   ├── manifest.json            # Nguồn, giấy phép, SHA-256, số dòng bị bỏ
│   ├── baseline_test.json       # Kết quả 3 baseline (regex, detect-secrets, gitleaks)
│   ├── variant_evaluation.json  # So sánh biến thể hybrid, ablation, Bootstrap 95% CI & error analysis
│   └── logging_overhead.json    # Benchmark chi phí structured logging & redaction filter
├── src/
│   ├── prepare_data.py          # Tiền xử lý dữ liệu, kiểm tra span, chia train/test theo text
│   ├── baselines.py             # Đánh giá 3 baseline detector (3 runs, ddof=1)
│   ├── taxonomy.py              # Phân loại dữ liệu nhạy cảm (Sensitive Taxonomy) & chính sách che
│   ├── structured_logger.py     # RedactingLogFilter + StructuredJsonFormatter + benchmark overhead
│   ├── variant.py               # Biến thể cải tiến Context-Aware Hybrid + Ablation + Error Analysis
│   └── cli.py                   # Công cụ dòng lệnh (scan, redact, watch, menu tương tác)
├── tests/                       # Bộ unit, integration & negative tests (pytest)
├── requirements.txt             # Phiên bản thư viện khóa cứng
└── README.md
```

---

## 2. Cài đặt môi trường

Yêu cầu Python 3.10+ (đã kiểm thử trên Python 3.14):

```powershell
pip install -r requirements.txt
```

*(Tùy chọn)* Cài `gitleaks` trên `PATH` hoặc đặt vào `tools/gitleaks.exe` để chạy đầy đủ cả baseline thứ 3.

---

## 3. Quy trình tái lập từ đầu

### Chạy trọn bộ bằng 1 câu lệnh duy nhất (Khuyên dùng)
```powershell
python src/cli.py demo
```
Lệnh này tự động chạy liên hoàn 4 bước: `prepare_data.py` -> `pytest tests/` -> đánh giá biến thể & logging overhead (`3 runs`) -> lấy ngẫu nhiên 1 đoạn log từ `data/test.parquet` để chạy thử `scan`, `redact` và xuất Structured JSON Log an toàn.
*(Thêm `--full` nếu muốn chạy lại cả `detect-secrets` và `gitleaks`; thêm `--seed 42` nếu muốn cố định mẫu ngẫu nhiên.)*

### Hoặc chạy từng bước riêng lẻ

#### Bước 1: Chuẩn bị dữ liệu
```powershell
$env:PYTHONIOENCODING='utf-8'
python src/prepare_data.py
```
Tạo `data/train.parquet`, `data/test.parquet`, `results/eda.json`, `results/manifest.json`.

### Bước 2: Chạy đánh giá 3 baseline
```powershell
python src/baselines.py --runs 3 --split test
```

### Bước 3: Chạy biến thể cải tiến, Ablation, Phân tích lỗi & Benchmark Structured Logging
```powershell
python src/variant.py --runs 3 --split test
```
*(Nếu muốn bỏ qua phần chạy lại `detect-secrets`/`gitleaks`, thêm cờ `--skip-slow-baselines`.)*

### Bước 4: Chạy bộ kiểm thử tự động (`pytest`)
```powershell
python -m pytest -v tests/
```

---

## 4. Sử dụng công cụ Terminal (`src/cli.py`)

### Chế độ menu tương tác
```powershell
python src/cli.py
```

### Các lệnh CLI trực tiếp
```powershell
# Quét file/thư mục log (hỗ trợ hybrid, regex, detect-secrets, gitleaks, all)
python src/cli.py scan path/to/app.log
python src/cli.py scan path/to/logs/ -d all --fail-on-find --json-out scan_report.json

# Che / làm sạch secret (tag | mask | fixed), hỗ trợ đọc từ stdin
python src/cli.py redact path/to/app.log -m tag -o path/to/app_clean.log
Get-Content -Raw path/to/app.log | python src/cli.py redact - -m mask

# Theo dõi file log theo thời gian thực (tail -f) và che secret ngay khi phát sinh
python src/cli.py watch path/to/app.log -m tag -o path/to/app_clean.log

# Xem bảng Sensitive Taxonomy
python src/cli.py taxonomy
```

---

## 5. Tích hợp Structured Logging vào ứng dụng Python

```python
from src.structured_logger import get_structured_logger

logger = get_structured_logger(
    name="my_service",
    log_file="logs/app_clean.jsonl",
    detector="hybrid",
    mode="tag",
)
logger.info("Using token=%s", user_token, extra={"service": "auth"})
```
`RedactingLogFilter` tự động phát hiện và che secret trong `msg`, `args`, `extra` và `exc_info` trước khi xuất JSON Lines.
