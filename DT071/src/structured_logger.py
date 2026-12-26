"""
structured_logger.py – Pipeline Structured Logging tự động che bí mật (DT071).

Cung cấp:
  - RedactingLogFilter     : logging.Filter tự động phát hiện và che secret trong
                             msg, args, exc_info và các trường extra có cấu trúc.
  - StructuredJsonFormatter: logging.Formatter xuất log chuẩn JSON Lines.
  - get_structured_logger  : Khởi tạo nhanh logger an toàn cho ứng dụng Python.
  - benchmark_logging_overhead: Đo chi phí (overhead) khi bật redaction filter.
"""

from __future__ import annotations

import io
import json
import logging
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import numpy as np

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from baselines import regex_detect_detailed  # noqa: E402
from taxonomy import classify_rule  # noqa: E402

DetectFn = Callable[[str], list[tuple[int, int, str]]]

# Các thuộc tính chuẩn của LogRecord (không đưa trùng vào mục extra)
_STANDARD_LOG_ATTRS = frozenset({
    "name", "msg", "args", "levelname", "levelno", "pathname", "filename",
    "module", "exc_info", "exc_text", "stack_info", "lineno", "funcName",
    "created", "msecs", "relativeCreated", "thread", "threadName",
    "processName", "process", "taskName", "message", "asctime",
})

_SENSITIVE_FIELD_KEY_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|api[_-]?key|apikey|token|authorization|private[_-]?key)"
)


def _mask_preview(secret: str) -> str:
    """Che chuỗi secret dạng giữ tối đa 2-4 ký tự đầu/cuối."""
    n = len(secret)
    if n >= 16:
        return f"{secret[:4]}{'*' * min(n - 8, 12)}{secret[-4:]}"
    if n >= 8:
        return f"{secret[:2]}{'*' * min(n - 4, 8)}{secret[-2:]}"
    if n >= 4:
        return f"{secret[0]}{'*' * (n - 1)}"
    return "*" * max(n, 4)


_LOW_PRIORITY_RULES = {"generic_secret", "generic_api_key", "generic_password", "detect-secrets", "gitleaks"}


def _merge_spans(spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Gộp các span chồng lấn theo thứ tự start tăng dần."""
    valid = [(s, e, r) for s, e, r in spans if 0 <= s < e]
    if not valid:
        return []
    valid.sort(key=lambda x: (x[0], -(x[1] - x[0]), x[2]))
    merged = [valid[0]]
    for s, e, r in valid[1:]:
        ps, pe, pr = merged[-1]
        if s < pe:
            chosen = r if (pr in _LOW_PRIORITY_RULES and r not in _LOW_PRIORITY_RULES) else pr
            merged[-1] = (ps, max(pe, e), chosen)
        else:
            merged.append((s, e, r))
    return merged


def redact_string(text: str, detect_fn: DetectFn, mode: str = "tag") -> tuple[str, list[str]]:
    """
    Che toàn bộ secret trong chuỗi text.
    Trả về (chuỗi đã che, danh sách loại rule đã che).
    """
    if not text:
        return text, []
    raw_spans = detect_fn(text)
    if not raw_spans:
        return text, []

    merged = _merge_spans(raw_spans)
    parts: list[str] = []
    rules: list[str] = []
    cursor = 0

    for s, e, rule in merged:
        parts.append(text[cursor:s])
        raw_val = text[s:e]
        effective_mode = classify_rule(rule).default_policy.value if mode == "policy" else mode
        if effective_mode == "tag":
            parts.append(f"[REDACTED:{rule}]")
        elif effective_mode == "mask":
            parts.append(_mask_preview(raw_val))
        else:
            parts.append("[REDACTED]")
        rules.append(rule)
        cursor = e

    parts.append(text[cursor:])
    return "".join(parts), rules


def redact_value(obj: Any, detect_fn: DetectFn, mode: str = "tag", parent_key: str = "") -> Any:
    """Đệ quy làm sạch secret trong dict/list/tuple/str."""
    if isinstance(obj, str):
        # Nếu tên trường extra là khóa nhạy cảm và giá trị không rỗng/placeholder
        if parent_key and _SENSITIVE_FIELD_KEY_RE.search(parent_key) and len(obj) >= 4:
            cleaned, rules = redact_string(obj, detect_fn, mode=mode)
            if rules:
                return cleaned
            if mode == "mask":
                return _mask_preview(obj)
            if mode == "tag":
                return "[REDACTED:sensitive_field]"
            return "[REDACTED]"
        cleaned, _ = redact_string(obj, detect_fn, mode=mode)
        return cleaned

    if isinstance(obj, dict):
        return {
            k: redact_value(v, detect_fn, mode=mode, parent_key=str(k))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_value(v, detect_fn, mode=mode, parent_key=parent_key) for v in obj]
    if isinstance(obj, tuple):
        return tuple(redact_value(v, detect_fn, mode=mode, parent_key=parent_key) for v in obj)
    return obj


def resolve_detector(detector_name: str = "hybrid") -> DetectFn:
    """Lấy hàm detect_fn(text) -> [(start, end, rule)] theo tên."""
    if detector_name == "regex":
        def _re_det(t: str) -> list[tuple[int, int, str]]:
            out = []
            for s, e, r in regex_detect_detailed(t):
                if r == "aws_access_key_id" and (e - s) == 4 and s + 20 <= len(t):
                    e = s + 20
                out.append((s, e, r))
            return out
        return _re_det

    if detector_name == "hybrid":
        from variant import context_hybrid_detect_detailed
        return context_hybrid_detect_detailed

    raise ValueError(f"Detector không hỗ trợ cho structured_logger: {detector_name}")


class RedactingLogFilter(logging.Filter):
    """
    Filter gắn vào logging.Logger hoặc logging.Handler để tự động che bí mật
    trước khi thông điệp log đi ra file/stdout/sink bên ngoài.
    """

    def __init__(
        self,
        detector: str = "hybrid",
        mode: str = "tag",
        detect_fn: DetectFn | None = None,
    ):
        super().__init__()
        self.mode = mode
        self.detect_fn = detect_fn if detect_fn is not None else resolve_detector(detector)

    def filter(self, record: logging.LogRecord) -> bool:
        # 1. Render thông điệp gốc (kèm args nếu có) rồi che sạch và xóa args gốc
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        cleaned_msg, rules = redact_string(rendered, self.detect_fn, mode=self.mode)
        record.msg = cleaned_msg
        record.args = None
        record.redacted_count = len(rules)  # type: ignore[attr-defined]
        if rules:
            record.redacted_rules = sorted(set(rules))  # type: ignore[attr-defined]

        # 2. Che các trường extra do ứng dụng truyền vào
        for key in list(record.__dict__.keys()):
            if key in _STANDARD_LOG_ATTRS or key in ("redacted_count", "redacted_rules"):
                continue
            record.__dict__[key] = redact_value(
                record.__dict__[key], self.detect_fn, mode=self.mode, parent_key=key
            )

        # 3. Che stack trace nếu có exc_info
        if record.exc_info:
            fmt = logging.Formatter()
            exc_raw = fmt.formatException(record.exc_info)
            exc_clean, _ = redact_string(exc_raw, self.detect_fn, mode=self.mode)
            record.exc_text = exc_clean
            record.exc_info = None

        return True


class StructuredJsonFormatter(logging.Formatter):
    """Formatter xuất mỗi bản ghi log thành một dòng JSON có cấu trúc."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        # Đưa các trường extra vào payload["fields"]
        extras = {
            k: v for k, v in record.__dict__.items()
            if k not in _STANDARD_LOG_ATTRS and not k.startswith("_")
        }
        if extras:
            payload["fields"] = extras

        if record.exc_text:
            payload["exception"] = record.exc_text
        elif record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, ensure_ascii=False, default=str)


def get_structured_logger(
    name: str = "dt071.app",
    level: int = logging.INFO,
    stream: Any = None,
    log_file: str | Path | None = None,
    detector: str = "hybrid",
    mode: str = "tag",
    redact: bool = True,
) -> logging.Logger:
    """Tạo logger xuất JSON Lines, mặc định bật RedactingLogFilter."""
    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.handlers.clear()
    logger.filters.clear()
    logger.propagate = False

    formatter = StructuredJsonFormatter()
    redactor = RedactingLogFilter(detector=detector, mode=mode) if redact else None

    if stream is not None or log_file is None:
        sh = logging.StreamHandler(stream or sys.stdout)
        sh.setFormatter(formatter)
        if redactor:
            sh.addFilter(redactor)
        logger.addHandler(sh)

    if log_file is not None:
        p = Path(log_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(p, encoding="utf-8")
        fh.setFormatter(formatter)
        if redactor:
            fh.addFilter(redactor)
        logger.addHandler(fh)

    return logger


def benchmark_logging_overhead(n_messages: int = 2000, runs: int = 3) -> dict[str, Any]:
    """
    Đo chi phí hiệu năng (overhead) của structured logging & redaction filter:
      1. raw_formatter           : Logger chuẩn chỉ format text
      2. structured_json_only    : StructuredJsonFormatter (chưa bật redaction)
      3. structured_json_redacting: StructuredJsonFormatter + RedactingLogFilter (hybrid)
    """
    sample_records = [
        ("User %s logged in from %s", ("alice", "10.0.0.12"), {"request_id": "req-001", "status": 200}),
        ("Calling upstream API with key=%s", ("AKIA1234567890ABCDEF",), {"service": "billing"}),
        ("JWT token verified header Authorization: Bearer %s",
         ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.abcDEF1234567890",), {"endpoint": "/v1/orders"}),
        ("Database connection failed for %s", ("postgres://svc:P@ssw0rd123!@db:5432/app",), {"retry": 2}),
        ("Healthcheck ok latency_ms=%s", ("4.2",), {"pod": "api-7f9b"}),
    ]

    def _run_config(use_json: bool, use_redact: bool) -> dict[str, float]:
        times: list[float] = []
        for r_i in range(runs):
            sink = io.StringIO()
            logger = logging.getLogger(f"dt071.bench.{use_json}.{use_redact}.{r_i}")
            logger.setLevel(logging.INFO)
            logger.handlers.clear()
            logger.propagate = False

            handler = logging.StreamHandler(sink)
            handler.setFormatter(
                StructuredJsonFormatter() if use_json
                else logging.Formatter("%(asctime)s %(levelname)s %(message)s")
            )
            if use_redact:
                handler.addFilter(RedactingLogFilter(detector="hybrid", mode="tag"))
            logger.addHandler(handler)

            t0 = time.perf_counter()
            for i in range(n_messages):
                msg, args, extra = sample_records[i % len(sample_records)]
                logger.info(msg, *args, extra=extra)
            t1 = time.perf_counter()
            times.append(t1 - t0)
            sink.close()

        mean_s = float(np.mean(times))
        std_s = float(np.std(times, ddof=1)) if runs > 1 else 0.0
        return {
            "runs": runs,
            "n_messages": n_messages,
            "mean_total_sec": round(mean_s, 4),
            "std_total_sec": round(std_s, 4),
            "us_per_log": round(mean_s / n_messages * 1_000_000, 2),
            "logs_per_sec": round(n_messages / mean_s, 1) if mean_s > 0 else 0.0,
        }

    raw = _run_config(use_json=False, use_redact=False)
    json_only = _run_config(use_json=True, use_redact=False)
    json_redacting = _run_config(use_json=True, use_redact=True)

    overhead_us = round(json_redacting["us_per_log"] - json_only["us_per_log"], 2)
    overhead_pct = (
        round((json_redacting["mean_total_sec"] / json_only["mean_total_sec"] - 1.0) * 100.0, 2)
        if json_only["mean_total_sec"] > 0 else 0.0
    )

    return {
        "raw_formatter": raw,
        "structured_json_only": json_only,
        "structured_json_redacting": json_redacting,
        "redaction_overhead_us_per_log": overhead_us,
        "redaction_overhead_pct_vs_json": overhead_pct,
    }
