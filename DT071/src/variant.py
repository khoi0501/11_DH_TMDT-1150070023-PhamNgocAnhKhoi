"""
variant.py – Biến thể cải tiến Context-Aware Hybrid Detector + Ablation & Error Analysis (DT071).

So với baseline regex:
  1. Mở rộng pattern nhà cung cấp (OpenAI sk-proj/svcacct, Stripe rk_live, GitHub ghs/ghr/ghu,
     Telegram, Twilio AC, Discord 3-part token & Bot auth, AWS key 20 ký tự đầy đủ,
     x-api-key / Bearer / URL user:secret@host / .pgpass).
  2. Trích xuất key-value theo ngữ cảnh (hỗ trợ giá trị có dấu nháy đơn/kép, JSON, YAML,
     Ruby =>, .npmrc //host/:_authToken=, và tên khóa ghép như *_api_key, *_secret, *_token,
     *_password, *_auth).
  3. Bộ lọc hard-negative & adaptive entropy (loại UUID, hex color, version, placeholder,
     example key, near-miss quá ngắn, hash khi tên khóa là sha/md5/checksum/id).
  4. So sánh 3 baseline + biến thể + ablation + Bootstrap 95% CI + phân tích lỗi FP/FN.
"""

from __future__ import annotations

import argparse
import ctypes
import importlib.metadata
import json
import math
import os
import platform
import re
import subprocess
import sys
import time
import tracemalloc
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

SRC_DIR = Path(__file__).resolve().parent
ROOT_DIR = SRC_DIR.parent
DATA_DIR = ROOT_DIR / "data"
RESULTS_DIR = ROOT_DIR / "results"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
    except Exception:
        pass

from baselines import (  # noqa: E402
    _find_gitleaks_bin,
    _gitleaks_detect_batch,
    _spans_map_equal,
    ds_detect_batch,
    evaluate,
    regex_detect,
)
from structured_logger import benchmark_logging_overhead  # noqa: E402


# ════════════════════════════════════════════════════════════════════
# 1. CÁC MẪU PROVIDER MỞ RỘNG (CHUẨN HÓA ĐỂ CHE TRỌN VẸN)
# ════════════════════════════════════════════════════════════════════

# (rule_name, compiled_regex, allow_url_match)
_EXPANDED_PROVIDER_PATTERNS: list[tuple[str, re.Pattern[str], bool]] = [
    # AWS Access Key ID: non-capturing để lấy đủ 20 ký tự
    ("aws_access_key_id", re.compile(
        r"(?<![A-Z0-9])(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"
    ), False),
    ("aws_secret_access_key", re.compile(
        r"(?i)(?:aws.{0,12})?(?:secret.{0,10}access.{0,6}key|secret_key)[\s:=\">']+([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"
    ), False),
    # GitHub (gho_, ghp_, ghs_, ghr_, ghu_, github_pat_)
    ("github_pat_classic", re.compile(r"ghp_[A-Za-z0-9]{36}"), False),
    ("github_pat_fine_grained", re.compile(r"github_pat_[A-Za-z0-9_]{82}"), False),
    ("github_token_oauth", re.compile(r"gh[orsu]_[A-Za-z0-9]{36}"), False),
    # GitLab
    ("gitlab_pat", re.compile(r"glpat-[A-Za-z0-9\-_]{20}"), False),
    # Slack
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,100}"), False),
    ("slack_webhook", re.compile(
        r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,10}/B[A-Z0-9]{8,10}/[A-Za-z0-9]{24}"
    ), True),
    # Stripe (live/restricted >= 24 ký tự để tránh near-miss quá ngắn)
    ("stripe_secret_key", re.compile(r"(?:sk|rk)_live_[A-Za-z0-9]{24,99}"), False),
    # SendGrid
    ("sendgrid_api_key", re.compile(r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"), False),
    # OpenAI (sk-..., sk-proj-..., sk-svcacct-...)
    ("openai_api_key", re.compile(
        r"(?<![A-Za-z0-9_\-])sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{40,120}(?![A-Za-z0-9_\-])"
    ), False),
    # Anthropic
    ("anthropic_api_key", re.compile(r"sk-ant-(?:api03-)?[A-Za-z0-9_\-]{80,}"), False),
    # HuggingFace / npm / PyPI / GCP
    ("huggingface_token", re.compile(r"hf_[A-Za-z0-9]{34,}"), False),
    ("npm_token", re.compile(r"npm_[A-Za-z0-9]{36}"), False),
    ("pypi_token", re.compile(r"pypi-AgEI[A-Za-z0-9_\-]{50,}"), False),
    ("gcp_api_key", re.compile(r"AIza[A-Za-z0-9_\-]{35}"), False),
    # Twilio (SK... hoặc AC... kèm ngữ cảnh)
    ("twilio_api_key", re.compile(
        r"(?:(?<![A-Za-z0-9])SK[0-9a-fA-F]{32}(?![0-9a-fA-F])"
        r"|(?i:twilio|auth|sid|basic|token|key)[^\n]{0,30}?(?<![A-Za-z0-9])(AC[0-9a-fA-F]{32})(?![0-9a-fA-F]))"
    ), False),
    # Telegram Bot Token (<7-12 chữ số>:<33-38 ký tự base64/url>)
    ("telegram_bot_token", re.compile(
        r"(?:(?<=bot)|(?<![0-9A-Za-z]))([0-9]{7,12}:[A-Za-z0-9_\-]{33,38})(?![A-Za-z0-9_\-])"
    ), False),
    # DigitalOcean / Shopify / Discord / Datadog
    ("digitalocean_token", re.compile(r"dop_v1_[A-Za-z0-9]{43}"), False),
    ("shopify_token", re.compile(r"shpss_[A-Za-z0-9]{32}|shpat_[A-Za-z0-9]{32}|shpca_[A-Za-z0-9]{32}|shppa_[A-Za-z0-9]{32}"), False),
    # Discord Bot Token: 3 phần base64 dạng [MNO]... . [6] . [27-38], hoặc Authorization: Bot <token>
    ("discord_bot_token", re.compile(
        r"(?:(?i:Authorization\s*:\s*Bot\s+|hdr_authorization=\"Bot\s+)([A-Za-z0-9_\-]{20,30}\.[A-Za-z0-9_\-]{5,8}\.[A-Za-z0-9_\-]{24,42})"
        r"|(?<![A-Za-z0-9_\-])([MNO][A-Za-z0-9_\-]{22,28}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38})(?![A-Za-z0-9_\-]))"
    ), False),
    ("datadog_api_key", re.compile(
        r"(?i)(?:datadog|dd)[_-]?(?:api[_-]?)?key[\s:=\">']+([A-Za-z0-9]{32,40})"
    ), False),
    # Private key / JWT / DB connection / Auth header / Azure
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), False),
    ("jwt", re.compile(r"(?<![A-Za-z0-9_\-])ey[A-Za-z0-9_\-]{8,}\.ey[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}(?![A-Za-z0-9_\-])"), False),
    ("db_connection_string", re.compile(
        r"(?i)(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql):\/\/[^\s\"'<>]{10,}"
    ), True),
    ("basic_auth_header", re.compile(
        r"(?i)(?:Authorization\s*:\s*(?:Basic|Bearer|Token)\s+|Basic%20)([A-Za-z0-9+/=_\-\.]{10,})"
    ), False),
    ("azure_storage_key", re.compile(r"AccountKey=[A-Za-z0-9+/=]{86}=="), False),
    # HTTP header nhạy cảm (x-api-key, x-auth-token)
    ("generic_api_key", re.compile(
        r"(?i)(?:x-api-key|x-auth-token|x-access-token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.+/=]{12,120})['\"]?"
    ), False),
    # URL user:secret@host (git / webhook / curl)
    ("generic_password", re.compile(
        r"https?:\/\/[A-Za-z0-9_\-\.]+:([^\s:@\"'<>]{6,120})@[A-Za-z0-9\.\-:]+"
    ), False),
]


# ════════════════════════════════════════════════════════════════════
# 2. TRÍCH XUẤT KEY-VALUE THEO NGỮ CẢNH (KHÔNG BACKTRACKING CHẬM)
# ════════════════════════════════════════════════════════════════════

_PASSWORD_KEY_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|passphrase)$"
)
_HASH_OR_ID_KEY_RE = re.compile(
    r"(?i)(?:sha\d*|md5|hmac|hash|checksum|digest|etag|commit|git[_-]?sha|uuid|"
    r"request[_-]?id|trace[_-]?id|span[_-]?id|key[_-]?id|public[_-]?key|token[_-]?type|webhook[_-]?url)$"
)

# Giới hạn độ dài tiền tố key [0,40] để tránh backtracking trên log dài
_CONTEXT_KV_PATTERN = re.compile(
    r"(?i)(?:^|[\s\"'`\[{(,;:/])"
    r"([a-z0-9_.-]{0,40}?(?:password|passwd|pwd|passphrase|api[_-]?key|apikey|secret[_-]?key|access[_-]?key|"
    r"auth[_-]?token|access[_-]?token|refresh[_-]?token|signing[_-]?secret|client[_-]?secret|"
    r"master[_-]?key|fallback[_-]?key|private[_-]?key|jwt[_-]?secret|app[_-]?secret|dsn[_-]?auth|_?authtoken|secret|token))"
    r"[\"']?\s*(?:=>|->|[:=]|was|to)\s*"
    r"(?:'([^'\n\r]{6,160})'|\"([^\"\n\r]{6,160})\"|([^\s\"'`\[\]{},;\\<>]{6,160}))",
    re.MULTILINE,
)

# Giá trị nháy ngay sau từ khóa password/token (CLI / fetchmail / log tự nhiên)
_QUOTED_AFTER_WORD_RE = re.compile(
    r"(?i)\b(password|passwd|token)\s+(?:'([^'\n\r]{6,120})'|\"([^\"\n\r]{6,120})\")"
)

# .pgpass: host:port:db:user:password
_PGPASS_PATTERN = re.compile(
    r"(?m)^[A-Za-z0-9_.\-]+:\d{2,5}:[A-Za-z0-9_.\-*]+:[A-Za-z0-9_.\-]+:([^\s:#]{6,64})\s*$"
)


# ════════════════════════════════════════════════════════════════════
# 3. BỘ LỌC HARD-NEGATIVE & ADAPTIVE ENTROPY
# ════════════════════════════════════════════════════════════════════

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_VERSION_RE = re.compile(r"^v?\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9._-]+)?$")
_PURE_NUM_RE = re.compile(r"^\d+(?:\.\d+)?$")
_PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:example|sample|test|dummy|fake|placeholder|set-me|changeme|change[_-]?me|"
    r"redacted|masked|none|null|nil|true|false|undefined|default|localhost|admin|root|"
    r"password|secret|token|apikey|api-key-goes-here|your[_-].*|replace[_-].*|"
    r"<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|x{4,}|\*{4,}|0{8,})$"
)
_EXAMPLE_SUBSTR_RE = re.compile(r"(?i)(?:example|dummy|placeholder|your[_-]|goes-here|1234567890abcdef)")

_COMMON_NON_SECRET_WORDS = {
    "bearer", "basic", "oauth", "oauth2", "token", "secret", "password",
    "postgres", "postgresql", "mysql", "mongodb", "redis", "production",
    "staging", "development", "localhost", "enabled", "disabled", "unknown",
    "rejected", "expired", "invalid", "missing", "verified", "required",
}


def _shannon_entropy(s: str) -> float:
    """Tính entropy Shannon (bits/ký tự)."""
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_hard_negative(val: str, key_name: str = "", allow_url: bool = False) -> bool:
    """Trả True nếu chuỗi chắc chắn là hard-negative/placeholder chứ không phải secret thật."""
    v = val.strip()
    if not v or len(v) < 6:
        return True
    if v.lower() in _COMMON_NON_SECRET_WORDS:
        return True
    if _PLACEHOLDER_RE.match(v):
        return True
    if _EXAMPLE_SUBSTR_RE.search(v):
        return True
    if _UUID_RE.match(v) or _VERSION_RE.match(v) or _PURE_NUM_RE.match(v):
        return True
    if not allow_url and v.startswith(("/", "\\", "http://", "https://")) and "@" not in v:
        return True
    if v.startswith("#") and _HEX_RE.match(v[1:]):
        return True
    if key_name and _HASH_OR_ID_KEY_RE.search(key_name):
        return True
    # Hash thuần hex độ dài chuẩn MD5/SHA1/SHA256 nếu không gắn ngữ cảnh key/secret/token
    if _HEX_RE.match(v) and len(v) in (32, 40, 64, 128) and not key_name:
        return True
    if len(set(v)) <= 3 or re.search(r"(.)\1{9,}", v):
        return True
    return False


def context_hybrid_detect_detailed(
    text: str,
    *,
    use_expanded_providers: bool = True,
    use_context_kv: bool = True,
    use_neg_guards: bool = True,
) -> list[tuple[int, int, str]]:
    """
    Phát hiện secret theo biến thể Context-Aware Hybrid.
    Các cờ ablation cho phép bật/tắt từng thành phần để đánh giá đóng góp.
    Trả về danh sách (start, end, rule_name).
    """
    spans: list[tuple[int, int, str]] = []

    # 1) Provider patterns mở rộng
    if use_expanded_providers:
        for name, pat, allow_url in _EXPANDED_PROVIDER_PATTERNS:
            for m in pat.finditer(text):
                # Hỗ trợ pattern có nhiều alternative group
                s, e = m.start(), m.end()
                if m.lastindex:
                    for gi in range(1, m.lastindex + 1):
                        if m.group(gi) is not None:
                            s, e = m.start(gi), m.end(gi)
                            break
                val = text[s:e]
                if use_neg_guards and _is_hard_negative(val, allow_url=allow_url):
                    continue
                spans.append((s, e, name))

    # 2) Context-aware Key-Value / JSON / YAML / CLI / .pgpass
    if use_context_kv:
        for m in _CONTEXT_KV_PATTERN.finditer(text):
            key_name = m.group(1) or ""
            val_group = 2 if m.group(2) is not None else (3 if m.group(3) is not None else 4)
            val = m.group(val_group)
            s, e = m.start(val_group), m.end(val_group)

            if use_neg_guards and _is_hard_negative(val, key_name=key_name):
                continue

            is_pwd = bool(_PASSWORD_KEY_RE.search(key_name))
            min_len = 6 if is_pwd else 10
            min_ent = 2.4 if is_pwd else 3.0

            if len(val) < min_len or _shannon_entropy(val) < min_ent:
                continue

            rule = "generic_password" if is_pwd else "generic_api_key"
            spans.append((s, e, rule))

        for m in _QUOTED_AFTER_WORD_RE.finditer(text):
            key_name = m.group(1) or ""
            val_group = 2 if m.group(2) is not None else 3
            val = m.group(val_group)
            if use_neg_guards and _is_hard_negative(val, key_name=key_name):
                continue
            is_pwd = key_name.lower().startswith("pass")
            if _shannon_entropy(val) >= (2.4 if is_pwd else 3.0):
                spans.append((m.start(val_group), m.end(val_group),
                              "generic_password" if is_pwd else "generic_api_key"))

        for m in _PGPASS_PATTERN.finditer(text):
            val = m.group(1)
            if use_neg_guards and _is_hard_negative(val, key_name="password"):
                continue
            if _shannon_entropy(val) >= 2.4:
                spans.append((m.start(1), m.end(1), "generic_password"))

    return list(set(spans))


def context_hybrid_detect(text: str) -> list[tuple[int, int]]:
    """Wrapper tương thích giao diện evaluate(df, spans_map) của baselines.py."""
    return list({(s, e) for s, e, _ in context_hybrid_detect_detailed(text)})


# ════════════════════════════════════════════════════════════════════
# 4. PHÂN TÍCH LỖI, BOOTSTRAP CI & ABLATION STUDY
# ════════════════════════════════════════════════════════════════════

def _spans_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start < b_end and b_start < a_end


def analyze_errors(
    df: pd.DataFrame,
    detected_spans_map: dict[str, list[tuple[int, int]]],
) -> dict[str, Any]:
    """
    Phân tích chi tiết False Positives (theo group & label_type âm)
    và False Negatives (theo label_type dương). Không lưu giá trị secret thô.
    """
    fp_by_label: Counter[str] = Counter()
    fp_by_group: Counter[str] = Counter()
    total_by_neg_label: Counter[str] = Counter()
    fn_by_label: Counter[str] = Counter()
    total_by_pos_label: Counter[str] = Counter()

    for row in df.itertuples(index=False):
        spans = detected_spans_map.get(str(row.text), [])
        hit = any(_spans_overlap(s, e, int(row.span_start), int(row.span_end)) for s, e in spans)
        lt = str(row.label_type)
        grp = str(row.group)
        if int(row.is_secret) == 1:
            total_by_pos_label[lt] += 1
            if not hit:
                fn_by_label[lt] += 1
        else:
            total_by_neg_label[lt] += 1
            if hit:
                fp_by_label[lt] += 1
                fp_by_group[grp] += 1

    fp_rates = {
        lt: {
            "fp": fp_by_label[lt],
            "total": total_by_neg_label[lt],
            "rate": round(fp_by_label[lt] / total_by_neg_label[lt], 4),
        }
        for lt in sorted(total_by_neg_label)
    }
    fn_top = {
        lt: {
            "fn": fn_by_label[lt],
            "total": total_by_pos_label[lt],
            "miss_rate": round(fn_by_label[lt] / total_by_pos_label[lt], 4),
        }
        for lt, _ in fn_by_label.most_common(12)
    }
    return {
        "fp_by_group": dict(fp_by_group),
        "fp_by_neg_label_type": fp_rates,
        "top_fn_label_types": fn_top,
    }


def bootstrap_ci(
    df: pd.DataFrame,
    detected_spans_map: dict[str, list[tuple[int, int]]],
    n_boot: int = 500,
    seed: int = 42,
) -> dict[str, dict[str, float]]:
    """
    Tính khoảng tin cậy 95% (Bootstrap theo cụm text) cho Recall, Precision, F1, Over-redaction.
    Bootstrap theo unique text để phản ánh đúng sự phụ thuộc nhiều dòng trong cùng 1 log.
    """
    rng = np.random.default_rng(seed)

    text_stats: list[tuple[int, int, int, int]] = []
    for txt, grp_df in df.groupby("text", sort=True):
        spans = detected_spans_map.get(str(txt), [])
        tp = fp = fn = n_neg = 0
        for row in grp_df.itertuples(index=False):
            hit = any(_spans_overlap(s, e, int(row.span_start), int(row.span_end)) for s, e in spans)
            if int(row.is_secret) == 1:
                if hit:
                    tp += 1
                else:
                    fn += 1
            else:
                n_neg += 1
                if hit:
                    fp += 1
        text_stats.append((tp, fp, fn, n_neg))

    arr = np.array(text_stats, dtype=np.int64)
    n_texts = len(arr)

    recalls, precs, f1s, overs = [], [], [], []
    for _ in range(n_boot):
        idx = rng.integers(0, n_texts, size=n_texts)
        sums = arr[idx].sum(axis=0)
        tp, fp, fn, n_neg = int(sums[0]), int(sums[1]), int(sums[2]), int(sums[3])
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
        over = fp / n_neg if n_neg else 0.0
        recalls.append(rec)
        precs.append(prec)
        f1s.append(f1)
        overs.append(over)

    def _ci(vals: list[float]) -> dict[str, float]:
        return {
            "ci95_low": round(float(np.percentile(vals, 2.5)), 4),
            "ci95_high": round(float(np.percentile(vals, 97.5)), 4),
        }

    return {
        "recall": _ci(recalls),
        "precision": _ci(precs),
        "f1": _ci(f1s),
        "over_redaction": _ci(overs),
    }


def _collect_hardware_env() -> dict[str, Any]:
    """Thu thập thông tin phần cứng & phiên bản môi trường chạy thực nghiệm."""
    ram_gb: float | None = None
    if os.name == "nt":
        class _MemStat(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]
        stat = _MemStat()
        stat.dwLength = ctypes.sizeof(_MemStat)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
            ram_gb = round(stat.ullTotalPhys / (1024 ** 3), 2)

    pkg_versions: dict[str, str] = {}
    for pkg in ("pandas", "numpy", "pyarrow", "detect-secrets", "pytest"):
        try:
            pkg_versions[pkg] = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            pass

    gl_bin = _find_gitleaks_bin()
    if gl_bin:
        try:
            proc = subprocess.run([gl_bin, "version"], capture_output=True, text=True, timeout=5)
            if proc.returncode == 0:
                pkg_versions["gitleaks"] = proc.stdout.strip()
        except Exception:
            pass

    return {
        "os": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_logical_cores": os.cpu_count(),
        "ram_gb": ram_gb,
        "python_version": platform.python_version(),
        "packages": pkg_versions,
    }


def _run_with_resources(
    fn,
    texts: list[str],
    runs: int,
    detector_name: str,
    is_batch: bool = False,
) -> tuple[dict[str, list[tuple[int, int]]], dict[str, Any], dict[str, Any]]:
    """
    Chạy detector `runs` lần, lưu raw per-run timings, kiểm tra deterministic
    và đo CPU time + Peak Python Memory (MB) sau các lần đo thời gian.
    """
    wall_times: list[float] = []
    cpu_times: list[float] = []
    all_runs: list[dict[str, list[tuple[int, int]]]] = []
    invalid_runs = 0

    for r_i in range(runs):
        t0 = time.perf_counter()
        c0 = time.process_time()
        if is_batch:
            res = fn(texts)
            if res is None:
                print(f"  [CẢNH BÁO] [{detector_name}] Lần {r_i+1} KHÔNG HỢP LỆ.", flush=True)
                invalid_runs += 1
                res = {}
        else:
            res = {t: fn(t) for t in texts}
        c1 = time.process_time()
        t1 = time.perf_counter()

        wall_times.append(t1 - t0)
        cpu_times.append(c1 - c0)
        all_runs.append(res)

    valid_runs = [r for r in all_runs if r] if invalid_runs else all_runs
    if len(valid_runs) > 1:
        diff = any(not _spans_map_equal(valid_runs[0], valid_runs[i]) for i in range(1, len(valid_runs)))
        if diff:
            print(f"  [CẢNH BÁO] [{detector_name}] Kết quả giữa các lần chạy KHÁC nhau!", flush=True)
        else:
            print(f"  ✓ [{detector_name}] {len(valid_runs)} lần chạy cho kết quả giống nhau", flush=True)

    # Đo peak memory riêng 1 lượt bằng tracemalloc để không ảnh hưởng số đo tốc độ
    tracemalloc.start()
    if is_batch:
        _ = fn(texts[: min(200, len(texts))])
    else:
        for t in texts:
            _ = fn(t)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    total_chars = sum(len(t) for t in texts)
    mean_sec = float(np.mean(wall_times))
    std_sec = float(np.std(wall_times, ddof=1)) if runs > 1 else 0.0

    timing = {
        "runs": runs,
        "invalid_runs": invalid_runs,
        "total_texts": len(texts),
        "per_run_sec": [round(x, 4) for x in wall_times],
        "mean_total_sec": round(mean_sec, 4),
        "std_total_sec": round(std_sec, 4),
        "mean_ms_per_text": round(mean_sec / len(texts) * 1000, 3) if texts else 0.0,
        "kchar_per_sec": round(total_chars / 1000 / mean_sec, 2) if mean_sec > 0 else 0.0,
    }
    resources = {
        "mean_cpu_sec": round(float(np.mean(cpu_times)), 4),
        "peak_python_memory_mb": round(peak_bytes / (1024 * 1024), 3),
        "note": "is_subprocess_external" if detector_name == "gitleaks" else "in_process_python",
    }
    last_valid = valid_runs[-1] if valid_runs else all_runs[-1]
    return last_valid, timing, resources


def mcnemar_test(
    df: pd.DataFrame,
    spans_a: dict[str, list[tuple[int, int]]],
    spans_b: dict[str, list[tuple[int, int]]],
    secrets_only: bool = True,
) -> dict[str, Any]:
    """
    Kiểm định McNemar (paired) so sánh độ đúng từng dòng giữa mô hình A và B.
    Trả về n01 (A sai, B đúng), n10 (A đúng, B sai), chi2 và p_value hai phía.
    """
    n01 = n10 = 0
    for row in df.itertuples(index=False):
        is_sec = int(row.is_secret)
        if secrets_only and is_sec == 0:
            continue
        txt = str(row.text)
        s, e = int(row.span_start), int(row.span_end)
        hit_a = any(_spans_overlap(a, b, s, e) for a, b in spans_a.get(txt, []))
        hit_b = any(_spans_overlap(a, b, s, e) for a, b in spans_b.get(txt, []))
        ok_a = (hit_a == (is_sec == 1))
        ok_b = (hit_b == (is_sec == 1))
        if not ok_a and ok_b:
            n01 += 1
        elif ok_a and not ok_b:
            n10 += 1

    total_disc = n01 + n10
    if total_disc == 0:
        return {"n01_b_better": 0, "n10_a_better": 0, "chi2": 0.0, "p_value": 1.0}

    chi2 = ((abs(n01 - n10) - 1) ** 2) / total_disc if abs(n01 - n10) >= 1 else 0.0
    if total_disc <= 1000:
        # Exact binomial test (two-sided)
        k_min = min(n01, n10)
        p_val = min(1.0, 2.0 * sum(math.comb(total_disc, k) for k in range(k_min + 1)) * (0.5 ** total_disc))
    else:
        p_val = math.erfc(math.sqrt(chi2 / 2.0))

    return {
        "n01_b_better": n01,
        "n10_a_better": n10,
        "chi2_continuity_corrected": round(chi2, 4),
        "p_value": float(f"{p_val:.3e}"),
        "significant_at_0_01": p_val < 0.01,
    }


def main():
    parser = argparse.ArgumentParser(description="Đánh giá biến thể Context-Aware Hybrid – DT071")
    parser.add_argument("--runs", type=int, default=3, help="Số lần chạy đo thời gian")
    parser.add_argument("--split", choices=["test", "train"], default="test", help="Tập đánh giá")
    parser.add_argument("--skip-slow-baselines", action="store_true",
                        help="Bỏ qua chạy lại detect-secrets nếu muốn test nhanh biến thể")
    args = parser.parse_args()

    split_path = DATA_DIR / f"{args.split}.parquet"
    if not split_path.exists():
        sys.exit(f"Không tìm thấy {split_path}. Hãy chạy prepare_data.py trước.")

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    df = pd.read_parquet(split_path)
    df["text"] = df["text"].astype(str)
    df["span_start"] = df["span_start"].astype(int)
    df["span_end"] = df["span_end"].astype(int)
    df["is_secret"] = df["is_secret"].astype(int)
    unique_texts = sorted(df["text"].unique())

    print(f"[*] Đánh giá trên {args.split}: {len(df)} dòng, {len(unique_texts)} text duy nhất ({args.runs} runs).")

    results: dict[str, Any] = {}

    # 1. Baseline Regex
    print("\n[baseline:regex]")
    re_map, re_time, re_res = _run_with_resources(
        regex_detect, unique_texts, args.runs, detector_name="regex", is_batch=False
    )
    results["baseline_regex"] = {
        "metrics": evaluate(df, re_map),
        "timing": re_time,
        "resources": re_res,
        "bootstrap_ci95": bootstrap_ci(df, re_map),
    }

    # 2. Slow baselines (tùy chọn; giữ lại bản đã đo nếu chạy nhanh trên test)
    out_path = RESULTS_DIR / "variant_evaluation.json"
    if not args.skip_slow_baselines:
        print("\n[baseline:detect-secrets]")
        ds_map, ds_time, ds_res = _run_with_resources(
            ds_detect_batch, unique_texts, args.runs, detector_name="detect-secrets", is_batch=True
        )
        results["baseline_detect_secrets"] = {
            "metrics": evaluate(df, ds_map),
            "timing": ds_time,
            "resources": ds_res,
            "bootstrap_ci95": bootstrap_ci(df, ds_map),
        }
        gl_bin = _find_gitleaks_bin()
        if gl_bin:
            print("\n[baseline:gitleaks]")
            gl_map, gl_time, gl_res = _run_with_resources(
                lambda txts: _gitleaks_detect_batch(txts, gl_bin),
                unique_texts, args.runs, detector_name="gitleaks", is_batch=True
            )
            results["baseline_gitleaks"] = {
                "metrics": evaluate(df, gl_map),
                "timing": gl_time,
                "resources": gl_res,
                "bootstrap_ci95": bootstrap_ci(df, gl_map),
            }
    elif args.split == "test" and out_path.exists():
        try:
            prev = json.loads(out_path.read_text(encoding="utf-8"))
            for k in ("baseline_detect_secrets", "baseline_gitleaks"):
                if k in prev and prev[k].get("timing", {}).get("total_texts") == len(unique_texts):
                    results[k] = prev[k]
                    print(f"\n[{k}] (dùng lại kết quả đã đo từ variant_evaluation.json)")
        except Exception:
            pass

    # 3. Biến thể cải tiến + Ablation Study
    ablation_configs = {
        "variant_hybrid_full": dict(use_expanded_providers=True, use_context_kv=True, use_neg_guards=True),
        "ablation_providers_only": dict(use_expanded_providers=True, use_context_kv=False, use_neg_guards=True),
        "ablation_no_neg_guards": dict(use_expanded_providers=True, use_context_kv=True, use_neg_guards=False),
    }

    variant_map_full: dict[str, list[tuple[int, int]]] = {}
    for cfg_name, kwargs in ablation_configs.items():
        print(f"\n[{cfg_name}]")
        def _det(t: str, _kw=kwargs) -> list[tuple[int, int]]:
            return list({(s, e) for s, e, _ in context_hybrid_detect_detailed(t, **_kw)})

        v_map, v_time, v_res = _run_with_resources(
            _det, unique_texts, args.runs, detector_name=cfg_name, is_batch=False
        )
        v_metrics = evaluate(df, v_map)
        entry: dict[str, Any] = {
            "metrics": v_metrics,
            "timing": v_time,
            "resources": v_res,
            "bootstrap_ci95": bootstrap_ci(df, v_map),
        }
        if cfg_name == "variant_hybrid_full":
            variant_map_full = v_map
            entry["error_analysis"] = analyze_errors(df, v_map)
        results[cfg_name] = entry

    # 4. Benchmark overhead Structured Logging
    print("\n[logging_overhead] Đo overhead structured logging ...")
    log_bench = benchmark_logging_overhead(n_messages=2000, runs=args.runs)
    log_bench_path = RESULTS_DIR / "logging_overhead.json"
    log_bench_path.write_text(json.dumps(log_bench, ensure_ascii=False, indent=2), encoding="utf-8")

    # 5. Ghi metadata thí nghiệm, phần cứng & kiểm định McNemar
    results["_metadata"] = {
        "hardware_env": _collect_hardware_env(),
        "experiment_params": {
            "split": args.split,
            "runs": args.runs,
            "seed": 42,
            "bootstrap_n": 500,
            "entropy_threshold_password": 2.4,
            "entropy_threshold_api_key": 3.0,
            "min_len_password": 6,
            "min_len_api_key": 10,
            "logging_bench_messages": 2000,
        },
        "statistical_tests": {
            "mcnemar_variant_vs_regex_on_secrets": mcnemar_test(df, re_map, variant_map_full, secrets_only=True),
            "mcnemar_variant_vs_regex_overall": mcnemar_test(df, re_map, variant_map_full, secrets_only=False),
        },
    }

    # 6. In bảng tóm tắt
    print("\n" + "=" * 96)
    print(f"{'Model / Config':<26} {'Recall':>9} {'Prec':>9} {'F1':>9} {'OverRed%':>10} {'ms/text':>10} {'kchar/s':>10}")
    print("-" * 96)
    for name, info in results.items():
        if name.startswith("_"):
            continue
        m, t = info["metrics"], info["timing"]
        print(
            f"{name:<26} "
            f"{m['recall']:>9.4f} "
            f"{m['precision']:>9.4f} "
            f"{m['f1']:>9.4f} "
            f"{m['over_redaction']*100:>9.2f}% "
            f"{t['mean_ms_per_text']:>10.2f} "
            f"{t['kchar_per_sec']:>10.1f}"
        )
    print("=" * 96)
    mc = results["_metadata"]["statistical_tests"]["mcnemar_variant_vs_regex_on_secrets"]
    print(f"McNemar (variant vs regex on secrets): +B={mc['n01_b_better']}, +A={mc['n10_a_better']}, p={mc['p_value']}")

    out_path.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n✓ Đã lưu đánh giá biến thể & phân tích lỗi tại: {out_path}")
    print(f"✓ Đã lưu benchmark logging overhead tại: {log_bench_path}")


if __name__ == "__main__":
    main()
