"""
baselines.py – Đánh giá baseline detectors trên tập test/train.

Các detector:
  - regex: mẫu Gitleaks-style + luật chung cho password/secret/api_key/token.
  - detect-secrets: SecretsCollection.scan_file với default_settings.
  - gitleaks (tùy chọn): chạy nếu có binary.

Chỉ số (mức dòng):
  - recall (is_secret=1), precision, F1
  - over_redaction (tỷ lệ is_secret=0 bị đánh dấu, theo group)
  - recall theo label_type
  - thời gian (trung bình ± độ lệch chuẩn qua --runs), ms/text, kchar/s
"""

import argparse
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

# Đảm bảo output flush ngay (cần thiết khi chạy nền trên Windows)
sys.stdout.reconfigure(line_buffering=True)  # type: ignore[attr-defined]

import numpy as np
import pandas as pd
from detect_secrets import SecretsCollection
from detect_secrets.settings import default_settings

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
RESULTS_DIR = ROOT / "results"


# ════════════════════════════════════════════════════════════════════
# REGEX PATTERNS – kiểu Gitleaks
# ════════════════════════════════════════════════════════════════════

# Tập hợp các mẫu regex cho từng loại secret
_RAW_PATTERNS: list[tuple[str, str]] = [
    # AWS
    ("aws_access_key_id",        r"(?<![A-Z0-9])(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
    ("aws_secret_access_key",    r"(?i)(?:aws.{0,10})?secret.{0,10}access.{0,5}key[\s:=\"']+([A-Za-z0-9/+]{40})"),
    # GitHub
    ("github_token_oauth",       r"gho_[A-Za-z0-9]{36}"),
    ("github_pat_classic",       r"ghp_[A-Za-z0-9]{36}"),
    ("github_pat_fine_grained",  r"github_pat_[A-Za-z0-9_]{82}"),
    # GitLab
    ("gitlab_pat",               r"glpat-[A-Za-z0-9\-_]{20}"),
    # Slack
    ("slack_token",              r"xox[baprs]-[A-Za-z0-9\-]{10,100}"),
    ("slack_webhook",            r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,10}/B[A-Z0-9]{8,10}/[A-Za-z0-9]{24}"),
    # Stripe
    ("stripe_secret_key",        r"sk_live_[A-Za-z0-9]{24,99}"),
    # SendGrid
    ("sendgrid_api_key",         r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"),
    # OpenAI
    ("openai_api_key",           r"sk-[A-Za-z0-9]{48}(?![A-Za-z0-9])"),
    # Anthropic
    ("anthropic_api_key",        r"sk-ant-(?:api03-)?[A-Za-z0-9_\-]{93,}"),
    # HuggingFace
    ("huggingface_token",        r"hf_[A-Za-z0-9]{34,}"),
    # npm
    ("npm_token",                r"npm_[A-Za-z0-9]{36}"),
    # PyPI
    ("pypi_token",               r"pypi-AgEI[A-Za-z0-9_\-]{50,}"),
    # GCP API key
    ("gcp_api_key",              r"AIza[A-Za-z0-9_\-]{35}"),
    # Twilio
    ("twilio_api_key",           r"SK[0-9a-fA-F]{32}"),
    # Telegram bot
    ("telegram_bot_token",       r"[0-9]{8,12}:AA[A-Za-z0-9_\-]{33}"),
    # DigitalOcean
    ("digitalocean_token",       r"dop_v1_[A-Za-z0-9]{43}"),
    # Shopify
    ("shopify_token",            r"shpss_[A-Za-z0-9]{32}|shpat_[A-Za-z0-9]{32}|shpca_[A-Za-z0-9]{32}|shppa_[A-Za-z0-9]{32}"),
    # Discord
    ("discord_bot_token",        r"(?i)(?:discord.{0,10}(?:token|bot|key)[\s:=\"']+)([A-Za-z0-9_\-]{24,30}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38})"),
    # Private key PEM
    ("private_key_pem",          r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    # JWT
    ("jwt",                      r"ey[A-Za-z0-9_\-]+\.ey[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"),
    # DB connection strings
    ("db_connection_string",     r"(?i)(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?):\/\/[^\s\"'<>]{10,}"),
    # Authorization header
    ("basic_auth_header",        r"(?i)Authorization:\s*(?:Basic|Bearer)\s+[A-Za-z0-9+/=_\-]{8,}"),
    # Azure Storage AccountKey
    ("azure_storage_key",        r"AccountKey=[A-Za-z0-9+/=]{86}=="),
    # Datadog
    ("datadog_api_key",          r"(?i)(?:datadog.{0,10}(?:api.{0,5})?key[\s:=\"']+)([A-Za-z0-9]{32,40})"),
]

# Luật chung: password/secret/api_key/token = <giá trị> (entropy >= 3.0)
_GENERIC_PATTERN = re.compile(
    r"(?i)(?:^|[\s\"'`\[{(,;])"              # ranh giới từ
    r"(?:password|passwd|pwd|secret|api[_-]?key|apikey|token|auth[_-]?token|access[_-]?token)"
    r"\s*[:=]\s*"
    r"([^\s\"'`\[\]{},;\\]{8,})",             # giá trị (ít nhất 8 ký tự)
    re.MULTILINE,
)

# Placeholder cần loại bỏ (không phải secret thật)
_PLACEHOLDER_PAT = re.compile(
    r"(?i)^(?:example|sample|test|dummy|fake|your[_-]?|<[^>]*>|\$\{[^}]*\}|xxx|changeme|redacted|none|null|true|false|undefined)$"
)


def _entropy(s: str) -> float:
    """Tính Shannon entropy của chuỗi."""
    if not s:
        return 0.0
    cnt: dict[str, int] = {}
    for c in s:
        cnt[c] = cnt.get(c, 0) + 1
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in cnt.values())


def _is_placeholder(s: str) -> bool:
    """Kiểm tra xem chuỗi có phải placeholder không."""
    return bool(_PLACEHOLDER_PAT.match(s.strip()))


# Biên dịch trước tất cả pattern
_COMPILED_PATTERNS: list[tuple[str, re.Pattern]] = [
    (name, re.compile(pat)) for name, pat in _RAW_PATTERNS
]


def regex_detect_detailed(text: str) -> list[tuple[int, int, str]]:
    """
    Chạy tất cả regex trên text, trả về danh sách (start, end, rule_name) của các match.
    """
    spans: list[tuple[int, int, str]] = []

    # Mẫu cụ thể
    for name, pat in _COMPILED_PATTERNS:
        for m in pat.finditer(text):
            # Lấy group(1) nếu có, else full match
            try:
                _ = m.group(1)
                spans.append((m.start(1), m.end(1), name))
            except IndexError:
                spans.append((m.start(), m.end(), name))

    # Luật chung có entropy filter
    for m in _GENERIC_PATTERN.finditer(text):
        val = m.group(1)
        if _is_placeholder(val):
            continue
        if _entropy(val) < 3.0:
            continue
        spans.append((m.start(1), m.end(1), "generic_secret"))

    return list(set(spans))


def regex_detect(text: str) -> list[tuple[int, int]]:
    """
    Chạy tất cả regex trên text, trả về danh sách (start, end) của các match.
    Loại bỏ trùng lặp.
    """
    return list({(s, e) for s, e, _ in regex_detect_detailed(text)})


# ════════════════════════════════════════════════════════════════════
# DETECT-SECRETS DETECTOR
# ════════════════════════════════════════════════════════════════════

def _parse_ds_spans(text: str, sc: "SecretsCollection", fname: str) -> list[tuple[int, int]]:
    """Trích xuất span (start, end) từ SecretsCollection cho một file."""
    spans: list[tuple[int, int]] = []
    if fname not in sc.data:
        return spans

    lines = text.splitlines(keepends=True)
    line_offsets: list[int] = []
    off = 0
    for line in lines:
        line_offsets.append(off)
        off += len(line)

    for secret in sc.data[fname]:
        lineno = secret.line_number  # 1-indexed
        secret_val = secret.secret_value
        if secret_val is None or lineno is None:
            continue
        if lineno < 1 or lineno > len(lines):
            continue
        line_text = lines[lineno - 1]
        line_start = line_offsets[lineno - 1]
        idx = line_text.find(secret_val)
        if idx == -1:
            continue
        start = line_start + idx
        end = start + len(secret_val)
        spans.append((start, end))

    return list(set(spans))


def ds_detect_batch(texts: list[str]) -> dict[str, list[tuple[int, int]]]:
    """
    Quét toàn bộ texts bằng detect-secrets dùng scan_files (KHÔNG dùng scan_line).
    Ghi mỗi text ra file tạm trong một thư mục, gọi scan_files một lần, rồi dọn.
    Trả về {text -> [(start, end), ...]}.
    """
    result: dict[str, list[tuple[int, int]]] = {}
    tmp_dir = tempfile.mkdtemp(prefix="dt071_ds_")
    try:
        # file_map: basename → text (scan_files dùng relpath từ root=tmp_dir làm key)
        fname_map: dict[str, str] = {}  # basename → text
        abs_map: dict[str, str] = {}    # abspath  → text
        all_paths: list[str] = []

        for i, text in enumerate(texts):
            basename = f"{i:06d}.log"
            fpath = os.path.join(tmp_dir, basename)
            with open(fpath, "w", encoding="utf-8") as f:
                f.write(text)
            fname_map[basename] = text
            abs_map[fpath] = text
            all_paths.append(fpath)

        # scan_files với root=tmp_dir, num_processors=1 (tắt multiprocessing – Windows safe)
        with default_settings():
            sc = SecretsCollection()
            sc.root = tmp_dir
            try:
                sc.scan_files(*all_paths, num_processors=1)
            except (ValueError, TypeError):
                # Fallback: vòng lặp scan_file
                for fpath in all_paths:
                    sc.scan_file(fpath)

        # sc.data key có thể là basename (relpath) hoặc abspath tùy version
        for sc_key, _secret_set in sc.data.items():
            text = fname_map.get(sc_key) or abs_map.get(sc_key)
            if text is None:
                # Thử chuẩn hóa
                text = fname_map.get(os.path.basename(sc_key))
            if text is not None:
                result[text] = _parse_ds_spans(text, sc, sc_key)

        # Đảm bảo mọi text đều có entry (dù rỗng)
        for text in texts:
            if text not in result:
                result[text] = []

    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return result


def _ds_detect(text: str) -> list[tuple[int, int]]:
    """Wrapper đơn lẻ – dùng trong giao diện detect_fn(text)."""
    return ds_detect_batch([text]).get(text, [])


# ════════════════════════════════════════════════════════════════════
# GITLEAKS DETECTOR (tùy chọn)
# ════════════════════════════════════════════════════════════════════

def _find_gitleaks_bin() -> str | None:
    """Tìm binary gitleaks trên PATH hoặc trong tools/."""
    # Thử PATH trước
    if shutil.which("gitleaks"):
        return "gitleaks"
    # Thử tools/
    for candidate in [
        ROOT / "tools" / "gitleaks",
        ROOT / "tools" / "gitleaks.exe",
    ]:
        if candidate.exists():
            return str(candidate)
    return None


def _gitleaks_detect_batch(
    texts: list[str], gitleaks_bin: str
) -> dict[str, list[tuple[int, int]]] | None:
    """
    Quét toàn bộ texts bằng gitleaks (một lần gọi trên thư mục tạm).
    Thay vì N subprocess calls, chỉ gọi gitleaks 1 lần/run.
    Trả về {text -> [(start, end), ...]} hoặc None nếu lần chạy không hợp lệ.
    """
    basename_map: dict[str, str] = {}  # basename → text
    abs_map: dict[str, str] = {}       # abspath  → text
    tmp_dir = tempfile.mkdtemp(prefix="dt071_gl_")
    spans_map: dict[str, list[tuple[int, int]]] = {t: [] for t in texts}

    try:
        for i, text in enumerate(texts):
            basename = f"{i:06d}.log"
            fpath = os.path.join(tmp_dir, basename)
            with open(fpath, "w", encoding="utf-8") as f:
                f.write(text)
            basename_map[basename] = text
            abs_map[fpath] = text

        # Một lần gọi gitleaks trên thư mục
        report_path = os.path.join(tmp_dir, "_report.json")
        proc = subprocess.run(
            [gitleaks_bin, "detect", "--no-git",
             "--source", tmp_dir,
             "--report-format", "json",
             "--report-path", report_path],
            capture_output=True, text=True, timeout=120,
        )

        # exit 0 = không tìm thấy, 1 = tìm thấy, khác = lỗi thực sự
        if proc.returncode not in (0, 1):
            print(
                f"  [CẢNH BÁO] [gitleaks] Lần chạy KHÔNG HỢP LỆ: "
                f"returncode={proc.returncode} (chỉ chấp nhận 0 hoặc 1). "
                f"stderr={proc.stderr.strip()[:200] or '(trống)'}",
                flush=True,
            )
            return None  # đánh dấu run không hợp lệ

        if not os.path.exists(report_path):
            return spans_map  # exit 0, không có findings → file không được tạo

        with open(report_path, "r", encoding="utf-8") as f:
            try:
                findings = json.load(f)
            except json.JSONDecodeError as exc:
                print(
                    f"  [CẢNH BÁO] [gitleaks] Không parse được report JSON: {exc}",
                    flush=True,
                )
                return spans_map

        if not findings:
            return spans_map

        for finding in findings:
            secret_val = finding.get("Secret", "")
            lineno = finding.get("StartLine", 0)
            file_key = finding.get("File", "")
            # file_key có thể là relpath (basename) hoặc abspath
            text = basename_map.get(os.path.basename(file_key)) or abs_map.get(file_key)
            if not text or not secret_val or lineno < 1:
                continue

            lines = text.splitlines(keepends=True)
            if lineno > len(lines):
                continue
            line_offsets: list[int] = []
            off = 0
            for line in lines:
                line_offsets.append(off)
                off += len(line)

            line_text = lines[lineno - 1]
            line_start = line_offsets[lineno - 1]
            idx = line_text.find(secret_val)
            if idx == -1:
                continue
            start = line_start + idx
            end = start + len(secret_val)
            spans_map[text].append((start, end))

    except subprocess.TimeoutExpired:
        print(
            f"  [CẢNH BÁO] [gitleaks] Lần chạy KHÔNG HỢP LỆ: TimeoutExpired "
            f"(> 120s). Lần chạy này bị bỏ qua.",
            flush=True,
        )
        shutil.rmtree(tmp_dir, ignore_errors=True)
        return None  # đánh dấu run không hợp lệ

    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    # Deduplicate spans
    return {t: list(set(s)) for t, s in spans_map.items()}



# ════════════════════════════════════════════════════════════════════
# LOGIC ĐÁNH GIÁ
# ════════════════════════════════════════════════════════════════════

def spans_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    """Kiểm tra hai span có chồng lên nhau không."""
    return a_start < b_end and b_start < a_end


def evaluate(df: pd.DataFrame, detected_spans_map: dict[str, list[tuple[int, int]]]) -> dict[str, Any]:
    """
    Đánh giá detector trên DataFrame đã có cột is_secret, span_start, span_end, group, label_type.
    detected_spans_map: {text -> [(start, end), ...]}

    Trả về dict chỉ số.
    """
    # Gán nhãn cho từng dòng: detected = True nếu có span chồng lên [span_start, span_end]
    def row_detected(row):
        det_spans = detected_spans_map.get(row["text"], [])
        if not det_spans:
            return False
        rs, re_ = int(row["span_start"]), int(row["span_end"])
        return any(spans_overlap(rs, re_, ds, de) for ds, de in det_spans)

    df = df.copy()
    df["detected"] = df.apply(row_detected, axis=1)

    # TP, FP, FN
    secrets = df[df["is_secret"] == 1]
    non_secrets = df[df["is_secret"] == 0]

    tp = int(df[(df["is_secret"] == 1) & df["detected"]].shape[0])
    fp = int(df[(df["is_secret"] == 0) & df["detected"]].shape[0])
    fn = int(df[(df["is_secret"] == 1) & ~df["detected"]].shape[0])

    n_secrets = len(secrets)
    n_non_secrets = len(non_secrets)

    recall = tp / n_secrets if n_secrets > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
    over_redaction = fp / n_non_secrets if n_non_secrets > 0 else 0.0

    # Over-redaction theo group
    over_by_group: dict[str, float] = {}
    for grp in non_secrets["group"].unique():
        grp_df = non_secrets[non_secrets["group"] == grp]
        fp_grp = int(grp_df["detected"].sum())
        over_by_group[grp] = round(fp_grp / len(grp_df), 4) if len(grp_df) > 0 else 0.0

    # Recall theo label_type
    recall_by_type: dict[str, float] = {}
    for lt in secrets["label_type"].unique():
        lt_df = secrets[secrets["label_type"] == lt]
        tp_lt = int(lt_df["detected"].sum())
        recall_by_type[lt] = round(tp_lt / len(lt_df), 4) if len(lt_df) > 0 else 0.0

    return {
        "n_secrets": n_secrets,
        "n_non_secrets": n_non_secrets,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "over_redaction": round(over_redaction, 4),
        "over_redaction_by_group": {k: v for k, v in sorted(over_by_group.items())},
        "recall_by_label_type": dict(sorted(recall_by_type.items())),
    }


# ════════════════════════════════════════════════════════════════════
# ĐO THỜI GIAN
# ════════════════════════════════════════════════════════════════════

def _spans_map_equal(
    a: dict[str, list[tuple[int, int]]],
    b: dict[str, list[tuple[int, int]]],
) -> bool:
    """So sánh hai kết quả span map (thứ tự span không quan trọng)."""
    if set(a.keys()) != set(b.keys()):
        return False
    return all(sorted(a[k]) == sorted(b[k]) for k in a)


def run_detector_timed(
    detect_fn,
    texts: list[str],
    runs: int,
    detector_name: str = "",
) -> tuple[dict[str, list[tuple[int, int]]], dict[str, float]]:
    """
    Chạy detector `runs` lần (chế độ per-text: detect_fn nhận một text).
    Lưu kết quả từng lần; cảnh báo nếu các lần không nhất quán.
    Trả về (kết quả lần cuối, thống kê thời gian).
    """
    times_sec: list[float] = []
    all_results: list[dict[str, list[tuple[int, int]]]] = []

    for run_i in range(runs):
        t0 = time.perf_counter()
        result: dict[str, list[tuple[int, int]]] = {}
        for text in texts:
            result[text] = detect_fn(text)
        t1 = time.perf_counter()
        times_sec.append(t1 - t0)
        all_results.append(result)

    # So sánh tính nhất quán giữa các lần chạy
    if runs > 1:
        label = detector_name or detect_fn.__name__
        different = False
        for i in range(1, runs):
            if not _spans_map_equal(all_results[0], all_results[i]):
                print(
                    f"  [CẢNH BÁO] [{label}] Kết quả lần {i+1} KHÁC lần 1 "
                    f"– detector không deterministic!",
                    flush=True,
                )
                different = True
        if not different:
            print(f"  ✓ [{label}] {runs} lần chạy cho kết quả giống nhau", flush=True)

    total_chars = sum(len(t) for t in texts)
    mean_sec = float(np.mean(times_sec))
    # ddof=1 (độ lệch chuẩn mẫu); nếu chỉ 1 lần thì std=0
    std_sec = float(np.std(times_sec, ddof=1)) if runs > 1 else 0.0

    timing = {
        "runs": runs,
        "total_texts": len(texts),
        "mean_total_sec": round(mean_sec, 4),
        "std_total_sec": round(std_sec, 4),
        "mean_ms_per_text": round(mean_sec / len(texts) * 1000, 3) if texts else 0.0,
        "kchar_per_sec": round(total_chars / 1000 / mean_sec, 2) if mean_sec > 0 else 0.0,
    }
    return all_results[-1], timing


def run_batch_timed(
    batch_fn,
    texts: list[str],
    runs: int,
    detector_name: str = "",
) -> tuple[dict[str, list[tuple[int, int]]], dict[str, float]]:
    """
    Chạy batch detector `runs` lần (batch_fn nhận toàn bộ list[str]).
    Lưu kết quả từng lần; cảnh báo nếu các lần không nhất quán hoặc có lỗi.
    Trả về (kết quả lần cuối hợp lệ, thống kê thời gian).
    """
    times_sec: list[float] = []
    all_results: list[dict[str, list[tuple[int, int]]]] = []
    invalid_runs: list[int] = []  # lần chạy bị đánh dấu không hợp lệ

    for run_i in range(runs):
        t0 = time.perf_counter()
        result = batch_fn(texts)
        t1 = time.perf_counter()
        elapsed = t1 - t0

        # Kiểm tra run bị đánh dấu không hợp lệ (batch_fn trả None hoặc đặc biệt)
        if result is None:
            label = detector_name or batch_fn.__name__
            print(
                f"  [CẢNH BÁO] [{label}] Lần {run_i+1} KHÔNG HỢP LỆ (batch_fn trả None) "
                f"– bỏ qua lần này.",
                flush=True,
            )
            invalid_runs.append(run_i)
            result = {}

        times_sec.append(elapsed)
        all_results.append(result)

    # So sánh tính nhất quán giữa các lần chạy hợp lệ
    valid_results = [all_results[i] for i in range(runs) if i not in invalid_runs]
    if len(valid_results) > 1:
        label = detector_name or batch_fn.__name__
        different = False
        for i in range(1, len(valid_results)):
            if not _spans_map_equal(valid_results[0], valid_results[i]):
                print(
                    f"  [CẢNH BÁO] [{label}] Kết quả lần hợp lệ #{i+1} KHÁC lần hợp lệ #1 "
                    f"– detector không deterministic!",
                    flush=True,
                )
                different = True
        if not different:
            print(
                f"  ✓ [{label}] {len(valid_results)} lần chạy hợp lệ cho kết quả giống nhau",
                flush=True,
            )

    total_chars = sum(len(t) for t in texts)
    mean_sec = float(np.mean(times_sec))
    # ddof=1 (độ lệch chuẩn mẫu); nếu chỉ 1 lần thì std=0
    std_sec = float(np.std(times_sec, ddof=1)) if runs > 1 else 0.0

    timing = {
        "runs": runs,
        "invalid_runs": len(invalid_runs),
        "total_texts": len(texts),
        "mean_total_sec": round(mean_sec, 4),
        "std_total_sec": round(std_sec, 4),
        "mean_ms_per_text": round(mean_sec / len(texts) * 1000, 3) if texts else 0.0,
        "kchar_per_sec": round(total_chars / 1000 / mean_sec, 2) if mean_sec > 0 else 0.0,
    }
    # Trả về kết quả của lần hợp lệ cuối cùng
    last_valid = valid_results[-1] if valid_results else all_results[-1]
    return last_valid, timing


# ════════════════════════════════════════════════════════════════════
# IN BẢNG KẾT QUẢ
# ════════════════════════════════════════════════════════════════════

def print_table(results: dict[str, dict]):
    """In bảng so sánh các detector."""
    detectors = list(results.keys())
    cols = ["recall", "precision", "f1", "over_redaction",
            "mean_ms_per_text", "kchar_per_sec"]
    col_labels = ["Recall", "Precision", "F1", "OverRedact%", "ms/text", "kchar/s"]

    # Header
    header = f"{'Detector':<20}" + "".join(f"{c:>13}" for c in col_labels)
    print("\n" + "=" * (20 + 13 * len(cols)))
    print(header)
    print("-" * (20 + 13 * len(cols)))

    for det in detectors:
        r = results[det]
        m = r["metrics"]
        t = r["timing"]
        over_pct = f"{m['over_redaction'] * 100:.1f}%"
        row = (
            f"{det:<20}"
            f"{m['recall']:>13.4f}"
            f"{m['precision']:>13.4f}"
            f"{m['f1']:>13.4f}"
            f"{over_pct:>13}"
            f"{t['mean_ms_per_text']:>13.1f}"
            f"{t['kchar_per_sec']:>13.1f}"
        )
        print(row)

    print("=" * (20 + 13 * len(cols)))

    # Bảng recall theo label_type
    print("\n── Recall theo label_type (secret rows only) ──")
    # Gom tất cả label_type
    all_types = sorted(
        set(lt for det in detectors for lt in results[det]["metrics"]["recall_by_label_type"])
    )
    type_header = f"{'label_type':<30}" + "".join(f"{d[:10]:>13}" for d in detectors)
    print(type_header)
    print("-" * (30 + 13 * len(detectors)))
    for lt in all_types:
        row = f"{lt:<30}"
        for det in detectors:
            v = results[det]["metrics"]["recall_by_label_type"].get(lt, float("nan"))
            row += f"{v:>13.4f}" if not math.isnan(v) else f"{'N/A':>13}"
        print(row)

    # Thời gian
    print("\n── Thời gian (trung bình ± độ lệch chuẩn) ──")
    for det in detectors:
        t = results[det]["timing"]
        print(f"  {det:<20} {t['mean_total_sec']:.3f}s ± {t['std_total_sec']:.3f}s "
              f"({t['runs']} runs, {t['total_texts']} texts)")


# ════════════════════════════════════════════════════════════════════
# MAIN
# ════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(description="Đánh giá baseline detectors – DT071")
    parser.add_argument("--runs", type=int, default=3, help="Số lần lặp đo thời gian")
    parser.add_argument("--split", choices=["test", "train"], default="test",
                        help="Tập đánh giá (test hoặc train)")
    args = parser.parse_args()

    split_path = DATA_DIR / f"{args.split}.parquet"
    if not split_path.exists():
        sys.exit(f"Không tìm thấy {split_path}. Hãy chạy prepare_data.py trước.")

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    print(f"[*] Tải dữ liệu: {split_path} ...")
    df = pd.read_parquet(split_path)
    df["text"] = df["text"].astype(str)
    df["span_start"] = df["span_start"].astype(int)
    df["span_end"] = df["span_end"].astype(int)
    df["is_secret"] = df["is_secret"].astype(int)
    print(f"    {len(df)} dòng, {df['text'].nunique()} text khác nhau.")

    # Danh sách text duy nhất (cố định thứ tự để seed ổn định)
    unique_texts = sorted(df["text"].unique())
    print(f"    Đánh giá trên {len(unique_texts)} text.")

    all_results: dict[str, dict] = {}

    # ── Detector 1: regex ────────────────────────────────────────────
    print(f"\n[regex] Chạy {args.runs} lần ...")
    regex_map, regex_timing = run_detector_timed(
        regex_detect, unique_texts, args.runs, detector_name="regex"
    )
    regex_metrics = evaluate(df, regex_map)
    all_results["regex"] = {"metrics": regex_metrics, "timing": regex_timing}
    print(f"  recall={regex_metrics['recall']:.4f}  precision={regex_metrics['precision']:.4f}  "
          f"F1={regex_metrics['f1']:.4f}  over_redact={regex_metrics['over_redaction']:.4f}")

    # ── Detector 2: detect-secrets ───────────────────────────────────
    print(f"\n[detect-secrets] Chạy {args.runs} lần ...")
    ds_map, ds_timing = run_batch_timed(
        ds_detect_batch, unique_texts, args.runs, detector_name="detect-secrets"
    )
    ds_metrics = evaluate(df, ds_map)
    all_results["detect-secrets"] = {"metrics": ds_metrics, "timing": ds_timing}
    print(f"  recall={ds_metrics['recall']:.4f}  precision={ds_metrics['precision']:.4f}  "
          f"F1={ds_metrics['f1']:.4f}  over_redact={ds_metrics['over_redaction']:.4f}")

    # ── Detector 3: gitleaks (tùy chọn) ─────────────────────────────
    gl_bin = _find_gitleaks_bin()
    if gl_bin:
        print(f"\n[gitleaks] Binary tìm thấy: {gl_bin}. Chạy {args.runs} lần ...")
        def gl_batch(txts: list[str]) -> dict[str, list[tuple[int, int]]] | None:
            return _gitleaks_detect_batch(txts, gl_bin)
        gl_map, gl_timing = run_batch_timed(
            gl_batch, unique_texts, args.runs, detector_name="gitleaks"
        )
        gl_metrics = evaluate(df, gl_map)
        all_results["gitleaks"] = {"metrics": gl_metrics, "timing": gl_timing}
        print(f"  recall={gl_metrics['recall']:.4f}  precision={gl_metrics['precision']:.4f}  "
              f"F1={gl_metrics['f1']:.4f}  over_redact={gl_metrics['over_redaction']:.4f}")
    else:
        print("\n[gitleaks] Không tìm thấy binary. Bỏ qua.")
        print("  (Đặt binary vào tools/gitleaks hoặc đảm bảo gitleaks có trên PATH.)")

    # ── In bảng ─────────────────────────────────────────────────────
    print_table(all_results)

    # ── Lưu kết quả ─────────────────────────────────────────────────
    out_path = RESULTS_DIR / f"baseline_{args.split}.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(all_results, f, ensure_ascii=False, indent=2)
    print(f"\n✓ Kết quả lưu tại: {out_path}")


if __name__ == "__main__":
    main()
