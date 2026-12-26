"""
cli.py – Công cụ terminal (CLI) bảo vệ bí mật và thông tin nhạy cảm trong log (DT071).

Chức năng chính:
  - scan   : Quét file log, thư mục hoặc stdin tìm secret/credential bị rò rỉ.
  - redact : Ẩn/làm sạch secret trong file log, thư mục hoặc stdin (hỗ trợ pipe).
  - watch  : Theo dõi file log theo thời gian thực (tail -f) và che secret ngay khi xuất hiện.
  - prepare: Chạy pipeline chuẩn bị dữ liệu (src/prepare_data.py).
  - eval   : Chạy đánh giá các baseline detector (src/baselines.py).
  - menu   : Chế độ menu tương tác trên terminal (mặc định khi không truyền lệnh).

Lưu ý bảo mật: Công cụ KHÔNG BAO GIỜ in nguyên giá trị secret thô ra màn hình hay báo cáo.
"""

from __future__ import annotations

import argparse
import bisect
import io
import json
import logging
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

# Đảm bảo import được module cùng thư mục src/
SRC_DIR = Path(__file__).resolve().parent
ROOT_DIR = SRC_DIR.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

# Cấu hình UTF-8 cho stdout/stderr trên Windows
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

# Bật màu ANSI trên Windows nếu có colorama
try:
    import colorama
    colorama.just_fix_windows_console()
except Exception:
    pass

from baselines import (  # noqa: E402
    _find_gitleaks_bin,
    _gitleaks_detect_batch,
    ds_detect_batch,
    regex_detect_detailed,
)
from structured_logger import get_structured_logger  # noqa: E402
from taxonomy import classify_rule, summarize_taxonomy  # noqa: E402
from variant import context_hybrid_detect_detailed  # noqa: E402

DETECTOR_CHOICES = ["hybrid", "regex", "detect-secrets", "gitleaks", "all"]

DEFAULT_LOG_EXTS = {".log", ".txt", ".json", ".jsonl", ".out", ".err", ".cfg", ".conf", ".env"}

# Độ ưu tiên khi gộp 2 span chồng lấn: rule cụ thể (aws, pypi, jwt...) > generic > external detector
_LOW_PRIORITY_RULES = {"generic_secret", "generic_api_key", "generic_password", "detect-secrets", "gitleaks"}


# ════════════════════════════════════════════════════════════════════
# TIỆN ÍCH HIỂN THỊ & XỬ LÝ SPAN
# ════════════════════════════════════════════════════════════════════

class Color:
    """Mã màu ANSI gọn nhẹ, tự động tắt khi không phải TTY."""

    def __init__(self, enabled: bool):
        self.enabled = enabled

    def wrap(self, text: str, code: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def red(self, text: str) -> str:
        return self.wrap(text, "31;1")

    def green(self, text: str) -> str:
        return self.wrap(text, "32;1")

    def yellow(self, text: str) -> str:
        return self.wrap(text, "33;1")

    def cyan(self, text: str) -> str:
        return self.wrap(text, "36;1")

    def dim(self, text: str) -> str:
        return self.wrap(text, "2")

    def bold(self, text: str) -> str:
        return self.wrap(text, "1")


def mask_preview(secret: str) -> str:
    """
    Che giá trị secret để hiển thị an toàn trên terminal/báo cáo.
    Tuyệt đối không trả về chuỗi bí mật nguyên vẹn.
    """
    n = len(secret)
    if n >= 16:
        stars = "*" * min(n - 8, 12)
        return f"{secret[:4]}{stars}{secret[-4:]}"
    if n >= 8:
        return f"{secret[:2]}{'*' * min(n - 4, 8)}{secret[-2:]}"
    if n >= 4:
        return f"{secret[0]}{'*' * (n - 1)}"
    return "*" * max(n, 4)


def _choose_rule(rule_a: str, rule_b: str) -> str:
    """Chọn tên rule ưu tiên hơn khi hai phát hiện chồng lấn."""
    if rule_a == rule_b:
        return rule_a
    if rule_a in _LOW_PRIORITY_RULES and rule_b not in _LOW_PRIORITY_RULES:
        return rule_b
    if rule_b in _LOW_PRIORITY_RULES and rule_a not in _LOW_PRIORITY_RULES:
        return rule_a
    return rule_a


def merge_spans(spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """
    Sắp xếp và gộp các span (start, end, rule) bị chồng lấn hoặc kề nhau trùng lặp.
    """
    if not spans:
        return []
    # Lọc span rỗng hoặc không hợp lệ
    valid = [(s, e, r) for s, e, r in spans if 0 <= s < e]
    if not valid:
        return []

    valid.sort(key=lambda x: (x[0], -(x[1] - x[0]), x[2]))
    merged: list[tuple[int, int, str]] = [valid[0]]

    for s, e, rule in valid[1:]:
        prev_s, prev_e, prev_rule = merged[-1]
        if s < prev_e:
            # Chồng lấn: mở rộng vùng và giữ rule cụ thể hơn
            merged[-1] = (prev_s, max(prev_e, e), _choose_rule(prev_rule, rule))
        else:
            merged.append((s, e, rule))
    return merged


def _line_starts(text: str) -> list[int]:
    """Tính vị trí ký tự bắt đầu của từng dòng (1-indexed qua bisect)."""
    starts = [0]
    for idx, ch in enumerate(text):
        if ch == "\n":
            starts.append(idx + 1)
    return starts


def offset_to_line_col(starts: list[int], offset: int) -> tuple[int, int]:
    """Chuyển offset ký tự sang (line, col) 1-indexed."""
    line_idx = bisect.bisect_right(starts, offset) - 1
    col = offset - starts[line_idx] + 1
    return line_idx + 1, col


# ════════════════════════════════════════════════════════════════════
# TẦNG PHÁT HIỆN & CHE SECRET
# ════════════════════════════════════════════════════════════════════

def detect_texts(
    texts: list[str],
    detector: str = "hybrid",
    err_stream=None,
) -> dict[str, list[tuple[int, int, str]]]:
    """
    Chạy detector đã chọn trên danh sách text, trả về {text -> [(start, end, rule), ...]}.
    Các span chồng lấn đã được gộp sẵn.
    """
    if err_stream is None:
        err_stream = sys.stderr

    unique_texts = list(dict.fromkeys(texts))
    raw_spans: dict[str, list[tuple[int, int, str]]] = {t: [] for t in unique_texts}

    if not unique_texts:
        return raw_spans

    if detector in ("hybrid", "all"):
        for t in unique_texts:
            raw_spans[t].extend(context_hybrid_detect_detailed(t))

    if detector == "regex":
        for t in unique_texts:
            for s, e, rule in regex_detect_detailed(t):
                # Giữ nguyên group(1) trong baselines.py cho benchmark, nhưng trên CLI che đủ 20 ký tự AWS key
                if rule == "aws_access_key_id" and (e - s) == 4 and s + 20 <= len(t):
                    e = s + 20
                raw_spans[t].append((s, e, rule))

    if detector in ("detect-secrets", "all"):
        ds_res = ds_detect_batch(unique_texts)
        for t, spans in ds_res.items():
            for s, e in spans:
                raw_spans[t].append((s, e, "detect-secrets"))

    if detector in ("gitleaks", "all"):
        gl_bin = _find_gitleaks_bin()
        if not gl_bin:
            if detector == "gitleaks":
                raise RuntimeError(
                    "Không tìm thấy binary 'gitleaks' trên PATH hoặc trong tools/."
                )
            print(
                "[CẢNH BÁO] Không tìm thấy binary gitleaks, bỏ qua gitleaks trong chế độ 'all'.",
                file=err_stream,
            )
        else:
            gl_res = _gitleaks_detect_batch(unique_texts, gl_bin)
            if gl_res is None:
                print(
                    "[CẢNH BÁO] gitleaks chạy không thành công hoặc quá thời gian.",
                    file=err_stream,
                )
            else:
                for t, spans in gl_res.items():
                    for s, e in spans:
                        raw_spans[t].append((s, e, "gitleaks"))

    return {t: merge_spans(raw_spans[t]) for t in unique_texts}


def redact_text(
    text: str,
    spans: list[tuple[int, int, str]],
    mode: str = "tag",
) -> str:
    """
    Thay thế các vùng secret trong text theo chế độ đã chọn:
      - tag  : [REDACTED:<loại_secret>]
      - mask : giữ vài ký tự đầu/cuối, phần giữa thay bằng *
      - fixed: [REDACTED]
    """
    if not spans:
        return text

    merged = merge_spans(spans)
    parts: list[str] = []
    cursor = 0

    for s, e, rule in merged:
        parts.append(text[cursor:s])
        raw_val = text[s:e]
        if mode == "tag":
            parts.append(f"[REDACTED:{rule}]")
        elif mode == "mask":
            parts.append(mask_preview(raw_val))
        else:
            parts.append("[REDACTED]")
        cursor = e

    parts.append(text[cursor:])
    return "".join(parts)


# ════════════════════════════════════════════════════════════════════
# THU THẬP FILE ĐẦU VÀO
# ════════════════════════════════════════════════════════════════════

def collect_input_files(
    targets: list[str],
    extensions: set[str] | None,
    recursive: bool,
) -> list[Path]:
    """Gom danh sách file cần xử lý từ danh sách path (file hoặc thư mục)."""
    files: list[Path] = []
    seen: set[Path] = set()

    for raw in targets:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Không tìm thấy đường dẫn: {raw}")
        if p.is_file():
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                files.append(p)
        elif p.is_dir():
            iterator = p.rglob("*") if recursive else p.glob("*")
            for item in sorted(iterator):
                if not item.is_file():
                    continue
                if extensions is not None and item.suffix.lower() not in extensions:
                    continue
                rp = item.resolve()
                if rp not in seen:
                    seen.add(rp)
                    files.append(item)

    return files


def _parse_ext_filter(ext_arg: str | None, all_files: bool) -> set[str] | None:
    """Phân tích tùy chọn --ext và --all-files."""
    if all_files:
        return None
    if not ext_arg:
        return DEFAULT_LOG_EXTS
    exts = set()
    for part in ext_arg.split(","):
        part = part.strip().lower()
        if not part:
            continue
        exts.add(part if part.startswith(".") else f".{part}")
    return exts or None


# ════════════════════════════════════════════════════════════════════
# LỆNH 1: SCAN
# ════════════════════════════════════════════════════════════════════

def _build_findings(source_name: str, text: str, spans: list[tuple[int, int, str]]) -> list[dict[str, Any]]:
    """Tạo danh sách bản ghi phát hiện an toàn (chỉ lưu preview đã che)."""
    starts = _line_starts(text)
    findings: list[dict[str, Any]] = []
    for s, e, rule in spans:
        line, col = offset_to_line_col(starts, s)
        raw_val = text[s:e]
        tax = classify_rule(rule)
        findings.append({
            "source": source_name,
            "line": line,
            "col": col,
            "start": s,
            "end": e,
            "length": len(raw_val),
            "rule": rule,
            "category": tax.category,
            "severity": tax.severity.value,
            "preview": mask_preview(raw_val),
        })
    return findings


def cmd_scan(args: argparse.Namespace) -> int:
    """Thực thi lệnh `scan`."""
    use_color = sys.stdout.isatty() and not args.no_color and args.format != "json"
    clr = Color(use_color)

    entries: list[tuple[str, str]] = []  # (tên nguồn, nội dung)
    t0 = time.perf_counter()

    if args.targets == ["-"] or (not args.targets and not sys.stdin.isatty()):
        content = sys.stdin.read()
        entries.append(("<stdin>", content))
    else:
        if not args.targets:
            print("Lỗi: Vui lòng cung cấp file/thư mục hoặc '-' để đọc từ stdin.", file=sys.stderr)
            return 1
        exts = _parse_ext_filter(args.ext, args.all_files)
        try:
            files = collect_input_files(args.targets, exts, recursive=not args.no_recursive)
        except FileNotFoundError as exc:
            print(f"Lỗi: {exc}", file=sys.stderr)
            return 1
        if not files:
            print("Không có file log nào khớp điều kiện.", file=sys.stderr)
            return 0
        for fpath in files:
            content = fpath.read_text(encoding="utf-8", errors="replace")
            entries.append((str(fpath), content))

    try:
        spans_map = detect_texts([txt for _, txt in entries], detector=args.detector)
    except RuntimeError as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        return 1

    elapsed = time.perf_counter() - t0
    all_findings: list[dict[str, Any]] = []
    files_with_hits = 0

    for src_name, txt in entries:
        spans = spans_map.get(txt, [])
        if spans:
            files_with_hits += 1
            all_findings.extend(_build_findings(src_name, txt, spans))

    report = {
        "detector": args.detector,
        "files_scanned": len(entries),
        "files_with_secrets": files_with_hits,
        "total_findings": len(all_findings),
        "elapsed_sec": round(elapsed, 4),
        "findings": all_findings,
    }

    if args.json_out:
        out_p = Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(
            f"\n{clr.bold('=== DT071 LOG SECRET SCAN ===')} "
            f"{clr.dim(f'(detector={args.detector}, {elapsed:.3f}s)')}"
        )
        print(
            f"Đã quét: {len(entries)} nguồn | "
            f"Có rò rỉ: {files_with_hits} | "
            f"Tổng phát hiện: {len(all_findings)}"
        )

        if all_findings:
            print("-" * 98)
            print(f"{'Vị trí':<30} {'Mức':<9} {'Loại (Rule)':<24} {'Độ dài':>6}  {'Preview (đã che)'}")
            print("-" * 98)
            for item in all_findings:
                loc = f"{item['source']}:{item['line']}:{item['col']}"
                if len(loc) > 29:
                    loc = "..." + loc[-26:]
                sev_col = f"{item['severity']:<9}"
                rule_col = f"{item['rule']:<24}"
                print(
                    f"{loc:<30} "
                    f"{clr.red(sev_col) if item['severity'] == 'CRITICAL' else clr.yellow(sev_col)} "
                    f"{clr.yellow(rule_col)} "
                    f"{item['length']:>6}  "
                    f"{clr.red(item['preview'])}"
                )
            print("-" * 98)
        else:
            print(clr.green("✓ Sạch: Không phát hiện secret/credential nào."))

        if args.json_out:
            print(clr.dim(f"Đã lưu báo cáo JSON tại: {args.json_out}"))

    if args.fail_on_find and all_findings:
        return 2
    return 0


# ════════════════════════════════════════════════════════════════════
# LỆNH 2: REDACT
# ════════════════════════════════════════════════════════════════════

def cmd_redact(args: argparse.Namespace) -> int:
    """Thực thi lệnh `redact`."""
    # Đọc từ stdin
    if args.target == "-" or (args.target is None and not sys.stdin.isatty()):
        content = sys.stdin.read()
        try:
            spans_map = detect_texts([content], detector=args.detector, err_stream=sys.stderr)
        except RuntimeError as exc:
            print(f"Lỗi: {exc}", file=sys.stderr)
            return 1
        spans = spans_map.get(content, [])
        cleaned = redact_text(content, spans, mode=args.mode)
        if args.output:
            out_p = Path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(cleaned, encoding="utf-8")
            print(f"✓ Đã che {len(spans)} secret -> {out_p}", file=sys.stderr)
        else:
            sys.stdout.write(cleaned)
            if not args.quiet:
                print(f"[dt071] Đã che {len(spans)} secret (mode={args.mode}).", file=sys.stderr)
        return 0

    if not args.target:
        print("Lỗi: Vui lòng cung cấp đường dẫn file/thư mục hoặc '-' cho stdin.", file=sys.stderr)
        return 1

    target_path = Path(args.target)
    if not target_path.exists():
        print(f"Lỗi: Không tìm thấy đường dẫn: {args.target}", file=sys.stderr)
        return 1

    if target_path.is_dir() and not args.in_place and not args.output:
        print(
            "Lỗi: Với thư mục, hãy chỉ định '--output <thư_mục_đích>' hoặc '--in-place'.",
            file=sys.stderr,
        )
        return 1

    exts = _parse_ext_filter(args.ext, args.all_files)
    files = collect_input_files([str(target_path)], exts, recursive=not args.no_recursive)
    if not files:
        print("Không có file log nào khớp điều kiện.", file=sys.stderr)
        return 0

    contents = [f.read_text(encoding="utf-8", errors="replace") for f in files]
    try:
        spans_map = detect_texts(contents, detector=args.detector, err_stream=sys.stderr)
    except RuntimeError as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        return 1

    total_redacted = 0
    modified_files = 0

    for fpath, content in zip(files, contents):
        spans = spans_map.get(content, [])
        cleaned = redact_text(content, spans, mode=args.mode)
        total_redacted += len(spans)

        # Trường hợp 1 file xuất ra stdout
        if target_path.is_file() and not args.in_place and not args.output:
            sys.stdout.write(cleaned)
            if not args.quiet:
                print(f"\n[dt071] Đã che {len(spans)} secret từ {fpath}.", file=sys.stderr)
            return 0

        if args.in_place:
            if spans:
                if args.backup:
                    shutil.copy2(fpath, fpath.with_suffix(fpath.suffix + ".bak"))
                fpath.write_text(cleaned, encoding="utf-8")
                modified_files += 1
        else:
            out_root = Path(args.output)
            if target_path.is_file():
                dest = out_root
            else:
                dest = out_root / fpath.relative_to(target_path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(cleaned, encoding="utf-8")
            if spans:
                modified_files += 1

    if not args.quiet:
        print(
            f"✓ Hoàn tất redact ({len(files)} file, phát hiện & che {total_redacted} secret "
            f"tại {modified_files} file, mode={args.mode}).",
            file=sys.stderr,
        )
    return 0


# ════════════════════════════════════════════════════════════════════
# LỆNH 3: WATCH (TAIL -F THỜI GIAN THỰC)
# ════════════════════════════════════════════════════════════════════

def cmd_watch(args: argparse.Namespace) -> int:
    """Theo dõi file log thời gian thực và che secret ngay khi có dòng mới."""
    log_path = Path(args.file)
    if not log_path.exists():
        print(f"Lỗi: File không tồn tại: {log_path}", file=sys.stderr)
        return 1

    clr = Color(sys.stdout.isatty() and not args.no_color)
    out_fh = None
    if args.output:
        out_p = Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_fh = open(out_p, "a", encoding="utf-8")

    print(
        clr.cyan(f"[*] Đang theo dõi {log_path} (detector={args.detector}, mode={args.mode}). "
                 "Nhấn Ctrl+C để dừng."),
        file=sys.stderr,
    )

    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
            if not args.from_start:
                fh.seek(0, os.SEEK_END)

            while True:
                line = fh.readline()
                if line:
                    spans = detect_texts([line], detector=args.detector, err_stream=sys.stderr).get(line, [])
                    cleaned = redact_text(line, spans, mode=args.mode)
                    if spans:
                        prefix = clr.red(f"[SECRET x{len(spans)}] ")
                        sys.stdout.write(prefix + cleaned)
                    else:
                        sys.stdout.write(cleaned)
                    sys.stdout.flush()

                    if out_fh is not None:
                        out_fh.write(cleaned)
                        out_fh.flush()
                else:
                    # Kiểm tra nếu file bị truncate/rotate
                    current_pos = fh.tell()
                    if log_path.exists() and log_path.stat().st_size < current_pos:
                        fh.seek(0, os.SEEK_SET)
                    time.sleep(args.poll)
    except KeyboardInterrupt:
        print(clr.dim("\n[*] Đã dừng theo dõi log."), file=sys.stderr)
    finally:
        if out_fh is not None:
            out_fh.close()
    return 0


# ════════════════════════════════════════════════════════════════════
# LỆNH 4 & 5: PREPARE / EVAL (TÍCH HỢP SCRIPT DỰ ÁN)
# ════════════════════════════════════════════════════════════════════

def cmd_prepare(args: argparse.Namespace) -> int:
    """Gọi src/prepare_data.py."""
    cmd = [sys.executable, "-u", str(SRC_DIR / "prepare_data.py")]
    if args.downloaded_on:
        cmd.extend(["--downloaded-on", args.downloaded_on])
    env = os.environ.copy()
    env.setdefault("PYTHONIOENCODING", "utf-8")
    return subprocess.run(cmd, cwd=str(ROOT_DIR), env=env).returncode


def cmd_eval(args: argparse.Namespace) -> int:
    """Gọi src/baselines.py."""
    cmd = [
        sys.executable, "-u", str(SRC_DIR / "baselines.py"),
        "--runs", str(args.runs),
        "--split", args.split,
    ]
    env = os.environ.copy()
    env.setdefault("PYTHONIOENCODING", "utf-8")
    return subprocess.run(cmd, cwd=str(ROOT_DIR), env=env).returncode


def cmd_eval_variant(args: argparse.Namespace) -> int:
    """Gọi src/variant.py (biến thể hybrid + ablation + logging overhead)."""
    cmd = [
        sys.executable, "-u", str(SRC_DIR / "variant.py"),
        "--runs", str(args.runs),
        "--split", args.split,
    ]
    if args.skip_slow_baselines:
        cmd.append("--skip-slow-baselines")
    env = os.environ.copy()
    env.setdefault("PYTHONIOENCODING", "utf-8")
    return subprocess.run(cmd, cwd=str(ROOT_DIR), env=env).returncode


def cmd_taxonomy(_args: argparse.Namespace) -> int:
    """In bảng phân loại dữ liệu nhạy cảm (Sensitive Taxonomy)."""
    groups = summarize_taxonomy()
    print("\n=== DT071 SENSITIVE TAXONOMY ===")
    for cat, rules in groups.items():
        print(f"\n[{cat}] ({len(rules)} rules)")
        for r in rules:
            entry = classify_rule(r)
            print(
                f"  - {r:<26} | {entry.severity.value:<8} | policy={entry.default_policy.value:<5} | {entry.description}"
            )
    return 0


def _format_before_after(
    text: str,
    spans: list[tuple[int, int, str]],
    mode: str,
    clr: Color,
) -> tuple[str, str]:
    """Tạo bản hiển thị TRƯỚC KHI CHE (tô đỏ vùng rò rỉ) và SAU KHI CHE (tô xanh vùng đã thay)."""
    merged = merge_spans(spans)
    before_parts: list[str] = []
    after_parts: list[str] = []
    cursor = 0

    for s, e, rule in merged:
        before_parts.append(text[cursor:s])
        after_parts.append(text[cursor:s])

        raw_val = text[s:e]
        if clr.enabled:
            before_parts.append(clr.red(raw_val))
        else:
            before_parts.append(f"<<{raw_val}>>")

        if mode == "tag":
            rep = f"[REDACTED:{rule}]"
        elif mode == "mask":
            rep = mask_preview(raw_val)
        else:
            rep = "[REDACTED]"
        after_parts.append(clr.green(rep) if clr.enabled else rep)
        cursor = e

    before_parts.append(text[cursor:])
    after_parts.append(text[cursor:])
    return "".join(before_parts), "".join(after_parts)


def _show_sample_demo(
    sample_text: str,
    label_types: list[str],
    detector: str,
    mode: str,
    clr: Color,
    title: str,
    hide_raw: bool = False,
) -> int:
    """Hiển thị demo trực quan kiểu Trước -> Chi tiết che -> Sau -> Structured JSON Log."""
    spans = detect_texts([sample_text], detector=detector).get(sample_text, [])
    findings = _build_findings("<dataset_sample>", sample_text, spans)

    print(f"\n{clr.cyan(title)}")
    print(
        f"  Độ dài: {len(sample_text)} ký tự | {sample_text.count(chr(10)) + 1} dòng | "
        f"Nhãn gốc trong dataset: {', '.join(sorted(set(label_types)))}"
    )

    if not findings:
        print(clr.yellow("  [Lưu ý] Mẫu này không khớp pattern cố định."))
        return 0

    before_txt, after_txt = _format_before_after(sample_text, spans, mode=mode, clr=clr)

    if not hide_raw:
        print(clr.bold("\n  ┌─ [1] TRƯỚC KHI CHE (đánh dấu đỏ vùng bí mật bị rò rỉ) ───────────────"))
        for idx, ln in enumerate(before_txt.splitlines()[:18], start=1):
            print(f"  │ {idx:>2} | {ln}")
        print(clr.bold("  └────────────────────────────────────────────────────────────────────────"))

    print(clr.bold(f"\n  ┌─ [2] CHI TIẾT ĐÃ PHÁT HIỆN & CHE ({len(findings)} mục) ─────────────────────────────"))
    print(f"  │ {'Vị trí':<9} {'Mức độ':<9} {'Nhóm (Taxonomy)':<18} {'Rule':<22} {'Dài':>4}  {'Preview an toàn'}")
    print("  │ " + "-" * 84)
    for item in findings:
        pos = f"Dòng {item['line']}:{item['col']}"
        sev = item["severity"]
        sev_str = clr.red(f"{sev:<9}") if sev == "CRITICAL" else clr.yellow(f"{sev:<9}")
        rule_str = clr.yellow(f"{item['rule']:<22}")
        print(
            f"  │ {pos:<9} {sev_str} {item['category']:<18} "
            f"{rule_str} {item['length']:>4}  {item['preview']}"
        )
    print(clr.bold("  └────────────────────────────────────────────────────────────────────────"))

    print(clr.bold("\n  ┌─ [3] SAU KHI CHE (log sạch giữ nguyên cấu trúc để debug) ─────────────"))
    for idx, ln in enumerate(after_txt.splitlines()[:18], start=1):
        print(f"  │ {idx:>2} | {ln}")
    print(clr.bold("  └────────────────────────────────────────────────────────────────────────"))

    buf = io.StringIO()
    slogger = get_structured_logger(
        name="dt071.demo",
        level=logging.INFO,
        stream=buf,
        detector=detector if detector in ("hybrid", "regex") else "hybrid",
        mode=mode,
        redact=True,
    )
    first_hit_line = sample_text.splitlines()[findings[0]["line"] - 1]
    slogger.info("log_line=%s", first_hit_line, extra={"source": "dataset_sample"})
    print(clr.bold("\n  ┌─ [4] STRUCTURED JSON LOG (tự động che qua Python logging) ──────────"))
    print(f"  │ {buf.getvalue().strip()}")
    print(clr.bold("  └────────────────────────────────────────────────────────────────────────"))
    return len(findings)


def cmd_demo(args: argparse.Namespace) -> int:
    """
    Chạy trọn bộ từ đầu đến cuối bằng một lệnh duy nhất:
      1. Chuẩn bị dữ liệu (prepare_data.py)
      2. Chạy pytest (tests/)
      3. Chạy đánh giá biến thể + logging overhead (variant.py)
      4. Chọn 1 mẫu log gọn đẹp có phát hiện từ tập test để show Trước -> Sau -> JSON log
    """
    clr = Color(sys.stdout.isatty() and not args.no_color)
    env = os.environ.copy()
    env.setdefault("PYTHONIOENCODING", "utf-8")

    # Bước 1: Chuẩn bị dữ liệu
    if not args.skip_prepare:
        print(clr.bold("\n[1/4] Chuẩn bị dữ liệu (prepare_data.py) ..."))
        rc = subprocess.run(
            [sys.executable, "-u", str(SRC_DIR / "prepare_data.py")],
            cwd=str(ROOT_DIR), env=env,
        ).returncode
        if rc != 0:
            return rc
    else:
        print(clr.dim("\n[1/4] Bỏ qua prepare_data.py (--skip-prepare)."))

    # Bước 2: Chạy pytest
    print(clr.bold("\n[2/4] Chạy bộ kiểm thử tự động (pytest) ..."))
    rc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "tests/"],
        cwd=str(ROOT_DIR), env=env,
    ).returncode
    if rc != 0:
        return rc

    # Bước 3: Đánh giá biến thể + Ablation + Logging Overhead
    print(clr.bold(f"\n[3/4] Đánh giá mô hình & đo overhead ({args.runs} runs) ..."))
    var_cmd = [
        sys.executable, "-u", str(SRC_DIR / "variant.py"),
        "--runs", str(args.runs), "--split", "test",
    ]
    if not args.full:
        var_cmd.append("--skip-slow-baselines")
    rc = subprocess.run(var_cmd, cwd=str(ROOT_DIR), env=env).returncode
    if rc != 0:
        return rc

    # Bước 4: Chọn 1 mẫu log gọn đẹp (<= 15 dòng, có >= 2 secret) từ data/test.parquet để minh họa
    print(clr.bold("\n[4/4] Minh họa trực quan TRƯỚC & SAU khi che trên 1 mẫu từ data/test.parquet ..."))
    import pandas as pd  # lazy import để không làm chậm các lệnh CLI thường
    test_path = ROOT_DIR / "data" / "test.parquet"
    df = pd.read_parquet(test_path)
    sec_df = df[df["is_secret"].astype(int) == 1]

    grouped = sec_df.groupby("text", sort=True)["label_type"].apply(list)
    all_samples = list(grouped.items())
    rng = random.Random(args.seed)
    rng.shuffle(all_samples)

    chosen: tuple[str, list[str]] | None = None
    fallback: tuple[str, list[str]] | None = None

    # Ưu tiên mẫu ngắn gọn (3..15 dòng) và bắt được >= 2 secret cho đẹp màn hình demo
    for cand_text, cand_labels in all_samples:
        txt = str(cand_text)
        n_lines = txt.count("\n") + 1
        if n_lines > 15:
            continue
        hits = detect_texts([txt], detector=args.detector).get(txt, [])
        if len(hits) >= 2 and n_lines >= 3:
            chosen = (txt, [str(x) for x in cand_labels])
            break
        if hits and fallback is None:
            fallback = (txt, [str(x) for x in cand_labels])

    if chosen is None:
        chosen = fallback
    if chosen is None:
        # Fallback cuối cùng nếu không mẫu <=15 dòng nào khớp
        for cand_text, cand_labels in all_samples:
            txt = str(cand_text)
            if detect_texts([txt], detector=args.detector).get(txt, []):
                chosen = (txt, [str(x) for x in cand_labels])
                break

    if chosen is not None:
        _show_sample_demo(
            chosen[0],
            chosen[1],
            detector=args.detector,
            mode=args.mode,
            clr=clr,
            title=">>> Mẫu minh họa (chọn ngẫu nhiên từ nhóm log ngắn có phát hiện secret trong test):",
            hide_raw=args.hide_raw,
        )

    print(clr.green("\n✓ Hoàn tất toàn bộ quy trình DT071 từ đầu đến cuối!"))
    return 0


# ════════════════════════════════════════════════════════════════════
# CHẾ ĐỘ MENU TƯƠNG TÁC TRÊN TERMINAL
# ════════════════════════════════════════════════════════════════════

def _prompt_nonempty(label: str, default: str = "") -> str:
    """Nhắc người dùng nhập chuỗi, hỗ trợ giá trị mặc định."""
    suffix = f" [{default}]" if default else ""
    val = input(f"{label}{suffix}: ").strip()
    return val or default


def _choose_detector() -> str:
    """Hỏi người dùng chọn detector."""
    print(
        "  Chọn detector: [1] hybrid (mặc định, cải tiến)  [2] regex  "
        "[3] detect-secrets  [4] gitleaks  [5] all"
    )
    choice = input("  Lựa chọn (1-5) [1]: ").strip() or "1"
    return {
        "1": "hybrid",
        "2": "regex",
        "3": "detect-secrets",
        "4": "gitleaks",
        "5": "all",
    }.get(choice, "hybrid")


def _choose_mode() -> str:
    """Hỏi người dùng chọn kiểu che secret."""
    print("  Kiểu che: [1] tag ([REDACTED:loại])  [2] mask (AKIA****YR9K)  [3] fixed ([REDACTED])")
    choice = input("  Lựa chọn (1-3) [1]: ").strip() or "1"
    return {"1": "tag", "2": "mask", "3": "fixed"}.get(choice, "tag")


def _interactive_paste(clr: Color) -> None:
    """Cho phép dán trực tiếp đoạn log trên terminal để quét và che."""
    detector = _choose_detector()
    mode = _choose_mode()
    print(clr.cyan("Dán nội dung log bên dưới. Gõ một dòng 'END' (hoặc Ctrl+Z rồi Enter) để kết thúc:"))

    lines: list[str] = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line.strip() == "END":
            break
        lines.append(line)

    text = "\n".join(lines)
    if not text.strip():
        print(clr.dim("Không có nội dung đầu vào."))
        return

    try:
        spans = detect_texts([text], detector=detector).get(text, [])
    except RuntimeError as exc:
        print(clr.red(f"Lỗi: {exc}"))
        return

    findings = _build_findings("<pasted>", text, spans)
    print(f"\n{clr.bold('Kết quả quét:')} phát hiện {len(findings)} secret.")
    for item in findings:
        print(
            f"  - Dòng {item['line']}:{item['col']} | "
            f"{clr.yellow(item['rule'])} | preview={clr.red(item['preview'])}"
        )

    cleaned = redact_text(text, spans, mode=mode)
    print(f"\n{clr.bold('--- Log sau khi làm sạch ---')}")
    print(cleaned)
    print(clr.bold("----------------------------"))


def run_interactive_menu() -> int:
    """Chạy menu tương tác trên terminal khi không truyền subcommand."""
    clr = Color(sys.stdout.isatty())

    while True:
        print(f"\n{clr.cyan('======================================================')}")
        print(clr.bold("  DT071 – Bảo vệ bí mật & thông tin nhạy cảm trong log"))
        print(clr.cyan("======================================================"))
        print("  1. Quét file / thư mục log tìm secret (scan)")
        print("  2. Làm sạch / che secret trong file log (redact)")
        print("  3. Dán đoạn log trực tiếp để kiểm tra & che")
        print("  4. Theo dõi file log thời gian thực (watch)")
        print("  5. Chuẩn bị dữ liệu train/test (prepare_data)")
        print("  6. Chạy đánh giá baseline trên dataset (baselines)")
        print("  7. Đánh giá biến thể hybrid & logging overhead (variant)")
        print("  8. Xem phân loại dữ liệu nhạy cảm (taxonomy)")
        print("  9. Chạy tất cả từ đầu đến cuối + lấy ngẫu nhiên 1 log mẫu (demo)")
        print("  0. Thoát")

        choice = input("\nChọn chức năng (0-9): ").strip()
        if choice == "0":
            print("Tạm biệt!")
            return 0

        if choice == "1":
            target = _prompt_nonempty("Đường dẫn file hoặc thư mục cần quét")
            if not target:
                continue
            detector = _choose_detector()
            ns = argparse.Namespace(
                targets=[target],
                detector=detector,
                ext=None,
                all_files=False,
                no_recursive=False,
                format="table",
                json_out=None,
                fail_on_find=False,
                no_color=False,
            )
            cmd_scan(ns)

        elif choice == "2":
            target = _prompt_nonempty("Đường dẫn file/thư mục nguồn")
            if not target:
                continue
            detector = _choose_detector()
            mode = _choose_mode()
            out = _prompt_nonempty("Đường dẫn lưu kết quả (bỏ trống để in ra màn hình)")
            ns = argparse.Namespace(
                target=target,
                detector=detector,
                mode=mode,
                output=out or None,
                in_place=False,
                backup=False,
                ext=None,
                all_files=False,
                no_recursive=False,
                quiet=False,
            )
            cmd_redact(ns)

        elif choice == "3":
            _interactive_paste(clr)

        elif choice == "4":
            fpath = _prompt_nonempty("Đường dẫn file log cần theo dõi")
            if not fpath:
                continue
            detector = _choose_detector()
            mode = _choose_mode()
            out = _prompt_nonempty("Ghi bản sạch ra file (bỏ trống nếu chỉ xem)")
            ns = argparse.Namespace(
                file=fpath,
                detector=detector,
                mode=mode,
                output=out or None,
                poll=0.5,
                from_start=False,
                no_color=False,
            )
            cmd_watch(ns)

        elif choice == "5":
            ns = argparse.Namespace(downloaded_on=None)
            cmd_prepare(ns)

        elif choice == "6":
            split = _prompt_nonempty("Chọn tập (test/train)", "test")
            runs_raw = _prompt_nonempty("Số lần chạy đo thời gian", "3")
            runs = int(runs_raw) if runs_raw.isdigit() and int(runs_raw) > 0 else 3
            ns = argparse.Namespace(split=split if split in ("test", "train") else "test", runs=runs)
            cmd_eval(ns)

        elif choice == "7":
            split = _prompt_nonempty("Chọn tập (test/train)", "test")
            runs_raw = _prompt_nonempty("Số lần chạy đo thời gian", "3")
            runs = int(runs_raw) if runs_raw.isdigit() and int(runs_raw) > 0 else 3
            ns = argparse.Namespace(
                split=split if split in ("test", "train") else "test",
                runs=runs,
                skip_slow_baselines=False,
            )
            cmd_eval_variant(ns)

        elif choice == "8":
            cmd_taxonomy(argparse.Namespace())

        elif choice == "9":
            ns = argparse.Namespace(
                seed=None, runs=3, detector="hybrid", mode="tag",
                skip_prepare=False, full=False, hide_raw=False, no_color=False,
            )
            cmd_demo(ns)

        else:
            print(clr.red("Lựa chọn không hợp lệ, vui lòng chọn 0-9."))


# ════════════════════════════════════════════════════════════════════
# ARGPARSE & ĐIỂM VÀO CHÍNH
# ════════════════════════════════════════════════════════════════════

def build_parser() -> argparse.ArgumentParser:
    """Khởi tạo CLI parser với đầy đủ subcommand."""
    parser = argparse.ArgumentParser(
        prog="dt071",
        description="DT071 – Công cụ terminal phát hiện và bảo vệ bí mật trong log ứng dụng.",
    )
    sub = parser.add_subparsers(dest="command", help="Lệnh cần thực hiện")

    # ── scan ──
    p_scan = sub.add_parser("scan", help="Quét file, thư mục hoặc stdin tìm secret")
    p_scan.add_argument("targets", nargs="*", help="File/thư mục cần quét, hoặc '-' cho stdin")
    p_scan.add_argument(
        "-d", "--detector",
        choices=DETECTOR_CHOICES,
        default="hybrid",
        help="Bộ phát hiện sử dụng (mặc định: hybrid)",
    )
    p_scan.add_argument("--ext", help="Danh sách đuôi file cách nhau bởi dấu phẩy (vd: .log,.txt)")
    p_scan.add_argument("--all-files", action="store_true", help="Quét mọi file trong thư mục")
    p_scan.add_argument("--no-recursive", action="store_true", help="Không quét thư mục con")
    p_scan.add_argument("--format", choices=["table", "json"], default="table", help="Định dạng đầu ra")
    p_scan.add_argument("--json-out", help="Lưu báo cáo JSON ra file")
    p_scan.add_argument(
        "--fail-on-find",
        action="store_true",
        help="Trả về exit code 2 nếu phát hiện secret (dùng cho CI/CD)",
    )
    p_scan.add_argument("--no-color", action="store_true", help="Tắt màu ANSI")
    p_scan.set_defaults(func=cmd_scan)

    # ── redact ──
    p_red = sub.add_parser("redact", help="Che/ẩn secret trong file log, thư mục hoặc stdin")
    p_red.add_argument("target", nargs="?", help="File/thư mục nguồn, hoặc '-' để đọc stdin")
    p_red.add_argument(
        "-d", "--detector",
        choices=DETECTOR_CHOICES,
        default="hybrid",
        help="Bộ phát hiện sử dụng (mặc định: hybrid)",
    )
    p_red.add_argument(
        "-m", "--mode",
        choices=["tag", "mask", "fixed"],
        default="tag",
        help="Kiểu che: tag=[REDACTED:loại], mask=AKIA****YR9K, fixed=[REDACTED]",
    )
    p_red.add_argument("-o", "--output", help="File hoặc thư mục lưu kết quả đã làm sạch")
    p_red.add_argument("-i", "--in-place", action="store_true", help="Ghi đè trực tiếp file gốc")
    p_red.add_argument("--backup", action="store_true", help="Tạo bản sao .bak khi dùng --in-place")
    p_red.add_argument("--ext", help="Danh sách đuôi file khi quét thư mục")
    p_red.add_argument("--all-files", action="store_true", help="Xử lý mọi file trong thư mục")
    p_red.add_argument("--no-recursive", action="store_true", help="Không duyệt thư mục con")
    p_red.add_argument("-q", "--quiet", action="store_true", help="Ẩn dòng thống kê trên stderr")
    p_red.set_defaults(func=cmd_redact)

    # ── watch ──
    p_watch = sub.add_parser("watch", help="Theo dõi file log thời gian thực và che secret")
    p_watch.add_argument("file", help="Đường dẫn file log cần theo dõi")
    p_watch.add_argument(
        "-d", "--detector",
        choices=DETECTOR_CHOICES,
        default="hybrid",
        help="Bộ phát hiện sử dụng (mặc định: hybrid)",
    )
    p_watch.add_argument(
        "-m", "--mode",
        choices=["tag", "mask", "fixed"],
        default="tag",
        help="Kiểu che secret",
    )
    p_watch.add_argument("-o", "--output", help="Ghi tiếp log đã làm sạch ra file")
    p_watch.add_argument("--poll", type=float, default=0.5, help="Chu kỳ kiểm tra file (giây)")
    p_watch.add_argument("--from-start", action="store_true", help="Đọc từ đầu file thay vì cuối file")
    p_watch.add_argument("--no-color", action="store_true", help="Tắt màu ANSI")
    p_watch.set_defaults(func=cmd_watch)

    # ── prepare ──
    p_prep = sub.add_parser("prepare", help="Chạy pipeline chuẩn bị dữ liệu (prepare_data.py)")
    p_prep.add_argument("--downloaded-on", help="Ngày tải dataset (ISO 8601)")
    p_prep.set_defaults(func=cmd_prepare)

    # ── eval ──
    p_eval = sub.add_parser("eval", help="Chạy đánh giá baseline detectors (baselines.py)")
    p_eval.add_argument("--runs", type=int, default=3, help="Số lần lặp đo thời gian")
    p_eval.add_argument("--split", choices=["test", "train"], default="test", help="Tập đánh giá")
    p_eval.set_defaults(func=cmd_eval)

    # ── eval-variant ──
    p_var = sub.add_parser("eval-variant", help="Đánh giá biến thể hybrid, ablation & logging overhead")
    p_var.add_argument("--runs", type=int, default=3, help="Số lần lặp đo thời gian")
    p_var.add_argument("--split", choices=["test", "train"], default="test", help="Tập đánh giá")
    p_var.add_argument("--skip-slow-baselines", action="store_true",
                       help="Bỏ qua detect-secrets/gitleaks khi chạy nhanh")
    p_var.set_defaults(func=cmd_eval_variant)

    # ── taxonomy ──
    p_tax = sub.add_parser("taxonomy", help="Hiển thị bảng phân loại dữ liệu nhạy cảm")
    p_tax.set_defaults(func=cmd_taxonomy)

    # ── demo (all-in-one) ──
    p_demo = sub.add_parser(
        "demo",
        help="Chạy trọn bộ từ đầu đến cuối (prepare -> pytest -> eval-variant -> random log demo)",
    )
    p_demo.add_argument("--seed", type=int, default=None, help="Seed chọn mẫu ngẫu nhiên (mặc định: ngẫu nhiên mỗi lần)")
    p_demo.add_argument("--runs", type=int, default=3, help="Số lần chạy đo thời gian (mặc định: 3)")
    p_demo.add_argument("-d", "--detector", choices=DETECTOR_CHOICES, default="hybrid", help="Detector cho mẫu demo")
    p_demo.add_argument("-m", "--mode", choices=["tag", "mask", "fixed"], default="tag", help="Kiểu che cho mẫu demo")
    p_demo.add_argument("--skip-prepare", action="store_true", help="Bỏ qua bước prepare_data.py")
    p_demo.add_argument("--full", action="store_true", help="Chạy kèm cả detect-secrets và gitleaks chậm")
    p_demo.add_argument("--hide-raw", action="store_true", help="Ẩn phần TRƯỚC KHI CHE nếu xuất ra file log")
    p_demo.add_argument("--no-color", action="store_true", help="Tắt màu ANSI")
    p_demo.set_defaults(func=cmd_demo)

    # ── menu ──
    p_menu = sub.add_parser("menu", help="Mở menu tương tác trên terminal")
    p_menu.set_defaults(func=lambda _args: run_interactive_menu())

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        return run_interactive_menu()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
