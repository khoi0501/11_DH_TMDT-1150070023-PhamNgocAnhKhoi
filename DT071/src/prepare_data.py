"""
prepare_data.py – Chuẩn bị dữ liệu từ Prowl Secrets Corpus (source=log).

Luồng xử lý:
  1. Đọc JSON gốc, kiểm tra span.
  2. Lọc dòng lệch span và dòng trùng.
  3. Thêm cột is_secret, span_start, span_end, group.
  4. Chia train/test 80/20 theo text (group split).
  5. Lưu data/train.parquet, data/test.parquet.
  6. Ghi results/eda.json và results/manifest.json.
"""

import argparse
import hashlib
import json
import math
import os
import sys
from datetime import date, datetime
from pathlib import Path

import numpy as np
import pandas as pd

# ── Đường dẫn mặc định ──────────────────────────────────────────────────────
ROOT = Path(__file__).resolve().parent.parent
RAW_PATH = ROOT / "dataset" / "prowl_logs.json"
DATA_DIR = ROOT / "data"
RESULTS_DIR = ROOT / "results"

SEED = 42
TRAIN_RATIO = 0.8


# ── Hàm tính Shannon entropy ─────────────────────────────────────────────────
def shannon_entropy(s: str) -> float:
    """Tính entropy Shannon của chuỗi."""
    if not s:
        return 0.0
    counts = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in counts.values())


# ── Hàm tính SHA-256 của file ───────────────────────────────────────────────
def sha256_file(path: Path) -> str:
    """Tính SHA-256 của file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ── Hàm kiểm tra JSON hợp lệ ─────────────────────────────────────────────────
def is_valid_json(s: str) -> bool:
    """Kiểm tra xem chuỗi có phải JSON hợp lệ không."""
    try:
        json.loads(s)
        return True
    except Exception:
        return False


# ── Hàm chia train/test theo text ─────────────────────────────────────────────
def group_split_by_text(df: pd.DataFrame, train_ratio: float, seed: int):
    """
    Chia train/test 80/20 theo đơn vị TEXT (không chia rời một text ra hai tập).
    Trả về (df_train, df_test).
    """
    rng = np.random.default_rng(seed)
    unique_texts = np.array(sorted(df["text"].unique()))  # sort để cố định thứ tự
    rng.shuffle(unique_texts)
    n_train = int(len(unique_texts) * train_ratio)
    train_texts = set(unique_texts[:n_train])
    test_texts = set(unique_texts[n_train:])

    # Đảm bảo không text nào ở cả hai tập
    assert len(train_texts & test_texts) == 0, "Phát hiện text xuất hiện ở cả train và test!"

    df_train = df[df["text"].isin(train_texts)].copy()
    df_test = df[df["text"].isin(test_texts)].copy()
    return df_train, df_test


# ── Hàm chính ────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="Chuẩn bị dữ liệu DT071")
    parser.add_argument(
        "--downloaded-on",
        default=date.today().isoformat(),
        help="Ngày tải dataset (ISO 8601, mặc định: ngày chạy)",
    )
    args = parser.parse_args()
    downloaded_on = args.downloaded_on

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    # ── 1. Đọc JSON gốc ─────────────────────────────────────────────────────
    print(f"[1] Đọc {RAW_PATH} ...")
    if not RAW_PATH.exists():
        sys.exit(f"Không tìm thấy file đầu vào: {RAW_PATH}")
    raw_path = RAW_PATH

    # Đọc JSON (orient='records'), không để pandas tự đoán kiểu (dtype=False)
    df = pd.read_json(raw_path, orient="records", dtype=False)
    n_raw = len(df)
    raw_null_counts = {str(col): int(cnt) for col, cnt in df.isna().sum().items()}
    raw_schema = {str(col): str(dtype) for col, dtype in df.dtypes.items()}
    print(f"    Đọc xong: {n_raw} dòng, {df.shape[1]} cột.")

    # Chuẩn hóa kiểu dữ liệu tường minh — KHÔNG để pandas tự đoán
    df["text"] = df["text"].astype(str)
    df["value"] = df["value"].astype(str)
    df["label_type"] = df["label_type"].astype(str)
    df["label_binary"] = df["label_binary"].astype(int)

    # Chuyển span thành [start, end]
    df["span"] = df["span"].apply(lambda x: list(map(int, x)))

    # ── 2a. Bỏ dòng lệch span (text[start:end] != value) ───────────────────
    print("[2a] Kiểm tra span ...")
    mask_span_ok = df.apply(
        lambda r: r["text"][r["span"][0]: r["span"][1]] == r["value"], axis=1
    )
    n_bad_span = int((~mask_span_ok).sum())
    df = df[mask_span_ok].copy()
    print(f"    Bỏ {n_bad_span} dòng lệch span. Còn {len(df)} dòng.")

    # ── 2b. Bỏ dòng trùng (text, value) ────────────────────────────────────
    print("[2b] Bỏ dòng trùng (text, value) ...")
    n_before_dedup = len(df)
    df = df.drop_duplicates(subset=["text", "value"], keep="first").copy()
    n_dup = n_before_dedup - len(df)
    print(f"    Bỏ {n_dup} dòng trùng. Còn {len(df)} dòng.")

    # ── 3. Thêm cột ─────────────────────────────────────────────────────────
    print("[3] Thêm cột is_secret, span_start, span_end, group ...")
    df["is_secret"] = df["label_binary"]
    df["span_start"] = df["span"].apply(lambda x: x[0])
    df["span_end"] = df["span"].apply(lambda x: x[1])

    def assign_group(row):
        if row["is_secret"] == 1:
            return "credential"
        elif row["label_type"] == "neg_pii":
            return "hard_neg_pii"
        else:
            return "hard_neg_other"

    df["group"] = df.apply(assign_group, axis=1)
    print(f"    Phân bố group:\n{df['group'].value_counts().to_string()}")

    # ── 4. Chia train/test 80/20 theo text ──────────────────────────────────
    print("[4] Chia train/test 80/20 theo text (seed=42) ...")
    df_train, df_test = group_split_by_text(df, TRAIN_RATIO, SEED)

    # Assert không text nào ở cả hai tập
    train_texts = set(df_train["text"].unique())
    test_texts = set(df_test["text"].unique())
    assert len(train_texts & test_texts) == 0, "FATAL: text xuất hiện ở cả train và test!"
    print(f"    Train: {len(df_train)} dòng, {len(train_texts)} text khác nhau.")
    print(f"    Test : {len(df_test)} dòng, {len(test_texts)} text khác nhau.")

    # ── 5. Lưu parquet ───────────────────────────────────────────────────────
    print("[5] Lưu data/train.parquet và data/test.parquet ...")
    train_path = DATA_DIR / "train.parquet"
    test_path = DATA_DIR / "test.parquet"
    df_train.reset_index(drop=True).to_parquet(train_path, index=False, compression="zstd")
    df_test.reset_index(drop=True).to_parquet(test_path, index=False, compression="zstd")
    print("    Lưu xong.")

    # ── 6a. Ghi results/eda.json ─────────────────────────────────────────────
    print("[6a] Ghi results/eda.json ...")

    # Thống kê số text có nhiều dòng (nhiều value)
    text_counts = df.groupby("text").size()
    n_multi_label_texts = int((text_counts > 1).sum())
    pct_multi = round(n_multi_label_texts / len(text_counts) * 100, 2)

    # Số text là JSON hợp lệ
    unique_texts = df["text"].unique()
    n_json_texts = sum(1 for t in unique_texts if is_valid_json(t))

    # Thống kê độ dài text (trên các text khác nhau)
    text_lengths = pd.Series([len(t) for t in unique_texts])

    def _class_balance(frame: pd.DataFrame) -> dict[str, Any]:
        pos = int((frame["is_secret"] == 1).sum())
        neg = int((frame["is_secret"] == 0).sum())
        tot = len(frame)
        return {
            "n_secret": pos,
            "n_non_secret": neg,
            "pct_secret": round(pos / tot * 100, 2) if tot else 0.0,
            "pct_non_secret": round(neg / tot * 100, 2) if tot else 0.0,
        }

    eda = {
        "n_rows_after_clean": int(len(df)),
        "n_unique_texts": int(len(unique_texts)),
        "n_rows_train": int(len(df_train)),
        "n_rows_test": int(len(df_test)),
        "n_unique_texts_train": int(len(train_texts)),
        "n_unique_texts_test": int(len(test_texts)),
        "class_imbalance": {
            "overall": _class_balance(df),
            "train": _class_balance(df_train),
            "test": _class_balance(df_test),
        },
        "group_distribution": df["group"].value_counts().to_dict(),
        "label_type_distribution": df["label_type"].value_counts().to_dict(),
        "pct_multi_label_texts": pct_multi,
        "n_multi_label_texts": n_multi_label_texts,
        "n_json_valid_texts": n_json_texts,
        "text_length_stats": {
            "min": int(text_lengths.min()),
            "max": int(text_lengths.max()),
            "mean": round(float(text_lengths.mean()), 2),
            "median": float(text_lengths.median()),
            "p25": float(text_lengths.quantile(0.25)),
            "p75": float(text_lengths.quantile(0.75)),
            "p95": float(text_lengths.quantile(0.95)),
        },
    }

    eda_path = RESULTS_DIR / "eda.json"
    with open(eda_path, "w", encoding="utf-8") as f:
        json.dump(eda, f, ensure_ascii=False, indent=2)
    print(f"    Ghi xong {eda_path}.")

    # ── 6b. Ghi results/manifest.json ────────────────────────────────────────
    print("[6b] Ghi results/manifest.json ...")
    manifest = {
        "source": "Prowl Secrets Corpus (source=log)",
        "dataset_repo": "Podric/prowl-secrets-corpus",
        "dataset_version": "prowl_logs.json (filtered source=log, 2026-10)",
        "license": "CC BY-NC 4.0",
        "downloaded_on": downloaded_on,
        "prepared_on": datetime.now().isoformat(timespec="seconds"),
        "seed": SEED,
        "train_ratio": TRAIN_RATIO,
        "split_rule": "group split by unique text (no text leaks across train/test)",
        "schema": {
            "raw_columns": raw_schema,
            "processed_columns": {str(col): str(dtype) for col, dtype in df_train.dtypes.items()},
        },
        "data_quality": {
            "raw_null_counts": raw_null_counts,
            "empty_text_count": int((df["text"].str.strip() == "").sum()),
            "train_test_text_overlap": int(len(train_texts & test_texts)),
            "pct_secret_overall": eda["class_imbalance"]["overall"]["pct_secret"],
        },
        "files": {
            "raw": {
                "path": str(raw_path),
                "sha256": sha256_file(raw_path),
                "n_rows": n_raw,
            },
            "train": {
                "path": str(train_path),
                "sha256": sha256_file(train_path),
                "n_rows": int(len(df_train)),
            },
            "test": {
                "path": str(test_path),
                "sha256": sha256_file(test_path),
                "n_rows": int(len(df_test)),
            },
        },
        "rows_dropped": {
            "bad_span": n_bad_span,
            "duplicate_text_value": n_dup,
            "total": n_bad_span + n_dup,
        },
    }

    manifest_path = RESULTS_DIR / "manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    print(f"    Ghi xong {manifest_path}.")

    print("\n✓ Hoàn thành prepare_data.py")
    print(f"  - Bỏ {n_bad_span} dòng lệch span, {n_dup} dòng trùng.")
    print(f"  - Train: {len(df_train)} dòng | Test: {len(df_test)} dòng.")


if __name__ == "__main__":
    main()
