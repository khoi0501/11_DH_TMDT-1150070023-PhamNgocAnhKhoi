
from pathlib import Path
import pandas as pd
from huggingface_hub import hf_hub_download

# Thu muc luu dataset
dataset_dir = Path(__file__).parent / "dataset"
dataset_dir.mkdir(parents=True, exist_ok=True)

print("Dang tai Prowl Secrets Corpus...")

file_path = hf_hub_download(
    repo_id="Podric/prowl-secrets-corpus",
    filename="corpus.parquet",
    repo_type="dataset",
    local_dir=str(dataset_dir),
)

print(f"\nDa tai file: {file_path}")
print("Dang kiem tra du lieu...")

df = pd.read_parquet(file_path)

print(f"So dong: {len(df):,}")
print(f"So cot: {len(df.columns)}")
print("\nCac cot:")
print(df.columns.tolist())

if "label_binary" in df.columns:
    print("\nPhan bo nhan:")
    print(df["label_binary"].value_counts(dropna=False))

if "source" in df.columns:
    print("\nPhan bo nguon:")
    print(df["source"].value_counts(dropna=False))

print("\nHOAN TAT!")
