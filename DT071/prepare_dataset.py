
from pathlib import Path
import pandas as pd

BASE = Path(__file__).parent
INPUT = BASE / "dataset" / "corpus.parquet"
OUTPUT = BASE / "dataset" / "prowl_logs.parquet"

print("Dang doc dataset...")
df = pd.read_parquet(INPUT)

print("So mau goc:", len(df))
print("Cac nguon du lieu:")
print(df["source"].value_counts(dropna=False))

# Chi lay mau log
logs = df[
    df["source"].astype("string").str.strip().str.lower() == "log"
].copy()

# Bo mau khong co noi dung hoac nhan
logs["text"] = logs["text"].astype("string").str.strip()
logs = logs.dropna(subset=["text", "label_binary"])
logs = logs[logs["text"] != ""]

# Chi giu cac cot can thiet cho detector va danh gia
columns = [
    "text",
    "label_binary",
    "label_type",
    "value",
    "span",
    "source",
]
columns = [c for c in columns if c in logs.columns]
logs = logs[columns]

logs.to_parquet(OUTPUT, index=False, compression="zstd")

print("\nDa loc xong!")
print("So mau log:", len(logs))
print("So cot con lai:", len(logs.columns))
print("Dung luong file moi: {:.2f} MB".format(OUTPUT.stat().st_size / (1024 * 1024)))
print("File moi:", OUTPUT)
