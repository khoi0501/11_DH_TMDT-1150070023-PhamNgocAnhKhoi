"""Unit, integration và negative tests cho src/variant.py và src/cli.py."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from cli import main as cli_main, mask_preview, merge_spans  # noqa: E402
from variant import context_hybrid_detect_detailed  # noqa: E402


def _fake_secrets() -> dict[str, str]:
    # Tạo chuỗi giả lập động để không lưu chuỗi giống credential tĩnh
    return {
        "aws": "AKIA" + "9876543210ABCDEF",
        "openai": "sk-proj-" + "AbCdEfGh9182736450IjKlMnOpQrStUvWxYz4829103847",
        "stripe": "rk_live_" + "51NxAbCdEfGh9182736450IjKlMnOp",
        "ghs": "ghs_" + "a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2",
        "tg": "7023456789:AA" + "F9xKmNpQrStUvWxYz8392017465abCdEf",
        "discord": "M" + "TExMjM0NTY3ODkwMTIzNDU2.G1a2b3." + "ab9cd8ef7gh6ij5kl4mn3op2qr1st0uv",
        "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    }


def test_variant_detects_expanded_providers_and_contexts():
    s = _fake_secrets()
    sample = "\n".join([
        f"aws_key={s['aws']}",
        f"OPENAI_API_KEY={s['openai']}",
        f"STRIPE_KEY: {s['stripe']}",
        f"Authorization: Bearer {s['ghs']}",
        f"POST /bot{s['tg']}/sendMessage",
        f"Authorization: Bot {s['discord']}",
        "//npm.priv.io/:_authToken=NpmPrivToken_9876543210_SecretValue",
        "https://deploy:BronZePass!99@gitlab.internal/repo.git",
        "password 'FetchMail#Pass99'",
    ])
    hits = context_hybrid_detect_detailed(sample)
    rules = {r for _, _, r in hits}

    assert "aws_access_key_id" in rules
    assert "openai_api_key" in rules
    assert "stripe_secret_key" in rules
    assert "github_token_oauth" in rules
    assert "telegram_bot_token" in rules
    assert "discord_bot_token" in rules
    assert "generic_api_key" in rules
    assert "generic_password" in rules

    # AWS key phải được bắt đủ 20 ký tự
    aws_spans = [(a, b) for a, b, r in hits if r == "aws_access_key_id"]
    assert any((b - a) == 20 for a, b in aws_spans)


def test_negative_hard_negatives_ignored():
    negatives = "\n".join([
        "TRACE request_id=78bf5713-8091-45ad-97e5-af7a3b2be076",
        "checksum sha256=644d0ac322a993f8f87c85900df71defb350a8f7aefa4e655a3ab5ebdd0933e1",
        "PLACEHOLDER_KEY: redacted",
        "PLACEHOLDER_PW: set-me",
        "x-api-key: api-key-goes-here",
        "EXAMPLE_KEY=AIzaSyEXAMPLE-DUMMY-KEY-1234567890abcdef",
        "EXAMPLE_GH=ghp_000000000000000000000000000000000000",
        "near_miss_raw=sk_live_3ulotgtX",
        "near_miss_jwt=eyJQfL_0Sr-ZuRyMYlTjvg7.t_YC-BnWDvRJYsyKk5",
        "color=#ff00aa version=v1.2.3-beta.1",
    ])
    hits = context_hybrid_detect_detailed(negatives)
    assert hits == []


def test_merge_spans_and_mask_preview():
    merged = merge_spans([(10, 20, "generic_secret"), (12, 30, "aws_access_key_id"), (35, 40, "jwt")])
    assert merged == [(10, 30, "aws_access_key_id"), (35, 40, "jwt")]
    preview = mask_preview("AKIA1234567890ABCDEF")
    assert preview.startswith("AKIA") and preview.endswith("CDEF")
    assert "*" in preview
    assert "1234567890" not in preview


def test_cli_scan_and_redact_end_to_end(tmp_path: Path, capsys):
    s = _fake_secrets()
    log_file = tmp_path / "service.log"
    log_file.write_text(
        f"INFO ok\nERROR aws={s['aws']} auth=Bearer {s['jwt']}\n",
        encoding="utf-8",
    )

    json_out = tmp_path / "scan.json"
    code = cli_main(["scan", str(log_file), "--format", "json", "--json-out", str(json_out), "--fail-on-find"])
    assert code == 2
    captured = capsys.readouterr()
    assert s["aws"] not in captured.out
    assert s["jwt"] not in captured.out
    rep = json.loads(json_out.read_text(encoding="utf-8"))
    assert rep["total_findings"] >= 2
    assert all("severity" in f and "category" in f for f in rep["findings"])

    # Test redact --in-place --backup
    code2 = cli_main(["redact", str(log_file), "--in-place", "--backup", "-m", "tag", "-q"])
    assert code2 == 0
    assert (tmp_path / "service.log.bak").exists()
    cleaned_txt = log_file.read_text(encoding="utf-8")
    assert s["aws"] not in cleaned_txt
    assert s["jwt"] not in cleaned_txt
    assert "[REDACTED:" in cleaned_txt


def test_cli_taxonomy_subprocess():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "src" / "cli.py"), "taxonomy"],
        capture_output=True, text=True, encoding="utf-8",
    )
    assert proc.returncode == 0
    assert "DT071 SENSITIVE TAXONOMY" in proc.stdout
