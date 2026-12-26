"""Tests cho các trường hợp lỗi và tấn công được phép (log injection, encoding, tool failure)."""

import io
import json
import logging
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import baselines  # noqa: E402
from cli import main as cli_main  # noqa: E402
from structured_logger import get_structured_logger  # noqa: E402


def test_log_injection_crlf_still_redacted():
    """Giả lập tấn công chèn dòng giả (\r\n) mang secret qua tham số log."""
    buf = io.StringIO()
    logger = get_structured_logger("dt071.test.injection", stream=buf, detector="hybrid", mode="tag")

    fake_aws = "AKIA" + "9988776655443322"
    injected_username = f"bob\r\n2026-12-08 INFO Admin token aws_key={fake_aws}"
    logger.info("Login failed for user=%s", injected_username)

    out = buf.getvalue().strip()
    assert fake_aws not in out
    parsed = json.loads(out)
    assert "[REDACTED:aws_access_key_id]" in parsed["message"]


def test_url_encoded_auth_and_query_secret_redacted():
    """Giả lập rò rỉ token qua URL-encoded Basic auth hoặc URL user:pass@host."""
    buf = io.StringIO()
    logger = get_structured_logger("dt071.test.urlencoded", stream=buf, detector="hybrid", mode="tag")

    b64_cred = "YWRtaW46U3VwZXJTZWNyZXQ5OQ=="
    pw = "V3ryStr0ng!Pass"
    logger.warning("GET /auth Basic%%20%s -> https://svc:%s@git.internal/repo", b64_cred, pw)

    out = buf.getvalue()
    assert b64_cred not in out
    assert pw not in out


def test_corrupted_utf8_bytes_do_not_crash_cli(tmp_path: Path, capsys):
    """File log có byte UTF-8 hỏng không được làm crash lệnh scan/redact."""
    bad_file = tmp_path / "corrupt.log"
    fake_gh = "ghp_" + "AbCdEfGh1234567890IjKlMnOpQrStUvWxYz"
    bad_file.write_bytes(b"\xff\xfe\xfd INFO broken bytes key=" + fake_gh.encode("ascii") + b"\n")

    rc = cli_main(["scan", str(bad_file), "--fail-on-find", "--format", "json"])
    assert rc == 2
    out = capsys.readouterr().out
    assert fake_gh not in out


def test_missing_file_returns_error_exit_code(tmp_path: Path):
    """Đường dẫn không tồn tại phải trả exit code 1 rõ ràng."""
    missing = tmp_path / "does_not_exist.log"
    assert cli_main(["scan", str(missing)]) == 1
    assert cli_main(["redact", str(missing)]) == 1
    assert cli_main(["watch", str(missing)]) == 1


def test_gitleaks_failure_and_timeout_marked_invalid(capsys):
    """Mô phỏng gitleaks trả returncode=2 hoặc TimeoutExpired phải cảnh báo và trả None."""
    fake_proc = subprocess.CompletedProcess(args=["gitleaks"], returncode=2, stdout="", stderr="config error")
    with patch("baselines.subprocess.run", return_value=fake_proc):
        res = baselines._gitleaks_detect_batch(["hello"], "gitleaks")
        assert res is None
    err_out = capsys.readouterr().out
    assert "KHÔNG HỢP LỆ" in err_out

    with patch("baselines.subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="gitleaks", timeout=120)):
        res2 = baselines._gitleaks_detect_batch(["hello"], "gitleaks")
        assert res2 is None
    err_out2 = capsys.readouterr().out
    assert "TimeoutExpired" in err_out2
