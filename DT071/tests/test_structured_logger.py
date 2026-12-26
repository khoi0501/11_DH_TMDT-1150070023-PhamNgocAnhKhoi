"""Unit, integration và negative tests cho src/structured_logger.py."""

import json
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from structured_logger import (  # noqa: E402
    RedactingLogFilter,
    get_structured_logger,
    redact_string,
    resolve_detector,
)


def _fake_aws() -> str:
    return "AKIA" + "9876543210ZYXWVU"


def _fake_jwt() -> str:
    return "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0X3VzZXIifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"


def test_redact_string_policy_mode():
    det = resolve_detector("hybrid")
    text = f"aws={_fake_aws()} jwt={_fake_jwt()}"
    cleaned, rules = redact_string(text, det, mode="policy")
    assert _fake_aws() not in cleaned
    assert _fake_jwt() not in cleaned
    assert "[REDACTED:aws_access_key_id]" in cleaned
    assert "jwt" in rules


def test_structured_logger_redacts_args_extra_and_exception(tmp_path: Path):
    log_file = tmp_path / "app.jsonl"
    logger = get_structured_logger(
        name="dt071.test.structured",
        level=logging.INFO,
        stream=None,
        log_file=log_file,
        detector="hybrid",
        mode="tag",
        redact=True,
    )

    aws = _fake_aws()
    jwt = _fake_jwt()
    pw = "Sup3r!Secr3tPass"

    logger.info("Connecting with key=%s", aws, extra={"auth": {"api_key": jwt}, "password": pw})

    try:
        raise RuntimeError(f"Auth failed for postgres://svc:{pw}@db.internal:5432/prod")
    except RuntimeError:
        logger.exception("Crash during DB init")

    for h in logger.handlers:
        h.flush()
        h.close()

    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2

    rec1 = json.loads(lines[0])
    assert aws not in json.dumps(rec1)
    assert jwt not in json.dumps(rec1)
    assert pw not in json.dumps(rec1)
    assert rec1["fields"]["redacted_count"] >= 1
    assert "[REDACTED:aws_access_key_id]" in rec1["message"]

    rec2 = json.loads(lines[1])
    assert pw not in rec2["exception"]
    assert "[REDACTED:db_connection_string]" in rec2["exception"]


def test_negative_clean_logs_not_falsely_redacted(tmp_path: Path):
    log_file = tmp_path / "clean.jsonl"
    logger = get_structured_logger(
        name="dt071.test.negative",
        level=logging.INFO,
        stream=None,
        log_file=log_file,
        detector="hybrid",
        mode="tag",
        redact=True,
    )

    uuid_val = "78bf5713-8091-45ad-97e5-af7a3b2be076"
    sha_val = "644d0ac322a993f8f87c85900df71defb350a8f7aefa4e655a3ab5ebdd0933e1"
    logger.info("Request completed request_id=%s sha256=%s status=200", uuid_val, sha_val)

    for h in logger.handlers:
        h.flush()
        h.close()

    rec = json.loads(log_file.read_text(encoding="utf-8").strip())
    assert uuid_val in rec["message"]
    assert sha_val in rec["message"]
    assert rec["fields"]["redacted_count"] == 0
    assert isinstance(RedactingLogFilter("regex"), RedactingLogFilter)
