"""Unit tests cho module src/taxonomy.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from taxonomy import (  # noqa: E402
    TAXONOMY,
    RedactionPolicy,
    Severity,
    classify_rule,
    get_category,
    get_severity,
    summarize_taxonomy,
)


def test_known_critical_credential_mapping():
    entry = classify_rule("aws_access_key_id")
    assert entry.category == "cloud_credential"
    assert entry.severity == Severity.CRITICAL
    assert entry.default_policy == RedactionPolicy.TAG


def test_pii_distinguished_from_credentials():
    assert get_category("pii_email") == "pii"
    assert get_severity("pii_email") == Severity.MEDIUM
    assert classify_rule("pii_email").default_policy == RedactionPolicy.MASK


def test_unknown_rule_falls_back_safely():
    entry = classify_rule("nonexistent_rule_xyz")
    assert entry.rule_name == "unknown_secret"
    assert entry.severity == Severity.MEDIUM


def test_summarize_taxonomy_covers_all_entries():
    summary = summarize_taxonomy()
    total = sum(len(rules) for rules in summary.values())
    assert total == len(TAXONOMY)
    assert "cloud_credential" in summary
    assert "generic_secret" in summary
