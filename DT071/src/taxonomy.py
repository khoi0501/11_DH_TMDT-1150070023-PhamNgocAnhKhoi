"""
taxonomy.py – Định nghĩa phân loại dữ liệu nhạy cảm (Sensitive Taxonomy) & chính sách che (DT071).

Chuẩn hóa các loại bí mật (secret/credential) và nhóm dữ liệu nhạy cảm trong log
theo danh mục, mức độ nghiêm trọng (severity) và chiến lược redaction tương ứng.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    """Mức độ nghiêm trọng khi bị rò rỉ trong log."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class RedactionPolicy(str, Enum):
    """Chính sách che mặc định theo mức độ nhạy cảm."""

    TAG = "tag"        # Thay toàn bộ bằng [REDACTED:<rule>]
    MASK = "mask"      # Che phần giữa, giữ tối đa vài ký tự nhận diện
    FIXED = "fixed"    # Thay bằng [REDACTED]


@dataclass(frozen=True)
class TaxonomyEntry:
    """Mô tả một loại dữ liệu nhạy cảm trong taxonomy."""

    rule_name: str
    category: str
    severity: Severity
    default_policy: RedactionPolicy
    description: str


# Phân loại đầy đủ theo tập nhãn Prowl Secrets Corpus + quy tắc bổ sung
TAXONOMY: dict[str, TaxonomyEntry] = {
    # ── Nhóm Cloud & Infrastructure Credentials ─────────────────────────
    "aws_access_key_id": TaxonomyEntry(
        "aws_access_key_id", "cloud_credential", Severity.CRITICAL, RedactionPolicy.TAG,
        "AWS IAM Access Key ID (AKIA/ASIA/...)",
    ),
    "aws_secret_access_key": TaxonomyEntry(
        "aws_secret_access_key", "cloud_credential", Severity.CRITICAL, RedactionPolicy.TAG,
        "AWS IAM Secret Access Key (40 ký tự)",
    ),
    "azure_storage_key": TaxonomyEntry(
        "azure_storage_key", "cloud_credential", Severity.CRITICAL, RedactionPolicy.TAG,
        "Azure Storage AccountKey",
    ),
    "gcp_api_key": TaxonomyEntry(
        "gcp_api_key", "cloud_credential", Severity.HIGH, RedactionPolicy.TAG,
        "Google Cloud Platform API Key (AIza...)",
    ),
    "gcp_service_account": TaxonomyEntry(
        "gcp_service_account", "cloud_credential", Severity.CRITICAL, RedactionPolicy.TAG,
        "GCP Service Account JSON credentials",
    ),
    "digitalocean_token": TaxonomyEntry(
        "digitalocean_token", "cloud_credential", Severity.CRITICAL, RedactionPolicy.TAG,
        "DigitalOcean Personal Access Token",
    ),

    # ── Nhóm VCS / CI-CD / Package Registry Tokens ────────────────────
    "github_pat_classic": TaxonomyEntry(
        "github_pat_classic", "vcs_token", Severity.CRITICAL, RedactionPolicy.TAG,
        "GitHub Classic Personal Access Token (ghp_)",
    ),
    "github_pat_fine_grained": TaxonomyEntry(
        "github_pat_fine_grained", "vcs_token", Severity.CRITICAL, RedactionPolicy.TAG,
        "GitHub Fine-grained PAT (github_pat_)",
    ),
    "github_token_oauth": TaxonomyEntry(
        "github_token_oauth", "vcs_token", Severity.CRITICAL, RedactionPolicy.TAG,
        "GitHub OAuth/App/Refresh Token (gho_/ghs_/ghr_/ghu_)",
    ),
    "gitlab_pat": TaxonomyEntry(
        "gitlab_pat", "vcs_token", Severity.CRITICAL, RedactionPolicy.TAG,
        "GitLab Personal Access Token (glpat-)",
    ),
    "npm_token": TaxonomyEntry(
        "npm_token", "registry_token", Severity.CRITICAL, RedactionPolicy.TAG,
        "npm Access Token (npm_)",
    ),
    "pypi_token": TaxonomyEntry(
        "pypi_token", "registry_token", Severity.CRITICAL, RedactionPolicy.TAG,
        "PyPI API Token (pypi-AgEI...)",
    ),
    "huggingface_token": TaxonomyEntry(
        "huggingface_token", "ai_api_token", Severity.HIGH, RedactionPolicy.TAG,
        "HuggingFace Hub Token (hf_)",
    ),

    # ── Nhóm AI / SaaS / Payment / Messaging API Keys ─────────────────
    "openai_api_key": TaxonomyEntry(
        "openai_api_key", "ai_api_token", Severity.CRITICAL, RedactionPolicy.TAG,
        "OpenAI API Key (sk- / sk-proj- / sk-svcacct-)",
    ),
    "anthropic_api_key": TaxonomyEntry(
        "anthropic_api_key", "ai_api_token", Severity.CRITICAL, RedactionPolicy.TAG,
        "Anthropic Claude API Key (sk-ant-...)",
    ),
    "stripe_secret_key": TaxonomyEntry(
        "stripe_secret_key", "payment_secret", Severity.CRITICAL, RedactionPolicy.TAG,
        "Stripe Secret / Restricted API Key (sk_live_/rk_live_)",
    ),
    "sendgrid_api_key": TaxonomyEntry(
        "sendgrid_api_key", "saas_api_key", Severity.HIGH, RedactionPolicy.TAG,
        "SendGrid API Key (SG....)",
    ),
    "twilio_api_key": TaxonomyEntry(
        "twilio_api_key", "saas_api_key", Severity.HIGH, RedactionPolicy.TAG,
        "Twilio API Key / Account Token (SK.../AC...)",
    ),
    "slack_token": TaxonomyEntry(
        "slack_token", "messaging_token", Severity.HIGH, RedactionPolicy.TAG,
        "Slack Bot/User/App Token (xox...)",
    ),
    "slack_webhook": TaxonomyEntry(
        "slack_webhook", "messaging_token", Severity.MEDIUM, RedactionPolicy.TAG,
        "Slack Incoming Webhook URL",
    ),
    "telegram_bot_token": TaxonomyEntry(
        "telegram_bot_token", "messaging_token", Severity.HIGH, RedactionPolicy.TAG,
        "Telegram Bot API Token",
    ),
    "discord_bot_token": TaxonomyEntry(
        "discord_bot_token", "messaging_token", Severity.HIGH, RedactionPolicy.TAG,
        "Discord Bot Token",
    ),
    "shopify_token": TaxonomyEntry(
        "shopify_token", "saas_api_key", Severity.HIGH, RedactionPolicy.TAG,
        "Shopify Access/Shared Secret Token",
    ),
    "datadog_api_key": TaxonomyEntry(
        "datadog_api_key", "monitoring_key", Severity.HIGH, RedactionPolicy.TAG,
        "Datadog API Key",
    ),

    # ── Nhóm Cryptographic Keys, Auth & Connection Strings ────────────
    "private_key_pem": TaxonomyEntry(
        "private_key_pem", "crypto_key", Severity.CRITICAL, RedactionPolicy.FIXED,
        "PEM Private Key Header (RSA/EC/OPENSSH)",
    ),
    "jwt": TaxonomyEntry(
        "jwt", "auth_token", Severity.HIGH, RedactionPolicy.TAG,
        "JSON Web Token (3 phần header.payload.signature)",
    ),
    "db_connection_string": TaxonomyEntry(
        "db_connection_string", "connection_string", Severity.CRITICAL, RedactionPolicy.TAG,
        "Database/Broker URI chứa thông tin xác thực",
    ),
    "basic_auth_header": TaxonomyEntry(
        "basic_auth_header", "auth_header", Severity.CRITICAL, RedactionPolicy.TAG,
        "HTTP Authorization Header (Basic / Bearer)",
    ),

    # ── Nhóm Generic Secrets & External Detectors ─────────────────────
    "generic_api_key": TaxonomyEntry(
        "generic_api_key", "generic_secret", Severity.HIGH, RedactionPolicy.TAG,
        "API key / token gán theo ngữ cảnh key-value hoặc header",
    ),
    "generic_password": TaxonomyEntry(
        "generic_password", "generic_secret", Severity.HIGH, RedactionPolicy.FIXED,
        "Mật khẩu gán theo ngữ cảnh key-value / URI / netrc",
    ),
    "generic_high_entropy": TaxonomyEntry(
        "generic_high_entropy", "generic_secret", Severity.MEDIUM, RedactionPolicy.TAG,
        "Chuỗi entropy cao trong trường cấu hình nhạy cảm",
    ),
    "generic_secret": TaxonomyEntry(
        "generic_secret", "generic_secret", Severity.HIGH, RedactionPolicy.TAG,
        "Bí mật chung phát hiện bởi luật key-value + entropy",
    ),
    "detect-secrets": TaxonomyEntry(
        "detect-secrets", "external_detector", Severity.MEDIUM, RedactionPolicy.TAG,
        "Phát hiện bởi plugin detect-secrets",
    ),
    "gitleaks": TaxonomyEntry(
        "gitleaks", "external_detector", Severity.HIGH, RedactionPolicy.TAG,
        "Phát hiện bởi Gitleaks",
    ),

    # ── Nhóm PII (phân biệt rõ với credential khi đánh giá over-redaction) ──
    "pii_email": TaxonomyEntry(
        "pii_email", "pii", Severity.MEDIUM, RedactionPolicy.MASK,
        "Địa chỉ email cá nhân (PII)",
    ),
    "pii_phone": TaxonomyEntry(
        "pii_phone", "pii", Severity.MEDIUM, RedactionPolicy.MASK,
        "Số điện thoại cá nhân (PII)",
    ),
}

_DEFAULT_ENTRY = TaxonomyEntry(
    rule_name="unknown_secret",
    category="generic_secret",
    severity=Severity.MEDIUM,
    default_policy=RedactionPolicy.TAG,
    description="Secret chưa phân loại chi tiết",
)


def classify_rule(rule_name: str) -> TaxonomyEntry:
    """Tra cứu thông tin taxonomy cho một rule_name."""
    return TAXONOMY.get(rule_name, _DEFAULT_ENTRY)


def get_severity(rule_name: str) -> Severity:
    """Lấy mức độ nghiêm trọng của rule."""
    return classify_rule(rule_name).severity


def get_category(rule_name: str) -> str:
    """Lấy nhóm dữ liệu nhạy cảm của rule."""
    return classify_rule(rule_name).category


def summarize_taxonomy() -> dict[str, list[str]]:
    """Thống kê danh sách rule theo từng category."""
    groups: dict[str, list[str]] = {}
    for name, entry in sorted(TAXONOMY.items()):
        groups.setdefault(entry.category, []).append(name)
    return groups
